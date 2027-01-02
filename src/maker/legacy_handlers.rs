//! Legacy (ECDSA) Protocol Handlers for the Maker.

use std::sync::Arc;

use bitcoin::{secp256k1::SecretKey, Amount, PublicKey, ScriptBuf, Txid};

use super::{
    error::MakerError,
    handlers::{
        incoming_matches_swap_amount, is_already_broadcast_error, maker_success_report,
        ConnectionState, Maker, SwapPhase,
    },
};
#[cfg(feature = "integration-test")]
use crate::protocol::contract::sign_contract_tx;
#[cfg(feature = "integration-test")]
use crate::wallet::WalletError;
use crate::{
    protocol::{
        common_messages::{MakerToTakerMessage, PrivateKeyHandover, ProtocolVersion, SwapPrivkey},
        contract::{
            create_multisig_redeemscript, create_receivers_contract_tx,
            read_pubkeys_from_multisig_redeemscript,
        },
        legacy_messages::{FundingTxInfo, LegacyTakerMessage},
    },
    utill::{redeemscript_to_scriptpubkey, sweep_fee_policy_sats},
    wallet::{
        min_contract_value_sats,
        swapcoin::{IncomingSwapCoin, OutgoingSwapCoin},
    },
};

/// Handle a Legacy protocol message.
pub fn handle_legacy_message<M: Maker>(
    maker: &Arc<M>,
    state: &mut ConnectionState,
    message: LegacyTakerMessage,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    log::debug!(
        "[{}] Handling Legacy message: {} (swap_id: {:?})",
        maker.network_port(),
        message,
        state.swap_id
    );

    match message {
        // Multi-hop coordination messages
        LegacyTakerMessage::ReqContractSigsForSender(req) => {
            process_req_contract_sigs_for_sender(maker, state, req)
        }
        LegacyTakerMessage::ProofOfFunding(pof) => process_proof_of_funding(maker, state, pof),
        LegacyTakerMessage::RespContractSigsForRecvrAndSender(resp) => {
            process_resp_contract_sigs_for_recvr_and_sender(maker, state, resp)
        }
        LegacyTakerMessage::ReqContractSigsForRecvr(req) => {
            process_req_contract_sigs_for_recvr(maker, state, req)
        }

        // Finalization messages
        LegacyTakerMessage::PrivateKeyHandover(handover) => {
            process_legacy_handover(maker, state, handover)
        }
    }
}

// MULTI-HOP COORDINATION HANDLERS

/// Process request for contract signatures for sender.
fn process_req_contract_sigs_for_sender<M: Maker>(
    maker: &Arc<M>,
    state: &mut ConnectionState,
    req: crate::protocol::legacy_messages::ReqContractSigsForSender,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    // Allow re-processing in AwaitingSignaturesOrPreimage: when the taker retries
    // after substituting a failed next-hop maker, it reconnects and re-sends this
    // message. The re-signing is safe since no funding has been broadcast yet.
    state.expect_phase(&[
        SwapPhase::AwaitingContractData,
        SwapPhase::AwaitingSignaturesOrPreimage,
    ])?;
    state.check_swap_id(&req.id)?;

    #[cfg(feature = "integration-test")]
    {
        use super::handlers::MakerBehavior;
        if maker.behavior() == MakerBehavior::CloseAtReqContractSigsForSender {
            log::warn!(
                "[{}] Test behavior: closing at ReqContractSigsForSender",
                maker.network_port()
            );
            return Err(MakerError::General(
                "Test: closing at ReqContractSigsForSender",
            ));
        }
    }

    // The contracts we sign here must use the locktime we agreed in SwapDetails;
    // anything else is a taker rewriting the deal after we priced it.
    if req.locktime as u32 != state.timelock {
        log::error!(
            "[{}] ReqContractSigsForSender locktime {} does not match negotiated timelock {}",
            maker.network_port(),
            req.locktime,
            state.timelock
        );
        return Err(MakerError::General(
            "Sender contract locktime does not match the negotiated timelock",
        ));
    }

    log::info!(
        "[{}] Processing ReqContractSigsForSender for swap {} with {} contracts",
        maker.network_port(),
        req.id,
        req.txs_info.len()
    );

    // Verify and sign the sender's contract transactions
    let sigs = maker.verify_and_sign_sender_contract_txs(
        &req.txs_info,
        &req.hashvalue,
        req.locktime,
        state.swap_feerate,
    )?;

    // Well formed signatures over the right contracts, made with a key the
    // taker never agreed to: only its own verification can catch this.
    #[cfg(feature = "integration-test")]
    let sigs =
        if maker.behavior() == super::handlers::MakerBehavior::SignSenderContractsWithWrongKey {
            log::warn!(
                "[{}] Test behavior: signing sender contracts with the wrong key",
                maker.network_port()
            );
            let wrong_key = SecretKey::from_slice(&[7u8; 32]).expect("valid test key");
            req.txs_info
                .iter()
                .map(|info| {
                    sign_contract_tx(
                        &info.senders_contract_tx,
                        &info.multisig_redeemscript,
                        info.funding_input_value,
                        &wrong_key,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?
        } else {
            sigs
        };

    log::info!(
        "[{}] Generated {} signatures for sender contracts",
        maker.network_port(),
        sigs.len()
    );

    // Store connection state for persistence
    maker.store_connection_state(&req.id, state, false)?;

    let response = crate::protocol::legacy_messages::RespContractSigsForSender { id: req.id, sigs };

    Ok(Some(MakerToTakerMessage::RespContractSigsForSender(
        response,
    )))
}

/// Process proof of funding.
fn process_proof_of_funding<M: Maker>(
    maker: &Arc<M>,
    state: &mut ConnectionState,
    pof: crate::protocol::legacy_messages::ProofOfFunding,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    // Allow re-processing in AwaitingSignaturesOrPreimage: when the taker retries
    // after substituting a failed next-hop maker, it reconnects and re-sends
    // ProofOfFunding so the Maker creates new outgoing swapcoins with the spare's keys.
    // This is safe since no funding has been broadcast yet at this stage.
    state.expect_phase(&[
        SwapPhase::AwaitingContractData,
        SwapPhase::AwaitingSignaturesOrPreimage,
    ])?;
    state.check_swap_id(&pof.id)?;

    // The fee is charged on `pof.refund_locktime`, so a taker could shrink it here
    // and pay less than what it agreed to. Reject before we build anything from it.
    if pof.refund_locktime as u32 != state.timelock {
        log::error!(
            "[{}] ProofOfFunding refund_locktime {} does not match negotiated timelock {}",
            maker.network_port(),
            pof.refund_locktime,
            state.timelock
        );
        return Err(MakerError::General(
            "ProofOfFunding refund locktime does not match the negotiated timelock",
        ));
    }

    #[cfg(feature = "integration-test")]
    {
        use super::handlers::MakerBehavior;
        if maker.behavior() == MakerBehavior::CloseAtProofOfFunding {
            log::warn!(
                "[{}] Test behavior: closing at ProofOfFunding",
                maker.network_port()
            );
            return Err(MakerError::General("Test: closing at ProofOfFunding"));
        }
    }

    log::info!(
        "[{}] Processing ProofOfFunding for swap {} with {} funding txs",
        maker.network_port(),
        pof.id,
        pof.confirmed_funding_txes.len()
    );

    // The declared incoming count is exact: no under-delivery, no excess.
    if pof.confirmed_funding_txes.len() != state.incoming_count as usize {
        log::error!(
            "[{}] ProofOfFunding tx count {} != declared incoming count {}",
            maker.network_port(),
            pof.confirmed_funding_txes.len(),
            state.incoming_count
        );
        return Err(MakerError::General(
            "ProofOfFunding tx count differs from the declared incoming count",
        ));
    }

    // One next-hop key bundle per frozen split: the taker derived them from
    // the plan shape we reported in the Ack.
    if pof.next_openswap_info.len() != state.funding_plan.len() {
        log::error!(
            "[{}] ProofOfFunding next-hop info count {} != frozen plan splits {}",
            maker.network_port(),
            pof.next_openswap_info.len(),
            state.funding_plan.len()
        );
        return Err(MakerError::General(
            "ProofOfFunding next-hop contract count differs from the frozen plan",
        ));
    }

    // Checked before the confirmation wait so a bad proof costs us no time.
    // Amounts are peer-supplied, so sum them without panicking. A contract
    // below the floor can never be swept, so it is worth nothing to us.
    let contract_floor = min_contract_value_sats(ProtocolVersion::Legacy, state.swap_feerate)
        .ok_or(MakerError::General("Contract floor cannot be priced"))?;
    let mut declared_incoming = bitcoin::Amount::ZERO;
    for funding_info in &pof.confirmed_funding_txes {
        let funding_output_index = find_funding_output_index(funding_info)?;
        let funding_output = funding_info
            .funding_tx
            .output
            .get(funding_output_index as usize)
            .ok_or(MakerError::General("Funding output not found"))?;
        if funding_output.value.to_sat() < contract_floor {
            return Err(MakerError::General(
                "Legacy funding output below the contract floor",
            ));
        }
        declared_incoming = declared_incoming
            .checked_add(funding_output.value)
            .ok_or(MakerError::General("Funding output amounts overflow"))?;
    }
    if !incoming_matches_swap_amount(declared_incoming, state.swap_amount) {
        log::error!(
            "[{}] ProofOfFunding incoming amount {} != declared swap amount {}",
            maker.network_port(),
            declared_incoming,
            state.swap_amount
        );
        return Err(MakerError::General(
            "ProofOfFunding incoming amount differs from the declared swap amount",
        ));
    }

    // Claim the incoming contract txids before the confirmation wait inside
    // `verify_proof_of_funding`, matching the Taproot order: a concurrent
    // duplicate is rejected here, not after parking a handler for a full
    // confirmation window. A same-swap retry re-claims its own txids. An
    // error after this point leaves the claim to the swap drain.
    let (tweakable_privkey, _, _) = maker.get_tweakable_keypair()?;
    let secp = bitcoin::secp256k1::Secp256k1::new();

    let mut incoming_swapcoins = Vec::new();
    let mut incoming_amount = bitcoin::Amount::ZERO;

    for funding_info in &pof.confirmed_funding_txes {
        let (pubkey1, pubkey2) =
            read_pubkeys_from_multisig_redeemscript(&funding_info.multisig_redeemscript)?;

        let funding_output_index = find_funding_output_index(funding_info)?;
        let funding_output = funding_info
            .funding_tx
            .output
            .get(funding_output_index as usize)
            .ok_or(MakerError::General("Funding output not found"))?;

        let multisig_privkey = tweakable_privkey.add_tweak(&funding_info.multisig_nonce.into())?;
        let multisig_pubkey = PublicKey {
            compressed: true,
            inner: bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &multisig_privkey),
        };

        let other_pubkey = if multisig_pubkey == pubkey1 {
            pubkey2
        } else {
            pubkey1
        };

        let hashlock_privkey = tweakable_privkey.add_tweak(&funding_info.hashlock_nonce.into())?;

        let receiver_contract_tx = create_receivers_contract_tx(
            bitcoin::OutPoint {
                txid: funding_info.funding_tx.compute_txid(),
                vout: funding_output_index,
            },
            funding_output.value,
            &funding_info.contract_redeemscript,
            state.swap_feerate,
        )?;

        // One incoming contract must never fund two outgoing hops: the receiver
        // contract is derived from the funding outpoint, so a txid another swap
        // already holds is a replay (mirror of the taproot guard).
        if maker.contract_txid_seen(&receiver_contract_tx.compute_txid(), &pof.id)? {
            return Err(MakerError::General("Legacy contract txid already in use"));
        }

        let mut incoming_swapcoin = IncomingSwapCoin::new_legacy(
            multisig_privkey,
            other_pubkey,
            receiver_contract_tx,
            funding_info.contract_redeemscript.clone(),
            hashlock_privkey,
            funding_output.value,
            state.swap_feerate as u64,
        );
        incoming_swapcoin.swap_id = Some(pof.id.clone());
        incoming_swapcoin.funding_tx = Some(funding_info.funding_tx.clone());

        incoming_swapcoins.push(incoming_swapcoin);
        incoming_amount += funding_output.value;
    }

    state.incoming_swapcoins = incoming_swapcoins;

    let incoming_txids: Vec<bitcoin::Txid> = state
        .incoming_swapcoins
        .iter()
        .map(|sc| sc.contract_tx.compute_txid())
        .collect();
    // Held from the claim through the stored state: a reconnect resending
    // ProofOfFunding meanwhile is refused instead of building a second batch.
    let _funding = maker.begin_funding(&pof.id)?;
    #[cfg(feature = "integration-test")]
    super::handlers::pause_in_funding_step(maker.as_ref(), &pof.id);
    maker.claim_incoming_contract_txids(&pof.id, &incoming_txids)?;

    let hashvalue = maker.verify_proof_of_funding(&pof, state.swap_feerate)?;

    for funding_info in &pof.confirmed_funding_txes {
        maker.screen_funding_tx(&funding_info.funding_tx)?;
    }

    #[cfg(debug_assertions)]
    log::debug!(
        "[CONTRACT_STATE] Role: Maker | Protocol: Legacy | SwapID: {} | ProofFundingTxs: {} | NextHopKeys: {} | RefundLocktime: {} | Status: verified",
        pof.id,
        pof.confirmed_funding_txes.len(),
        pof.next_openswap_info.len(),
        pof.refund_locktime
    );

    log::info!(
        "[{}] Verified proof of funding, hashvalue: {:?}",
        maker.network_port(),
        hashvalue
    );

    // Watch the incoming contract outputs for a hashlock or timelock spend, and
    // the funding outpoint behind each one: the taker holds its contract fully
    // signed, and only a watch on the funding sees that contract broadcast.
    for incoming in &state.incoming_swapcoins {
        let txid = incoming.contract_tx.compute_txid();
        for (vout, txout) in incoming.contract_tx.output.iter().enumerate() {
            maker.register_watch_outpoint(
                bitcoin::OutPoint {
                    txid,
                    vout: vout as u32,
                },
                txout.script_pubkey.clone(),
            )?;
        }
        let (outpoint, spk) = funding_watch(incoming).ok_or(MakerError::General(
            "Incoming swapcoin has no funding watch",
        ))?;
        maker.register_watch_outpoint(outpoint, spk)?;
    }

    log::info!(
        "[{}] Created {} incoming swapcoins, total amount: {}",
        maker.network_port(),
        state.incoming_swapcoins.len(),
        incoming_amount
    );

    let swap_fee = maker.calculate_swap_fee(incoming_amount, pof.refund_locktime as u32);
    // The sweep reimbursement prices each incoming contract's cooperative
    // spend; the funding fee comes out in the split plan, not here.
    // The feerate is negotiated with the peer; an overflowing product would
    // panic this connection thread, so fail the swap instead.
    let sweep_fee = Amount::from_sat(
        sweep_fee_policy_sats(ProtocolVersion::Legacy, state.swap_feerate)
            .and_then(|per_contract| {
                per_contract.checked_mul(pof.confirmed_funding_txes.len() as u64)
            })
            .ok_or(MakerError::General("Sweep fee overflow"))?,
    );
    // Incoming amount and count are exact now, so this equals the forwardable
    // the admission plan was frozen on; `initialize_swap` rejects any drift.
    let forwardable = incoming_amount
        .checked_sub(swap_fee)
        .and_then(|amt| amt.checked_sub(sweep_fee))
        .ok_or(MakerError::General("Swap fee exceeds incoming amount"))?;

    log::info!(
        "[{}] Incoming: {}, Fee: {}, SweepFee: {}, Forwardable: {}",
        maker.network_port(),
        incoming_amount,
        swap_fee,
        sweep_fee,
        forwardable
    );

    // Sync wallet before creating outgoing swaps to get fresh UTXO state.
    log::info!(
        "[{}] Sync at:----process_proof_of_funding----",
        maker.network_port()
    );
    maker.sync_and_save_wallet()?;

    let next_multisig_pubkeys: Vec<PublicKey> = pof
        .next_openswap_info
        .iter()
        .map(|info| info.next_multisig_pubkey)
        .collect();
    let next_hashlock_pubkeys: Vec<PublicKey> = pof
        .next_openswap_info
        .iter()
        .map(|info| info.next_hashlock_pubkey)
        .collect();
    let next_multisig_nonces: Vec<SecretKey> = pof
        .next_openswap_info
        .iter()
        .map(|info| info.next_multisig_nonce)
        .collect();
    let next_hashlock_nonces: Vec<SecretKey> = pof
        .next_openswap_info
        .iter()
        .map(|info| info.next_hashlock_nonce)
        .collect();

    // Executes the plan frozen at admission; its coins are claimed only now.
    let (funding_txes, mut outgoing_swapcoins, _mining_fees) = maker.initialize_swap(
        &pof.id,
        forwardable,
        &next_multisig_pubkeys,
        &next_hashlock_pubkeys,
        hashvalue,
        pof.refund_locktime,
        state.swap_feerate,
    )?;
    for outgoing in &mut outgoing_swapcoins {
        outgoing.swap_id = Some(pof.id.clone());
    }

    state.outgoing_swapcoins = outgoing_swapcoins.clone();
    state.pending_funding_txes = funding_txes.clone();

    let receivers_contract_txs: Vec<bitcoin::Transaction> = state
        .incoming_swapcoins
        .iter()
        .map(|isc| isc.contract_tx.clone())
        .collect();

    let secp = bitcoin::secp256k1::Secp256k1::new();
    let mut senders_contract_txs_info: Vec<crate::protocol::legacy_messages::SenderContractTxInfo> =
        Vec::new();
    for (i, osc) in outgoing_swapcoins.iter().enumerate() {
        let timelock_pubkey = PublicKey {
            compressed: true,
            inner: bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &osc.timelock_privkey),
        };

        let multisig_redeemscript =
            if let (Some(my_pub), Some(other_pub)) = (osc.my_pubkey, osc.other_pubkey) {
                create_multisig_redeemscript(&my_pub, &other_pub)
            } else {
                osc.contract_redeemscript.clone().unwrap_or_default()
            };

        // Hand the tx out without its signatures: a segwit txid excludes them,
        // so the taker can check it and sign against it but never broadcast it.
        let mut funding_tx = funding_txes[i].clone();
        for input in &mut funding_tx.input {
            input.witness.clear();
        }
        #[cfg(not(feature = "integration-test"))]
        let contract_tx = osc.contract_tx.clone();
        #[cfg(feature = "integration-test")]
        let mut contract_tx = osc.contract_tx.clone();

        #[cfg(feature = "integration-test")]
        if maker.behavior() == super::handlers::MakerBehavior::MalformedLegacyFundingOutput {
            let multisig_spk =
                redeemscript_to_scriptpubkey(&multisig_redeemscript).map_err(|e| {
                    MakerError::General(format!("Failed to convert redeemscript: {:?}", e).leak())
                })?;
            if let Some((bad_vout, _)) = funding_tx
                .output
                .iter()
                .enumerate()
                .find(|(_, output)| output.script_pubkey != multisig_spk)
            {
                contract_tx.input[0].previous_output = bitcoin::OutPoint {
                    txid: funding_tx.compute_txid(),
                    vout: bad_vout as u32,
                };
                log::warn!(
                    "[{}] Test behavior: legacy sender contract spends non-multisig funding output",
                    maker.network_port()
                );
            }
        }

        senders_contract_txs_info.push(crate::protocol::legacy_messages::SenderContractTxInfo {
            funding_tx,
            contract_tx,
            timelock_pubkey,
            multisig_redeemscript,
            contract_redeemscript: osc.contract_redeemscript.clone().unwrap_or_default(),
            funding_amount: osc.funding_amount,
            multisig_nonce: next_multisig_nonces[i],
            hashlock_nonce: next_hashlock_nonces[i],
        });
    }

    state.phase = SwapPhase::AwaitingSignaturesOrPreimage;
    maker.store_connection_state(&pof.id, state, false)?;

    log::info!(
        "[{}] Created {} outgoing swapcoins, requesting signatures",
        maker.network_port(),
        outgoing_swapcoins.len()
    );

    // QA: a response carrying more contracts than the negotiated maximum must
    // be caught by the taker's count check.
    #[cfg(feature = "integration-test")]
    if maker.behavior() == super::handlers::MakerBehavior::OverproduceContractData {
        if let Some(extra) = senders_contract_txs_info.first().cloned() {
            senders_contract_txs_info.push(extra);
        }
    }

    // QA: repeating one funded contract in place of another keeps count and
    // total exact, so only the taker's duplicate-outpoint check can catch it.
    #[cfg(feature = "integration-test")]
    if maker.behavior() == super::handlers::MakerBehavior::DuplicateContractOutpoint
        && senders_contract_txs_info.len() > 1
    {
        let last = senders_contract_txs_info.len() - 1;
        senders_contract_txs_info[last].contract_tx =
            senders_contract_txs_info[0].contract_tx.clone();
    }

    let response = crate::protocol::legacy_messages::ReqContractSigsAsRecvrAndSender {
        receivers_contract_txs,
        senders_contract_txs_info,
    };

    Ok(Some(MakerToTakerMessage::ReqContractSigsAsRecvrAndSender(
        response,
    )))
}

fn process_resp_contract_sigs_for_recvr_and_sender<M: Maker>(
    maker: &Arc<M>,
    state: &mut ConnectionState,
    resp: crate::protocol::legacy_messages::RespContractSigsForRecvrAndSender,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    state.expect_phase(&[SwapPhase::AwaitingSignaturesOrPreimage])?;
    state.check_swap_id(&resp.id)?;

    #[cfg(feature = "integration-test")]
    {
        use super::handlers::MakerBehavior;
        if maker.behavior() == MakerBehavior::CloseAtContractSigsForRecvrAndSender {
            log::warn!(
                "[{}] Test behavior: closing at RespContractSigsForRecvrAndSender",
                maker.network_port()
            );
            return Err(MakerError::General(
                "Test: closing at ContractSigsForRecvrAndSender",
            ));
        }
    }

    log::info!(
        "[{}] Processing RespContractSigsForRecvrAndSender for swap {} ({} receiver sigs, {} sender sigs)",
        maker.network_port(),
        resp.id,
        resp.receivers_sigs.len(),
        resp.senders_sigs.len()
    );

    if resp.receivers_sigs.len() != state.incoming_swapcoins.len() {
        return Err(MakerError::General("Invalid number of receiver signatures"));
    }

    if resp.senders_sigs.len() != state.outgoing_swapcoins.len() {
        return Err(MakerError::General("Invalid number of sender signatures"));
    }

    // The broadcast below must not race a resent ProofOfFunding rebuilding the batch.
    let _funding = maker.begin_funding(&resp.id)?;
    #[cfg(feature = "integration-test")]
    super::handlers::pause_in_funding_step(maker.as_ref(), &resp.id);

    // The sync, persistence and broadcast loop below can outlive the idle
    // timeout; refresh the stored activity so the idle checker does not drain
    // a live swap mid-broadcast.
    maker.store_connection_state(&resp.id, state, false)?;

    // Verify all contract signatures before storing them
    if let Err(e) = super::legacy_verification::verify_contract_sigs(
        &resp.receivers_sigs,
        &resp.senders_sigs,
        &state.incoming_swapcoins,
        &state.outgoing_swapcoins,
        maker.network_port(),
    ) {
        // Bad sigs kill the swap: drop the persisted state and free the
        // funding claim, or a failing taker holds our coins by reconnecting
        // and repeating the request.
        if let Err(cleanup) = maker.remove_connection_state(&resp.id) {
            log::error!(
                "[{}] failed to drop swap {} after bad signatures: {:?}",
                maker.network_port(),
                resp.id,
                cleanup
            );
        }
        return Err(e);
    }
    #[cfg(debug_assertions)]
    log::debug!(
        "[CONTRACT_STATE] Role: Maker | Protocol: Legacy | SwapID: {} | ReceiverSigs: {} | SenderSigs: {} | Status: verified",
        resp.id,
        resp.receivers_sigs.len(),
        resp.senders_sigs.len()
    );

    for (sig, incoming) in resp
        .receivers_sigs
        .iter()
        .zip(state.incoming_swapcoins.iter_mut())
    {
        incoming.others_contract_sig = Some(*sig);
    }

    for (sig, outgoing) in resp
        .senders_sigs
        .iter()
        .zip(state.outgoing_swapcoins.iter_mut())
    {
        outgoing.others_contract_sig = Some(*sig);
    }

    #[cfg(feature = "integration-test")]
    {
        use super::handlers::MakerBehavior;
        if maker.behavior() == MakerBehavior::SkipFundingBroadcast {
            log::warn!(
                "[{}] Test behavior: skipping funding broadcast",
                maker.network_port()
            );
            state.phase = SwapPhase::AwaitingPrivateKeyHandover;
            for incoming in &state.incoming_swapcoins {
                maker.save_incoming_swapcoin(incoming)?;
            }
            for outgoing in &state.outgoing_swapcoins {
                maker.save_outgoing_swapcoin(outgoing)?;
            }
            maker.store_connection_state(&resp.id, state, false)?;
            return Err(MakerError::General("Test: skipped funding broadcast"));
        }
    }

    // Arm the watches before anything is committed. Failing here aborts with
    // nothing on-chain; failing after the first broadcast would leave a live
    // funding tx the watchtower does not watch.
    for outgoing in &state.outgoing_swapcoins {
        let contract_txid = outgoing.contract_tx.compute_txid();
        for (vout, txout) in outgoing.contract_tx.output.iter().enumerate() {
            maker.register_watch_outpoint(
                bitcoin::OutPoint {
                    txid: contract_txid,
                    vout: vout as u32,
                },
                txout.script_pubkey.clone(),
            )?;
        }
    }
    super::handlers::ensure_watchtower_alive(maker.as_ref())?;

    // Persist swapcoins (now carrying contract signatures) to the wallet
    // store BEFORE broadcasting funding txs. Without this, a crash after
    // broadcast leaves the wallet with no record of these swapcoins,
    // making timelock recovery impossible.
    maker.save_funding_batch(&state.incoming_swapcoins, &state.outgoing_swapcoins, None)?;

    refuse_if_breached(maker.as_ref(), &resp.id)?;
    refuse_if_funding_spent(maker.as_ref(), state, &resp.id)?;

    // Each coin is committed only once its own send is accepted. Recovery
    // never sends an uncommitted coin: it keeps it, and frees its inputs after
    // a grace unless the backend has seen its funding.
    let commit_funded_by = |coins: &mut [OutgoingSwapCoin], txid: Txid| {
        for outgoing in coins.iter_mut() {
            let input = outgoing.contract_tx.input.first();
            if input.is_some_and(|input| input.previous_output.txid == txid) {
                outgoing.committed = true;
                maker.save_outgoing_swapcoin(outgoing)?;
            }
        }
        Ok::<_, MakerError>(())
    };

    log::info!(
        "[{}] SECURITY: Broadcasting {} funding txs after receiving signatures",
        maker.network_port(),
        state.pending_funding_txes.len()
    );

    for (send_index, funding_tx) in state.pending_funding_txes.iter().enumerate() {
        // The index only feeds the test hook below; touch it so production
        // builds have no unused binding.
        let _ = send_index;
        // A crash during this send must not free its inputs at once.
        maker.restart_funding_grace(&resp.id)?;
        #[cfg(feature = "integration-test")]
        {
            use super::handlers::MakerBehavior;
            if maker.behavior() == MakerBehavior::FailSecondBroadcast && send_index == 1 {
                log::warn!(
                    "[{}] Test behavior: failing the second funding broadcast",
                    maker.network_port()
                );
                return Err(MakerError::Wallet(WalletError::General(
                    "Test: failing the second funding broadcast".to_string(),
                )));
            }
            let fail_first = matches!(
                maker.behavior(),
                MakerBehavior::FailFirstBroadcast | MakerBehavior::BroadcastThenFailFirst
            );
            if fail_first && send_index == 0 {
                if maker.behavior() == MakerBehavior::BroadcastThenFailFirst {
                    maker.broadcast_transaction(funding_tx)?;
                }
                log::warn!(
                    "[{}] Test behavior: failing the first funding broadcast",
                    maker.network_port()
                );
                return Err(MakerError::Wallet(WalletError::General(
                    "Test: failing the first funding broadcast".to_string(),
                )));
            }
        }

        let txid = funding_tx.compute_txid();
        // Answer normally but send nothing, so the taker waits on funding that
        // never arrives rather than on a closed connection.
        #[cfg(feature = "integration-test")]
        if maker.behavior() == super::handlers::MakerBehavior::WithholdFundingSilently {
            log::warn!(
                "[{}] Test behavior: withholding Legacy funding tx {}",
                maker.network_port(),
                txid
            );
            continue;
        }
        match maker.broadcast_transaction(funding_tx) {
            Ok(txid) => {
                log::info!(
                    "[{}] Broadcast Legacy funding tx: {}",
                    maker.network_port(),
                    txid
                );
            }
            Err(e) if is_already_broadcast_error(&e) => {
                log::info!(
                    "[{}] Legacy funding tx {} for swap {} was already broadcast",
                    maker.network_port(),
                    txid,
                    resp.id,
                );
            }
            Err(e) => {
                // This captures the Electrum counterpart of the rebroadcast error.
                // Electrum doesn't throw a reliable error. So we manually check if the transaction
                // is already broadcasted. An error here means the backend connection is down.
                if maker.is_transaction_known(&txid)? {
                    log::info!(
                        "[{}] Legacy funding tx {} for swap {} was already broadcast",
                        maker.network_port(),
                        txid,
                        resp.id,
                    );
                } else {
                    return Err(e);
                }
            }
        }

        // Record each send before the next one can fail, so a mid-batch
        // failure never reads back as "never broadcast".
        commit_funded_by(&mut state.outgoing_swapcoins, txid)?;
        if !state.funding_broadcast_txids.contains(&txid) {
            state.funding_broadcast_txids.push(txid);
        }
        maker.record_funding_broadcast(&resp.id, &txid)?;
    }

    state.pending_funding_txes.clear();
    state.phase = SwapPhase::AwaitingPrivateKeyHandover;

    maker.store_connection_state(&resp.id, state, false)?;

    #[cfg(feature = "integration-test")]
    {
        use super::handlers::MakerBehavior;
        if maker.behavior() == MakerBehavior::BroadcastContractAfterSetup {
            log::warn!(
                "[{}] Test behavior: broadcasting contract txs after setup, then closing",
                maker.network_port()
            );
            for outgoing in &state.outgoing_swapcoins {
                // The raw contract_tx is unsigned; a broadcast only relays with
                // both multisig sigs applied. Fail loudly — a silent reject
                // makes breach tests pass on nothing.
                let signed = outgoing
                    .create_signed_contract_tx()
                    .expect("test: contract sigs must be stored by now");
                maker
                    .broadcast_transaction(&signed)
                    .expect("test: malicious contract broadcast must succeed");
            }
            // Remove stored state so taker can't reconnect and complete the swap
            maker.remove_connection_state(&resp.id)?;
            return Err(MakerError::General("Test: broadcast contract after setup"));
        }
    }

    log::info!(
        "[{}] Funding broadcast complete for swap {}",
        maker.network_port(),
        resp.id
    );

    Ok(None)
}

/// Process request for contract signatures for receiver.
fn process_req_contract_sigs_for_recvr<M: Maker>(
    maker: &Arc<M>,
    state: &mut ConnectionState,
    req: crate::protocol::legacy_messages::ReqContractSigsForRecvr,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    state.expect_phase(&[SwapPhase::AwaitingPrivateKeyHandover])?;
    state.check_swap_id(&req.id)?;

    #[cfg(feature = "integration-test")]
    {
        use super::handlers::MakerBehavior;
        if maker.behavior() == MakerBehavior::CloseAtContractSigsForRecvr {
            log::warn!(
                "[{}] Test behavior: closing at ReqContractSigsForRecvr",
                maker.network_port()
            );
            return Err(MakerError::General("Test: closing at ContractSigsForRecvr"));
        }
    }

    log::info!(
        "[{}] Processing ReqContractSigsForRecvr for swap {} with {} txs",
        maker.network_port(),
        req.id,
        req.txs.len()
    );

    let mut sigs = Vec::new();
    for (i, txinfo) in req.txs.iter().enumerate() {
        // Validate contract tx structure before signing
        if txinfo.contract_tx.input.len() != 1 || txinfo.contract_tx.output.len() != 1 {
            return Err(MakerError::General(
                format!(
                    "Receiver contract tx {} has invalid structure: {} inputs, {} outputs",
                    i,
                    txinfo.contract_tx.input.len(),
                    txinfo.contract_tx.output.len()
                )
                .leak(),
            ));
        }

        // Only this swap's outgoing coins.
        let outgoing = state.outgoing_swapcoins.iter().find(|outgoing| {
            outgoing.protocol == ProtocolVersion::Legacy
                && matches!(
                    (&outgoing.my_pubkey, &outgoing.other_pubkey),
                    (Some(my_pubkey), Some(other_pubkey))
                        if create_multisig_redeemscript(my_pubkey, other_pubkey)
                            == txinfo.multisig_redeemscript
                )
        });

        if let Some(outgoing) = outgoing {
            // Sign only the contract we built.
            if txinfo.contract_tx != outgoing.contract_tx {
                return Err(MakerError::General(
                    format!(
                        "Receiver contract tx {} does not match our outgoing contract",
                        i
                    )
                    .leak(),
                ));
            }

            if let Some(privkey) = outgoing.my_privkey {
                match crate::protocol::contract::sign_contract_tx(
                    &outgoing.contract_tx,
                    &txinfo.multisig_redeemscript,
                    outgoing.funding_amount,
                    &privkey,
                ) {
                    Ok(sig) => {
                        sigs.push(sig);
                        log::debug!("[{}] Signed receiver contract tx", maker.network_port());
                    }
                    Err(e) => {
                        log::warn!(
                            "[{}] Failed to sign receiver contract tx: {:?}",
                            maker.network_port(),
                            e
                        );
                        return Err(MakerError::General("Failed to sign receiver contract tx"));
                    }
                }
            } else {
                log::warn!(
                    "[{}] No private key in outgoing swapcoin",
                    maker.network_port()
                );
                return Err(MakerError::General("No private key in outgoing swapcoin"));
            }
        } else {
            log::warn!(
                "[{}] Could not find matching outgoing swapcoin for multisig",
                maker.network_port()
            );
            return Err(MakerError::General(
                "Could not find matching outgoing swapcoin",
            ));
        }
    }

    log::info!(
        "[{}] Generated {} signatures for receiver contracts",
        maker.network_port(),
        sigs.len()
    );

    let response = crate::protocol::legacy_messages::RespContractSigsForRecvr { id: req.id, sigs };

    Ok(Some(MakerToTakerMessage::RespContractSigsForRecvr(
        response,
    )))
}

/// Process Legacy private key handover.
/// Saves the received privkeys and preimage on the incoming swapcoins, along
/// with our reply, then returns the outgoing privkeys. The save comes first: once
/// our keys are out, the preimage is our only claim if the incoming contract is
/// broadcast.
fn process_legacy_handover<M: Maker>(
    maker: &Arc<M>,
    state: &mut ConnectionState,
    handover: PrivateKeyHandover,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    state.expect_phase(&[SwapPhase::AwaitingPrivateKeyHandover])?;
    state.check_swap_id(&handover.id)?;

    #[cfg(feature = "integration-test")]
    {
        use super::handlers::MakerBehavior;
        if maker.behavior() == MakerBehavior::CloseAtHashPreimage {
            log::warn!(
                "[{}] Test behavior: closing at hash preimage / private key handover",
                maker.network_port()
            );
            return Err(MakerError::General("Test: closing at hash preimage"));
        }
    }

    log::info!(
        "[{}] Processing Legacy private key handover for swap {} with {} key(s)",
        maker.network_port(),
        handover.id,
        handover.privkeys.len()
    );

    if state.outgoing_swapcoins.is_empty() {
        return Err(MakerError::General("No outgoing swapcoin found"));
    }

    // Verify the received private keys and preimage before proceeding
    let preimage = super::legacy_verification::verify_legacy_privkey_handover(
        &handover,
        &state.incoming_swapcoins,
        maker.network_port(),
    )?;

    refuse_if_funding_spent(maker.as_ref(), state, &handover.id)?;

    // Extract outgoing privkeys for response
    let mut privkeys = Vec::new();
    for outgoing in &state.outgoing_swapcoins {
        let privkey = outgoing
            .my_privkey
            .ok_or(MakerError::General("No private key in outgoing swapcoin"))?;
        privkeys.push(SwapPrivkey {
            identifier: ScriptBuf::new(),
            key: privkey,
        });
    }

    // Saved from a copy, so a failed save leaves this connection's state unchanged.
    // The wallet still keeps the handover in memory, for a replay to save again.
    let mut completed = state.clone();
    for (incoming, privkey) in completed
        .incoming_swapcoins
        .iter_mut()
        .zip(&handover.privkeys)
    {
        incoming.set_other_privkey(privkey.key);
        incoming.set_preimage(preimage);
    }
    let response = PrivateKeyHandover {
        id: handover.id.clone(),
        privkeys,
        preimage: None,
    };
    // Saved now, so a crash at any later point cannot lose the earned fee's report.
    let report = maker_success_report(maker, &completed, &handover.id);
    maker.save_funding_batch(
        &completed.incoming_swapcoins,
        &[],
        Some((&handover, &response, &report)),
    )?;
    state.incoming_swapcoins = completed.incoming_swapcoins;

    // Mark swap as completed — sweep happens in the server loop after the
    // response is delivered to the taker.
    state.phase = SwapPhase::Completed;
    #[cfg(debug_assertions)]
    log::debug!(
        "[SWAP_STATE] Source: maker::legacy_handlers::process_legacy_handover | SwapID: {} | Protocol: Legacy | Phase: Completed | Incoming: {} | Outgoing: {}",
        handover.id,
        state.incoming_swapcoins.len(),
        state.outgoing_swapcoins.len()
    );

    #[cfg(feature = "integration-test")]
    {
        use super::handlers::MakerBehavior;
        if maker.behavior() == MakerBehavior::CloseAfterSweep {
            // Sweep here rather than letting the error skip the server loop's
            // sweep block, or the preimage only reaches the chain 30s later via
            // idle recovery and the behavior's name is a lie.
            if let Err(e) = maker.sweep_incoming_swapcoins(&state.incoming_swapcoins) {
                log::error!("[{}] Test sweep failed: {e:?}", maker.network_port());
            }
            log::warn!(
                "[{}] Test behavior: swept, now closing before handover",
                maker.network_port()
            );
            return Err(MakerError::General("Test: closing after sweep"));
        }
    }

    log::info!(
        "[{}] Legacy swap {} completed successfully, returning {} private key(s)",
        maker.network_port(),
        handover.id,
        response.privkeys.len()
    );

    Ok(Some(MakerToTakerMessage::LegacyPrivateKeyHandover(
        response,
    )))
}

/// The incoming funding outpoint and its 2-of-2 scriptPubKey. Its spend by the
/// taker's pre-signed contract is the Legacy breach signal.
pub(super) fn funding_watch(incoming: &IncomingSwapCoin) -> Option<(bitcoin::OutPoint, ScriptBuf)> {
    let outpoint = incoming.contract_tx.input.first()?.previous_output;
    let spk = redeemscript_to_scriptpubkey(incoming.multisig_redeemscript.as_ref()?).ok()?;
    Some((outpoint, spk))
}

/// Error out once the previous hop has broadcast its contract.
pub(super) fn refuse_if_breached(maker: &impl Maker, swap_id: &str) -> Result<(), MakerError> {
    match maker.incoming_contract_breached(swap_id)? {
        Some(spending_txid) => Err(MakerError::ContractBroadcast {
            swap_id: swap_id.to_string(),
            spending_txid: Some(spending_txid),
        }),
        None => Ok(()),
    }
}

/// Ask the backend directly before we give up funds: the watchtower misses a
/// spend whose ZMQ notification was dropped.
fn refuse_if_funding_spent(
    maker: &impl Maker,
    state: &ConnectionState,
    swap_id: &str,
) -> Result<(), MakerError> {
    for (outpoint, _) in state.incoming_swapcoins.iter().filter_map(funding_watch) {
        if !maker.contract_output_unspent(&outpoint)? {
            return Err(MakerError::ContractBroadcast {
                swap_id: swap_id.to_string(),
                spending_txid: None,
            });
        }
    }
    Ok(())
}

/// Find the index of the funding output in the funding transaction.
fn find_funding_output_index(funding_tx_info: &FundingTxInfo) -> Result<u32, MakerError> {
    let multisig_spk = redeemscript_to_scriptpubkey(&funding_tx_info.multisig_redeemscript)
        .map_err(|e| {
            MakerError::General(format!("Failed to convert redeemscript: {:?}", e).leak())
        })?;
    funding_tx_info
        .funding_tx
        .output
        .iter()
        .position(|o| o.script_pubkey == multisig_spk)
        .map(|index| index as u32)
        .ok_or(MakerError::General(
            "Funding output doesn't match with multisig redeem script",
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        maker::{
            api::{tests::compat_test_maker, MakerServer},
            server::tests::compat_connection_replies,
        },
        protocol::{
            common_messages::{Hello, Preimage, TakerToMakerMessage},
            contract::{create_contract_redeemscript, create_senders_contract_tx, Hash160},
        },
        wallet::{
            blockchain::BackendConnector,
            mempool_deferral_tests::{contract_spend, start_electrum_stub, StubChain},
            AnyBlockchain, BackendConfig, ElectrumConfig, WalletStore,
        },
    };
    use bitcoin::{
        absolute::LockTime, hashes::Hash, secp256k1::Secp256k1, transaction::Version, OutPoint,
        Transaction, TxOut,
    };
    use std::sync::{atomic::Ordering, Mutex};

    const PREIMAGE: Preimage = [7; 32];

    fn key(byte: u8) -> SecretKey {
        SecretKey::from_slice(&[byte; 32]).unwrap()
    }

    fn pubkey(byte: u8) -> PublicKey {
        PublicKey::new(key(byte).public_key(&Secp256k1::new()))
    }

    /// A maker waiting for the handover of a swap with two incoming coins,
    /// whose taker keys are `key(3)` and `key(4)`. The second coin's contract
    /// opens with `second_preimage`; `spent` is whether both contracts are out.
    fn awaiting_handover(
        dir: &std::path::Path,
        second_preimage: Preimage,
        spent: bool,
    ) -> (Arc<MakerServer>, ConnectionState, Arc<Mutex<StubChain>>) {
        let value = Amount::from_sat(50_000);
        let funding = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: [(1, 3), (2, 4)]
                .map(|(mine, other)| TxOut {
                    value,
                    script_pubkey: create_multisig_redeemscript(&pubkey(mine), &pubkey(other))
                        .to_p2wsh(),
                })
                .to_vec(),
        };
        let contract = |vout, preimage: Preimage| {
            let redeemscript = create_contract_redeemscript(
                &pubkey(5),
                &pubkey(6),
                &Hash160::hash(&preimage),
                &20,
            );
            let outpoint = OutPoint::new(funding.compute_txid(), vout);
            let tx = create_senders_contract_tx(outpoint, value, &redeemscript, 1.0).unwrap();
            (tx, redeemscript)
        };
        let mut state = ConnectionState::new(ProtocolVersion::Legacy);
        state.swap_id = Some("swap".into());
        state.phase = SwapPhase::AwaitingPrivateKeyHandover;
        for (vout, mine, other, preimage) in [(0, 1, 3, PREIMAGE), (1, 2, 4, second_preimage)] {
            let (tx, redeemscript) = contract(vout, preimage);
            let mut coin = IncomingSwapCoin::new_legacy(
                key(mine),
                pubkey(other),
                tx,
                redeemscript,
                key(5),
                value,
                1,
            );
            coin.swap_id = state.swap_id.clone();
            state.incoming_swapcoins.push(coin);
        }
        let (tx, redeemscript) = contract(2, PREIMAGE);
        let mut outgoing =
            OutgoingSwapCoin::new_legacy(key(8), pubkey(9), tx, redeemscript, key(6), value, 1);
        outgoing.swap_id = state.swap_id.clone();
        state.outgoing_swapcoins.push(outgoing);

        let mut txs = vec![(&funding, 1)];
        if spent {
            let coins = state.incoming_swapcoins.iter();
            txs.extend(coins.map(|coin| (&coin.contract_tx, 1)));
        }
        let chain = StubChain::with(&txs);
        let backend = BackendConfig::Electrum(ElectrumConfig {
            url: start_electrum_stub(chain.clone()),
            ..Default::default()
        });
        let mut maker = compat_test_maker(dir, Vec::new());
        {
            let mut wallet = maker.wallet.write().unwrap();
            wallet.blockchain = AnyBlockchain::from_config(&backend).unwrap();
            wallet.add_outgoing_swapcoin(&state.outgoing_swapcoins[0]);
            for coin in &state.incoming_swapcoins {
                wallet.add_incoming_swapcoin(coin);
            }
            wallet.save_to_disk().unwrap();
        }
        // Only a completed state may be stored without an admission.
        let mut stored = state.clone();
        stored.phase = SwapPhase::Completed;
        maker
            .store_connection_state("swap", &stored, false)
            .unwrap();
        Arc::get_mut(&mut maker).unwrap().backend =
            BackendConnector::new(backend, Default::default());
        (maker, state, chain)
    }

    fn handover(preimage: Option<Preimage>) -> PrivateKeyHandover {
        PrivateKeyHandover {
            id: "swap".into(),
            privkeys: [3, 4]
                .map(|byte| SwapPrivkey {
                    identifier: ScriptBuf::new(),
                    key: key(byte),
                })
                .to_vec(),
            preimage,
        }
    }

    /// Whether each incoming coin is saved in the wallet with both secrets.
    fn saved(maker: &MakerServer, state: &ConnectionState) -> Vec<bool> {
        let wallet = maker.wallet.read().unwrap();
        let coins = state.incoming_swapcoins.iter();
        coins
            .map(|coin| {
                wallet
                    .find_incoming_swapcoin(&coin.contract_tx.compute_txid().to_string())
                    .is_some_and(|c| c.other_privkey.is_some() && c.hash_preimage == Some(PREIMAGE))
            })
            .collect()
    }

    #[test]
    fn handover_saves_both_secrets_before_returning_our_key() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let (maker, mut state, chain) = awaiting_handover(dir.path(), PREIMAGE, false);
        let path = dir.path().join("wallet");

        let mut overlapping = state.clone();
        let reply = process_legacy_handover(&maker, &mut state, handover(Some(PREIMAGE))).unwrap();
        let Some(MakerToTakerMessage::LegacyPrivateKeyHandover(reply)) = reply else {
            panic!("expected our handover");
        };
        assert_eq!(reply.privkeys[0].key, key(8));
        assert_eq!(reply.preimage, None);
        assert_eq!(state.phase, SwapPhase::Completed);
        let (store, _) = WalletStore::read_from_disk(&path, Some("test-password".into())).unwrap();
        // A crash right after the reply must not lose the fee report.
        assert!(store.pending_maker_reports.contains_key("swap"));
        maker.wallet.write().unwrap().store = store;
        assert_eq!(saved(&maker, &state), [true, true]);

        // A second connection that missed the saved reply must not save over it.
        let sent = handover(Some(PREIMAGE));
        let refused = process_legacy_handover(&maker, &mut overlapping, sent).unwrap_err();
        assert!(format!("{refused:?}").contains("already saved"));

        // The reloaded wallet answers the same request again, and no other. A
        // refusal is an error, never the `None` that handles it as a new one.
        let replay = |maker: &MakerServer, sent| {
            maker
                .replay_completed_handover(ProtocolVersion::Legacy, &sent)
                .ok()
                .map(|message| match message {
                    Some(MakerToTakerMessage::LegacyPrivateKeyHandover(reply)) => reply,
                    other => panic!("unexpected replay {:?}", other),
                })
        };
        assert_eq!(replay(&maker, handover(Some(PREIMAGE))), Some(reply));
        assert_eq!(replay(&maker, handover(Some([8; 32]))), None);
        maker.watch_service.shutdown();

        // Once the sender's contract spends a funding, our keys stay back.
        let request = handover(Some(PREIMAGE));
        let contract = state.incoming_swapcoins[0].contract_tx.clone();
        chain.lock().unwrap().mine(&contract);
        assert_eq!(replay(&maker, request.clone()), None);
        chain.lock().unwrap().orphan(&contract);

        // Both coins are swept, and the saved reply keeps them.
        for coin in &mut state.incoming_swapcoins {
            let sweep = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: coin.contract_tx.input.clone(),
                output: vec![TxOut {
                    value: Amount::from_sat(49_000),
                    script_pubkey: ScriptBuf::new(),
                }],
            };
            chain.lock().unwrap().mine(&sweep);
            coin.spending_tx = Some(sweep);
            maker.save_incoming_swapcoin(coin).unwrap();
        }
        {
            let mut wallet = maker.wallet.write().unwrap();
            for coin in &state.incoming_swapcoins {
                wallet.remove_incoming_swapcoin(&coin.contract_tx.compute_txid().to_string());
            }
            let reply = wallet.store.handover_replies.get_mut("swap").unwrap();
            reply.2 = state.incoming_swapcoins.clone();
        }
        assert!(replay(&maker, request.clone()).is_some());

        // A reorg undoes one sweep, and the sender takes that coin back.
        let coin = &state.incoming_swapcoins[0];
        let redeemscript = coin.contract_redeemscript.as_ref().unwrap();
        let refund = contract_spend(&contract, redeemscript, &[]);
        {
            let mut chain = chain.lock().unwrap();
            chain.orphan(coin.spending_tx.as_ref().unwrap());
            chain.mine(&contract);
            chain.mine(&refund);
        }
        assert_eq!(replay(&maker, request.clone()), None);

        // Our hashlock sweep counts only once it is mined: until then the
        // sender's refund can replace it.
        let sweep = contract_spend(&contract, redeemscript, &PREIMAGE);
        {
            let mut wallet = maker.wallet.write().unwrap();
            let reply = wallet.store.handover_replies.get_mut("swap").unwrap();
            reply.2[0].spending_tx = Some(sweep.clone());
            let mut chain = chain.lock().unwrap();
            chain.orphan(&refund);
            chain.add_to_mempool(&sweep);
        }
        assert_eq!(replay(&maker, request.clone()), None);
        chain.lock().unwrap().mine(&sweep);
        assert!(replay(&maker, request).is_some());
    }

    /// The file may or may not hold a handover whose save failed. We keep it in
    /// memory either way, and our keys wait until a later save works. The
    /// connection that then sends them also sweeps the coins.
    #[test]
    fn failed_handover_save_holds_our_keys_until_it_is_on_disk() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let (maker, mut state, chain) = awaiting_handover(dir.path(), PREIMAGE, false);
        maker.store_connection_state("swap", &state, false).unwrap();
        let path = dir.path().join("wallet");
        // A directory at the destination forces every save to fail.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let sent = handover(Some(PREIMAGE));
        assert!(process_legacy_handover(&maker, &mut state, sent.clone()).is_err());
        assert_eq!(state.phase, SwapPhase::AwaitingPrivateKeyHandover);
        assert_eq!(saved(&maker, &state), [true, true]);
        let replay = || maker.replay_completed_handover(ProtocolVersion::Legacy, &sent);
        assert!(replay().is_err());

        std::fs::remove_dir(&path).unwrap();
        assert!(replay().unwrap().is_some());
        let (store, _) = WalletStore::read_from_disk(&path, Some("test-password".into())).unwrap();
        assert!(store.handover_replies.contains_key("swap"));
        maker.wallet.write().unwrap().store = store;
        assert_eq!(saved(&maker, &state), [true, true]);

        let frames = [
            TakerToMakerMessage::Hello(Hello::default()),
            TakerToMakerMessage::LegacyPrivateKeyHandover(sent.clone()),
        ]
        .map(|message| serde_cbor::to_vec(&message).unwrap());
        let replies = compat_connection_replies(&maker, &frames, false);
        assert!(matches!(
            replies.as_slice(),
            [
                MakerToTakerMessage::Hello(_),
                MakerToTakerMessage::LegacyPrivateKeyHandover(_)
            ]
        ));
        assert_eq!(chain.lock().unwrap().broadcast.len(), 2);
        assert!(maker.get_connection_state("swap").unwrap().is_none());
        // Another connection with the same reply must not settle it again.
        assert!(!maker.begin_settling("swap").unwrap().removed);
        maker.watch_service.shutdown();
        maker.shutdown.store(true, Ordering::Relaxed);
        maker.thread_pool.join_all_threads().unwrap();
    }

    /// A connection that still holds an old copy of the swap must not save its
    /// handover: recovery may have the swap, or a later swap may have its ID.
    #[test]
    fn handover_is_refused_once_the_swap_is_no_longer_ours_to_finish() {
        for reused in [false, true] {
            let dir = bitcoind::tempfile::tempdir().unwrap();
            let (maker, mut state, _) = awaiting_handover(dir.path(), PREIMAGE, false);
            if reused {
                let coin = &state.incoming_swapcoins[0];
                let mut later = coin.clone();
                later.contract_tx.output[0].value = Amount::from_sat(1);
                let mut wallet = maker.wallet.write().unwrap();
                wallet.remove_incoming_swapcoin(&coin.contract_tx.compute_txid().to_string());
                wallet.add_incoming_swapcoin(&later);
            } else {
                maker.remove_swap_state("swap").unwrap();
            }
            let sent = handover(Some(PREIMAGE));
            assert!(process_legacy_handover(&maker, &mut state, sent).is_err());
            let wallet = maker.wallet.read().unwrap();
            assert!(wallet.store.handover_replies.is_empty());
            let (incoming, _) = wallet.find_unfinished_swapcoins();
            assert!(incoming.iter().all(|coin| coin.other_privkey.is_none()));
            maker.watch_service.shutdown();
        }
    }

    #[test]
    fn handover_is_refused_without_a_usable_preimage_or_funding() {
        for (sent, second, spent, reason) in [
            (None, PREIMAGE, false, "missing the hash preimage"),
            (Some([8; 32]), PREIMAGE, false, "does not open"),
            // Opening one coin is not enough.
            (Some(PREIMAGE), [8; 32], false, "does not open"),
            (Some(PREIMAGE), PREIMAGE, true, "ContractBroadcast"),
        ] {
            let dir = bitcoind::tempfile::tempdir().unwrap();
            let (maker, mut state, _) = awaiting_handover(dir.path(), second, spent);
            let error = process_legacy_handover(&maker, &mut state, handover(sent)).unwrap_err();
            assert!(format!("{error:?}").contains(reason), "{:?}", error);
            assert_eq!(state.phase, SwapPhase::AwaitingPrivateKeyHandover);
            assert_eq!(saved(&maker, &state), [false, false]);
            maker.watch_service.shutdown();
        }
    }
}
