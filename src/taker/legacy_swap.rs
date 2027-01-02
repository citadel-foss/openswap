//! Legacy (ECDSA) specific swap methods for the Taker.

use std::time::Duration;

use bitcoin::{
    hashes::{hash160::Hash as Hash160, Hash},
    secp256k1::{self, rand::rngs::OsRng, Secp256k1, SecretKey},
    Network, OutPoint, PublicKey, ScriptBuf, Transaction, Txid,
};

use crate::{
    protocol::{
        common_messages::{MakerToTakerMessage, TakerToMakerMessage},
        contract::{
            create_contract_redeemscript, create_multisig_redeemscript, create_senders_contract_tx,
            read_pubkeys_from_multisig_redeemscript, sign_contract_tx,
        },
        error::ProtocolError,
        legacy_messages::{
            ContractTxInfoForRecvr, ContractTxInfoForSender, FundingTxInfo, NextHopInfo,
            ProofOfFunding, ReqContractSigsForRecvr, ReqContractSigsForSender,
            RespContractSigsForRecvrAndSender, SenderContractTxInfo,
        },
    },
    utill::{generate_keypair, generate_maker_keys},
    wallet::{
        swapcoin::{IncomingSwapCoin, OutgoingSwapCoin, WatchOnlySwapCoin},
        Wallet,
    },
};

use super::{
    api::{commit_sent_swapcoin, fund_all_or_nothing, spent_inputs, Hop0Plan, Taker},
    error::{breach_or_wallet_error, TakerError},
    legacy_verification::fetch_tx_with_retry,
};

/// Delay to allow the Maker to broadcast its funding transactions before we poll.
const MAKER_BROADCAST_DELAY: Duration = Duration::from_secs(2);

impl Taker {
    /// Create Legacy (ECDSA) funding transactions and swapcoins (static version).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn funding_create_legacy(
        wallet: &mut Wallet,
        multisig_pubkeys: &[PublicKey],
        hashlock_pubkeys: &[PublicKey],
        hashvalue: Hash160,
        locktime: u16,
        hop0_plan: &Hop0Plan,
        swap_id: &str,
        network: Network,
        feerate: f64,
    ) -> Result<Vec<OutgoingSwapCoin>, TakerError> {
        let secp = Secp256k1::new();
        let mut swapcoins = Vec::new();
        let mut contract_data = Vec::new();
        let mut openswap_addresses = Vec::new();

        for (multisig_pubkey, hashlock_pubkey) in
            multisig_pubkeys.iter().zip(hashlock_pubkeys.iter())
        {
            let my_multisig_privkey = SecretKey::new(&mut OsRng);
            let my_multisig_pubkey = PublicKey {
                compressed: true,
                inner: secp256k1::PublicKey::from_secret_key(&secp, &my_multisig_privkey),
            };

            let multisig_redeemscript =
                create_multisig_redeemscript(&my_multisig_pubkey, multisig_pubkey);

            let (timelock_pubkey, timelock_privkey) = generate_keypair();

            let contract_redeemscript = create_contract_redeemscript(
                hashlock_pubkey,
                &timelock_pubkey,
                &hashvalue,
                &locktime,
            );

            openswap_addresses.push(bitcoin::Address::p2wsh(&multisig_redeemscript, network));
            contract_data.push((
                my_multisig_privkey,
                *multisig_pubkey,
                timelock_privkey,
                contract_redeemscript,
            ));
        }

        let funding_result = fund_all_or_nothing(wallet, hop0_plan, &openswap_addresses, feerate)?;

        for (
            (funding_tx, &output_pos),
            (my_multisig_privkey, multisig_pubkey, timelock_privkey, contract_redeemscript),
        ) in funding_result
            .funding_txes
            .iter()
            .zip(funding_result.payment_output_positions.iter())
            .zip(contract_data)
        {
            let funding_outpoint = OutPoint {
                txid: funding_tx.compute_txid(),
                vout: output_pos,
            };
            let funding_amount = funding_tx.output[output_pos as usize].value;

            let contract_tx = create_senders_contract_tx(
                funding_outpoint,
                funding_amount,
                &contract_redeemscript,
                feerate,
            )?;

            let mut outgoing = OutgoingSwapCoin::new_legacy(
                my_multisig_privkey,
                multisig_pubkey,
                contract_tx,
                contract_redeemscript,
                timelock_privkey,
                funding_amount,
                feerate as u64,
            );
            outgoing.swap_id = Some(swap_id.to_string());
            outgoing.funding_tx = Some(funding_tx.clone());

            swapcoins.push(outgoing);
        }

        Ok(swapcoins)
    }

    /// Execute the multi-hop Legacy openswap flow.
    pub(crate) fn exchange_legacy(&mut self) -> Result<(), TakerError> {
        log::info!("Starting multi-hop Legacy swap with ProofOfFunding flow");

        let swap = self.swap_state()?;
        let swap_id = swap.id.clone();
        let maker_count = swap.makers.len();

        // Ping every maker for the life of the march: while we negotiate one
        // hop, the others must not read our silence as a dropped swap.
        // Restarted on spare substitution, as it pings a fixed list of makers.
        let mut _heartbeat = self.start_route_heartbeat(&swap_id);

        let mut prev_senders_info: Option<Vec<SenderContractTxInfo>> = None;
        // The funding maker's multisig key for each entry of `prev_senders_info`.
        // Set together with it, so a retried hop keeps the keys of the batch it spends.
        let mut prev_funding_pubkeys: Vec<PublicKey> = Vec::new();
        // Taker's own keys for the last hop (set during last iteration)
        let mut taker_multisig_privkeys: Option<Vec<SecretKey>> = None;
        let mut taker_hashlock_privkeys: Option<Vec<SecretKey>> = None;
        // Track the previous hop's confirmation height to verify timelock staggering.
        let mut prev_confirm_height: u32 = 0;

        // Flags to skip already-completed steps when retrying a maker iteration
        // after spare substitution (e.g., taker's funding is already on-chain).
        let mut taker_funding_broadcast = false;
        let mut _taker_funding_confirmed = false;

        let mut maker_idx = 0;
        'exchange: while maker_idx < maker_count {
            let maker_address = self.swap_state()?.makers[maker_idx].address.to_string();

            log::info!(
                "Processing maker {} of {}: {}",
                maker_idx + 1,
                maker_count,
                maker_address
            );

            // Connect to this maker
            let stream = self.net_connect(&maker_address)?;
            drop(stream);
            // Determine our position
            let is_first_peer = maker_idx == 0;
            let is_last_peer = maker_idx == maker_count - 1;

            let outgoing_locktime = self.swap_state()?.makers[maker_idx].negotiated_timelock as u16;

            let (
                funding_txs,
                contract_redeemscripts,
                multisig_redeemscripts,
                multisig_nonces,
                hashlock_nonces,
            ) = if is_first_peer {
                let outgoing = &self.swap_state()?.outgoing_swapcoins;
                if outgoing.is_empty() {
                    return Err(TakerError::General(
                        "No outgoing swapcoins for first hop".to_string(),
                    ));
                }

                let funding_txs: Vec<Transaction> = outgoing
                    .iter()
                    .map(|sc| {
                        sc.funding_tx.clone().ok_or_else(|| {
                            TakerError::General("Outgoing swapcoin missing funding_tx".to_string())
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let contract_rs: Vec<ScriptBuf> = outgoing
                    .iter()
                    .map(|sc| {
                        sc.contract_redeemscript.clone().ok_or_else(|| {
                            TakerError::General(
                                "Outgoing swapcoin missing contract_redeemscript".to_string(),
                            )
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let multisig_rs: Vec<ScriptBuf> = outgoing
                    .iter()
                    .map(|sc| {
                        let my_pub = sc.my_pubkey.ok_or_else(|| {
                            TakerError::General("Outgoing swapcoin missing my_pubkey".to_string())
                        })?;
                        let other_pub = sc.other_pubkey.ok_or_else(|| {
                            TakerError::General(
                                "Outgoing swapcoin missing other_pubkey".to_string(),
                            )
                        })?;
                        Ok(create_multisig_redeemscript(&my_pub, &other_pub))
                    })
                    .collect::<Result<Vec<_>, TakerError>>()?;

                (
                    funding_txs,
                    contract_rs,
                    multisig_rs,
                    self.swap_state()?.multisig_nonces.clone(),
                    self.swap_state()?.hashlock_nonces.clone(),
                )
            } else {
                let prev_info = prev_senders_info.as_ref().ok_or_else(|| {
                    TakerError::General("No previous maker info for multi-hop".to_string())
                })?;

                let funding_txs: Vec<Transaction> = prev_info
                    .iter()
                    .map(|info| info.funding_tx.clone())
                    .collect();
                let contract_rs: Vec<ScriptBuf> = prev_info
                    .iter()
                    .map(|info| info.contract_redeemscript.clone())
                    .collect();
                let multisig_rs: Vec<ScriptBuf> = prev_info
                    .iter()
                    .map(|info| info.multisig_redeemscript.clone())
                    .collect();
                let multisig_nonces: Vec<SecretKey> =
                    prev_info.iter().map(|info| info.multisig_nonce).collect();
                let hashlock_nonces: Vec<SecretKey> =
                    prev_info.iter().map(|info| info.hashlock_nonce).collect();

                (
                    funding_txs,
                    contract_rs,
                    multisig_rs,
                    multisig_nonces,
                    hashlock_nonces,
                )
            };

            #[cfg(feature = "integration-test")]
            let skip_sender_contract_sigs =
                is_first_peer && self.behavior == super::api::TakerBehavior::SkipSenderContractSigs;
            #[cfg(not(feature = "integration-test"))]
            let skip_sender_contract_sigs = false;

            if skip_sender_contract_sigs {
                // IT path: leave the maker's prevout-to-contract map
                // empty, but continue through real funding confirmation and
                // ProofOfFunding construction to exercise its fail-closed check.
                log::warn!(
                    "Test behavior: skipping sender contract signature request before funding"
                );
            }

            if is_first_peer && !skip_sender_contract_sigs {
                log::info!(
                    "Step 1: Requesting sender contract signatures from maker {}",
                    maker_idx
                );
                let sender_sigs = self.exchange_req_sender_sigs(
                    &maker_address,
                    &swap_id,
                    &self.swap_state()?.outgoing_swapcoins,
                    outgoing_locktime,
                )?;
                let swap = self.swap_state_mut()?;
                for (swapcoin, sig) in swap.outgoing_swapcoins.iter_mut().zip(sender_sigs) {
                    swapcoin.others_contract_sig = Some(sig);
                }
            }

            if is_first_peer && !taker_funding_broadcast {
                if !self.watch_service.is_alive() {
                    return Err(TakerError::General(
                        "watchtower exited before funding".into(),
                    ));
                }
                log::info!("Broadcasting funding transactions and waiting for confirmation");
                self.commit_outgoing_swapcoins()?;

                taker_funding_broadcast = true;

                #[cfg(feature = "integration-test")]
                let fail_second_broadcast =
                    self.behavior == super::api::TakerBehavior::FailSecondFundingBroadcast;
                #[cfg(not(feature = "integration-test"))]
                let fail_second_broadcast = false;

                {
                    let mut wallet = self.write_wallet()?;
                    for (index, swapcoin) in
                        self.swap_state()?.outgoing_swapcoins.iter().enumerate()
                    {
                        if fail_second_broadcast && index == 1 {
                            log::warn!("Test behavior: failing the second funding broadcast");
                            return Err(TakerError::General(
                                "Failed to broadcast funding tx: test-injected backend failure"
                                    .to_string(),
                            ));
                        }
                        let funding_tx = swapcoin.funding_tx.as_ref().ok_or_else(|| {
                            TakerError::General("Outgoing swapcoin missing funding_tx".to_string())
                        })?;
                        // A failed send keeps the claim until recovery settles
                        // the swap. Recovery refunds the tx if it landed anyway,
                        // and otherwise drops the coin without sending it.
                        wallet.send_tx(funding_tx).map_err(|e| {
                            TakerError::General(format!("Failed to broadcast funding tx: {:?}", e))
                        })?;
                        commit_sent_swapcoin(&mut wallet, swapcoin)?;
                        // Its inputs are spent now, but the coin cache only learns
                        // that at the next sync; until then a new swap must not
                        // plan them. The lock is in memory only: once synced the
                        // coins are gone anyway.
                        wallet.lock_utxos(&spent_inputs(funding_tx));
                        // Accepted, so this tx's inputs need no claim. The save
                        // after the loop persists the release.
                        wallet.release_swap_locks(&swap_id, Some(&spent_inputs(funding_tx)));
                    }
                    wallet.save_to_disk()?;
                }
                let funding_txids: Vec<_> = self
                    .swap_state()?
                    .outgoing_swapcoins
                    .iter()
                    .filter_map(|sc| sc.funding_tx.as_ref().map(|tx| tx.compute_txid()))
                    .collect();
                let required_confirms = self.swap_state()?.params.required_confirms;
                // Test hook: send the proof while the funding is mempool-only.
                #[cfg(feature = "integration-test")]
                let skip_wait =
                    self.behavior == super::api::TakerBehavior::ReplayLegacyProofOfFunding;
                #[cfg(not(feature = "integration-test"))]
                let skip_wait = false;
                prev_confirm_height = if skip_wait {
                    0
                } else {
                    self.wait_for_legacy_funding_confirmation(
                        &funding_txids,
                        required_confirms,
                        crate::utill::TX_BROADCAST_TIMEOUT,
                    )?
                };
                _taker_funding_confirmed = true;

                // Register outgoing funding outpoints as sentinels with the breach detector.
                // Each sentinel maps a funding outpoint to its expected contract txid.
                // Only a spend matching the contract txid is adversarial.
                let sentinels: Vec<(OutPoint, bitcoin::Txid, bitcoin::ScriptBuf)> = self
                    .swap_state()?
                    .outgoing_swapcoins
                    .iter()
                    .map(|sc| {
                        let contract_input = sc.contract_tx.input.first().ok_or_else(|| {
                            TakerError::General(
                                "Outgoing swapcoin contract tx has no inputs".to_string(),
                            )
                        })?;
                        let funding_outpoint = contract_input.previous_output;
                        let funding_tx = sc.funding_tx.as_ref().ok_or_else(|| {
                            TakerError::General("Outgoing swapcoin missing funding_tx".to_string())
                        })?;
                        let funding_spk = funding_tx
                            .output
                            .get(funding_outpoint.vout as usize)
                            .ok_or_else(|| {
                                TakerError::General(format!(
                                    "Funding tx has no output at vout {}",
                                    funding_outpoint.vout
                                ))
                            })?
                            .script_pubkey
                            .clone();
                        Ok((funding_outpoint, sc.contract_tx.compute_txid(), funding_spk))
                    })
                    .collect::<Result<Vec<_>, TakerError>>()?; // An error here means something big is internally broken
                if let Some(ref detector) = self.breach_detector {
                    detector.add_sentinels(&self.watch_service, &sentinels)?;
                }
                #[cfg(feature = "integration-test")]
                if self.behavior == super::api::TakerBehavior::StopWatcherAfterSentinels
                    && self.watch_service.is_alive()
                {
                    self.watch_service.stop_watcher_for_test();
                }
            }

            log::info!("Sending ProofOfFunding to maker {}", maker_idx);

            // One next-hop bundle per split this maker froze into its acked
            // plan — a degraded plan falls below the `tx_count` ceiling, and
            // the maker rejects a ProofOfFunding sized to the ceiling.
            let next_hop_count = self.swap_state()?.makers[maker_idx].funding_splits.len() as u32;
            let (
                next_multisig_pubkeys,
                next_multisig_nonces,
                next_hashlock_pubkeys,
                next_hashlock_nonces,
            ) = if !is_last_peer {
                let next_maker = &self.swap_state()?.makers[maker_idx + 1];
                let tweakable_point = next_maker.tweakable_point.ok_or_else(|| {
                    TakerError::General(format!("Maker {} missing tweakable_point", maker_idx + 1))
                })?;
                generate_maker_keys(&tweakable_point, next_hop_count)?
            } else {
                // Last hop: taker is the next peer, generate our own keys
                let mut multisig_pubkeys = Vec::new();
                let mut multisig_privkeys = Vec::new();
                let mut nonces = Vec::new();
                let mut hashlock_pubkeys = Vec::new();
                let mut hashlock_privkeys = Vec::new();
                for _ in 0..next_hop_count {
                    let (multisig_pubkey, multisig_privkey) = generate_keypair();
                    let (hashlock_pubkey, hashlock_privkey) = generate_keypair();
                    multisig_pubkeys.push(multisig_pubkey);
                    multisig_privkeys.push(multisig_privkey);
                    nonces.push(SecretKey::new(&mut OsRng));
                    hashlock_pubkeys.push(hashlock_pubkey);
                    hashlock_privkeys.push(hashlock_privkey);
                }
                taker_multisig_privkeys = Some(multisig_privkeys);
                taker_hashlock_privkeys = Some(hashlock_privkeys);
                (multisig_pubkeys, nonces.clone(), hashlock_pubkeys, nonces)
            };

            let (receivers_contract_txs, senders_contract_txs_info) = self
                .exchange_send_proof_of_funding(
                    &maker_address,
                    &swap_id,
                    maker_idx,
                    &funding_txs,
                    &contract_redeemscripts,
                    &multisig_redeemscripts,
                    &multisig_nonces,
                    &hashlock_nonces,
                    &next_multisig_pubkeys,
                    &next_hashlock_pubkeys,
                    &next_multisig_nonces,
                    &next_hashlock_nonces,
                    outgoing_locktime,
                )?;
            #[cfg(feature = "integration-test")]
            if self.behavior == super::api::TakerBehavior::BroadcastHandedOutFunding {
                for info in &senders_contract_txs_info {
                    let outcome = self.read_wallet()?.send_tx(&info.funding_tx);
                    log::warn!(
                        "Test behavior: broadcasting maker {}'s handed-out funding tx {}: {}",
                        maker_idx,
                        info.funding_tx.compute_txid(),
                        if outcome.is_ok() {
                            "accepted"
                        } else {
                            "refused"
                        }
                    );
                }
                return Err(TakerError::General(
                    "Test: stopped after broadcasting handed-out funding".to_string(),
                ));
            }

            // Verify the receiver contract txs are identical to the sender contract txs.
            // Both should produce the same txid (same outpoint, value, redeemscript).
            // A mismatch means the Maker sent a tampered receiver contract.
            {
                let expected_txids: Vec<Txid> = if is_first_peer {
                    self.swap_state()?
                        .outgoing_swapcoins
                        .iter()
                        .map(|sc| sc.contract_tx.compute_txid())
                        .collect()
                } else {
                    prev_senders_info
                        .as_ref()
                        .ok_or_else(|| {
                            TakerError::General(
                                "Missing prev_senders_info for receiver contract verification"
                                    .to_string(),
                            )
                        })?
                        .iter()
                        .map(|info| info.contract_tx.compute_txid())
                        .collect()
                };
                for (i, rx_tx) in receivers_contract_txs.iter().enumerate() {
                    if let Some(expected) = expected_txids.get(i) {
                        let actual = rx_tx.compute_txid();
                        if actual != *expected {
                            return Err(TakerError::General(format!(
                                "Receiver contract tx {} txid mismatch: expected {}, got {}",
                                i, expected, actual
                            )));
                        }
                    }
                }
            }

            let senders_sigs = if is_last_peer {
                log::info!("Signing sender contracts (we are last peer)");
                let privkeys = taker_multisig_privkeys.as_ref().ok_or_else(|| {
                    TakerError::General("Missing taker multisig privkeys for last hop".to_string())
                })?;
                senders_contract_txs_info
                    .iter()
                    .zip(privkeys.iter().cycle())
                    .map(|(info, privkey)| {
                        sign_contract_tx(
                            &info.contract_tx,
                            &info.multisig_redeemscript,
                            info.funding_amount,
                            privkey,
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                // Try forwarding ReqContractSigsForSender to the next maker.
                // If the next maker fails (e.g., connection drop), attempt spare
                // substitution and restart this iteration to redo ProofOfFunding
                // with the spare's keys for the next hop.
                log::info!("Requesting sender signatures from next maker");
                let forward_result = (|| -> Result<Vec<bitcoin::ecdsa::Signature>, TakerError> {
                    let next_addr = self.swap_state()?.makers[maker_idx + 1].address.to_string();

                    let hashvalue = Hash160::hash(&self.swap_state()?.preimage);
                    let next_locktime =
                        self.swap_state()?.makers[maker_idx + 1].negotiated_timelock as u16;

                    self.exchange_req_sender_sigs_forwarded(
                        &next_addr,
                        &swap_id,
                        &senders_contract_txs_info,
                        &next_multisig_pubkeys,
                        hashvalue,
                        next_locktime,
                    )
                })();

                match forward_result {
                    Ok(sigs) => sigs,
                    Err(e) => {
                        // Next maker failed — try substituting with a spare.
                        let spare = self.take_eligible_spare()?;
                        if let Some(spare_addr) = spare {
                            log::warn!(
                                "Next maker {} failed: {:?}. Substituting with spare at {}",
                                maker_idx + 1,
                                e,
                                spare_addr
                            );
                            self.substitute_and_negotiate_spare(maker_idx + 1, spare_addr)?;
                            // The spare is unfunded until its ProofOfFunding, which can
                            // be a confirmation wait away: without keepalives it can drop the swap.
                            _heartbeat = self.start_route_heartbeat(&swap_id);
                            // Restart current iteration: reconnect to maker[maker_idx],
                            // redo ProofOfFunding with the spare's keys for the next hop.
                            continue 'exchange;
                        }
                        return Err(e);
                    }
                }
            };

            let receivers_sigs = if is_first_peer {
                log::info!("Signing receiver contracts (we are first peer)");
                receivers_contract_txs
                    .iter()
                    .zip(self.swap_state()?.outgoing_swapcoins.iter())
                    .map(|(rx_tx, outgoing)| {
                        let privkey = outgoing.my_privkey.ok_or(
                            crate::protocol::error::ProtocolError::General(
                                "Outgoing swapcoin missing my_privkey for signing",
                            ),
                        )?;
                        let my_pubkey = outgoing.my_pubkey.ok_or(
                            crate::protocol::error::ProtocolError::General(
                                "Outgoing swapcoin missing my_pubkey for signing",
                            ),
                        )?;
                        let other_pubkey = outgoing.other_pubkey.ok_or(
                            crate::protocol::error::ProtocolError::General(
                                "Outgoing swapcoin missing other_pubkey for signing",
                            ),
                        )?;
                        let multisig_redeemscript =
                            create_multisig_redeemscript(&my_pubkey, &other_pubkey);
                        sign_contract_tx(
                            rx_tx,
                            &multisig_redeemscript,
                            outgoing.funding_amount,
                            &privkey,
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                log::info!("Requesting receiver signatures from previous maker");
                // For subsequent hops, request from previous maker
                let prev_maker_address =
                    self.swap_state()?.makers[maker_idx - 1].address.to_string();

                self.exchange_req_receiver_sigs(
                    &prev_maker_address,
                    &swap_id,
                    &receivers_contract_txs,
                    prev_senders_info
                        .as_ref()
                        .ok_or(ProtocolError::General("missing previous hop sender info"))?,
                    &prev_funding_pubkeys,
                )?
            };

            #[cfg(feature = "integration-test")]
            if is_first_peer
                && self.behavior == super::api::TakerBehavior::BroadcastContractBeforeMakerFunding
            {
                log::warn!("Test behavior: broadcasting our contract before maker 0 funds");
                self.broadcast_own_contract(true)?;
                // The maker's watcher records spends once per loop pass; sending the
                // signatures within that pass would race its funding check.
                std::thread::sleep(crate::utill::HEART_BEAT_INTERVAL * 2);
            }

            log::info!(
                "Sending RespContractSigsForRecvrAndSender to maker {}",
                maker_idx
            );
            self.exchange_send_combined_sigs(
                &maker_address,
                &swap_id,
                receivers_sigs,
                senders_sigs,
            )?;

            // Store this maker's outgoing info for next hop. Each multisig was checked
            // to hold the receiver key we asked for, so the other one is this maker's.
            prev_funding_pubkeys = senders_contract_txs_info
                .iter()
                .zip(&next_multisig_pubkeys)
                .map(|(info, receiver_pubkey)| {
                    let (pubkey1, pubkey2) =
                        read_pubkeys_from_multisig_redeemscript(&info.multisig_redeemscript)?;
                    Ok(if pubkey1 == *receiver_pubkey {
                        pubkey2
                    } else {
                        pubkey1
                    })
                })
                .collect::<Result<Vec<_>, ProtocolError>>()?;
            prev_senders_info = Some(senders_contract_txs_info.clone());

            // A maker's outgoing pays the next maker, except the last one's, which
            // is our incoming. Track the maker-to-maker ones as watch-only.
            if !is_last_peer {
                let watchonly_coins: Vec<WatchOnlySwapCoin> = senders_contract_txs_info
                    .iter()
                    .map(|info| {
                        let (pubkey1, pubkey2) =
                            read_pubkeys_from_multisig_redeemscript(&info.multisig_redeemscript)?;
                        Ok(WatchOnlySwapCoin::new_legacy(
                            pubkey1,
                            pubkey2,
                            info.contract_tx.clone(),
                            info.contract_redeemscript.clone(),
                            info.funding_amount,
                        ))
                    })
                    .collect::<Result<Vec<_>, TakerError>>()?;

                let swap_id = self.swap_state()?.id.clone();
                {
                    let mut wallet = self.write_wallet()?;
                    wallet.add_watchonly_swapcoins(&swap_id, watchonly_coins.clone());
                    wallet.save_to_disk()?;
                }
                self.swap_state_mut()?
                    .watchonly_swapcoins
                    .extend(watchonly_coins);
            }

            // Wait for this maker's funding to be broadcast and confirmed
            log::info!(
                "Waiting for maker {}'s funding to be confirmed...",
                maker_idx
            );
            // The maker broadcasts after receiving sigs - give it a moment then wait
            std::thread::sleep(MAKER_BROADCAST_DELAY);

            // Wait for the maker's specific funding txs to be confirmed
            let maker_funding_txids: Vec<Txid> = senders_contract_txs_info
                .iter()
                .map(|i| i.funding_tx.compute_txid())
                .collect();

            let required_confirms = self.swap_state()?.params.required_confirms;
            // Absence the backend confirmed for every tx is the maker
            // withholding funding it committed to.
            let maker_confirm_height = self
                .wait_for_legacy_funding_confirmation(
                    &maker_funding_txids,
                    required_confirms,
                    super::api::MAKER_FUNDING_TIMEOUT,
                )
                .inspect_err(|e| self.note_withheld_funding(maker_idx, e))?;

            // The handed-out funding txs carry no signatures, so the feerate,
            // which prices the real size, is checked on the confirmed txs. By
            // now the fee is paid and every earlier hop has funded: a shortfall
            // costs the maker a ban, never the route, since aborting here would
            // only send every funded hop into timelock recovery.
            let chain = self.backend.connect();
            let confirmed_funding = chain.and_then(|chain| {
                maker_funding_txids
                    .iter()
                    .map(|txid| fetch_tx_with_retry(&chain, txid))
                    .collect::<Result<Vec<_>, _>>()
            });
            match confirmed_funding {
                Ok(confirmed) => {
                    if let Err(e) = self.verify_maker_funding_feerate(&confirmed, maker_idx) {
                        log::warn!(
                            "Maker {} funding fee check failed after confirmation; continuing: {:?}",
                            maker_idx,
                            e
                        );
                    }
                }
                Err(e) => log::warn!(
                    "Could not fetch maker {}'s confirmed funding for the fee check; continuing: {:?}",
                    maker_idx,
                    e
                ),
            }

            // Verify that the maker's funding confirmed within a few blocks of the
            // previous hop. For legacy (CSV relative locktime), a large gap between
            // confirmations breaks the staggered timelock ordering.
            if prev_confirm_height > 0 && maker_confirm_height > 0 {
                let gap = maker_confirm_height.saturating_sub(prev_confirm_height);
                if gap > super::api::CONFIRMATION_HEIGHT_TOLERANCE {
                    return Err(TakerError::General(format!(
                        "Maker {} funding confirmed at height {} ({} blocks after previous hop at {}). \
                         Exceeds tolerance of {} blocks — timelock staggering may be compromised",
                        maker_idx,
                        maker_confirm_height,
                        gap,
                        prev_confirm_height,
                        super::api::CONFIRMATION_HEIGHT_TOLERANCE,
                    )));
                }
                log::info!(
                    "Maker {} funding confirmed at height {} ({} blocks after previous hop)",
                    maker_idx,
                    maker_confirm_height,
                    gap,
                );
            }
            prev_confirm_height = maker_confirm_height;

            // Register this maker's funding outpoints as sentinels for subsequent waits.
            // Each sentinel maps a funding outpoint to its expected contract txid.
            let maker_sentinels: Vec<(bitcoin::OutPoint, bitcoin::Txid, bitcoin::ScriptBuf)> =
                senders_contract_txs_info
                    .iter()
                    .map(|info| {
                        let funding_spk = bitcoin::ScriptBuf::new_p2wsh(
                            &info.multisig_redeemscript.wscript_hash(),
                        );
                        (
                            info.contract_tx.input[0].previous_output,
                            info.contract_tx.compute_txid(),
                            funding_spk,
                        )
                    })
                    .collect();
            if let Some(ref detector) = self.breach_detector {
                detector.add_sentinels(&self.watch_service, &maker_sentinels)?;
            }

            #[cfg(debug_assertions)]
            log::debug!(
                "[LEGACY_HOP] Source: taker::legacy_swap::exchange_legacy | SwapID: {} | MakerIndex: {} | FundingTxs: {} | ConfirmHeight: {} | ReceiverContracts: {} | SenderContracts: {} | WatchOnlyTotal: {}",
                swap_id,
                maker_idx,
                maker_funding_txids.len(),
                maker_confirm_height,
                receivers_contract_txs.len(),
                senders_contract_txs_info.len(),
                self.swap_state()?.watchonly_swapcoins.len()
            );
            log::info!("Maker {} processed successfully", maker_idx);
            maker_idx += 1;
        }

        // Create incoming swapcoins from the last maker's sender contract info.
        // These represent the taker's receivable coins from the last hop.
        if let Some(last_senders_info) = &prev_senders_info {
            let multisig_privkeys = taker_multisig_privkeys.ok_or_else(|| {
                TakerError::General(
                    "Missing taker multisig privkeys for incoming swapcoins".to_string(),
                )
            })?;
            let hashlock_privkeys = taker_hashlock_privkeys.ok_or_else(|| {
                TakerError::General(
                    "Missing taker hashlock privkeys for incoming swapcoins".to_string(),
                )
            })?;

            let secp = Secp256k1::new();
            for (info, (multisig_privkey, hashlock_privkey)) in last_senders_info.iter().zip(
                multisig_privkeys
                    .iter()
                    .cycle()
                    .zip(hashlock_privkeys.iter().cycle()),
            ) {
                // Extract the maker's pubkey from the multisig redeemscript
                let (pubkey1, pubkey2) =
                    crate::protocol::contract::read_pubkeys_from_multisig_redeemscript(
                        &info.multisig_redeemscript,
                    )?;
                let my_pubkey = PublicKey {
                    compressed: true,
                    inner: secp256k1::PublicKey::from_secret_key(&secp, multisig_privkey),
                };
                let other_pubkey = if pubkey1 == my_pubkey {
                    pubkey2
                } else {
                    pubkey1
                };

                let mut incoming = IncomingSwapCoin::new_legacy(
                    *multisig_privkey,
                    other_pubkey,
                    info.contract_tx.clone(),
                    info.contract_redeemscript.clone(),
                    *hashlock_privkey,
                    info.funding_amount,
                    self.swap_state()?.params.swap_feerate() as u64,
                );
                incoming.swap_id = Some(swap_id.clone());
                incoming.set_preimage(self.swap_state()?.preimage);
                self.swap_state_mut()?.incoming_swapcoins.push(incoming);
            }

            log::info!(
                "Created {} incoming swapcoins from last maker",
                self.swap_state()?.incoming_swapcoins.len()
            );

            // Request the last maker's contract signature on the incoming contracts.
            // This allows the taker to broadcast the incoming contract tx during recovery
            // (for hashlock spending) without depending on the Maker.
            let last_maker_address = self.swap_state()?.makers[maker_count - 1]
                .address
                .to_string();
            log::info!(
                "Requesting receiver contract sigs from last maker: {}",
                last_maker_address
            );
            let incoming_contract_txs: Vec<Transaction> = last_senders_info
                .iter()
                .map(|info| info.contract_tx.clone())
                .collect();
            let last_maker_pubkeys = self
                .swap_state()?
                .incoming_swapcoins
                .iter()
                .map(IncomingSwapCoin::other_pubkey)
                .collect::<Result<Vec<_>, _>>()?;

            let receiver_sigs = self.exchange_req_receiver_sigs(
                &last_maker_address,
                &swap_id,
                &incoming_contract_txs,
                last_senders_info,
                &last_maker_pubkeys,
            )?;

            // Store the maker's signatures on the incoming swapcoins
            let swap = self.swap_state_mut()?;
            for (incoming, sig) in swap.incoming_swapcoins.iter_mut().zip(receiver_sigs.iter()) {
                incoming.others_contract_sig = Some(*sig);
            }
            log::info!(
                "Stored {} receiver contract signatures on incoming swapcoins",
                receiver_sigs.len()
            );

            // Pin the PaySwap receiver only after every incoming coin has the
            // maker signature needed to publish its contract during recovery.
            self.payment_stamp_targets()?;
            self.persist_incoming_swapcoins()?;
        }

        // Breach detector keeps running through finalization.

        log::info!("Multi-hop Legacy swap contract exchange completed");
        Ok(())
    }

    /// Wait for Legacy funding to reach `required_confirms`, returning the
    /// highest height any of them was mined at. Waits on a fresh backend
    /// connection so no wallet lock is held for the wait's duration.
    fn wait_for_legacy_funding_confirmation(
        &self,
        funding_txids: &[Txid],
        required_confirms: u32,
        arrival_timeout: Duration,
    ) -> Result<u32, TakerError> {
        #[cfg(feature = "integration-test")]
        if self.behavior == super::api::TakerBehavior::SkipFundingConfirmWait {
            return Ok(0);
        }
        if funding_txids.is_empty() {
            return Ok(0);
        }

        let chain = self.backend.connect()?;
        crate::wallet::wait_for_tx_confirmation(
            &chain,
            funding_txids,
            required_confirms,
            arrival_timeout,
            None,
            Some(&|| {
                self.breach_detector
                    .as_ref()
                    .is_some_and(|detector| detector.requires_abort())
            }),
        )
        .map_err(breach_or_wallet_error)
    }

    /// Request contract signatures for sender from a maker.
    fn exchange_req_sender_sigs(
        &self,
        maker_address: &str,
        swap_id: &str,
        outgoing_swapcoins: &[OutgoingSwapCoin],
        locktime: u16,
    ) -> Result<Vec<bitcoin::ecdsa::Signature>, TakerError> {
        let mut stream = self.net_connect(maker_address)?;
        let secp = Secp256k1::new();

        // Use the correct nonces from swap state — these are the nonces that
        // were used to derive the maker's multisig/hashlock pubkeys during
        // setup_funding(). The maker needs them to derive the matching private
        // keys for signing.
        let swap_state = self.swap_state()?;

        let txs_info: Vec<ContractTxInfoForSender> = outgoing_swapcoins
            .iter()
            .zip(swap_state.multisig_nonces.iter())
            .zip(swap_state.hashlock_nonces.iter())
            .map(|((swapcoin, multisig_nonce), hashlock_nonce)| {
                let timelock_pubkey = PublicKey {
                    compressed: true,
                    inner: secp256k1::PublicKey::from_secret_key(&secp, &swapcoin.timelock_privkey),
                };

                let my_pub = swapcoin.my_pubkey.ok_or_else(|| {
                    TakerError::General("Outgoing swapcoin missing my_pubkey".to_string())
                })?;
                let other_pub = swapcoin.other_pubkey.ok_or_else(|| {
                    TakerError::General("Outgoing swapcoin missing other_pubkey".to_string())
                })?;
                let multisig_redeemscript = create_multisig_redeemscript(&my_pub, &other_pub);

                Ok(ContractTxInfoForSender {
                    multisig_nonce: *multisig_nonce,
                    hashlock_nonce: *hashlock_nonce,
                    timelock_pubkey,
                    senders_contract_tx: swapcoin.contract_tx.clone(),
                    multisig_redeemscript,
                    funding_input_value: swapcoin.funding_amount,
                })
            })
            .collect::<Result<Vec<_>, TakerError>>()?;

        let hashvalue = Hash160::hash(&self.swap_state()?.preimage);

        let req = ReqContractSigsForSender {
            id: swap_id.to_string(),
            txs_info,
            hashvalue,
            locktime,
        };

        stream.send_message(&TakerToMakerMessage::ReqContractSigsForSender(req))?;

        let msg_bytes = stream.read_frame(None)?;
        let msg: MakerToTakerMessage = serde_cbor::from_slice(&msg_bytes)?;

        match msg {
            MakerToTakerMessage::RespContractSigsForSender(resp) => {
                if resp.sigs.len() != outgoing_swapcoins.len() {
                    self.note_proven_violation_at(maker_address);
                    return Err(TakerError::General(format!(
                        "Wrong number of signatures: expected {}, got {}",
                        outgoing_swapcoins.len(),
                        resp.sigs.len()
                    )));
                }
                log::info!(
                    "Received {} sender contract signatures from maker",
                    resp.sigs.len()
                );
                // Verify each signature against the corresponding outgoing swapcoin
                self.verify_sender_sigs(maker_address, &resp.sigs)?;
                Ok(resp.sigs)
            }
            other => Err(TakerError::General(format!(
                "Unexpected message: expected RespContractSigsForSender, got {:?}",
                other
            ))),
        }
    }

    /// Test-only: claim our own funding output through the contract path and wait for
    /// that spend to be mined, so the ProofOfFunding sent next names an outpoint that
    /// no longer exists.
    #[cfg(feature = "integration-test")]
    fn spend_funding_outpoint_before_proof(&self) -> Result<(), TakerError> {
        log::warn!("Test behavior: spending the funding outpoint before ProofOfFunding");
        let include_mempool =
            self.behavior == super::api::TakerBehavior::ReplaySpentFundingOutpointMempool;
        self.broadcast_own_contract(include_mempool)
    }

    /// Test-only: broadcast our first outgoing contract tx, spending the funding the
    /// first maker is receiving, and wait until the backend sees the spend (mined,
    /// or in the mempool when `include_mempool`).
    #[cfg(feature = "integration-test")]
    pub(crate) fn broadcast_own_contract(&self, include_mempool: bool) -> Result<(), TakerError> {
        use crate::wallet::Blockchain;

        let swapcoin = self
            .swap_state()?
            .outgoing_swapcoins
            .first()
            .cloned()
            .ok_or_else(|| TakerError::General("No outgoing swapcoin to spend".to_string()))?;
        let funding_outpoint = swapcoin
            .contract_tx
            .input
            .first()
            .ok_or_else(|| TakerError::General("Contract tx has no inputs".to_string()))?
            .previous_output;
        let contract_tx = swapcoin.create_signed_contract_tx()?;

        let wallet = self.read_wallet()?;
        wallet.send_tx(&contract_tx)?;

        // Mempool variant: wait only until the backend can see the spend at all.
        // electrs indexes the mempool a moment after the broadcast, and the maker
        // reads the same server, so the wait is what makes the case reachable.
        let deadline = std::time::Instant::now() + Duration::from_secs(120);
        while wallet
            .blockchain
            .get_tx_out(
                &funding_outpoint.txid,
                funding_outpoint.vout,
                if include_mempool { None } else { Some(false) },
            )?
            .is_some()
        {
            if std::time::Instant::now() > deadline {
                return Err(TakerError::General(
                    "Funding outpoint was not spent on-chain in time".to_string(),
                ));
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        Ok(())
    }

    /// Test-only: hold the swap open while the route heartbeat keeps pinging, so the
    /// maker's refund deadline is the only thing that can end it. Long enough for the
    /// miner to push the tip past that deadline at the test block cadence.
    #[cfg(feature = "integration-test")]
    fn stall_past_refund_deadline(&self) {
        let stall = Duration::from_secs(180);
        log::warn!(
            "Test behavior: stalling {}s so the maker's refund deadline passes",
            stall.as_secs()
        );
        std::thread::sleep(stall);
    }

    /// Send proof of funding and receive ReqContractSigsAsRecvrAndSender.
    #[allow(clippy::type_complexity)]
    #[allow(clippy::too_many_arguments)]
    fn exchange_send_proof_of_funding(
        &mut self,
        maker_address: &str,
        swap_id: &str,
        maker_idx: usize,
        funding_txs: &[Transaction],
        contract_redeemscripts: &[ScriptBuf],
        multisig_redeemscripts: &[ScriptBuf],
        multisig_nonces: &[SecretKey],
        hashlock_nonces: &[SecretKey],
        next_multisig_pubkeys: &[PublicKey],
        next_hashlock_pubkeys: &[PublicKey],
        next_multisig_nonces: &[SecretKey],
        next_hashlock_nonces: &[SecretKey],
        refund_locktime: u16,
    ) -> Result<(Vec<Transaction>, Vec<SenderContractTxInfo>), TakerError> {
        let mut stream = self.net_connect(maker_address)?;
        let confirmed_funding_txes: Vec<FundingTxInfo> = {
            funding_txs
                .iter()
                .zip(multisig_redeemscripts.iter())
                .zip(contract_redeemscripts.iter())
                .zip(multisig_nonces.iter())
                .zip(hashlock_nonces.iter())
                .map(
                    |(
                        (((funding_tx, multisig_rs), contract_rs), &multisig_nonce),
                        &hashlock_nonce,
                    )| {
                        Ok(FundingTxInfo {
                            funding_tx: funding_tx.clone(),
                            multisig_redeemscript: multisig_rs.clone(),
                            multisig_nonce,
                            contract_redeemscript: contract_rs.clone(),
                            hashlock_nonce,
                        })
                    },
                )
                .collect::<Result<Vec<_>, TakerError>>()?
        };

        #[cfg(feature = "integration-test")]
        if maker_idx == 0
            && matches!(
                self.behavior,
                super::api::TakerBehavior::ReplaySpentFundingOutpoint
                    | super::api::TakerBehavior::ReplaySpentFundingOutpointMempool
            )
        {
            self.spend_funding_outpoint_before_proof()?;
        }

        #[cfg(feature = "integration-test")]
        let mut confirmed_funding_txes = confirmed_funding_txes;
        // The maker's guards run count, then declared sum, then duplication, so
        // each malice must keep the earlier guards satisfied to reach its own.
        #[cfg(feature = "integration-test")]
        {
            use super::api::TakerBehavior;

            let funding_value = |info: &FundingTxInfo| {
                crate::utill::redeemscript_to_scriptpubkey(&info.multisig_redeemscript)
                    .ok()
                    .and_then(|spk| {
                        info.funding_tx
                            .output
                            .iter()
                            .find(|o| o.script_pubkey == spk)
                            .map(|o| o.value)
                    })
                    .unwrap_or(bitcoin::Amount::ZERO)
            };
            match self.behavior {
                TakerBehavior::ExtraFundingTxEntry => {
                    if let Some(first) = confirmed_funding_txes.first().cloned() {
                        log::warn!(
                            "Test behavior: extra funding entry in ProofOfFunding for maker {maker_idx}"
                        );
                        confirmed_funding_txes.push(first);
                    }
                }
                TakerBehavior::OverstatedFundingAmount
                | TakerBehavior::DuplicateFundingOutpoint
                    if confirmed_funding_txes.len() > 1 =>
                {
                    let cheap = confirmed_funding_txes
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, info)| funding_value(info))
                        .map(|(ix, _)| ix)
                        .unwrap_or(0);
                    let pricey = confirmed_funding_txes
                        .iter()
                        .enumerate()
                        .max_by_key(|(_, info)| funding_value(info))
                        .map(|(ix, _)| ix)
                        .unwrap_or(0);
                    let (from, to) = if self.behavior == TakerBehavior::OverstatedFundingAmount {
                        log::warn!(
                            "Test behavior: overstating incoming amount in ProofOfFunding for maker {maker_idx}"
                        );
                        (pricey, cheap)
                    } else {
                        log::warn!(
                            "Test behavior: duplicating funding outpoint in ProofOfFunding for maker {maker_idx}"
                        );
                        (cheap, pricey)
                    };
                    confirmed_funding_txes[to] = confirmed_funding_txes[from].clone();
                }
                _ => {}
            }
        }

        let next_openswap_info: Vec<NextHopInfo> = next_multisig_pubkeys
            .iter()
            .zip(next_hashlock_pubkeys.iter())
            .zip(next_multisig_nonces.iter())
            .zip(next_hashlock_nonces.iter())
            .map(
                |(
                    ((&next_multisig_pubkey, &next_hashlock_pubkey), &next_multisig_nonce),
                    &next_hashlock_nonce,
                )| NextHopInfo {
                    next_multisig_pubkey,
                    next_hashlock_pubkey,
                    next_multisig_nonce,
                    next_hashlock_nonce,
                },
            )
            .collect();

        let pof = ProofOfFunding {
            id: swap_id.to_string(),
            confirmed_funding_txes,
            next_openswap_info,
            refund_locktime,
        };

        // The first swap sends its real proof and caches it, then dies once the
        // maker answers; a later swap resends the cached proof under its fresh
        // id — the cross-swap replay the maker must reject in flight.
        #[cfg(feature = "integration-test")]
        let mut cached_this_swap = false;
        #[cfg(feature = "integration-test")]
        let pof = if maker_idx == 0
            && self.behavior == super::api::TakerBehavior::ReplayLegacyProofOfFunding
        {
            match super::api::replay_pof_cache_get(maker_address) {
                Some(mut cached) => {
                    cached.id = swap_id.to_string();
                    log::warn!(
                        "Test behavior: replaying the earlier proof of funding under swap {}",
                        swap_id
                    );
                    cached
                }
                None => {
                    super::api::replay_pof_cache_put(maker_address, &pof);
                    cached_this_swap = true;
                    pof
                }
            }
        } else {
            pof
        };

        let msg = TakerToMakerMessage::ProofOfFunding(pof);
        #[cfg(feature = "integration-test")]
        let entered = crate::maker::handlers::funding_steps_entered(swap_id);
        stream.send_message(&msg)?;
        #[cfg(feature = "integration-test")]
        self.race_legacy_funding_step(maker_address, swap_id, entered, &msg)?;

        let msg_bytes = stream.read_frame(None)?;
        let msg: MakerToTakerMessage = serde_cbor::from_slice(&msg_bytes)?;

        match msg {
            MakerToTakerMessage::ReqContractSigsAsRecvrAndSender(req) => {
                log::info!(
                    "Received ReqContractSigsAsRecvrAndSender: {} receivers, {} senders",
                    req.receivers_contract_txs.len(),
                    req.senders_contract_txs_info.len()
                );
                // Die with the maker's claim and incoming swapcoins still live,
                // so the next swap's replayed proof meets the in-flight guard.
                #[cfg(feature = "integration-test")]
                if cached_this_swap {
                    log::warn!(
                        "Test behavior: first swap dies after the maker processed its proof of funding, claim left in flight"
                    );
                    return Err(TakerError::General(
                        "Test: first swap aborted with the maker's claim in flight".to_string(),
                    ));
                }
                // Verify the maker's sender contracts (structure, hashvalue, locktime, pubkeys, amounts)
                let expected_amount = self.forwardable_for_hop(maker_idx);
                self.verify_maker_sender_contracts(
                    &req.senders_contract_txs_info,
                    next_multisig_pubkeys,
                    next_hashlock_pubkeys,
                    refund_locktime,
                    expected_amount,
                    maker_idx,
                )?;
                // The next maker derives its signing keys from these nonces, so
                // forward only the ones we planned.
                for (i, ((info, multisig_nonce), hashlock_nonce)) in req
                    .senders_contract_txs_info
                    .iter()
                    .zip(next_multisig_nonces)
                    .zip(next_hashlock_nonces)
                    .enumerate()
                {
                    if info.multisig_nonce != *multisig_nonce {
                        self.note_proven_violation(maker_idx);
                        return Err(TakerError::General(format!(
                            "Maker {} returned a different multisig nonce for sender contract {}",
                            maker_idx, i
                        )));
                    }
                    if info.hashlock_nonce != *hashlock_nonce {
                        self.note_proven_violation(maker_idx);
                        return Err(TakerError::General(format!(
                            "Maker {} returned a different hashlock nonce for sender contract {}",
                            maker_idx, i
                        )));
                    }
                }
                // Verify the maker's receiver contract txs (structure, funding reference, scriptpubkey, amounts)
                self.verify_maker_receiver_contracts(
                    &req.receivers_contract_txs,
                    funding_txs,
                    contract_redeemscripts,
                )?;
                #[cfg(feature = "integration-test")]
                if self.behavior == super::api::TakerBehavior::StallAfterProofOfFunding {
                    self.stall_past_refund_deadline();
                }
                Ok((req.receivers_contract_txs, req.senders_contract_txs_info))
            }
            other => Err(TakerError::General(format!(
                "Unexpected message: expected ReqContractSigsAsRecvrAndSender, got {:?}",
                other
            ))),
        }
    }

    /// Send collected signatures for both receiver and sender contracts (Legacy protocol).
    fn exchange_send_combined_sigs(
        &self,
        maker_address: &str,
        swap_id: &str,
        receivers_sigs: Vec<bitcoin::ecdsa::Signature>,
        senders_sigs: Vec<bitcoin::ecdsa::Signature>,
    ) -> Result<(), TakerError> {
        let mut stream = self.net_connect(maker_address)?;
        let resp = RespContractSigsForRecvrAndSender {
            id: swap_id.to_string(),
            receivers_sigs,
            senders_sigs,
        };

        let msg = TakerToMakerMessage::RespContractSigsForRecvrAndSender(resp);
        #[cfg(feature = "integration-test")]
        let entered = crate::maker::handlers::funding_steps_entered(swap_id);
        stream.send_message(&msg)?;
        #[cfg(feature = "integration-test")]
        self.race_legacy_funding_step(maker_address, swap_id, entered, &msg)?;

        log::info!(
            "Sent RespContractSigsForRecvrAndSender for swap {}",
            swap_id
        );
        Ok(())
    }

    /// Request sender contract signatures using SenderContractTxInfo.
    /// `expected_signers` holds the asked maker's multisig key for each contract.
    fn exchange_req_sender_sigs_forwarded(
        &self,
        maker_address: &str,
        swap_id: &str,
        senders_info: &[SenderContractTxInfo],
        expected_signers: &[PublicKey],
        hashvalue: Hash160,
        locktime: u16,
    ) -> Result<Vec<bitcoin::ecdsa::Signature>, TakerError> {
        let mut stream = self.net_connect(maker_address)?;
        // Build ContractTxInfoForSender from SenderContractTxInfo
        let txs_info: Vec<ContractTxInfoForSender> = senders_info
            .iter()
            .map(|info| ContractTxInfoForSender {
                multisig_nonce: info.multisig_nonce,
                hashlock_nonce: info.hashlock_nonce,
                timelock_pubkey: info.timelock_pubkey,
                senders_contract_tx: info.contract_tx.clone(),
                multisig_redeemscript: info.multisig_redeemscript.clone(),
                funding_input_value: info.funding_amount,
            })
            .collect();

        let req = ReqContractSigsForSender {
            id: swap_id.to_string(),
            txs_info,
            hashvalue,
            locktime,
        };

        stream.send_message(&TakerToMakerMessage::ReqContractSigsForSender(req))?;

        let msg_bytes = stream.read_frame(None)?;
        let msg: MakerToTakerMessage = serde_cbor::from_slice(&msg_bytes)?;

        match msg {
            MakerToTakerMessage::RespContractSigsForSender(resp) => {
                log::info!("Received {} sender signatures", resp.sigs.len());
                // Verify each forwarded signature against the sender contract info
                if let Err(e) =
                    Self::verify_sender_sigs_from_info(&resp.sigs, senders_info, expected_signers)
                {
                    self.note_proven_violation_at(maker_address);
                    return Err(e);
                }
                Ok(resp.sigs)
            }
            other => Err(TakerError::General(format!(
                "Unexpected message: expected RespContractSigsForSender, got {:?}",
                other
            ))),
        }
    }

    /// Request receiver signatures from previous maker. `expected_signers` holds
    /// that maker's multisig key for each contract.
    fn exchange_req_receiver_sigs(
        &self,
        maker_address: &str,
        swap_id: &str,
        receivers_txs: &[Transaction],
        prev_senders_info: &[SenderContractTxInfo],
        expected_signers: &[PublicKey],
    ) -> Result<Vec<bitcoin::ecdsa::Signature>, TakerError> {
        let mut stream = self.net_connect(maker_address)?;
        // Build ContractTxInfoForRecvr for each receiver contract
        let txs: Vec<ContractTxInfoForRecvr> = receivers_txs
            .iter()
            .zip(prev_senders_info.iter())
            .map(|(tx, info)| ContractTxInfoForRecvr {
                contract_tx: tx.clone(),
                multisig_redeemscript: info.multisig_redeemscript.clone(),
            })
            .collect();

        let req = ReqContractSigsForRecvr {
            id: swap_id.to_string(),
            txs,
        };

        stream.send_message(&TakerToMakerMessage::ReqContractSigsForRecvr(req))?;

        let msg_bytes = stream.read_frame(None)?;
        let msg: MakerToTakerMessage = serde_cbor::from_slice(&msg_bytes)?;

        match msg {
            MakerToTakerMessage::RespContractSigsForRecvr(resp) => {
                log::info!("Received {} receiver signatures", resp.sigs.len());
                // Verify each receiver signature
                Self::verify_receiver_sigs(
                    &resp.sigs,
                    receivers_txs,
                    prev_senders_info,
                    expected_signers,
                )?;
                Ok(resp.sigs)
            }
            other => Err(TakerError::General(format!(
                "Unexpected message: expected RespContractSigsForRecvr, got {:?}",
                other
            ))),
        }
    }
}

// `Taker::for_test` needs `lightning`, and a maker on a local port only has a
// valid address under `integration-test`.
#[cfg(all(test, feature = "integration-test", feature = "lightning"))]
mod tests {
    use super::{
        super::{
            api::{MakerConnection, OngoingSwapState},
            legacy_verification::tests::{key, pubkey, sign_splits, two_splits},
            offers::{BanReason, MakerAddress, MakerState},
        },
        *,
    };
    use crate::{
        bip324_stream::Bip324Stream,
        protocol::{
            common_messages::{Hello, ProtocolVersion},
            features::supported,
            legacy_messages::{ReqContractSigsAsRecvrAndSender, RespContractSigsForSender},
        },
        wallet::test_wallet,
    };
    use bip324::Role;
    use std::{convert::TryFrom, net::TcpListener, path::Path, thread};

    /// Another maker on the route, which must never take the blame.
    const BYSTANDER: &str = "127.0.0.1:1";

    /// A maker that answers the one request on each connection with the next of
    /// `replies`. Returns its address.
    fn maker_replying(replies: Vec<MakerToTakerMessage>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        thread::spawn(move || {
            for reply in replies {
                let (socket, _) = listener.accept().unwrap();
                let mut peer =
                    Bip324Stream::new(socket, Network::Regtest, Role::Responder, None).unwrap();
                let hello = MakerToTakerMessage::Hello(Hello {
                    features: supported().into_iter().map(String::from).collect(),
                    ..Default::default()
                });
                for answer in [hello, reply] {
                    let _: TakerToMakerMessage = peer.read_message().unwrap();
                    peer.send_message(&answer).unwrap();
                }
            }
        });
        address
    }

    /// A taker in a Legacy swap through `route`, each maker with two splits.
    fn taker_on_route(dir: &Path, route: [&str; 2]) -> Taker {
        let mut taker = Taker::for_test(test_wallet(&dir.join("wallet")), dir);
        let makers = route.map(|address| {
            let address = MakerAddress::try_from(address.to_string()).unwrap();
            let mut maker = MakerConnection::new(address, ProtocolVersion::Legacy, None);
            maker.funding_splits = vec![1, 1];
            maker
        });
        taker.ongoing_swap = Some(OngoingSwapState {
            preimage: [7; 32],
            makers: makers.to_vec(),
            ..Default::default()
        });
        taker
    }

    /// Every banned maker, with the reason.
    fn bans(taker: &Taker) -> Vec<(String, BanReason)> {
        let makers = taker.offerbook.snapshot().unwrap().makers;
        makers
            .into_iter()
            .filter_map(|maker| match maker.state {
                MakerState::Banned(ban) => Some((maker.address.to_string(), ban.reason)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_changed_nonce_is_blamed_on_the_maker_that_returned_it() {
        for field in ["multisig", "hashlock"] {
            let mut infos = two_splits();
            // The fixture shares one hashlock nonce; each split needs its own here.
            infos[1].hashlock_nonce = key(9);
            // The first split's nonce is valid, but not for the second split.
            let mut changed = infos.clone();
            match field {
                "multisig" => changed[1].multisig_nonce = infos[0].multisig_nonce,
                _ => changed[1].hashlock_nonce = infos[0].hashlock_nonce,
            }
            let replies = [&infos, &changed].map(|infos| {
                MakerToTakerMessage::ReqContractSigsAsRecvrAndSender(
                    ReqContractSigsAsRecvrAndSender {
                        receivers_contract_txs: Vec::new(),
                        senders_contract_txs_info: infos.to_vec(),
                    },
                )
            });
            // A fresh maker and taker, so neither case starts with a ban.
            let address = maker_replying(replies.into());
            let dir = tempfile::tempdir().unwrap();
            let mut taker = taker_on_route(dir.path(), [&address, BYSTANDER]);
            let next_pubkeys = [pubkey(2), pubkey(4)];
            let send = |taker: &mut Taker| {
                taker.exchange_send_proof_of_funding(
                    &address,
                    "swap",
                    0,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &next_pubkeys,
                    &next_pubkeys,
                    &[infos[0].multisig_nonce, infos[1].multisig_nonce],
                    &[infos[0].hashlock_nonce, infos[1].hashlock_nonce],
                    20,
                )
            };

            send(&mut taker).unwrap();
            assert_eq!(bans(&taker), []);

            let error = send(&mut taker).unwrap_err();
            assert!(
                format!("{error:?}")
                    .contains(&format!("different {field} nonce for sender contract 1")),
                "{:?}",
                error
            );
            assert_eq!(bans(&taker), [(address, BanReason::ProvenViolation)]);
        }
    }

    #[test]
    fn an_invalid_forwarded_sender_sig_is_blamed_on_its_signer() {
        let infos = two_splits();
        // The second reply signs split 1 with the funding maker's key.
        let replies = [[2, 4], [2, 3]].map(|keys| {
            MakerToTakerMessage::RespContractSigsForSender(RespContractSigsForSender {
                id: "swap".to_string(),
                sigs: sign_splits(&infos, keys).to_vec(),
            })
        });
        let address = maker_replying(replies.into());
        let dir = tempfile::tempdir().unwrap();
        let taker = taker_on_route(dir.path(), [BYSTANDER, &address]);
        let request = || {
            taker.exchange_req_sender_sigs_forwarded(
                &address,
                "swap",
                &infos,
                &[pubkey(2), pubkey(4)],
                Hash160::hash(&[7; 32]),
                20,
            )
        };

        request().unwrap();
        assert_eq!(bans(&taker), []);

        let error = request().unwrap_err();
        assert!(
            format!("{error:?}").contains("Invalid forwarded sender contract signature 1"),
            "{:?}",
            error
        );
        assert_eq!(bans(&taker), [(address, BanReason::ProvenViolation)]);
    }
}
