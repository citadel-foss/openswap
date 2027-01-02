//! Legacy (ECDSA) message verification for the Taker.
//!
//! Verifies every message received from makers during the legacy swap flow.
//! A malicious maker could send invalid signatures, wrong scripts, or
//! mismatched hash values — these checks catch all of those.

use std::{
    collections::{hash_map::Entry, HashMap, HashSet},
    convert::TryFrom,
    thread::sleep,
    time::Duration,
};

use bitcoin::{
    hashes::{hash160::Hash as Hash160, Hash},
    Amount, PublicKey, ScriptBuf, Transaction, Txid,
};

use crate::{
    protocol::{
        contract::{
            check_contract_redeemscript_template, check_reedemscript_is_multisig,
            create_senders_contract_tx, read_contract_locktime, read_hashlock_pubkey_from_contract,
            read_hashvalue_from_contract, read_pubkeys_from_multisig_redeemscript,
            sum_claimed_amounts, validate_contract_tx, verify_contract_tx_sig,
        },
        legacy_messages::SenderContractTxInfo,
    },
    utill::{fee_at_rate_sats, redeemscript_to_scriptpubkey},
    wallet::{Blockchain, WalletError},
};

use super::{
    api::Taker,
    error::TakerError,
    offers::{BanReason, MakerAddress},
};

/// Lookups before the funding-fee check gives up. A backend blip must not
/// abort a swap the taker has already funded.
const MAX_TX_LOOKUP_ATTEMPTS: u32 = 3;

/// Delay between lookup attempts.
const TX_LOOKUP_RETRY_DELAY: Duration = Duration::from_secs(2);

/// Fetches `txid` for the funding-fee check. Fails closed, since an
/// unverifiable tx must never skip the check, but retries first: a backend
/// error is not the maker's fault.
pub(crate) fn fetch_tx_with_retry(
    chain: &impl Blockchain,
    txid: &Txid,
) -> Result<Transaction, WalletError> {
    let mut attempt = 1;
    loop {
        match chain.get_raw_transaction(txid, None) {
            Ok(tx) => return Ok(tx),
            Err(err) if attempt < MAX_TX_LOOKUP_ATTEMPTS => {
                log::warn!(
                    "Lookup {attempt}/{MAX_TX_LOOKUP_ATTEMPTS} of tx {txid} failed: {err:?}"
                );
                sleep(TX_LOOKUP_RETRY_DELAY);
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

impl Taker {
    /// Record a proven maker violation in the offerbook. A persistence
    /// failure is only logged: it must not mask the verification error
    /// that proves the violation.
    pub(crate) fn note_proven_violation(&self, maker_idx: usize) {
        self.note_violation(maker_idx, BanReason::ProvenViolation);
    }

    /// Record a violation that carries its own reason.
    pub(crate) fn note_violation(&self, maker_idx: usize, reason: BanReason) {
        let Ok(swap) = self.swap_state() else {
            return;
        };
        let Some(maker) = swap.makers.get(maker_idx) else {
            return;
        };
        if let Err(e) = self
            .offerbook
            .record_proven_violation(&maker.address, reason)
        {
            log::warn!("Failed to record maker {maker_idx} violation: {e:?}");
        }
    }

    /// Record a proven violation against a maker we know only by address.
    /// Same policy as [`Taker::note_proven_violation`]: a persistence failure
    /// is logged, never raised over the proof itself.
    pub(crate) fn note_proven_violation_at(&self, maker_address: &str) {
        let Ok(address) = MakerAddress::try_from(maker_address.to_string()) else {
            log::warn!("Cannot record a violation for unreadable address {maker_address}");
            return;
        };
        if let Err(e) = self
            .offerbook
            .record_proven_violation(&address, BanReason::ProvenViolation)
        {
            log::warn!("Failed to record violation for {maker_address}: {e:?}");
        }
    }

    /// Ban a maker whose funding never arrived. The backend's definite "I have
    /// none of these" is taken at its word, whichever backend answered.
    pub(crate) fn note_withheld_funding(&self, maker_idx: usize, error: &TakerError) {
        if matches!(error, TakerError::Wallet(WalletError::TxNeverBroadcast(_))) {
            self.note_violation(maker_idx, BanReason::FundingWithheld);
        }
    }

    /// Require every maker funding tx to pay the agreed feerate, priced from
    /// its prevouts and the transaction's own vsize. Backend failure retries
    /// then aborts; a shortfall is recorded as a proven violation.
    pub(crate) fn verify_maker_funding_feerate(
        &self,
        funding_txs: &[Transaction],
        maker_idx: usize,
    ) -> Result<(), TakerError> {
        let feerate = self.swap_state()?.params.swap_feerate();
        let chain = self.backend.connect()?;
        let mut prev_txs: HashMap<Txid, Transaction> = HashMap::new();
        for (i, tx) in funding_txs.iter().enumerate() {
            let mut input_sum = Amount::ZERO;
            for input in &tx.input {
                let prev_outpoint = input.previous_output;
                if let Entry::Vacant(e) = prev_txs.entry(prev_outpoint.txid) {
                    let prev_tx =
                        fetch_tx_with_retry(&chain, &prev_outpoint.txid).map_err(|err| {
                            TakerError::General(format!(
                                "Maker {maker_idx} funding tx {i} prevout {} is unavailable; \
                                 cannot verify its funding fee: {err:?}",
                                prev_outpoint.txid
                            ))
                        })?;
                    e.insert(prev_tx);
                }
                let prevout = prev_txs[&prev_outpoint.txid]
                    .output
                    .get(prev_outpoint.vout as usize)
                    .ok_or_else(|| {
                        TakerError::General(format!(
                            "Maker {maker_idx} funding tx {i} spends a nonexistent prevout"
                        ))
                    })?;
                input_sum = input_sum.checked_add(prevout.value).ok_or_else(|| {
                    TakerError::General(format!("Maker {maker_idx} funding tx {i} input overflow"))
                })?;
            }
            let output_sum = tx
                .output
                .iter()
                .try_fold(Amount::ZERO, |acc, out| acc.checked_add(out.value))
                .ok_or_else(|| {
                    TakerError::General(format!("Maker {maker_idx} funding tx {i} output overflow"))
                })?;
            let fee = input_sum.checked_sub(output_sum).ok_or_else(|| {
                TakerError::General(format!(
                    "Maker {maker_idx} funding tx {i} outputs exceed its inputs"
                ))
            })?;
            // Price the real transaction: a witness-size estimate can be
            // exceeded by a larger valid witness, quietly dropping the
            // effective feerate below what was negotiated.
            let vsize = tx.vsize() as u64;
            let expected = fee_at_rate_sats(vsize, feerate)
                .ok_or_else(|| TakerError::General("funding fee overflow".to_string()))?;
            // One-sided bound: overpaying costs only the maker. A dropped
            // dust change output lands in the fee, so honest makers sit at or
            // above the bound, never below it.
            if fee.to_sat() < expected {
                self.note_proven_violation(maker_idx);
                return Err(TakerError::General(format!(
                    "Maker {maker_idx} funding tx {i} pays {} sats, below the {expected} sats \
                     the agreed feerate requires",
                    fee.to_sat()
                )));
            }
        }
        Ok(())
    }

    /// Verify sender contract signatures received from the first maker.
    ///
    /// Each signature must be valid against the corresponding outgoing swapcoin's
    /// contract tx, multisig redeemscript, funding amount, and the maker's pubkey.
    pub(crate) fn verify_sender_sigs(
        &self,
        maker_address: &str,
        sigs: &[bitcoin::ecdsa::Signature],
    ) -> Result<(), TakerError> {
        let outgoing = &self.swap_state()?.outgoing_swapcoins;
        // `zip` stops at the shorter side, so a short reply would leave later
        // contracts unsigned and still pass.
        if sigs.len() != outgoing.len() {
            self.note_proven_violation_at(maker_address);
            return Err(TakerError::General(format!(
                "Maker sent {} sender signatures for {} outgoing contracts",
                sigs.len(),
                outgoing.len()
            )));
        }

        for (i, (sig, swapcoin)) in sigs.iter().zip(outgoing.iter()).enumerate() {
            let other_pubkey = swapcoin.other_pubkey.ok_or_else(|| {
                TakerError::General(format!(
                    "Outgoing swapcoin {} missing other_pubkey for sig verification",
                    i
                ))
            })?;
            let my_pubkey = swapcoin.my_pubkey.ok_or_else(|| {
                TakerError::General(format!(
                    "Outgoing swapcoin {} missing my_pubkey for sig verification",
                    i
                ))
            })?;

            let multisig_redeemscript =
                crate::protocol::contract::create_multisig_redeemscript(&my_pubkey, &other_pubkey);

            verify_contract_tx_sig(
                &swapcoin.contract_tx,
                &multisig_redeemscript,
                swapcoin.funding_amount,
                &other_pubkey,
                &sig.signature,
            )
            .map_err(|e| {
                self.note_proven_violation_at(maker_address);
                TakerError::General(format!(
                    "Invalid sender contract signature {} from maker: {:?}",
                    i, e
                ))
            })?;
        }

        log::info!(
            "Verified {} sender contract signatures from first maker",
            sigs.len()
        );
        Ok(())
    }

    /// Verify sender contract signatures received from a forwarded maker.
    ///
    /// Uses `SenderContractTxInfo` (from the current maker's response) rather than
    /// outgoing swapcoins (which only exist for the first hop).
    pub(crate) fn verify_sender_sigs_from_info(
        &self,
        maker_address: &str,
        sigs: &[bitcoin::ecdsa::Signature],
        senders_info: &[SenderContractTxInfo],
    ) -> Result<(), TakerError> {
        // `zip` stops at the shorter side, so a short reply would leave later
        // contracts unsigned and still pass.
        if sigs.len() != senders_info.len() {
            self.note_proven_violation_at(maker_address);
            return Err(TakerError::General(format!(
                "Maker sent {} sender signatures for {} forwarded contracts",
                sigs.len(),
                senders_info.len()
            )));
        }

        for (i, (sig, info)) in sigs.iter().zip(senders_info.iter()).enumerate() {
            let (pubkey1, pubkey2) =
                read_pubkeys_from_multisig_redeemscript(&info.multisig_redeemscript)?;

            // The signature must be valid for one of the two multisig pubkeys
            let valid = verify_contract_tx_sig(
                &info.contract_tx,
                &info.multisig_redeemscript,
                info.funding_amount,
                &pubkey1,
                &sig.signature,
            )
            .is_ok()
                || verify_contract_tx_sig(
                    &info.contract_tx,
                    &info.multisig_redeemscript,
                    info.funding_amount,
                    &pubkey2,
                    &sig.signature,
                )
                .is_ok();

            if !valid {
                self.note_proven_violation_at(maker_address);
                return Err(TakerError::General(format!(
                    "Invalid forwarded sender contract signature {} from maker",
                    i
                )));
            }
        }

        log::info!(
            "Verified {} forwarded sender contract signatures",
            sigs.len()
        );
        Ok(())
    }

    /// Verify receiver contract signatures from a previous maker.
    ///
    /// The receiver contract tx is signed by the previous maker using one of the
    /// pubkeys from the multisig redeemscript.
    pub(crate) fn verify_receiver_sigs(
        &self,
        sigs: &[bitcoin::ecdsa::Signature],
        receivers_txs: &[Transaction],
        prev_senders_info: &[SenderContractTxInfo],
    ) -> Result<(), TakerError> {
        if sigs.len() != receivers_txs.len() || sigs.len() != prev_senders_info.len() {
            return Err(TakerError::General(format!(
                "Wrong number of receiver signatures: expected {}, got {}",
                receivers_txs.len(),
                sigs.len()
            )));
        }

        for (i, ((sig, tx), info)) in sigs
            .iter()
            .zip(receivers_txs.iter())
            .zip(prev_senders_info.iter())
            .enumerate()
        {
            let (pubkey1, pubkey2) =
                read_pubkeys_from_multisig_redeemscript(&info.multisig_redeemscript)?;

            let valid = verify_contract_tx_sig(
                tx,
                &info.multisig_redeemscript,
                info.funding_amount,
                &pubkey1,
                &sig.signature,
            )
            .is_ok()
                || verify_contract_tx_sig(
                    tx,
                    &info.multisig_redeemscript,
                    info.funding_amount,
                    &pubkey2,
                    &sig.signature,
                )
                .is_ok();

            if !valid {
                return Err(TakerError::General(format!(
                    "Invalid receiver contract signature {} from maker",
                    i
                )));
            }
        }

        log::info!("Verified {} receiver contract signatures", sigs.len());
        Ok(())
    }

    /// Verify the maker's sender contract data from `ReqContractSigsAsRecvrAndSender`.
    pub(crate) fn verify_maker_sender_contracts(
        &self,
        senders_info: &[SenderContractTxInfo],
        next_multisig_pubkeys: &[PublicKey],
        next_hashlock_pubkeys: &[PublicKey],
        refund_locktime: u16,
        expected_amount: Option<Amount>,
        maker_idx: usize,
    ) -> Result<(), TakerError> {
        // The maker reported its frozen plan shape in the Ack; it must
        // deliver exactly that many sender contracts — no more, no fewer.
        let expected_count = self.swap_state()?.makers[maker_idx].funding_splits.len();
        if senders_info.len() != expected_count {
            self.note_proven_violation(maker_idx);
            return Err(TakerError::General(format!(
                "Maker {} sent {} sender contracts, but its reported plan has {} splits",
                maker_idx,
                senders_info.len(),
                expected_count
            )));
        }

        // The next hop was priced from each split's declared input count, so a
        // split funded with fewer inputs pockets the difference.
        for (index, (info, declared)) in senders_info
            .iter()
            .zip(self.swap_state()?.makers[maker_idx].funding_splits.iter())
            .enumerate()
        {
            if (info.funding_tx.input.len() as u32) < *declared {
                self.note_proven_violation(maker_idx);
                return Err(TakerError::General(format!(
                    "Maker {} funded split {} with {} inputs, fewer than the {} its plan declared",
                    maker_idx,
                    index,
                    info.funding_tx.input.len(),
                    declared
                )));
            }
        }

        // One funded output must never back two claims: duplicates would let a
        // single output satisfy the total-amount check more than once.
        let mut seen_outpoints = HashSet::with_capacity(senders_info.len());
        for info in senders_info {
            if let Some(input) = info.contract_tx.input.first() {
                if !seen_outpoints.insert(input.previous_output) {
                    self.note_proven_violation(maker_idx);
                    return Err(TakerError::General(format!(
                        "Maker {} sent a duplicate sender contract for funding outpoint {}",
                        maker_idx, input.previous_output
                    )));
                }
            }
        }

        let expected_hashvalue = Hash160::hash(&self.swap_state()?.preimage);
        let feerate = self.swap_state()?.params.swap_feerate();

        for (i, info) in senders_info.iter().enumerate() {
            // Validate 2-of-2 multisig format
            check_reedemscript_is_multisig(&info.multisig_redeemscript).map_err(|e| {
                TakerError::General(format!(
                    "Sender contract {} has invalid multisig redeemscript: {:?}",
                    i, e
                ))
            })?;

            // Verify contract tx spends from the provided funding tx
            if info.contract_tx.input.is_empty() {
                return Err(TakerError::General(format!(
                    "Sender contract {} contract_tx has no inputs",
                    i
                )));
            }
            let contract_input_txid = info.contract_tx.input[0].previous_output.txid;
            let expected_funding_txid = info.funding_tx.compute_txid();
            if contract_input_txid != expected_funding_txid {
                return Err(TakerError::General(format!(
                    "Sender contract {} contract_tx references wrong funding tx: expected {}, got {}",
                    i, expected_funding_txid, contract_input_txid
                )));
            }
            // QA: A malicious Legacy maker can provide a real funding tx while
            // making the contract spend a different output than the advertised
            // 2-of-2 multisig. Bind the contract input to the exact funding
            // output script and value before accepting maker sender data.
            let funding_vout = info.contract_tx.input[0].previous_output.vout as usize;
            let funding_output = info.funding_tx.output.get(funding_vout).ok_or_else(|| {
                TakerError::General(format!(
                    "Sender contract {} references missing funding output {}",
                    i, funding_vout
                ))
            })?;
            let expected_multisig_spk = redeemscript_to_scriptpubkey(&info.multisig_redeemscript)?;
            if funding_output.script_pubkey != expected_multisig_spk {
                return Err(TakerError::General(format!(
                    "Sender contract {} funding output does not pay to advertised multisig",
                    i
                )));
            }
            // The next hop takes the first output paying the multisig, so the
            // contract must spend that one and not a later copy.
            if info.funding_tx.output[..funding_vout]
                .iter()
                .any(|output| output.script_pubkey == expected_multisig_spk)
            {
                return Err(TakerError::General(format!(
                    "Sender contract {} does not spend the first output paying the multisig",
                    i
                )));
            }
            if funding_output.value != info.funding_amount {
                self.note_proven_violation(maker_idx);
                return Err(TakerError::General(format!(
                    "Sender contract {} funding output value {} does not match advertised amount {}",
                    i, funding_output.value, info.funding_amount
                )));
            }

            // The next hop tracks and claims the txid of the contract it builds
            // itself, so accept only that exact transaction.
            let expected_contract_tx = create_senders_contract_tx(
                info.contract_tx.input[0].previous_output,
                funding_output.value,
                &info.contract_redeemscript,
                feerate,
            )?;
            if info.contract_tx != expected_contract_tx {
                return Err(TakerError::General(format!(
                    "Sender contract {} is not the negotiated contract tx",
                    i
                )));
            }

            // The checks below read fields by position; this makes sure the
            // script around them is the contract and not a lookalike that
            // only the maker can spend.
            check_contract_redeemscript_template(&info.contract_redeemscript).map_err(|e| {
                self.note_proven_violation(maker_idx);
                TakerError::General(format!(
                    "Sender contract {} redeemscript is not a valid contract: {:?}",
                    i, e
                ))
            })?;

            // Verify hash in contract redeemscript matches our preimage
            let hashvalue =
                read_hashvalue_from_contract(&info.contract_redeemscript).map_err(|e| {
                    TakerError::General(format!(
                        "Sender contract {} has unreadable hashvalue: {:?}",
                        i, e
                    ))
                })?;
            if hashvalue != expected_hashvalue {
                return Err(TakerError::General(format!(
                    "Sender contract {} has wrong hashvalue: expected {:?}, got {:?}",
                    i, expected_hashvalue, hashvalue
                )));
            }

            // Verify locktime is positive
            let locktime = read_contract_locktime(&info.contract_redeemscript).map_err(|e| {
                TakerError::General(format!(
                    "Sender contract {} has unreadable locktime: {:?}",
                    i, e
                ))
            })?;
            if locktime == 0 {
                return Err(TakerError::General(format!(
                    "Sender contract {} has zero locktime",
                    i
                )));
            }

            // Verify maker used exactly the locktime the taker requested.
            // For legacy (CSV relative locktime), any deviation is invalid:
            // higher delays recovery, lower could enable early sweeps.
            if locktime != refund_locktime {
                return Err(TakerError::General(format!(
                    "Sender contract {} locktime {} does not match requested refund locktime {}",
                    i, locktime, refund_locktime
                )));
            }

            // Verify multisig contains the expected next-hop pubkey
            if !next_multisig_pubkeys.is_empty() {
                let expected_pubkey = next_multisig_pubkeys[i % next_multisig_pubkeys.len()];
                let (pubkey1, pubkey2) =
                    read_pubkeys_from_multisig_redeemscript(&info.multisig_redeemscript)?;
                if pubkey1 != expected_pubkey && pubkey2 != expected_pubkey {
                    return Err(TakerError::General(format!(
                        "Sender contract {} multisig does not contain expected next-hop pubkey",
                        i
                    )));
                }
            }

            // Verify hashlock pubkey matches what we provided for the next hop
            if !next_hashlock_pubkeys.is_empty() {
                let expected_hashlock = next_hashlock_pubkeys[i % next_hashlock_pubkeys.len()];
                let contract_hashlock = read_hashlock_pubkey_from_contract(
                    &info.contract_redeemscript,
                )
                .map_err(|e| {
                    TakerError::General(format!(
                        "Sender contract {} has unreadable hashlock pubkey: {:?}",
                        i, e
                    ))
                })?;
                if contract_hashlock != expected_hashlock {
                    return Err(TakerError::General(format!(
                        "Sender contract {} hashlock pubkey does not match expected next-hop key",
                        i
                    )));
                }
            }
        }

        // The deduction must equal the policy price of the declared plan: the
        // swap fee and sweep price are already in `expected_amount`, and the next
        // hop was priced from the declared shape, so a maker that re-planned onto
        // other coins still forwards the same total. Exact equality, not a minimum.
        if let Some(forwardable) = expected_amount {
            let declared = self.swap_state()?.makers[maker_idx].funding_splits.clone();
            let expected = self
                .expected_hop_total(forwardable, declared.iter().map(|&inputs| inputs as usize))?;
            let total_funding = sum_claimed_amounts(senders_info.iter().map(|i| i.funding_amount))
                .map_err(|amount| {
                    TakerError::General(format!(
                        "Maker sender contract claims {} above the 21M cap",
                        amount
                    ))
                })?;
            if total_funding != expected {
                self.note_proven_violation(maker_idx);
                return Err(TakerError::General(format!(
                    "Maker {maker_idx} sender contracts total funding {total_funding} does not \
                     match the negotiated hop total {expected}"
                )));
            }
        }

        // Only the final maker funds the taker's incoming swapcoins. Each
        // maker applies its own policy to its incoming funding. Screen after
        // contract validation so malformed contracts are rejected first.
        if maker_idx + 1 == self.swap_state()?.makers.len() {
            for info in senders_info {
                self.screen_funding_tx(&info.funding_tx)?;
            }
        }

        log::info!(
            "Verified {} maker sender contracts (structure, hashvalue, locktime, pubkeys, amounts)",
            senders_info.len()
        );
        Ok(())
    }

    /// Verify the maker's receiver contract transactions from `ReqContractSigsAsRecvrAndSender`.
    pub(crate) fn verify_maker_receiver_contracts(
        &self,
        receivers_contract_txs: &[Transaction],
        funding_txs: &[Transaction],
        contract_redeemscripts: &[ScriptBuf],
    ) -> Result<(), TakerError> {
        let funding_txids: Vec<_> = funding_txs.iter().map(|tx| tx.compute_txid()).collect();

        for (i, tx) in receivers_contract_txs.iter().enumerate() {
            // Verify basic structure
            if tx.input.len() != 1 || tx.output.len() != 1 {
                return Err(TakerError::General(format!(
                    "Receiver contract tx {} has invalid input/output count: {} inputs, {} outputs",
                    i,
                    tx.input.len(),
                    tx.output.len()
                )));
            }

            // Verify the receiver contract spends from one of the funding transactions
            let input_txid = tx.input[0].previous_output.txid;
            if !funding_txids.contains(&input_txid) {
                return Err(TakerError::General(format!(
                    "Receiver contract tx {} does not spend from expected funding tx (spends from {})",
                    i, input_txid
                )));
            }

            // Verify output pays to P2WSH of the expected contract redeemscript
            if let Some(expected_rs) = contract_redeemscripts.get(i) {
                validate_contract_tx(tx, None, expected_rs).map_err(|e| {
                    TakerError::General(format!(
                        "Receiver contract tx {} output does not pay to expected P2WSH: {:?}",
                        i, e
                    ))
                })?;
            }
        }

        log::info!(
            "Verified {} maker receiver contract txs (structure, funding reference, scriptpubkey, amounts)",
            receivers_contract_txs.len()
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        protocol::{
            contract::{create_contract_redeemscript, create_multisig_redeemscript},
            ProtocolVersion,
        },
        taker::{
            api::{Hop0Plan, MakerConnection, OngoingSwapState, SwapParams},
            legacy_swap::forwarded_sender_info,
        },
        wallet::test_wallet,
    };
    use bitcoin::{
        absolute::LockTime,
        secp256k1::{Secp256k1, SecretKey},
        transaction::Version,
        OutPoint, Sequence, TxIn, TxOut,
    };

    /// A maker's sender contract is admitted only as the exact transaction the
    /// next hop builds for that funding output at the negotiated feerate.
    #[test]
    fn only_the_exact_maker_sender_contract_is_admitted() {
        let pubkey = |byte| {
            let key = SecretKey::from_slice(&[byte; 32]).unwrap();
            PublicKey::new(key.public_key(&Secp256k1::new()))
        };
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let mut taker = Taker::for_test(test_wallet(&dir.path().join("wallet")), dir.path());
        let preimage = [7; 32];
        let address = if cfg!(feature = "integration-test") {
            "127.0.0.1:6102"
        } else {
            "aeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaea37ead.onion"
        };
        // A second hop follows, so the taker does not screen this funding.
        let makers = [address; 2].map(|address| {
            let address = MakerAddress::try_from(address.to_string()).unwrap();
            let mut maker = MakerConnection::new(address, ProtocolVersion::Legacy, None);
            maker.funding_splits = vec![1];
            maker
        });
        taker.ongoing_swap = Some(OngoingSwapState {
            id: "swap".into(),
            preimage,
            params: SwapParams::new(ProtocolVersion::Legacy, Amount::from_sat(50_000), 2)
                .with_feerate(2),
            makers: makers.to_vec(),
            outgoing_swapcoins: Vec::new(),
            incoming_swapcoins: Vec::new(),
            watchonly_swapcoins: Vec::new(),
            multisig_nonces: Vec::new(),
            hashlock_nonces: Vec::new(),
            spare_makers: Vec::new(),
            reference_height: None,
            hop0_plan: Hop0Plan::default(),
            payment: None,
        });

        let multisig_redeemscript = create_multisig_redeemscript(&pubkey(1), &pubkey(2));
        let contract_redeemscript =
            create_contract_redeemscript(&pubkey(3), &pubkey(4), &Hash160::hash(&preimage), &20);
        let funding_amount = Amount::from_sat(50_000);
        let funding_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: funding_amount,
                script_pubkey: multisig_redeemscript.to_p2wsh(),
            }],
        };
        let build = |feerate| SenderContractTxInfo {
            contract_tx: create_senders_contract_tx(
                OutPoint::new(funding_tx.compute_txid(), 0),
                funding_amount,
                &contract_redeemscript,
                feerate,
            )
            .unwrap(),
            funding_tx: funding_tx.clone(),
            timelock_pubkey: pubkey(4),
            contract_redeemscript: contract_redeemscript.clone(),
            multisig_redeemscript: multisig_redeemscript.clone(),
            funding_amount,
            multisig_nonce: SecretKey::from_slice(&[5; 32]).unwrap(),
            hashlock_nonce: SecretKey::from_slice(&[6; 32]).unwrap(),
        };
        let verify = |info| taker.verify_maker_sender_contracts(&[info], &[], &[], 20, None, 0);

        verify(build(2.0)).unwrap();
        // The next hop gets the key in the checked script, not the one beside it.
        let mut other_key = build(2.0);
        other_key.timelock_pubkey = pubkey(8);
        let forwarded = forwarded_sender_info(&other_key).unwrap();
        assert_eq!(forwarded.timelock_pubkey, pubkey(4));
        let mut other_sequence = build(2.0);
        other_sequence.contract_tx.input[0].sequence = Sequence::MAX;
        // The next hop would build the contract for output 0 instead.
        let mut second_output = build(2.0);
        let copy = funding_tx.output[0].clone();
        second_output.funding_tx.output.push(copy);
        second_output.contract_tx = create_senders_contract_tx(
            OutPoint::new(second_output.funding_tx.compute_txid(), 1),
            funding_amount,
            &contract_redeemscript,
            2.0,
        )
        .unwrap();
        let error = verify(second_output).unwrap_err();
        assert!(
            format!("{error:?}").contains("does not spend the first output"),
            "{:?}",
            error
        );
        for info in [build(1.0), other_sequence] {
            let error = verify(info).unwrap_err();
            assert!(
                format!("{error:?}").contains("not the negotiated contract tx"),
                "{:?}",
                error
            );
        }
    }
}
