//! POC of a Bitcoin -> Lightning submarine swap ("swap-in").
//!
//! A *taker* with on-chain BTC buys Lightning balance from a *maker* that has
//! outbound Lightning liquidity:
//!
//! 1. The taker generates a random 32-byte preimage `P`, computes
//!    `H = sha256(P)` and creates a hold invoice for `H` on its own node.
//! 2. The maker receives [`SwapInRequest`] and answers with [`SwapInAccept`]
//!    (its hashlock pubkey plus the echoed locktime parameters).
//! 3. The taker funds a P2WSH output paying to the on-chain HTLC script built
//!    by `create_contract_redeemscript`: hashlock branch spendable by the
//!    maker with `P`, timelock branch refundable by the taker after
//!    `locktime` blocks (CSV).
//! 4. The maker recreates the script from the agreed parameters, verifies the
//!    funding output and pays the hold invoice.
//! 5. The taker claims the held payment by revealing `P` (gaining Lightning
//!    balance); the maker learns `P` from its `PaymentSuccessful` event and
//!    sweeps the on-chain HTLC through the hashlock branch.
//!
//! Atomicity hinges on one preimage satisfying both layers: Lightning locks
//! on `sha256(P)` while the on-chain script locks on
//! `hash160(P) = ripemd160(sha256(P))`, so the maker can only learn `P` by
//! settling the taker's invoice, and `P` is exactly what arms the maker's
//! on-chain claim.
//!
//! This module is a standalone POC: the two roles exchange plain structs
//! in-process, and transaction broadcasting/mining is driven by the caller.
//!
//! The on-chain primitive [`SwapHtlc`] is direction-agnostic and is shared
//! with the reverse swap ([`super::swap_out`], Lightning -> on-chain BTC).

use std::sync::Arc;
#[cfg(feature = "lightning")]
use std::sync::RwLock;

use bitcoin::{
    absolute::LockTime,
    hashes::{ripemd160, sha256, Hash},
    secp256k1::{
        rand::{rngs::OsRng, RngCore},
        Message, Secp256k1, SecretKey,
    },
    sighash::{EcdsaSighashType, SighashCache},
    transaction::Version,
    Address, Amount, Network, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Witness,
};

#[cfg(feature = "lightning")]
use crate::wallet::Wallet;
use crate::{
    protocol::{
        contract::{create_contract_redeemscript, create_ln_swapout_redeemscript},
        error::ProtocolError,
        Hash160,
    },
    utill::{fee_at_rate_sats, generate_keypair, redeemscript_to_scriptpubkey, MIN_RELAY_FEE_RATE},
    wallet::{AnyBlockchain, Blockchain, FeePriority, WalletError},
};

use super::{
    backend::LightningBackend,
    error::LightningError,
    types::{InvoiceParams, LnEvent, PaymentId, Preimage},
};

/// Virtual size (vB) HTLC spends are priced at, at least. A spend is priced
/// at the larger of this and an upper bound on its own size, worked out from
/// its destination and witness (with a worst-case 73-byte signature),
/// so a fee priced this way never pays less than the feerate it names, for
/// any destination.
///
/// This covers every spend to a P2WPKH destination, and the refund and
/// preimage-only claim to any standard destination (P2WPKH, P2WSH, P2TR),
/// so those pay exactly `feerate * SPEND_TX_VSIZE`. Only a longer spend pays
/// more: the authorized claim to a 34-byte destination, or any spend to a
/// longer, non-standard one.
pub const SPEND_TX_VSIZE: u64 = 150;

/// Bytes a signature in a spend's witness may take: a DER ECDSA signature
/// of up to 72 bytes plus its sighash byte.
const MAX_SIG_WITNESS_LEN: usize = 73;

/// The vsize a spend is priced at: [`SPEND_TX_VSIZE`], or the skeleton
/// `unsigned`'s size once a witness of `witness` item lengths is added, if
/// that is larger.
fn priced_vsize(unsigned: &Transaction, witness: &[usize]) -> u64 {
    let varint = |n: usize| bitcoin::consensus::encode::VarInt(n as u64).size();
    // The segwit marker and flag, the item count, then each item with its
    // length prefix. Witness bytes weigh one each.
    let witness_weight =
        2 + varint(witness.len()) + witness.iter().map(|len| varint(*len) + len).sum::<usize>();
    let weight = unsigned.base_size() * 4 + witness_weight;
    SPEND_TX_VSIZE.max(weight.div_ceil(4) as u64)
}

/// Feerate (sat/vB) HTLC spends are built at unless the caller names one,
/// and the floor of a spend priced at the backend's estimate, which falls
/// back to it (see [`htlc_spend_feerate`] and `spend_at_estimate`). The
/// swap-out maker's refund and the taker's swap-out claim are replaced at a
/// higher rate when they linger (see [`SwapHtlc::create_timelock_spend_at`]
/// and [`SwapHtlc::create_authorized_hashlock_spend_at`]).
pub const SPEND_FEE_RATE: f64 = 2.0;

/// Feerate (sat/vB) to spend an HTLC at: the backend's estimate for about an
/// hour, never below [`SPEND_FEE_RATE`]. Both branches are time-bound, so a
/// spend priced under the market can still be unconfirmed when the other
/// side's branch opens.
pub fn htlc_spend_feerate<B: Blockchain + ?Sized>(chain: &B) -> f64 {
    #[cfg(feature = "integration-test")]
    if let Some(rate) = test_market_feerate() {
        return spend_feerate_from(Ok(rate));
    }
    spend_feerate_from(chain.estimate_feerate(FeePriority::High))
}

/// The spend of an HTLC holding `value` that `build` makes at `feerate`, with
/// the rate it pays. Past `max_fee`, the spend is built at the highest rate
/// whose fee stays within it, and at [`SPEND_FEE_RATE`] when that leaves no
/// relayable output or `feerate` already does. An estimate is a backend's
/// word, so a rate the HTLC cannot pay is lowered instead of failing the
/// spend on every rebuild while the other branch's timelock runs.
pub(crate) fn spend_at_estimate<E>(
    feerate: f64,
    value: Amount,
    max_fee: Amount,
    build: impl Fn(f64) -> Result<Transaction, E>,
) -> Result<(Transaction, f64), E> {
    let fee = |tx: &Transaction| value.checked_sub(tx.output.iter().map(|out| out.value).sum());
    let fits = |tx: &Transaction| {
        tx.output
            .iter()
            .all(|out| out.value >= out.script_pubkey.minimal_non_dust())
            && fee(tx).is_some_and(|fee| fee <= max_fee)
    };
    if let Ok(tx) = build(feerate) {
        if fits(&tx) {
            return Ok((tx, feerate));
        }
    }
    let fixed = build(SPEND_FEE_RATE)?;
    // Fees scale with the rate at a fixed size, so the fixed rate's fee
    // gives the highest rate within `max_fee`, rounded down to 0.1 sat/vB.
    if let Some(fixed_fee) = fee(&fixed) {
        let tenths =
            (SPEND_FEE_RATE * max_fee.to_sat() as f64 / fixed_fee.to_sat() as f64 * 10.0).floor();
        // A float product can round the fee one sat over, so one step lower
        // is tried too.
        for rate in [tenths, tenths - 1.0].map(|tenths| tenths / 10.0) {
            if rate > SPEND_FEE_RATE && rate < feerate {
                if let Ok(tx) = build(rate) {
                    if fits(&tx) {
                        return Ok((tx, rate));
                    }
                }
            }
        }
    }
    Ok((fixed, SPEND_FEE_RATE))
}

/// The transaction spending `outpoint`, which a new spend of it would
/// replace. Asked only once the outpoint has no confirmed spend: Core answers
/// from the mempool alone, with no block scan.
pub(crate) fn pending_htlc_spend(
    chain: &AnyBlockchain,
    outpoint: &OutPoint,
    script: &bitcoin::Script,
) -> Result<Option<Transaction>, WalletError> {
    match chain {
        AnyBlockchain::CoreRPC(core) => core.mempool_spending_transaction(outpoint),
        AnyBlockchain::Electrum(_) => chain.spending_transaction(outpoint, script, None),
    }
}

/// What a pending spend pays: with everything spending from it, and on its
/// own, each when it was read.
#[cfg(feature = "lightning")]
pub type SpendFees = (Option<Amount>, Option<Amount>);

/// The [`SpendFees`] of mempool transaction `txid`, `None` when it is not in
/// the mempool.
#[cfg(feature = "lightning")]
pub(crate) fn pending_spend_fees(
    wallet: &RwLock<Wallet>,
    txid: &bitcoin::Txid,
) -> Result<Option<SpendFees>, WalletError> {
    let (config, shutdown) = {
        let wallet = crate::lock_debug!(wallet.read())
            .map_err(|_| WalletError::General("Failed to lock wallet".to_string()))?;
        match &wallet.blockchain {
            AnyBlockchain::CoreRPC(core) => {
                let family = core.mempool_package_fee(txid)?;
                return Ok(family.map(|family| (Some(family), None)));
            }
            AnyBlockchain::Electrum(electrum) => electrum.side_connection_config(),
        }
    };
    // The family takes several round trips to read. They go over a
    // connection of their own, after the wallet lock is released, and the
    // caller waits at most 20 seconds for the whole answer.
    let fees = crate::wallet::Electrum::package_fee_on_side_connection(
        config,
        shutdown,
        *txid,
        std::time::Duration::from_secs(20),
    )?;
    Ok(fees.map(|(family, own)| (family, Some(own))))
}

/// Feerate (sat/vB) to fund an HTLC at: the backend's estimate for about an
/// hour, never below the relay floor, as the maker prices its own HTLC
/// funding. Funding left at the floor on a busy chain can still be
/// unconfirmed when the counterparty gives up on the swap.
pub fn htlc_funding_feerate<B: Blockchain + ?Sized>(chain: &B) -> f64 {
    #[cfg(feature = "integration-test")]
    if let Some(rate) = test_market_feerate() {
        return funding_feerate_from(Ok(rate));
    }
    funding_feerate_from(chain.estimate_feerate(FeePriority::High))
}

fn funding_feerate_from(estimate: Result<f64, WalletError>) -> f64 {
    match estimate {
        Ok(rate) if rate.is_finite() => rate.max(MIN_RELAY_FEE_RATE),
        other => {
            log::warn!(
                "lightning: no high-priority feerate estimate ({other:?}); \
                 funding the HTLC at the relay floor"
            );
            MIN_RELAY_FEE_RATE
        }
    }
}

/// The market rate a test names, since regtest has no fee estimates.
#[cfg(feature = "integration-test")]
fn test_market_feerate() -> Option<f64> {
    std::env::var(SPEND_FEERATE_ENV)
        .ok()
        .and_then(|rate| rate.parse::<f64>().ok())
}

/// Names the market feerate [`htlc_spend_feerate`] and
/// [`htlc_funding_feerate`] see in test builds.
#[cfg(feature = "integration-test")]
pub const SPEND_FEERATE_ENV: &str = "OPENSWAP_HTLC_SPEND_FEERATE";

fn spend_feerate_from(estimate: Result<f64, WalletError>) -> f64 {
    match estimate {
        Ok(rate) if rate.is_finite() => rate.max(SPEND_FEE_RATE),
        other => {
            log::warn!(
                "lightning: no high-priority feerate estimate ({other:?}); \
                 spending the HTLC at {SPEND_FEE_RATE} sat/vB"
            );
            SPEND_FEE_RATE
        }
    }
}

/// Blocks kept between the latest a Lightning payment may resolve and the
/// moment the counterparty's refund matures. The payer only learns the
/// preimage on settlement, so a route allowed to run to the very edge of
/// the refund window leaves no time to spend against it.
pub const ROUTE_CLTV_MARGIN: u32 = 12;

/// Errors produced by the swap-in protocol.
#[derive(Debug)]
pub enum SwapError {
    /// The Lightning backend failed.
    Lightning(LightningError),
    /// A protocol-level primitive (script/sighash construction) failed.
    Protocol(ProtocolError),
    /// A message or transaction failed validation against the agreed terms.
    Validation(String),
    /// The role was driven out of order (e.g. claiming before accepting).
    NotReady(&'static str),
}

impl std::fmt::Display for SwapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SwapError {}

impl From<LightningError> for SwapError {
    fn from(value: LightningError) -> Self {
        Self::Lightning(value)
    }
}

impl From<ProtocolError> for SwapError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

/// Economic and timing terms of a swap-in.
///
/// # Timelock safety (documented, not enforced — POC)
///
/// `locktime` must exceed the maximum CLTV delta of the Lightning payment
/// path plus a safety margin, otherwise the maker could be forced to settle
/// the invoice while the taker's on-chain refund is already spendable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapInParams {
    /// Lightning amount the taker receives (the hold-invoice amount).
    pub amount: Amount,
    /// Fee retained by the maker on top of `amount` in the on-chain HTLC.
    pub maker_fee: Amount,
    /// Relative locktime (blocks, CSV) of the taker's refund branch.
    pub locktime: u16,
    /// Confirmations the maker requires on the HTLC funding output before
    /// paying the invoice.
    pub min_confirmations: u32,
}

impl SwapInParams {
    /// Amount the taker must lock in the on-chain HTLC output:
    /// `amount + maker_fee`.
    pub fn funding_amount(&self) -> Amount {
        self.amount + self.maker_fee
    }
}

/// Taker -> Maker: initial swap proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapInRequest {
    /// BOLT11 hold invoice (payment hash `H = sha256(P)`) on the taker node.
    pub invoice: String,
    /// The invoice payment hash `H`.
    pub payment_hash: sha256::Hash,
    /// Proposed swap terms.
    pub params: SwapInParams,
    /// Taker pubkey for the timelock (refund) branch of the HTLC script.
    pub taker_timelock_pubkey: PublicKey,
}

/// Maker -> Taker: acceptance of a [`SwapInRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapInAccept {
    /// Maker pubkey for the hashlock (claim) branch of the HTLC script.
    pub maker_hashlock_pubkey: PublicKey,
    /// Agreed refund locktime (echo of the requested terms).
    pub locktime: u16,
    /// Agreed confirmation requirement (echo of the requested terms).
    pub min_confirmations: u32,
}

/// Taker -> Maker: location of the confirmed on-chain HTLC funding output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtlcFunded {
    /// Outpoint of the P2WSH HTLC output.
    pub outpoint: OutPoint,
    /// Value of the HTLC output.
    pub value: Amount,
}

/// Derives the on-chain hashlock value `hash160(P)` from the Lightning
/// payment hash `H = sha256(P)`, using `hash160(P) = ripemd160(sha256(P))`.
///
/// This lets the maker build the HTLC script knowing only `H`.
pub fn hashvalue_from_payment_hash(payment_hash: &sha256::Hash) -> Hash160 {
    Hash160::from_byte_array(ripemd160::Hash::hash(payment_hash.as_byte_array()).to_byte_array())
}

/// The on-chain side of a submarine swap (either direction): a P2WSH HTLC
/// reusing the coinswap contract script (`create_contract_redeemscript`).
///
/// The hashlock branch pays whoever ends up owning the coins (maker for
/// swap-in, taker for swap-out); the timelock branch refunds whoever funded
/// the output.
///
/// Pure data + transaction construction; no I/O. Broadcasting and mining are
/// the caller's responsibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapHtlc {
    redeemscript: ScriptBuf,
    locktime: u16,
}

impl SwapHtlc {
    /// Builds the HTLC for the given branch pubkeys, Lightning payment hash
    /// and refund locktime.
    pub fn new(
        hashlock_pubkey: &PublicKey,
        timelock_pubkey: &PublicKey,
        payment_hash: &sha256::Hash,
        locktime: u16,
    ) -> Self {
        let hashvalue = hashvalue_from_payment_hash(payment_hash);
        let redeemscript =
            create_contract_redeemscript(hashlock_pubkey, timelock_pubkey, &hashvalue, &locktime);
        Self {
            redeemscript,
            locktime,
        }
    }

    /// Builds the HTLC for a Lightning **swap-out**, whose claim branch
    /// additionally requires the maker's authorization secret.
    ///
    /// `auth_hashvalue` is `hash160(S)` for a secret `S` the maker keeps
    /// until funding has confirmed and the held Lightning payment can still
    /// be collected. See `create_ln_swapout_redeemscript` for why the claim
    /// cannot be gated on the preimage alone: script can delay a branch but
    /// never expire one, so a claim needing only `P` stays spendable after
    /// the maker's hold has failed back.
    ///
    /// Claim with [`create_authorized_hashlock_spend`]; the refund path is
    /// unchanged from [`Self::new`].
    ///
    /// [`create_authorized_hashlock_spend`]: Self::create_authorized_hashlock_spend
    pub fn new_swap_out(
        hashlock_pubkey: &PublicKey,
        timelock_pubkey: &PublicKey,
        payment_hash: &sha256::Hash,
        auth_hashvalue: &Hash160,
        locktime: u16,
    ) -> Self {
        let hashvalue = hashvalue_from_payment_hash(payment_hash);
        let redeemscript = create_ln_swapout_redeemscript(
            hashlock_pubkey,
            timelock_pubkey,
            &hashvalue,
            auth_hashvalue,
            &locktime,
        );
        Self {
            redeemscript,
            locktime,
        }
    }

    /// Rebuilds an HTLC from a stored witness script and locktime, for
    /// recovery flows that persist the script rather than its parameters.
    /// The caller is responsible for `redeemscript` actually being a swap
    /// HTLC script with this `locktime`.
    pub fn from_redeemscript(redeemscript: ScriptBuf, locktime: u16) -> Self {
        Self {
            redeemscript,
            locktime,
        }
    }

    /// The HTLC witness script.
    pub fn redeemscript(&self) -> &ScriptBuf {
        &self.redeemscript
    }

    /// The refund locktime (blocks, CSV).
    pub fn locktime(&self) -> u16 {
        self.locktime
    }

    /// The P2WSH scriptPubKey of the HTLC.
    pub fn script_pubkey(&self) -> Result<ScriptBuf, SwapError> {
        Ok(redeemscript_to_scriptpubkey(&self.redeemscript)?)
    }

    /// The P2WSH address of the HTLC on `network`.
    pub fn address(&self, network: Network) -> Result<Address, SwapError> {
        let spk = self.script_pubkey()?;
        Address::from_script(&spk, network)
            .map_err(|e| SwapError::Validation(format!("address from script: {e:?}")))
    }

    /// Verifies that `output` pays the expected script and exactly
    /// `expected_value` (recreate-and-compare, like `is_contract_out_valid`).
    pub fn validate_funding_output(
        &self,
        output: &TxOut,
        expected_value: Amount,
    ) -> Result<(), SwapError> {
        if output.script_pubkey != self.script_pubkey()? {
            return Err(SwapError::Validation(
                "funding output does not pay the agreed HTLC script".to_string(),
            ));
        }
        if output.value != expected_value {
            return Err(SwapError::Validation(format!(
                "funding output value {} != expected {expected_value}",
                output.value
            )));
        }
        Ok(())
    }

    /// Builds and signs the maker's hashlock spend, revealing `preimage`.
    ///
    /// Witness: `[sig, preimage (32B), redeemscript]`, input sequence
    /// [`Sequence::ZERO`] (satisfies the `0 OP_CSV` of the hashlock branch).
    pub fn create_hashlock_spend(
        &self,
        outpoint: OutPoint,
        input_value: Amount,
        hashlock_privkey: &SecretKey,
        preimage: &Preimage,
        destination: ScriptBuf,
    ) -> Result<Transaction, SwapError> {
        self.create_hashlock_spend_at(
            outpoint,
            input_value,
            hashlock_privkey,
            preimage,
            destination,
            SPEND_FEE_RATE,
        )
    }

    /// [`Self::create_hashlock_spend`] at `fee_rate` sat/vB; replaceable
    /// for the same reason as [`Self::create_authorized_hashlock_spend_at`].
    pub fn create_hashlock_spend_at(
        &self,
        outpoint: OutPoint,
        input_value: Amount,
        hashlock_privkey: &SecretKey,
        preimage: &Preimage,
        destination: ScriptBuf,
        fee_rate: f64,
    ) -> Result<Transaction, SwapError> {
        let witness = [MAX_SIG_WITNESS_LEN, 32, self.redeemscript.len()];
        let mut tx = self.build_spend_at(
            outpoint,
            input_value,
            Sequence::ZERO,
            destination,
            fee_rate,
            &witness,
        )?;
        let sig = self.sign_input(&tx, input_value, hashlock_privkey)?;
        let witness = &mut tx.input[0].witness;
        witness.push(sig.to_vec());
        witness.push(preimage.0);
        witness.push(self.redeemscript.to_bytes());
        Ok(tx)
    }

    /// Builds and signs the claim spend for a swap-out HTLC built by
    /// [`Self::new_swap_out`].
    ///
    /// Witness: `[sig, preimage, auth_secret, redeemscript]`, input sequence
    /// `Sequence::ZERO`. The extra element is the maker's authorization
    /// secret; without it the claim branch cannot be satisfied, which is what
    /// stops a late-confirming funding output from staying claimable after
    /// the maker's held Lightning payment has failed back.
    pub fn create_authorized_hashlock_spend(
        &self,
        outpoint: OutPoint,
        input_value: Amount,
        hashlock_privkey: &SecretKey,
        preimage: &Preimage,
        auth_secret: &[u8; 32],
        destination: ScriptBuf,
    ) -> Result<Transaction, SwapError> {
        self.create_authorized_hashlock_spend_at(
            outpoint,
            input_value,
            hashlock_privkey,
            preimage,
            auth_secret,
            destination,
            SPEND_FEE_RATE,
        )
    }

    /// [`Self::create_authorized_hashlock_spend`] at `fee_rate` sat/vB.
    ///
    /// The claim branch is the taker's alone to sign, so a claim that
    /// lingers unconfirmed can be replaced by one paying more: its input
    /// sequence ([`Sequence::ZERO`]) signals replaceability under BIP 125.
    #[allow(clippy::too_many_arguments)]
    pub fn create_authorized_hashlock_spend_at(
        &self,
        outpoint: OutPoint,
        input_value: Amount,
        hashlock_privkey: &SecretKey,
        preimage: &Preimage,
        auth_secret: &[u8; 32],
        destination: ScriptBuf,
        fee_rate: f64,
    ) -> Result<Transaction, SwapError> {
        let witness = [MAX_SIG_WITNESS_LEN, 32, 32, self.redeemscript.len()];
        let mut tx = self.build_spend_at(
            outpoint,
            input_value,
            Sequence::ZERO,
            destination,
            fee_rate,
            &witness,
        )?;
        let sig = self.sign_input(&tx, input_value, hashlock_privkey)?;
        let witness = &mut tx.input[0].witness;
        witness.push(sig.to_vec());
        witness.push(preimage.0);
        witness.push(*auth_secret);
        witness.push(self.redeemscript.to_bytes());
        Ok(tx)
    }

    /// Builds and signs the taker's timelock refund spend.
    ///
    /// Witness: `[sig, <empty>, redeemscript]`, input sequence
    /// `Sequence::from_height(locktime)` (satisfies the `locktime OP_CSV` of
    /// the timelock branch). Valid only `locktime` blocks after the funding
    /// output confirms.
    pub fn create_timelock_spend(
        &self,
        outpoint: OutPoint,
        input_value: Amount,
        timelock_privkey: &SecretKey,
        destination: ScriptBuf,
    ) -> Result<Transaction, SwapError> {
        self.create_timelock_spend_at(
            outpoint,
            input_value,
            timelock_privkey,
            destination,
            SPEND_FEE_RATE,
        )
    }

    /// [`Self::create_timelock_spend`] paying `feerate` sat/vB of
    /// [`SPEND_TX_VSIZE`] (or more, see there) instead of [`SPEND_FEE_RATE`].
    ///
    /// The CSV sequence is below `0xfffffffe`, so every timelock spend
    /// signals BIP125 replaceability, and a rebuild at a higher feerate can
    /// replace one that is stuck. The same inputs always give the same
    /// transaction: the signature is deterministic.
    pub fn create_timelock_spend_at(
        &self,
        outpoint: OutPoint,
        input_value: Amount,
        timelock_privkey: &SecretKey,
        destination: ScriptBuf,
        feerate: f64,
    ) -> Result<Transaction, SwapError> {
        let witness = [MAX_SIG_WITNESS_LEN, 0, self.redeemscript.len()];
        let mut tx = self.build_spend_at(
            outpoint,
            input_value,
            Sequence::from_height(self.locktime),
            destination,
            feerate,
            &witness,
        )?;
        let sig = self.sign_input(&tx, input_value, timelock_privkey)?;
        let witness = &mut tx.input[0].witness;
        witness.push(sig.to_vec());
        witness.push(Vec::new());
        witness.push(self.redeemscript.to_bytes());
        Ok(tx)
    }

    /// Extracts the swap preimage from a transaction spending this HTLC
    /// through the hashlock branch, or `None` if no input reveals one.
    ///
    /// This is how the swap-out maker learns `P`: the taker's on-chain claim
    /// necessarily publishes the preimage as the second witness element.
    pub fn extract_preimage(&self, spend_tx: &Transaction) -> Option<Preimage> {
        spend_tx.input.iter().find_map(|input| {
            let witness: Vec<_> = input.witness.iter().collect();
            // Swap-in claims carry `[sig, P, rs]`; swap-out claims add the
            // maker's authorization secret, `[sig, P, S, rs]`. The maker
            // learns `P` from either, and recovery can meet both.
            let preimage = match witness.as_slice() {
                [_sig, preimage, redeemscript] | [_sig, preimage, _, redeemscript]
                    if *redeemscript == self.redeemscript.as_bytes() && preimage.len() == 32 =>
                {
                    preimage
                }
                _ => return None,
            };
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(preimage);
            Some(Preimage(bytes))
        })
    }

    /// Builds the unsigned single-input single-output spend skeleton, paying
    /// `feerate` sat/vB of [`SPEND_TX_VSIZE`], or of the spend's own size
    /// once signed with a witness of `witness` item lengths if that is larger
    /// (callers without a reason to price it otherwise pass
    /// [`SPEND_FEE_RATE`]).
    fn build_spend_at(
        &self,
        outpoint: OutPoint,
        input_value: Amount,
        sequence: Sequence,
        destination: ScriptBuf,
        feerate: f64,
        witness: &[usize],
    ) -> Result<Transaction, SwapError> {
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence,
                witness: Witness::default(),
            }],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: destination,
            }],
        };
        let fee = Amount::from_sat(
            fee_at_rate_sats(priced_vsize(&tx, witness), feerate)
                .ok_or_else(|| SwapError::Validation(format!("unusable feerate {feerate}")))?,
        );
        tx.output[0].value = input_value.checked_sub(fee).ok_or_else(|| {
            SwapError::Validation(format!("fee {fee} exceeds input value {input_value}"))
        })?;
        Ok(tx)
    }

    /// Produces the P2WSH ECDSA signature for input 0 of `tx`.
    fn sign_input(
        &self,
        tx: &Transaction,
        input_value: Amount,
        privkey: &SecretKey,
    ) -> Result<bitcoin::ecdsa::Signature, SwapError> {
        let secp = Secp256k1::new();
        let sighash = SighashCache::new(tx)
            .p2wsh_signature_hash(0, &self.redeemscript, input_value, EcdsaSighashType::All)
            .map_err(|e| SwapError::Validation(format!("sighash error: {e:?}")))?;
        let message = Message::from_digest_slice(&sighash[..])
            .map_err(|e| SwapError::Validation(format!("message creation error: {e:?}")))?;
        Ok(bitcoin::ecdsa::Signature {
            signature: secp.sign_ecdsa_low_r(&message, privkey),
            sighash_type: EcdsaSighashType::All,
        })
    }
}

/// The taker role: holds the preimage, receives Lightning balance.
///
/// POC event handling: [`SwapInTaker::try_claim`] drains the backend event
/// queue and discards non-matching events, which is fine for a dedicated (or
/// demo-shared) backend but would lose events in production.
pub struct SwapInTaker {
    ln: Arc<dyn LightningBackend>,
    params: SwapInParams,
    preimage: Preimage,
    payment_hash: sha256::Hash,
    timelock_pubkey: PublicKey,
    timelock_privkey: SecretKey,
    htlc: Option<SwapHtlc>,
}

impl SwapInTaker {
    /// Creates a taker with a fresh random preimage and timelock keypair.
    pub fn new(ln: Arc<dyn LightningBackend>, params: SwapInParams) -> Self {
        let mut preimage_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut preimage_bytes);
        let preimage = Preimage(preimage_bytes);
        let payment_hash = preimage.payment_hash();
        let (timelock_pubkey, timelock_privkey) = generate_keypair();
        Self {
            ln,
            params,
            preimage,
            payment_hash,
            timelock_pubkey,
            timelock_privkey,
            htlc: None,
        }
    }

    /// The Lightning payment hash `H = sha256(P)`.
    pub fn payment_hash(&self) -> sha256::Hash {
        self.payment_hash
    }

    /// The swap preimage `P` (exposed for tests/demos only).
    pub fn preimage(&self) -> Preimage {
        self.preimage
    }

    /// The HTLC, available after [`SwapInTaker::on_accept`].
    pub fn htlc(&self) -> Option<&SwapHtlc> {
        self.htlc.as_ref()
    }

    /// Creates the hold invoice on the taker's node and builds the swap
    /// request for the maker.
    pub fn make_request(&self) -> Result<SwapInRequest, SwapError> {
        let invoice = self.ln.create_hold_invoice(
            self.payment_hash,
            InvoiceParams {
                // Swap-in: we generated `P`, so nothing delays our claim and
                // the backend default window is enough.
                min_final_cltv_expiry_delta: None,
                amount_msat: Some(self.params.amount.to_sat() * 1000),
                description: "swap-in".to_string(),
                expiry_secs: 3600,
            },
        )?;
        Ok(SwapInRequest {
            invoice: invoice.invoice,
            payment_hash: self.payment_hash,
            params: self.params,
            taker_timelock_pubkey: self.timelock_pubkey,
        })
    }

    /// Validates the maker's acceptance and builds the on-chain HTLC. The
    /// caller funds [`SwapHtlc::address`] with
    /// [`SwapInParams::funding_amount`] and reports it via [`HtlcFunded`].
    pub fn on_accept(&mut self, accept: &SwapInAccept) -> Result<&SwapHtlc, SwapError> {
        if accept.locktime != self.params.locktime
            || accept.min_confirmations != self.params.min_confirmations
        {
            return Err(SwapError::Validation(format!(
                "maker changed terms: locktime {} min_confirmations {}",
                accept.locktime, accept.min_confirmations
            )));
        }
        self.htlc = Some(SwapHtlc::new(
            &accept.maker_hashlock_pubkey,
            &self.timelock_pubkey,
            &self.payment_hash,
            accept.locktime,
        ));
        Ok(self.htlc.as_ref().expect("just set"))
    }

    /// Polls the backend for the incoming held payment and claims it with the
    /// preimage. Returns `true` once claimed, `false` if the payment has not
    /// arrived yet.
    pub fn try_claim(&self) -> Result<bool, SwapError> {
        while let Some(event) = self.ln.poll_event()? {
            if let LnEvent::PaymentClaimable {
                payment_hash: Some(hash),
                ..
            } = &event
            {
                if *hash == self.payment_hash {
                    self.ln.claim_held_payment(&self.preimage)?;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Builds the signed refund transaction spending the HTLC through the
    /// timelock branch. Broadcastable only `locktime` blocks after the
    /// funding output confirms.
    pub fn refund_tx(
        &self,
        outpoint: OutPoint,
        input_value: Amount,
        destination: ScriptBuf,
    ) -> Result<Transaction, SwapError> {
        let htlc = self
            .htlc
            .as_ref()
            .ok_or(SwapError::NotReady("refund_tx before on_accept"))?;
        htlc.create_timelock_spend(outpoint, input_value, &self.timelock_privkey, destination)
    }
}

/// The maker role: pays the taker's hold invoice, learns the preimage from
/// settlement and sweeps the on-chain HTLC.
pub struct SwapInMaker {
    ln: Arc<dyn LightningBackend>,
    hashlock_pubkey: PublicKey,
    hashlock_privkey: SecretKey,
    request: Option<SwapInRequest>,
    htlc: Option<SwapHtlc>,
    preimage: Option<Preimage>,
}

impl SwapInMaker {
    /// Creates a maker with a fresh hashlock keypair.
    pub fn new(ln: Arc<dyn LightningBackend>) -> Self {
        let (hashlock_pubkey, hashlock_privkey) = generate_keypair();
        Self {
            ln,
            hashlock_pubkey,
            hashlock_privkey,
            request: None,
            htlc: None,
            preimage: None,
        }
    }

    /// The HTLC, available after [`SwapInMaker::accept`].
    pub fn htlc(&self) -> Option<&SwapHtlc> {
        self.htlc.as_ref()
    }

    /// Accepts a swap request, building the HTLC from the agreed parameters
    /// (the maker never sees the preimage, only the payment hash).
    pub fn accept(&mut self, request: SwapInRequest) -> Result<SwapInAccept, SwapError> {
        let accept = SwapInAccept {
            maker_hashlock_pubkey: self.hashlock_pubkey,
            locktime: request.params.locktime,
            min_confirmations: request.params.min_confirmations,
        };
        self.htlc = Some(SwapHtlc::new(
            &self.hashlock_pubkey,
            &request.taker_timelock_pubkey,
            &request.payment_hash,
            request.params.locktime,
        ));
        self.request = Some(request);
        Ok(accept)
    }

    /// Verifies the taker's funding: the output pays the recreated HTLC
    /// script with exactly `amount + maker_fee` and has enough confirmations.
    pub fn verify_htlc(
        &self,
        funded: &HtlcFunded,
        funding_output: &TxOut,
        confirmations: u32,
    ) -> Result<(), SwapError> {
        let request = self
            .request
            .as_ref()
            .ok_or(SwapError::NotReady("verify_htlc before accept"))?;
        let htlc = self
            .htlc
            .as_ref()
            .ok_or(SwapError::NotReady("verify_htlc before accept"))?;
        if funded.value != funding_output.value {
            return Err(SwapError::Validation(format!(
                "announced value {} != actual output value {}",
                funded.value, funding_output.value
            )));
        }
        htlc.validate_funding_output(funding_output, request.params.funding_amount())?;
        if confirmations < request.params.min_confirmations {
            return Err(SwapError::Validation(format!(
                "only {confirmations} confirmations, need {}",
                request.params.min_confirmations
            )));
        }
        Ok(())
    }

    /// Pays the taker's hold invoice. Call only after
    /// [`SwapInMaker::verify_htlc`] succeeds.
    pub fn pay_invoice(&self) -> Result<PaymentId, SwapError> {
        let request = self
            .request
            .as_ref()
            .ok_or(SwapError::NotReady("pay_invoice before accept"))?;
        // Bound the route so the settlement that reveals the preimage lands
        // with time to spare before our on-chain claim window closes. The
        // integrated maker additionally subtracts blocks already elapsed
        // since funding confirmed; this POC pays immediately after funding,
        // so the margin alone is the difference.
        let cltv_bound = (request.params.locktime as u32)
            .checked_sub(ROUTE_CLTV_MARGIN)
            .filter(|bound| *bound > 0)
            .ok_or_else(|| {
                SwapError::Validation(format!(
                    "locktime {} leaves no route budget above the {ROUTE_CLTV_MARGIN}-block margin",
                    request.params.locktime
                ))
            })?;
        Ok(self
            .ln
            .pay_invoice(&request.invoice, None, Some(cltv_bound))?)
    }

    /// Polls the backend for the `PaymentSuccessful` settlement event and
    /// extracts the preimage revealed by the taker's claim. Returns the
    /// preimage once learned, `None` while the payment is still pending.
    pub fn try_learn_preimage(&mut self) -> Result<Option<Preimage>, SwapError> {
        let request = self
            .request
            .as_ref()
            .ok_or(SwapError::NotReady("try_learn_preimage before accept"))?;
        let payment_hash = request.payment_hash;
        while let Some(event) = self.ln.poll_event()? {
            if let LnEvent::PaymentSuccessful {
                payment_hash: Some(hash),
                preimage: Some(preimage),
                ..
            } = &event
            {
                if *hash == payment_hash {
                    if preimage.payment_hash() != payment_hash {
                        return Err(SwapError::Validation(
                            "backend returned preimage not matching payment hash".to_string(),
                        ));
                    }
                    self.preimage = Some(*preimage);
                    return Ok(Some(*preimage));
                }
            }
        }
        Ok(None)
    }

    /// Builds the signed claim transaction sweeping the HTLC through the
    /// hashlock branch with the learned preimage.
    pub fn claim_tx(
        &self,
        outpoint: OutPoint,
        input_value: Amount,
        destination: ScriptBuf,
    ) -> Result<Transaction, SwapError> {
        let htlc = self
            .htlc
            .as_ref()
            .ok_or(SwapError::NotReady("claim_tx before accept"))?;
        let preimage = self
            .preimage
            .as_ref()
            .ok_or(SwapError::NotReady("claim_tx before preimage is learned"))?;
        htlc.create_hashlock_spend(
            outpoint,
            input_value,
            &self.hashlock_privkey,
            preimage,
            destination,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::contract::{
        read_contract_locktime, read_hashlock_pubkey_from_contract, read_hashvalue_from_contract,
    };

    fn test_htlc() -> (SwapHtlc, Preimage, PublicKey, PublicKey) {
        let preimage = Preimage([0xAB; 32]);
        let (hashlock_pubkey, _) = generate_keypair();
        let (timelock_pubkey, _) = generate_keypair();
        let htlc = SwapHtlc::new(
            &hashlock_pubkey,
            &timelock_pubkey,
            &preimage.payment_hash(),
            20,
        );
        (htlc, preimage, hashlock_pubkey, timelock_pubkey)
    }

    /// A swap-out HTLC plus the maker's authorization secret.
    fn test_swapout_htlc() -> (SwapHtlc, Preimage, [u8; 32], PublicKey) {
        let preimage = Preimage([0xAB; 32]);
        let auth_secret = [0xCD; 32];
        let (hashlock_pubkey, _) = generate_keypair();
        let (timelock_pubkey, _) = generate_keypair();
        let htlc = SwapHtlc::new_swap_out(
            &hashlock_pubkey,
            &timelock_pubkey,
            &preimage.payment_hash(),
            &Hash160::hash(&auth_secret),
            20,
        );
        (htlc, preimage, auth_secret, hashlock_pubkey)
    }

    /// The swap-out claim must publish both secrets, and `P` must stay where
    /// the maker reads it: the maker's whole compensation is learning `P`
    /// from this witness.
    #[test]
    fn authorized_hashlock_spend_publishes_both_secrets() {
        let (htlc, preimage, auth_secret, _) = test_swapout_htlc();
        let (_, privkey) = generate_keypair();
        let tx = htlc
            .create_authorized_hashlock_spend(
                OutPoint::default(),
                Amount::from_sat(100_000),
                &privkey,
                &preimage,
                &auth_secret,
                ScriptBuf::new(),
            )
            .unwrap();

        assert_eq!(tx.input[0].sequence, Sequence::ZERO);
        let witness: Vec<_> = tx.input[0].witness.iter().collect();
        assert_eq!(witness.len(), 4, "sig, preimage, auth secret, redeemscript");
        assert_eq!(witness[1], preimage.0, "preimage second");
        assert_eq!(witness[2], auth_secret, "auth secret third");
        assert_eq!(witness[3], htlc.redeemscript().as_bytes());

        // The maker reads `P` off this transaction; a swap-out it could not
        // read would leave it unable to settle the payment it is holding.
        assert_eq!(htlc.extract_preimage(&tx), Some(preimage));
    }

    /// The swap-out HTLC differs from the swap-in one, and only the swap-out
    /// script carries the authorization hash. Building the wrong one would
    /// produce an output the counterparty cannot spend as agreed.
    #[test]
    fn swap_out_htlc_script_differs_from_swap_in() {
        let (swap_in, preimage, _, _) = test_htlc();
        let (swap_out, out_preimage, auth_secret, _) = test_swapout_htlc();
        assert_eq!(preimage, out_preimage, "same preimage, different scripts");
        assert_ne!(swap_in.redeemscript(), swap_out.redeemscript());
        assert!(swap_out
            .redeemscript()
            .as_bytes()
            .windows(20)
            .any(|w| w == Hash160::hash(&auth_secret).as_byte_array()));
        assert!(
            !swap_in
                .redeemscript()
                .as_bytes()
                .windows(20)
                .any(|w| w == Hash160::hash(&auth_secret).as_byte_array()),
            "the swap-in script must not commit to an authorization secret"
        );
    }

    /// A claim that omits the authorization secret has the swap-in witness
    /// shape. `extract_preimage` still reads it, so a maker recovering an
    /// older swap is not blinded, but the script itself is what rejects it.
    #[test]
    fn extract_preimage_reads_both_witness_layouts() {
        let (htlc, preimage, auth_secret, _) = test_swapout_htlc();
        let (_, privkey) = generate_keypair();
        let authorized = htlc
            .create_authorized_hashlock_spend(
                OutPoint::default(),
                Amount::from_sat(100_000),
                &privkey,
                &preimage,
                &auth_secret,
                ScriptBuf::new(),
            )
            .unwrap();
        let plain = htlc
            .create_hashlock_spend(
                OutPoint::default(),
                Amount::from_sat(100_000),
                &privkey,
                &preimage,
                ScriptBuf::new(),
            )
            .unwrap();
        assert_eq!(htlc.extract_preimage(&authorized), Some(preimage));
        assert_eq!(htlc.extract_preimage(&plain), Some(preimage));

        // A refund reveals nothing: there is no preimage to find.
        let refund = htlc
            .create_timelock_spend(
                OutPoint::default(),
                Amount::from_sat(100_000),
                &privkey,
                ScriptBuf::new(),
            )
            .unwrap();
        assert_eq!(htlc.extract_preimage(&refund), None);
    }

    #[test]
    fn preimage_links_lightning_and_onchain_hashlocks() {
        let preimage = Preimage([0x11; 32]);
        // hash160(P) == ripemd160(sha256(P)) == ripemd160(payment_hash).
        assert_eq!(
            Hash160::hash(&preimage.0),
            hashvalue_from_payment_hash(&preimage.payment_hash()),
            "one preimage must satisfy both the LN and on-chain hashlocks"
        );

        let (htlc, p, ..) = test_htlc();
        assert_eq!(
            read_hashvalue_from_contract(htlc.redeemscript()).unwrap(),
            Hash160::hash(&p.0),
            "script must commit to hash160 of the LN preimage"
        );
    }

    #[test]
    fn script_parameters_round_trip() {
        let (htlc, _, hashlock_pubkey, _) = test_htlc();
        assert_eq!(read_contract_locktime(htlc.redeemscript()).unwrap(), 20);
        assert_eq!(
            read_hashlock_pubkey_from_contract(htlc.redeemscript()).unwrap(),
            hashlock_pubkey
        );
    }

    #[test]
    fn validate_funding_output_checks_script_and_value() {
        let (htlc, ..) = test_htlc();
        let value = Amount::from_sat(100_000);
        let good = TxOut {
            value,
            script_pubkey: htlc.script_pubkey().unwrap(),
        };
        htlc.validate_funding_output(&good, value).unwrap();

        let wrong_value = htlc.validate_funding_output(&good, Amount::from_sat(99_999));
        assert!(matches!(wrong_value, Err(SwapError::Validation(_))));

        let (other_pk, _) = generate_keypair();
        let other_htlc = SwapHtlc::new(
            &other_pk,
            &other_pk,
            &Preimage([0xCD; 32]).payment_hash(),
            20,
        );
        let wrong_script = TxOut {
            value,
            script_pubkey: other_htlc.script_pubkey().unwrap(),
        };
        assert!(matches!(
            htlc.validate_funding_output(&wrong_script, value),
            Err(SwapError::Validation(_))
        ));
    }

    #[test]
    fn hashlock_spend_witness_and_sequence() {
        let (htlc, preimage, ..) = test_htlc();
        let (_, privkey) = generate_keypair();
        let outpoint = OutPoint::default();
        let tx = htlc
            .create_hashlock_spend(
                outpoint,
                Amount::from_sat(100_000),
                &privkey,
                &preimage,
                ScriptBuf::new(),
            )
            .unwrap();
        assert_eq!(tx.input[0].sequence, Sequence::ZERO);
        let witness: Vec<_> = tx.input[0].witness.iter().collect();
        assert_eq!(witness.len(), 3);
        assert_eq!(witness[1], preimage.0, "witness[1] must be the preimage");
        assert_eq!(witness[2], htlc.redeemscript().as_bytes());
        assert!(tx.output[0].value < Amount::from_sat(100_000), "fee taken");
    }

    #[test]
    fn timelock_spend_witness_and_sequence() {
        let (htlc, ..) = test_htlc();
        let (_, privkey) = generate_keypair();
        let tx = htlc
            .create_timelock_spend(
                OutPoint::default(),
                Amount::from_sat(100_000),
                &privkey,
                ScriptBuf::new(),
            )
            .unwrap();
        assert_eq!(tx.input[0].sequence, Sequence::from_height(20));
        let witness: Vec<_> = tx.input[0].witness.iter().collect();
        assert_eq!(witness.len(), 3);
        assert!(
            witness[1].is_empty(),
            "timelock branch requires an empty preimage slot"
        );
        assert_eq!(witness[2], htlc.redeemscript().as_bytes());
    }

    #[test]
    fn extract_preimage_from_hashlock_spend() {
        let (htlc, preimage, ..) = test_htlc();
        let (_, privkey) = generate_keypair();
        let claim = htlc
            .create_hashlock_spend(
                OutPoint::default(),
                Amount::from_sat(100_000),
                &privkey,
                &preimage,
                ScriptBuf::new(),
            )
            .unwrap();
        assert_eq!(htlc.extract_preimage(&claim), Some(preimage));

        // A timelock (refund) spend reveals nothing.
        let refund = htlc
            .create_timelock_spend(
                OutPoint::default(),
                Amount::from_sat(100_000),
                &privkey,
                ScriptBuf::new(),
            )
            .unwrap();
        assert_eq!(htlc.extract_preimage(&refund), None);

        // A spend of a *different* HTLC does not match.
        let (other_pk, _) = generate_keypair();
        let other = SwapHtlc::new(
            &other_pk,
            &other_pk,
            &Preimage([0xEE; 32]).payment_hash(),
            20,
        );
        assert_eq!(other.extract_preimage(&claim), None);
    }

    /// A swap-out claim signals BIP 125 replaceability, and one built at a
    /// higher rate pays more from the same input to the same destination,
    /// which is what lets recovery replace a lingering claim.
    #[test]
    fn swap_out_claim_is_replaceable_at_a_higher_rate() {
        let (htlc, preimage, auth_secret, _) = test_swapout_htlc();
        let (_, privkey) = generate_keypair();
        let value = Amount::from_sat(100_000);
        let build = |rate| {
            htlc.create_authorized_hashlock_spend_at(
                OutPoint::default(),
                value,
                &privkey,
                &preimage,
                &auth_secret,
                ScriptBuf::new(),
                rate,
            )
            .unwrap()
        };
        let first = htlc
            .create_authorized_hashlock_spend(
                OutPoint::default(),
                value,
                &privkey,
                &preimage,
                &auth_secret,
                ScriptBuf::new(),
            )
            .unwrap();
        assert!(first.is_explicitly_rbf(), "the claim must signal RBF");
        assert_eq!(first, build(SPEND_FEE_RATE));
        let bumped = build(SPEND_FEE_RATE * 2.0);
        assert!(bumped.is_explicitly_rbf());
        assert_eq!(
            bumped.input[0].previous_output,
            first.input[0].previous_output
        );
        assert_eq!(
            bumped.output[0].script_pubkey,
            first.output[0].script_pubkey
        );
        assert!(bumped.output[0].value < first.output[0].value);
    }

    /// A rate that would leave no relayable output falls back to the fixed
    /// rate rather than failing every rebuild of the spend.
    #[test]
    fn estimate_spend_falls_back_to_the_fixed_rate_when_the_rate_leaves_dust() {
        let (htlc, preimage, ..) = test_htlc();
        let (_, privkey) = generate_keypair();
        let p2wpkh = ScriptBuf::from_bytes([&[0x00, 0x14][..], &[0x07; 20]].concat());
        let input = Amount::from_sat(1_000);
        let build = |rate| {
            htlc.create_hashlock_spend_at(
                OutPoint::default(),
                input,
                &privkey,
                &preimage,
                p2wpkh.clone(),
                rate,
            )
        };
        for (feerate, fee) in [(2.5, 375), (6.0, 300), (1e9, 300), (f64::NAN, 300)] {
            let (claim, _) = spend_at_estimate(feerate, input, input, build).unwrap();
            assert_eq!(
                claim.output[0].value,
                input - Amount::from_sat(fee),
                "{}",
                feerate
            );
        }
    }

    /// A rate whose fee would pass the cap, half the HTLC as the estimate's
    /// callers pass it, is lowered to the highest rate within the cap, not
    /// dropped to the fixed one: at 134 sat/vB a 40,000 sat HTLC would pay
    /// 20,100 sat, and at 664 sat/vB a 100,000 sat one 99,600 sat.
    #[test]
    fn estimate_spend_past_half_the_htlc_pays_the_highest_rate_within_it() {
        let (htlc, preimage, ..) = test_htlc();
        let (_, privkey) = generate_keypair();
        let p2wpkh = ScriptBuf::from_bytes([&[0x00, 0x14][..], &[0x07; 20]].concat());
        let spend = |input, feerate, max_fee| {
            let (claim, rate) = spend_at_estimate(feerate, input, max_fee, |rate| {
                htlc.create_hashlock_spend_at(
                    OutPoint::default(),
                    input,
                    &privkey,
                    &preimage,
                    p2wpkh.clone(),
                    rate,
                )
            })
            .unwrap();
            ((input - claim.output[0].value).to_sat(), rate)
        };
        let small = Amount::from_sat(40_000);
        assert_eq!(spend(small, 133.0, small / 2), (19_950, 133.0));
        assert_eq!(spend(small, 134.0, small / 2), (19_995, 133.3));
        assert_eq!(spend(small, 300.0, small / 2), (19_995, 133.3));
        let input = Amount::from_sat(100_000);
        for (feerate, paid) in [
            (333.0, (49_950, 333.0)),
            (334.0, (49_995, 333.3)),
            (664.0, (49_995, 333.3)),
        ] {
            assert_eq!(spend(input, feerate, input / 2), paid, "{}", feerate);
        }
        assert_eq!(spend(input, 664.0, input), (99_600, 664.0));
    }

    /// A 165 vB spend capped at 363 sat gets 2.2 sat/vB, whose float fee
    /// rounds up to 364, so it pays 2.1 rather than the fixed rate.
    #[test]
    fn estimate_spend_one_sat_over_the_cap_pays_one_step_lower() {
        let input = Amount::from_sat(10_000);
        let build = |rate: f64| {
            let fee = fee_at_rate_sats(165, rate).unwrap();
            Ok::<_, ()>(Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![],
                output: vec![TxOut {
                    value: input - Amount::from_sat(fee),
                    script_pubkey: ScriptBuf::from_bytes([&[0x00, 0x14][..], &[0x07; 20]].concat()),
                }],
            })
        };
        let (tx, rate) = spend_at_estimate(50.0, input, Amount::from_sat(363), build).unwrap();
        assert_eq!((input - tx.output[0].value).to_sat(), 347);
        assert_eq!(rate, 2.1);
    }

    /// The estimate asked for is the high-priority one, about an hour.
    #[test]
    fn spend_feerate_asks_for_the_high_priority_estimate() {
        use serde_json::json;
        let (url, calls) =
            crate::watch_tower::watcher::tests::mock_core_rpc(|method, params| {
                match (method, params[0].as_u64()) {
                    ("estimatesmartfee", Some(6)) => {
                        Ok(json!({ "feerate": 0.000273, "blocks": 6 }))
                    }
                    _ => Err(json!({ "code": -1, "message": "not the high-priority estimate" })),
                }
            });
        let core = crate::wallet::CoreRPC::new(&crate::wallet::CoreRpcConfig {
            url,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(htlc_spend_feerate(&core), 27.3);
        assert_eq!(*calls.lock().unwrap(), ["estimatesmartfee"]);
    }

    #[test]
    fn spend_feerate_follows_the_estimate_but_not_below_the_fixed_rate() {
        assert_eq!(spend_feerate_from(Ok(27.3)), 27.3);
        assert_eq!(spend_feerate_from(Ok(1.0)), SPEND_FEE_RATE);
        assert_eq!(spend_feerate_from(Ok(f64::NAN)), SPEND_FEE_RATE);
        assert_eq!(spend_feerate_from(Ok(f64::INFINITY)), SPEND_FEE_RATE);
        assert_eq!(
            spend_feerate_from(Err(WalletError::General("no estimate".to_string()))),
            SPEND_FEE_RATE
        );
    }

    #[test]
    fn funding_feerate_follows_the_estimate_but_not_below_the_relay_floor() {
        assert_eq!(funding_feerate_from(Ok(27.3)), 27.3);
        assert_eq!(funding_feerate_from(Ok(1.5)), 1.5);
        assert_eq!(funding_feerate_from(Ok(0.5)), MIN_RELAY_FEE_RATE);
        assert_eq!(funding_feerate_from(Ok(f64::NAN)), MIN_RELAY_FEE_RATE);
        assert_eq!(
            funding_feerate_from(Err(WalletError::General("no estimate".to_string()))),
            MIN_RELAY_FEE_RATE
        );
    }

    #[test]
    fn spend_fails_when_fee_exceeds_input() {
        let (htlc, preimage, ..) = test_htlc();
        let (_, privkey) = generate_keypair();
        let result = htlc.create_hashlock_spend(
            OutPoint::default(),
            Amount::from_sat(10),
            &privkey,
            &preimage,
            ScriptBuf::new(),
        );
        assert!(matches!(result, Err(SwapError::Validation(_))));
    }

    /// The public builders take any destination. A long one must raise the
    /// fee with the spend's size, or the spend pays less than the feerate it
    /// names; one that fits keeps the flat [`SPEND_TX_VSIZE`] fee. The
    /// authorized claim, the largest witness, already outgrows 150 vB at a
    /// 34-byte destination (161 vB), so only P2WPKH keeps it flat there.
    #[test]
    fn spend_fee_covers_the_destination_it_pays() {
        let (htlc, preimage, auth_secret, _) = test_swapout_htlc();
        // The preimage-only claim spends the older script, which has no
        // authorization branch.
        let (legacy, ..) = test_htlc();
        let (_, privkey) = generate_keypair();
        let value = Amount::from_sat(1_000_000);
        let rate = 2.0;
        // P2WPKH, P2WSH/P2TR, then longer than any standard output, the last
        // past the one-byte length prefix.
        for len in [22, 34, 35, 100, 300] {
            let destination = ScriptBuf::from_bytes(vec![0x51; len]);
            let spends = vec![
                htlc.create_authorized_hashlock_spend_at(
                    OutPoint::default(),
                    value,
                    &privkey,
                    &preimage,
                    &auth_secret,
                    destination.clone(),
                    rate,
                ),
                legacy.create_hashlock_spend_at(
                    OutPoint::default(),
                    value,
                    &privkey,
                    &preimage,
                    destination.clone(),
                    rate,
                ),
                htlc.create_timelock_spend_at(
                    OutPoint::default(),
                    value,
                    &privkey,
                    destination.clone(),
                    rate,
                ),
            ];
            for (kind, tx) in spends.into_iter().enumerate() {
                let tx = tx.unwrap();
                let fee = (value - tx.output[0].value).to_sat();
                let needed = fee_at_rate_sats(tx.vsize() as u64, rate).unwrap();
                assert!(
                    fee >= needed,
                    "{len}-byte destination, spend {kind}: fee {fee} under {needed} for {} vB",
                    tx.vsize()
                );
                // Unchanged where 150 vB was already enough: every spend to
                // P2WPKH, and the refund and preimage-only claim to P2TR.
                if len == 22 || (len == 34 && kind > 0) {
                    assert_eq!(
                        fee,
                        fee_at_rate_sats(SPEND_TX_VSIZE, rate).unwrap(),
                        "{len}-byte destination, spend {kind}"
                    );
                }
            }
        }
    }
}
