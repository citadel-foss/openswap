//! POC of a Lightning -> Bitcoin reverse submarine swap ("swap-out").
//!
//! A *taker* with Lightning balance buys on-chain BTC from a *maker* that has
//! on-chain funds:
//!
//! 1. The taker generates a random 32-byte preimage `P`, computes
//!    `H = sha256(P)` and sends [`SwapOutRequest`] (hash, terms and its
//!    hashlock pubkey) to the maker.
//! 2. The maker creates a hold invoice **for `H`** on its own node (it does
//!    not know `P`, so it cannot settle the payment by itself) and answers
//!    with [`SwapOutAccept`].
//! 3. The taker pays the invoice. The payment parks at the maker's node as
//!    `PaymentClaimable` — in-flight, settled by nobody yet.
//! 4. The maker, seeing the held payment, funds the on-chain HTLC built by
//!    `create_contract_redeemscript`: hashlock branch spendable by the taker
//!    with `P`, timelock branch refundable by the maker after `locktime`
//!    blocks (CSV).
//! 5. The taker verifies the funding output and claims it through the
//!    hashlock branch — necessarily publishing `P` in the witness.
//! 6. The maker extracts `P` from the taker's claim transaction
//!    ([`SwapHtlc::extract_preimage`]) and settles the held payment,
//!    collecting the Lightning amount.
//!
//! Atomicity mirrors the swap-in: the taker can only take the on-chain coins
//! by revealing `P`, and `P` is exactly what lets the maker settle the held
//! Lightning payment. If the maker never funds, the taker's payment fails
//! back at the Lightning HTLC's expiry; if the taker never claims, the maker
//! refunds through the timelock branch and the payment likewise fails back.
//!
//! # Timelock safety
//!
//! The maker is safe only while the held Lightning payment is still
//! claimable when `P` appears on-chain, and the claim branch never expires,
//! so the hold invoice's `min_final_cltv_expiry_delta` must outlast the
//! refund window: see [`hold_cltv_delta`]. Stock ldk-server cannot set that
//! delta, so this needs the patched sidecar named in `Cargo.toml`.
//!
//! [`SwapOutTaker::on_accept`] verifies the maker's invoice against the
//! swap's own payment hash and amount before it is ever paid: an invoice
//! committing to a different hash would let the maker settle instantly
//! without funding anything.

use std::sync::Arc;

use bitcoin::{
    hashes::{sha256, Hash as _},
    secp256k1::{
        rand::{rngs::OsRng, RngCore},
        SecretKey,
    },
    Amount, OutPoint, PublicKey, ScriptBuf, Transaction, TxOut,
};

use crate::{protocol::Hash160, utill::generate_keypair};

use super::{
    backend::LightningBackend,
    swap::{HtlcFunded, SwapError, SwapHtlc},
    types::{LnEvent, PaymentId, Preimage},
};

// ---------------------------------------------------------------------------
// Hold-window policy
//
// The claim branch has no deadline: Bitcoin script can delay a branch but not
// expire one. Once the maker releases its authorization secret, the taker
// can broadcast its claim at any moment until the maker's refund spends the
// output, and the maker learns `P` only from that claim. So the held payment
// must still be settleable after the *latest* moment a claim can land, which
// is the maker's refund becoming final:
//
//   claim_deadline >= refund_opens + CLAIM_CONF_BUDGET
//                     + REFUND_FINALITY_DEPTH + SETTLE_MARGIN
//
// where `refund_opens = funding confirmation height + locktime`. Anything
// shorter lets a taker take `S`, wait for the held payment to fail back, and
// then claim on-chain anyway. Every value below exists to keep that
// inequality true; the maker, the taker and the library types all derive
// from them, so the hold the maker asks for, the hold it checks before
// authorizing and the route budget the taker allows cannot drift apart.
// ---------------------------------------------------------------------------

/// Blocks between a held HTLC's expiry and the `claim_deadline` LDK reports
/// for it. LDK fails a held payment back at `expiry - HTLC_FAIL_BACK_BUFFER`
/// (`CLTV_CLAIM_BUFFER + LATENCY_GRACE_PERIOD_BLOCKS = 36 + 3` in LDK 0.2),
/// so that many blocks of any requested delta are not the maker's to use.
pub const LDK_HTLC_FAIL_BACK_BUFFER: u32 = 39;

/// Blocks LDK adds to a requested `min_final_cltv_expiry_delta` when it
/// encodes the invoice. A taker checking a maker's invoice allows for it.
pub const LDK_INVOICE_DELTA_SLACK: u32 = 3;

/// Blocks allowed for the maker's HTLC funding to confirm after the held
/// payment arrives. The refund branch is CSV, so it opens `locktime` blocks
/// after the funding *confirms*; the hold has to cover that wait too. A
/// funding slower than this is caught before authorization, so it costs the
/// maker only the funding fees.
pub const FUNDING_CONF_BUDGET: u32 = 24;

/// Blocks allowed for a broadcast claim, or the maker's competing refund, to
/// confirm.
///
/// The hold window assumes the maker's refund confirms within this many
/// blocks of its branch opening. Once the secret is out, the claim branch
/// closes only when that refund confirms, so a refund held back past this
/// budget can let the held payment's deadline pass while a claim is still
/// possible, and a claim then would cost the maker the swap amount.
///
/// The maker enforces the assumption by fee-bumping: the refund signals
/// replaceability, and each block it misses the maker replaces it at a
/// higher feerate, at least the BIP125 increment and the market estimate,
/// climbing towards its fee cap by the end of this budget, and stopping up
/// to one replacement increment short of it when the next valid replacement
/// would pass it.
///
/// That cap is half the HTLC value, never a dust output, and never above
/// 8,500 sat/vB. The last of those usually binds: it is the rate a refund is
/// *priced* at once it reaches the cap, against an upper bound on its size,
/// so that its real feerate stays under the 10,000 sat/vB `maxfeerate`
/// bitcoind relays by default. For a 0.1 BTC HTLC, half the value would
/// allow far more, so 8,500 sat/vB is the ceiling the replacements climb
/// towards. It is a cap, not the rate the refund is built at: a refund pays
/// the highest of its own floor, the market estimate and the budget's ramp,
/// held to the cap. That floor is what makes a replacement cost more than
/// either of the others on its own — BIP125's increment over the rate the
/// refund it replaces paid, and a multiple of that rate besides — so a
/// replacement of a 10 sat/vB refund pays well above a 5 sat/vB estimate.
/// For a first refund the floor is the ordinary spend rate. A first refund
/// can already be priced at the cap, with no replacement at all: when the
/// estimate stands above it, or when the budget is nearly spent by the time
/// the refund is built and the ramp has reached it.
///
/// What remains is a fee spike beyond that cap, or a miner ignoring the
/// refund, holding it out for the whole budget; like `REFUND_MINING_BUDGET`
/// in the maker's admission check, this is a latency the maker pays to
/// meet, not a guarantee.
pub const CLAIM_CONF_BUDGET: u32 = 12;

/// Confirmations the maker's refund needs before the claim branch is treated
/// as closed. A shallower refund can be reorged out and replaced by the
/// taker's claim. Six matches LDK's `ANTI_REORG_DELAY`.
pub const REFUND_FINALITY_DEPTH: u32 = 6;

/// Confirmations the maker's HTLC funding needs before the maker releases its
/// authorization secret, and so before a taker should ask for it.
///
/// The refund opens `locktime` blocks after the funding *confirms*, and the
/// release is judged against that height. A secret cannot be taken back: if
/// the funding were reorged out after release and re-mined later, the refund
/// would open later too, possibly after the held payment's deadline, while
/// the claim stayed spendable. So the funding must first be as deep as the
/// maker already requires a refund to be before trusting it.
pub const AUTH_FUNDING_DEPTH: u32 = REFUND_FINALITY_DEPTH;

/// Blocks kept between the last moment a claim can confirm and the held
/// payment's claim deadline: spotting `P` on-chain and settling.
pub const SETTLE_MARGIN: u32 = 6;

/// Blocks a swap-out taker wants between the tip and the maker's refund
/// opening before it sends a first claim: the claim's confirmation budget
/// plus the settle margin. Nearer the refund than this, a claim would race
/// the refund with the preimage already public, so the taker withholds it.
/// The maker's admission sizes the shortest locktime against this, not its
/// own [`CLAIM_CONF_BUDGET`] cutoff, so an authorization it grants still
/// leaves the taker a window to claim in.
pub const CLAIM_REFUND_HEADROOM: u32 = CLAIM_CONF_BUDGET + SETTLE_MARGIN;

/// Blocks the held payment must stay settleable after the refund branch
/// opens: the latest claim confirming, the refund that shuts it out reaching
/// finality, and the settlement.
pub const POST_REFUND_SETTLE_WINDOW: u32 =
    CLAIM_CONF_BUDGET + REFUND_FINALITY_DEPTH + SETTLE_MARGIN;

/// CLTV budget a taker allows for the hops of its route on top of the
/// invoice's own final delta. Two hops at LDK's default 72-block channel
/// delta.
pub const ROUTE_HOPS_CLTV_ALLOWANCE: u32 = 144;

/// The largest total route CLTV LDK will pay with by default
/// (`DEFAULT_MAX_TOTAL_CLTV_EXPIRY_DELTA`). A swap-out whose hold plus route
/// allowance exceeds it cannot be paid by a default-configured node.
pub const MAX_ROUTE_CLTV_EXPIRY_DELTA: u32 = 1008;

/// Blocks a swap-out hold must exceed its on-chain `locktime` by.
pub const HOLD_OVER_LOCKTIME: u32 =
    LDK_HTLC_FAIL_BACK_BUFFER + FUNDING_CONF_BUDGET + POST_REFUND_SETTLE_WINDOW;

/// The longest swap-out locktime whose hold still fits a default route
/// budget once the encoding slack and hop allowance are added.
pub const MAX_SWAP_OUT_LOCKTIME: u16 = (MAX_ROUTE_CLTV_EXPIRY_DELTA
    - ROUTE_HOPS_CLTV_ALLOWANCE
    - LDK_INVOICE_DELTA_SLACK
    - HOLD_OVER_LOCKTIME) as u16;

/// The `min_final_cltv_expiry_delta` a swap-out hold invoice must request
/// for a given refund `locktime`: wide enough that, with the funding
/// confirming inside [`FUNDING_CONF_BUDGET`], the reported claim deadline
/// lands [`POST_REFUND_SETTLE_WINDOW`] past the refund opening.
///
/// It scales with `locktime` on purpose. A fixed hold cannot be safe: the
/// claim branch outlives any hold shorter than the refund window.
pub fn hold_cltv_delta(locktime: u16) -> u16 {
    HOLD_OVER_LOCKTIME
        .saturating_add(u32::from(locktime))
        .min(u32::from(u16::MAX)) as u16
}

/// Checks a maker's swap-out invoice delta from the taker's side and returns
/// the total route CLTV budget to pay it with.
///
/// The delta must be at least the hold the maker needs, or the swap will be
/// refused at authorization after the payment is already held. It must be
/// at most that hold plus LDK's encoding slack, so a maker cannot lock the
/// taker's payment for longer than the swap needs.
pub fn swap_out_route_cltv_bound(invoice_delta: u64, locktime: u16) -> Result<u32, String> {
    if locktime > MAX_SWAP_OUT_LOCKTIME {
        return Err(format!(
            "swap-out locktime {locktime} exceeds {MAX_SWAP_OUT_LOCKTIME}: its hold would not \
             fit a {MAX_ROUTE_CLTV_EXPIRY_DELTA}-block route budget"
        ));
    }
    let needed = u64::from(hold_cltv_delta(locktime));
    let most = needed + u64::from(LDK_INVOICE_DELTA_SLACK);
    if invoice_delta < needed || invoice_delta > most {
        return Err(format!(
            "invoice final cltv delta {invoice_delta} outside [{needed}, {most}] for a \
             {locktime}-block swap-out"
        ));
    }
    // In range, and `most` is at most a u16 sum, so this cannot truncate.
    Ok(invoice_delta as u32 + ROUTE_HOPS_CLTV_ALLOWANCE)
}

/// Economic and timing terms of a swap-out.
///
/// See the module docs for the timelock-safety constraint on `locktime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapOutParams {
    /// On-chain amount the taker receives (the HTLC funding value).
    pub amount: Amount,
    /// Fee retained by the maker on top of `amount` in the Lightning invoice.
    pub maker_fee: Amount,
    /// Relative locktime (blocks, CSV) of the maker's refund branch.
    pub locktime: u16,
    /// Confirmations the taker requires on the HTLC funding output before
    /// claiming it (revealing the preimage).
    pub min_confirmations: u32,
}

impl SwapOutParams {
    /// Amount the taker must pay over Lightning: `amount + maker_fee`.
    pub fn invoice_amount(&self) -> Amount {
        self.amount + self.maker_fee
    }
}

/// Taker -> Maker: initial swap proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapOutRequest {
    /// The Lightning payment hash `H = sha256(P)`; only the taker knows `P`.
    pub payment_hash: sha256::Hash,
    /// Proposed swap terms.
    pub params: SwapOutParams,
    /// Taker pubkey for the hashlock (claim) branch of the HTLC script.
    pub taker_hashlock_pubkey: PublicKey,
}

/// Maker -> Taker: acceptance of a [`SwapOutRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapOutAccept {
    /// BOLT11 hold invoice for `H` on the maker node, over
    /// [`SwapOutParams::invoice_amount`].
    pub invoice: String,
    /// The invoice payment hash (echo of the requested `H`).
    pub payment_hash: sha256::Hash,
    /// Maker pubkey for the timelock (refund) branch of the HTLC script.
    pub maker_timelock_pubkey: PublicKey,
    /// `hash160` of the maker's authorization secret, committed in the claim
    /// branch. The taker needs it to derive the script, but cannot claim
    /// until the maker reveals the secret itself.
    pub auth_hashvalue: Hash160,
    /// Agreed refund locktime (echo of the requested terms).
    pub locktime: u16,
    /// Agreed confirmation requirement (echo of the requested terms).
    pub min_confirmations: u32,
}

/// The taker role: holds the preimage, pays Lightning, receives on-chain BTC.
pub struct SwapOutTaker {
    ln: Arc<dyn LightningBackend>,
    params: SwapOutParams,
    preimage: Preimage,
    payment_hash: sha256::Hash,
    hashlock_pubkey: PublicKey,
    hashlock_privkey: SecretKey,
    /// The verified invoice and the route CLTV budget it was accepted with.
    invoice: Option<(String, u32)>,
    htlc: Option<SwapHtlc>,
    auth_hashvalue: Option<Hash160>,
}

impl SwapOutTaker {
    /// Creates a taker with a fresh random preimage and hashlock keypair.
    pub fn new(ln: Arc<dyn LightningBackend>, params: SwapOutParams) -> Self {
        let mut preimage_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut preimage_bytes);
        let preimage = Preimage(preimage_bytes);
        let payment_hash = preimage.payment_hash();
        let (hashlock_pubkey, hashlock_privkey) = generate_keypair();
        Self {
            ln,
            params,
            preimage,
            payment_hash,
            hashlock_pubkey,
            hashlock_privkey,
            invoice: None,
            htlc: None,
            auth_hashvalue: None,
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

    /// The HTLC, available after [`SwapOutTaker::on_accept`].
    pub fn htlc(&self) -> Option<&SwapHtlc> {
        self.htlc.as_ref()
    }

    /// Builds the swap request for the maker.
    pub fn make_request(&self) -> SwapOutRequest {
        SwapOutRequest {
            payment_hash: self.payment_hash,
            params: self.params,
            taker_hashlock_pubkey: self.hashlock_pubkey,
        }
    }

    /// Validates the maker's acceptance and builds the on-chain HTLC.
    ///
    /// The invoice itself is verified, not just the echoed fields: paying
    /// one that commits to a different hash would let the maker settle
    /// without funding anything.
    pub fn on_accept(&mut self, accept: &SwapOutAccept) -> Result<&SwapHtlc, SwapError> {
        let verified = crate::lightning::invoice::verify_invoice(
            &accept.invoice,
            &self.payment_hash,
            self.params.invoice_amount().to_sat() * 1000,
        )
        .map_err(SwapError::Validation)?;
        let cltv_bound =
            swap_out_route_cltv_bound(verified.min_final_cltv_expiry_delta, self.params.locktime)
                .map_err(SwapError::Validation)?;
        if accept.payment_hash != self.payment_hash {
            return Err(SwapError::Validation(format!(
                "maker echoed wrong payment hash {}",
                accept.payment_hash
            )));
        }
        if accept.locktime != self.params.locktime
            || accept.min_confirmations != self.params.min_confirmations
        {
            return Err(SwapError::Validation(format!(
                "maker changed terms: locktime {} min_confirmations {}",
                accept.locktime, accept.min_confirmations
            )));
        }
        self.htlc = Some(SwapHtlc::new_swap_out(
            &self.hashlock_pubkey,
            &accept.maker_timelock_pubkey,
            &self.payment_hash,
            &accept.auth_hashvalue,
            accept.locktime,
        ));
        self.auth_hashvalue = Some(accept.auth_hashvalue);
        self.invoice = Some((accept.invoice.clone(), cltv_bound));
        Ok(self.htlc.as_ref().expect("just set"))
    }

    /// Pays the maker's hold invoice. The payment stays in-flight (held at
    /// the maker's node) until the taker's on-chain claim reveals `P`.
    pub fn pay_invoice(&self) -> Result<PaymentId, SwapError> {
        let (invoice, cltv_bound) = self
            .invoice
            .as_ref()
            .ok_or(SwapError::NotReady("pay_invoice before on_accept"))?;
        // The hold deliberately outlives the refund window (see
        // `hold_cltv_delta`). That costs the taker nothing but time: the
        // maker can settle only with `P`, which only our own claim reveals,
        // so a payment still held when the maker refunds simply fails back.
        Ok(self.ln.pay_invoice(invoice, None, Some(*cltv_bound))?)
    }

    /// Verifies the maker's funding: the output pays the recreated HTLC
    /// script with exactly `amount` and has enough confirmations.
    pub fn verify_htlc(
        &self,
        funded: &HtlcFunded,
        funding_output: &TxOut,
        confirmations: u32,
    ) -> Result<(), SwapError> {
        let htlc = self
            .htlc
            .as_ref()
            .ok_or(SwapError::NotReady("verify_htlc before on_accept"))?;
        if funded.value != funding_output.value {
            return Err(SwapError::Validation(format!(
                "announced value {} != actual output value {}",
                funded.value, funding_output.value
            )));
        }
        htlc.validate_funding_output(funding_output, self.params.amount)?;
        if confirmations < self.params.min_confirmations {
            return Err(SwapError::Validation(format!(
                "only {confirmations} confirmations, need {}",
                self.params.min_confirmations
            )));
        }
        Ok(())
    }

    /// Builds the signed claim transaction sweeping the HTLC through the
    /// hashlock branch. Broadcasting it publishes the preimage on-chain.
    /// Builds the signed claim transaction sweeping the HTLC through the
    /// hashlock branch, using the maker's released authorization secret.
    ///
    /// Fails if `auth_secret` does not match the commitment the HTLC was
    /// built from: a wrong secret would yield a claim the script rejects, and
    /// that would only surface as a failed broadcast.
    pub fn claim_tx(
        &self,
        outpoint: OutPoint,
        input_value: Amount,
        auth_secret: &[u8; 32],
        destination: ScriptBuf,
    ) -> Result<Transaction, SwapError> {
        let htlc = self
            .htlc
            .as_ref()
            .ok_or(SwapError::NotReady("claim_tx before on_accept"))?;
        let expected = self
            .auth_hashvalue
            .ok_or(SwapError::NotReady("claim_tx before on_accept"))?;
        if Hash160::hash(auth_secret) != expected {
            return Err(SwapError::Validation(
                "authorization secret does not match the hash the HTLC commits to".to_string(),
            ));
        }
        htlc.create_authorized_hashlock_spend(
            outpoint,
            input_value,
            &self.hashlock_privkey,
            &self.preimage,
            auth_secret,
            destination,
        )
    }
}

/// The maker role: sells on-chain BTC, learns the preimage from the taker's
/// on-chain claim and settles the held Lightning payment.
pub struct SwapOutMaker {
    ln: Arc<dyn LightningBackend>,
    timelock_pubkey: PublicKey,
    timelock_privkey: SecretKey,
    request: Option<SwapOutRequest>,
    htlc: Option<SwapHtlc>,
    /// The claim branch's authorization secret, released only once the maker
    /// is satisfied the swap can still complete.
    auth_secret: Option<[u8; 32]>,
}

impl SwapOutMaker {
    /// Creates a maker with a fresh timelock keypair.
    pub fn new(ln: Arc<dyn LightningBackend>) -> Self {
        let (timelock_pubkey, timelock_privkey) = generate_keypair();
        Self {
            ln,
            timelock_pubkey,
            timelock_privkey,
            request: None,
            htlc: None,
            auth_secret: None,
        }
    }

    /// The HTLC, available after [`SwapOutMaker::accept`].
    pub fn htlc(&self) -> Option<&SwapHtlc> {
        self.htlc.as_ref()
    }

    /// Releases the claim branch's authorization secret.
    ///
    /// A real maker calls this only once the funding is confirmed on the
    /// active chain, [`AUTH_FUNDING_DEPTH`] deep, and the held payment's
    /// claim deadline is at least
    /// [`POST_REFUND_SETTLE_WINDOW`] past `confirmation height + locktime`:
    /// after release the taker may claim at any moment until the refund is
    /// final. The decision itself lives in the maker server, not here. Until
    /// it is called the taker cannot satisfy the claim branch at all.
    pub fn authorize(&self) -> Result<[u8; 32], SwapError> {
        self.auth_secret
            .ok_or(SwapError::NotReady("authorize before accept"))
    }

    /// Accepts a swap request: creates the hold invoice for the taker's hash
    /// (over `amount + maker_fee`) and builds the HTLC from the agreed
    /// parameters. The maker never sees the preimage at this point.
    pub fn accept(&mut self, request: SwapOutRequest) -> Result<SwapOutAccept, SwapError> {
        if request.params.locktime > MAX_SWAP_OUT_LOCKTIME {
            return Err(SwapError::Validation(format!(
                "swap-out locktime {} exceeds {MAX_SWAP_OUT_LOCKTIME}",
                request.params.locktime
            )));
        }
        let mut auth_secret = [0u8; 32];
        bitcoin::secp256k1::rand::RngCore::fill_bytes(
            &mut bitcoin::secp256k1::rand::thread_rng(),
            &mut auth_secret,
        );
        let auth_hashvalue = Hash160::hash(&auth_secret);
        let invoice = self.ln.create_hold_invoice(
            request.payment_hash,
            super::types::InvoiceParams {
                amount_msat: Some(request.params.invoice_amount().to_sat() * 1000),
                description: "swap-out".to_string(),
                expiry_secs: 3600,
                // We only learn `P` from the taker's claim, and the claim
                // branch never expires, so the hold must outlast the refund
                // window. See `hold_cltv_delta`.
                min_final_cltv_expiry_delta: Some(hold_cltv_delta(request.params.locktime)),
            },
        )?;
        // Only now: a failed invoice must not leave a secret that no
        // accepted HTLC commits to.
        self.auth_secret = Some(auth_secret);
        self.htlc = Some(SwapHtlc::new_swap_out(
            &request.taker_hashlock_pubkey,
            &self.timelock_pubkey,
            &request.payment_hash,
            &auth_hashvalue,
            request.params.locktime,
        ));
        let accept = SwapOutAccept {
            auth_hashvalue,
            invoice: invoice.invoice,
            payment_hash: request.payment_hash,
            maker_timelock_pubkey: self.timelock_pubkey,
            locktime: request.params.locktime,
            min_confirmations: request.params.min_confirmations,
        };
        self.request = Some(request);
        Ok(accept)
    }

    /// Polls the backend for the taker's held payment. Returns `true` once
    /// the payment is parked at the maker's node — the signal that it is safe
    /// to fund the on-chain HTLC ([`SwapHtlc::address`], value
    /// [`SwapOutParams::amount`]) and announce it via [`HtlcFunded`].
    pub fn try_await_payment(&self) -> Result<bool, SwapError> {
        let request = self
            .request
            .as_ref()
            .ok_or(SwapError::NotReady("try_await_payment before accept"))?;
        while let Some(event) = self.ln.poll_event()? {
            if let LnEvent::PaymentClaimable {
                payment_hash: Some(hash),
                ..
            } = &event
            {
                if *hash == request.payment_hash {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Extracts the preimage from the taker's on-chain claim transaction and
    /// settles the held Lightning payment with it.
    pub fn settle_from_spend(&self, spend_tx: &Transaction) -> Result<Preimage, SwapError> {
        let request = self
            .request
            .as_ref()
            .ok_or(SwapError::NotReady("settle_from_spend before accept"))?;
        let htlc = self
            .htlc
            .as_ref()
            .ok_or(SwapError::NotReady("settle_from_spend before accept"))?;
        let preimage = htlc.extract_preimage(spend_tx).ok_or_else(|| {
            SwapError::Validation("transaction does not reveal the HTLC preimage".to_string())
        })?;
        if preimage.payment_hash() != request.payment_hash {
            return Err(SwapError::Validation(
                "revealed preimage does not match the payment hash".to_string(),
            ));
        }
        self.ln.claim_held_payment(&preimage)?;
        Ok(preimage)
    }

    /// Builds the signed refund transaction spending the HTLC through the
    /// timelock branch. Broadcastable only `locktime` blocks after the
    /// funding output confirms; used when the taker never claims.
    pub fn refund_tx(
        &self,
        outpoint: OutPoint,
        input_value: Amount,
        destination: ScriptBuf,
    ) -> Result<Transaction, SwapError> {
        let htlc = self
            .htlc
            .as_ref()
            .ok_or(SwapError::NotReady("refund_tx before accept"))?;
        htlc.create_timelock_spend(outpoint, input_value, &self.timelock_privkey, destination)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lightning::MockLightningBackend;

    fn test_params() -> SwapOutParams {
        SwapOutParams {
            amount: Amount::from_sat(50_000),
            maker_fee: Amount::from_sat(2_000),
            locktime: 30,
            min_confirmations: 1,
        }
    }

    /// The claim deadline LDK would report for a payment held at
    /// `paid_height` under an invoice requesting `requested` blocks, taking
    /// the least the sender may set: `expiry = height + requested`.
    fn worst_claim_deadline(paid_height: u32, requested: u16) -> u32 {
        paid_height + u32::from(requested) - LDK_HTLC_FAIL_BACK_BUFFER
    }

    /// The invariant the whole construction rests on: with the funding
    /// confirming inside its budget, the held payment is still settleable
    /// after the latest claim the authorization secret makes possible, which
    /// is the refund becoming final. And with no block to spare, so the
    /// hold does not lock the taker's payment longer than needed.
    #[test]
    fn hold_outlasts_the_refund_window_for_every_locktime() {
        let paid = 800_000;
        for locktime in [10, 30, 60, 144, MAX_SWAP_OUT_LOCKTIME] {
            let deadline = worst_claim_deadline(paid, hold_cltv_delta(locktime));
            let refund_opens = paid + FUNDING_CONF_BUDGET + u32::from(locktime);
            assert_eq!(
                deadline,
                refund_opens + POST_REFUND_SETTLE_WINDOW,
                "locktime {locktime}: the hold must reach exactly past the refund's finality"
            );
        }
    }

    /// The old fixed hold (43 blocks) fails the same invariant: its deadline
    /// is far inside the refund window, which is the loss this policy fixes.
    #[test]
    fn a_fixed_hold_would_expire_inside_the_refund_window() {
        let paid = 800_000;
        let refund_opens = paid + FUNDING_CONF_BUDGET + 144;
        assert!(worst_claim_deadline(paid, 43) < refund_opens);
    }

    #[test]
    fn the_longest_swap_out_hold_still_fits_a_default_route() {
        let total = |locktime: u16| {
            u32::from(hold_cltv_delta(locktime))
                + LDK_INVOICE_DELTA_SLACK
                + ROUTE_HOPS_CLTV_ALLOWANCE
        };
        assert!(total(MAX_SWAP_OUT_LOCKTIME) <= MAX_ROUTE_CLTV_EXPIRY_DELTA);
        assert!(total(MAX_SWAP_OUT_LOCKTIME + 1) > MAX_ROUTE_CLTV_EXPIRY_DELTA);
    }

    #[test]
    fn taker_route_bound_accepts_only_the_hold_the_swap_needs() {
        let locktime = 144;
        let hold = u64::from(hold_cltv_delta(locktime));
        let slack = u64::from(LDK_INVOICE_DELTA_SLACK);
        for delta in [hold, hold + slack] {
            assert_eq!(
                swap_out_route_cltv_bound(delta, locktime),
                Ok(delta as u32 + ROUTE_HOPS_CLTV_ALLOWANCE)
            );
        }
        // Too short: the maker could not authorize, and our payment would
        // sit held for nothing. Too long: our payment locked past need.
        assert!(swap_out_route_cltv_bound(hold - 1, locktime).is_err());
        assert!(swap_out_route_cltv_bound(hold + slack + 1, locktime).is_err());
        assert!(swap_out_route_cltv_bound(42, locktime).is_err());
        let too_long = MAX_SWAP_OUT_LOCKTIME + 1;
        assert!(swap_out_route_cltv_bound(u64::from(hold_cltv_delta(too_long)), too_long).is_err());
    }

    #[test]
    fn maker_requests_the_locktime_scaled_hold_and_taker_pays_within_it() {
        let ln = Arc::new(MockLightningBackend::new());
        let dyn_ln: Arc<dyn LightningBackend> = ln.clone();
        let mut taker = SwapOutTaker::new(Arc::clone(&dyn_ln), test_params());
        let mut maker = SwapOutMaker::new(dyn_ln);
        let accept = maker.accept(taker.make_request()).unwrap();
        assert_eq!(
            ln.last_hold_cltv_delta(),
            Some(hold_cltv_delta(test_params().locktime))
        );
        taker.on_accept(&accept).unwrap();
        taker.pay_invoice().unwrap();
        let encoded = u32::from(hold_cltv_delta(test_params().locktime)) + LDK_INVOICE_DELTA_SLACK;
        assert_eq!(
            ln.last_pay_cltv_bound(),
            Some(encoded + ROUTE_HOPS_CLTV_ALLOWANCE)
        );
    }

    #[test]
    fn maker_refuses_a_locktime_whose_hold_cannot_be_routed() {
        let ln: Arc<dyn LightningBackend> = Arc::new(MockLightningBackend::new());
        let params = SwapOutParams {
            locktime: MAX_SWAP_OUT_LOCKTIME + 1,
            ..test_params()
        };
        let taker = SwapOutTaker::new(Arc::clone(&ln), params);
        let mut maker = SwapOutMaker::new(ln);
        assert!(matches!(
            maker.accept(taker.make_request()),
            Err(SwapError::Validation(_))
        ));
        assert!(maker.authorize().is_err(), "a refused accept left a secret");
    }

    /// A failed retry must not swap out the secret the funded HTLC commits to.
    #[test]
    fn a_failed_accept_keeps_the_committed_secret() {
        let ln: Arc<dyn LightningBackend> = Arc::new(MockLightningBackend::new());
        let taker = SwapOutTaker::new(Arc::clone(&ln), test_params());
        let mut maker = SwapOutMaker::new(ln);
        let accept = maker.accept(taker.make_request()).unwrap();
        // Same hash again: the backend refuses a duplicate invoice.
        assert!(maker.accept(taker.make_request()).is_err());
        let secret = maker.authorize().unwrap();
        assert_eq!(Hash160::hash(&secret), accept.auth_hashvalue);
    }

    fn handshake() -> (SwapOutTaker, SwapOutMaker) {
        let ln: Arc<dyn LightningBackend> = Arc::new(MockLightningBackend::new());
        let mut taker = SwapOutTaker::new(Arc::clone(&ln), test_params());
        let mut maker = SwapOutMaker::new(ln);
        let accept = maker.accept(taker.make_request()).unwrap();
        taker.on_accept(&accept).unwrap();
        (taker, maker)
    }

    #[test]
    fn invoice_amount_includes_maker_fee() {
        assert_eq!(test_params().invoice_amount(), Amount::from_sat(52_000));
    }

    #[test]
    fn both_roles_build_the_same_htlc() {
        let (taker, maker) = handshake();
        assert_eq!(taker.htlc().unwrap(), maker.htlc().unwrap());
    }

    #[test]
    fn taker_rejects_tampered_accept() {
        let ln: Arc<dyn LightningBackend> = Arc::new(MockLightningBackend::new());
        let mut taker = SwapOutTaker::new(Arc::clone(&ln), test_params());
        let mut maker = SwapOutMaker::new(ln);
        let accept = maker.accept(taker.make_request()).unwrap();

        let mut wrong_hash = accept.clone();
        wrong_hash.payment_hash = Preimage([0x99; 32]).payment_hash();
        assert!(matches!(
            taker.on_accept(&wrong_hash),
            Err(SwapError::Validation(_))
        ));

        let mut wrong_locktime = accept.clone();
        wrong_locktime.locktime += 1;
        assert!(matches!(
            taker.on_accept(&wrong_locktime),
            Err(SwapError::Validation(_))
        ));

        taker.on_accept(&accept).unwrap();
    }

    #[test]
    fn settle_from_spend_learns_and_verifies_preimage() {
        let (taker, maker) = handshake();
        // Taker pays the hold invoice; maker sees the held payment.
        taker.pay_invoice().unwrap();
        assert!(maker.try_await_payment().unwrap());

        let auth_secret = maker.authorize().unwrap();
        let claim = taker
            .claim_tx(
                OutPoint::default(),
                Amount::from_sat(50_000),
                &auth_secret,
                ScriptBuf::new(),
            )
            .unwrap();
        let learned = maker.settle_from_spend(&claim).unwrap();

        // A secret that does not match the commitment is refused up front,
        // rather than producing a claim the script would reject.
        assert!(taker
            .claim_tx(
                OutPoint::default(),
                Amount::from_sat(50_000),
                &[0xEEu8; 32],
                ScriptBuf::new(),
            )
            .is_err());
        assert_eq!(learned, taker.preimage());

        // A refund spend carries no preimage and must be rejected.
        let refund = maker
            .refund_tx(
                OutPoint::default(),
                Amount::from_sat(50_000),
                ScriptBuf::new(),
            )
            .unwrap();
        assert!(matches!(
            maker.settle_from_spend(&refund),
            Err(SwapError::Validation(_))
        ));
    }

    #[test]
    fn verify_htlc_checks_script_value_and_confirmations() {
        let (taker, _maker) = handshake();
        let htlc = taker.htlc().unwrap();
        let good = TxOut {
            value: test_params().amount,
            script_pubkey: htlc.script_pubkey().unwrap(),
        };
        let funded = HtlcFunded {
            outpoint: OutPoint::default(),
            value: test_params().amount,
        };
        taker.verify_htlc(&funded, &good, 1).unwrap();
        assert!(matches!(
            taker.verify_htlc(&funded, &good, 0),
            Err(SwapError::Validation(_))
        ));

        let short = TxOut {
            value: test_params().amount - Amount::from_sat(1),
            script_pubkey: htlc.script_pubkey().unwrap(),
        };
        let short_funded = HtlcFunded {
            outpoint: OutPoint::default(),
            value: short.value,
        };
        assert!(matches!(
            taker.verify_htlc(&short_funded, &short, 1),
            Err(SwapError::Validation(_))
        ));
    }
}
