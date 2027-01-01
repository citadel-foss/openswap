//! Taker-side driver for Lightning submarine swaps.
//!
//! Both directions run over a single maker connection using the standard
//! hello/offer handshake followed by the `Lightning` message family. The
//! maker is chosen explicitly or from the offerbook (first good maker whose
//! offer advertises Lightning terms covering the amount).
//!
//! A third flow, [`Taker::lightning_swap_routed`], chains the two through
//! *two* makers: the taker pays on-chain to maker 1, maker 1 forwards over
//! Lightning to maker 2, and maker 2 pays the taker back on-chain. The taker
//! needs no Lightning node of its own for that one — Lightning is purely the
//! makers' settlement rail.
//!
//! Crash safety: an [`LnPendingSwap`] record is written to the (encrypted)
//! wallet store before any value is committed, and removed when the swap
//! resolves. [`Taker::recover_lightning_swaps`] spends whatever those
//! records can still claim — the hashlock branch when the preimage is ours
//! (swap-out), the timelock branch otherwise (swap-in refund).
//!
//! A swap-out record outlives the claim's broadcast: it goes only once a
//! spend of the HTLC confirms. Until then recovery rebroadcasts the claim
//! and replaces it at a higher fee if it lingers, since an evicted claim
//! would leave the maker free to refund after the preimage was revealed.

#[cfg(feature = "integration-test")]
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bitcoin::{
    hashes::Hash as _,
    secp256k1::rand::{rngs::OsRng, RngCore},
    Amount, OutPoint, Txid,
};

use crate::{
    bip324_stream::PeerStream,
    lightning::{
        invoice::{invoice_demands, unix_now, verify_invoice, window_for_confirmations},
        swap::{
            htlc_funding_feerate, htlc_spend_feerate, pending_htlc_spend, spend_at_estimate,
            SwapHtlc,
        },
        swap_out::{
            swap_out_route_cltv_bound, CLAIM_CONF_BUDGET, FUNDING_CONF_BUDGET,
            MAX_SWAP_OUT_LOCKTIME, ROUTE_HOPS_CLTV_ALLOWANCE,
        },
        Preimage,
    },
    protocol::{
        common_messages::{GetOffer, MakerToTakerMessage, Offer, TakerToMakerMessage},
        features::{choose_pins, unmet_for_swap},
        lightning_messages::{
            LightningMakerMessage, LightningOffer, LightningTakerMessage, LnHtlcFunded,
            LnSwapInRequest, LnSwapOutAuthRequest, LnSwapOutClaimed, LnSwapOutPaid,
            LnSwapOutRequest, SWAP_OUT_UNPAID_REASON,
        },
        Hash160,
    },
    utill::{fee_at_rate_sats, funding_tx_vsize, generate_keypair},
    wallet::{
        funding::SplitPlan, AddressType, AnyBlockchain, Blockchain, LnClaimBroadcast, LnPendingSwap,
    },
    watch_tower::watcher::WatcherEvent,
};

use super::{api::Taker, error::TakerError, offers::OfferAndAddress};

// Only the direct swaps, which run over the taker's own Lightning node, need
// these; a `lightning-core` build (routed swaps only) has no node.
#[cfg(feature = "lightning")]
use super::api::TakerInitConfig;
#[cfg(feature = "lightning")]
use crate::lightning::{InvoiceParams, LightningBackend, LnEvent};
use bitcoin::hashes::sha256;
#[cfg(feature = "lightning")]
use std::sync::Arc;

/// Bound on every wait for a maker message or Lightning event.
#[cfg(feature = "lightning")]
const LN_STEP_TIMEOUT: Duration = Duration::from_secs(300);

/// Safety margin (blocks) added over the invoice CLTV delta when deriving
/// the default swap-in locktime.
const CLTV_SAFETY_MARGIN: u16 = 12;

/// Default headroom over the CLTV floor for the swap-in refund locktime.
///
/// A payment of someone else's invoice needs more than this; see
/// [`routable_pay_locktime`].
#[cfg(feature = "lightning")]
const DEFAULT_LOCKTIME_HEADROOM: u16 = 48;

/// Default swap-out refund locktime (maker's branch) in blocks.
const DEFAULT_SWAP_OUT_LOCKTIME: u16 = 144;

/// Extra blocks the first hop's refund gets in a routed swap, over the later
/// of the second hop's refund and the route the first maker pays over (the
/// second maker's hold plus a forwarding allowance, plus
/// [`CLTV_SAFETY_MARGIN`]). The hop we fund must stay locked until after the
/// hop we claim from has resolved, or we could be refunded on one leg while
/// still exposed on the other; the margin also covers the first maker's wait
/// for our funding to confirm, which eats into its payment budget.
const ROUTED_HOP_TIMELOCK_MARGIN: u16 = 48;

/// How long to listen for an early rejection from the first maker before
/// assuming it accepted and is working on the payment.
const EARLY_REJECT_WINDOW: Duration = Duration::from_secs(5);

/// Blocks a swap-out claim may stay unconfirmed, counted from the tip it was
/// built at, before recovery replaces it with one paying more.
const CLAIM_BUMP_INTERVAL: u64 = 3;

/// Highest feerate (sat/vB) a replacement claim is built at.
const MAX_CLAIM_FEE_RATE: f64 = 500.0;

/// Blocks a first swap-out claim needs between the tip and the opening of the
/// maker's refund branch; see [`claim_window_open`]. The maker sizes its
/// swap-out admission floor on the same shared constant, so the two cannot
/// drift apart.
const CLAIM_REFUND_HEADROOM: u64 = crate::lightning::swap_out::CLAIM_REFUND_HEADROOM as u64;

/// How often the wait for a swap-out claim to confirm checks the tip.
const CLAIM_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// How long the taker keeps re-asking a maker whose authorization refusal
/// says to ask again (see
/// [`SWAP_OUT_AUTH_RETRY_REASON`](crate::protocol::lightning_messages::SWAP_OUT_AUTH_RETRY_REASON)).
/// Such a refusal means the chain moved under the maker's checks, which
/// settles within a block or two; anything longer is a maker stalling.
const AUTH_RETRY_WINDOW: Duration = Duration::from_secs(120);

/// Pause between authorization requests after a retryable refusal.
const AUTH_RETRY_PAUSE: Duration = Duration::from_secs(2);

/// How long to wait for a maker's closing `SwapOutComplete` after our claim
/// is broadcast. The acknowledgment is a courtesy: the claim's outcome is
/// settled on-chain, and waiting on a maker that never answers would hold
/// back the monitoring that rebroadcasts and fee-bumps the claim.
const CLOSING_NOTICE_WAIT: Duration = Duration::from_secs(30);

/// Longest a receive waits for someone to pay the maker's invoice, whatever
/// expiry that invoice carries. A wait this side of an hour costs only
/// patience -- nothing is committed until the payment arrives -- but it
/// holds one of the maker's few concurrent swap slots, so it is not ours to
/// extend indefinitely.
const MAX_PAYER_WAIT: Duration = Duration::from_secs(3600);

/// How long a single prompt waits for the maker's answer.
///
/// The maker looks for the payment for its own inline timeout (120s) before
/// answering, and when it finds one it then funds the HTLC, registers a
/// watch, broadcasts and syncs its wallet -- all before the reply goes out.
/// So the budget is that wait plus room for the funding work, not a round
/// trip. It deliberately outlasts the payer deadline too, so a
/// `SwapOutFunded` sent just as the wait ends is still read rather than
/// dropped on a maker that has already funded.
const MAKER_LOOK_ALLOWANCE: Duration = Duration::from_secs(300);

/// Consecutive failed prompts before the wait gives up. One is ordinary --
/// a slow maker, a Tor hiccup -- and the retry is what recovers a reply
/// lost after the maker had already funded. A run of them is a connection
/// that is not coming back.
const PAYER_PROMPT_ATTEMPTS: u32 = 6;

/// Margin between the end of the payer wait and the maker's own deadline for
/// forgetting the swap. Without it the last prompt races that deadline and
/// the ordinary timeout surfaces as "the maker stopped serving this swap".
const PAYER_WAIT_MARGIN: Duration = Duration::from_secs(180);

/// Shortest window a payer can be given and still be expected to pay: the
/// invoice has to reach them and they have to act on it.
const MIN_PAYER_WINDOW: Duration = Duration::from_secs(120);

/// Pause between prompts to the maker to look for the payment. Short
/// relative to the maker's own wait for the event, which is what actually
/// spans the gap between prompts.
const PAYER_POLL_PAUSE: Duration = Duration::from_secs(5);

/// How long a payment waits for the maker to take the HTLC once the funding
/// has confirmed. The maker pays as soon as it sees that confirmation and
/// sweeps as soon as the payment settles, so this bounds those two steps
/// rather than any wait for a block.
const PAYMENT_PROOF_WAIT: Duration = Duration::from_secs(600);

/// How often that wait asks the watcher about the funded HTLC.
const PAYMENT_PROOF_POLL: Duration = Duration::from_secs(2);

/// Hard ceiling on a maker's fee, as a percentage of the swap amount.
///
/// `advertised_fee` alone is no protection: its inputs come from the
/// maker's own offer, so the maker sets both the ceiling and the charge.
/// This is the bound the taker applies regardless of what was advertised.
const MAX_FEE_PERCENT: u64 = 5;

/// Parameters of a Lightning submarine swap.
#[derive(Debug, Clone)]
pub struct LnSwapParams {
    /// Swap amount (what the taker receives).
    pub amount: Amount,
    /// Maker address; `None` picks the first suitable maker from the
    /// offerbook.
    pub maker_address: Option<String>,
    /// On-chain refund locktime override (blocks, CSV).
    pub locktime: Option<u16>,
    /// Confirmations required on the HTLC funding output.
    pub min_confirmations: u32,
}

/// Outcome of a completed Lightning swap.
#[derive(Debug, Clone)]
pub struct LnSwapReport {
    /// Swap identifier (hex payment hash).
    pub swap_id: String,
    /// Maker that served the swap.
    pub maker: String,
    /// Swap amount.
    pub amount: Amount,
    /// Fee paid to the maker.
    pub fee: Amount,
    /// The on-chain HTLC funding outpoint.
    pub funding_outpoint: OutPoint,
    /// The taker's on-chain claim (swap-out only).
    pub claim_txid: Option<Txid>,
    /// Whether that claim has confirmed. Meaningful only alongside a
    /// `claim_txid`: a flow with no claim of its own reports `false`.
    ///
    /// A claim still in the mempool can be replaced, or lose to the maker's
    /// refund, so a report carrying one is not yet a payment received. The
    /// record stays until a spend confirms either way, and recovery keeps
    /// the claim alive meanwhile.
    pub claim_confirmed: bool,
}

/// Parameters of a routed (two-maker) Lightning swap.
#[derive(Debug, Clone)]
pub struct LnRoutedSwapParams {
    /// On-chain amount the taker receives back from the second maker. The
    /// taker funds this plus both makers' fees.
    pub amount: Amount,
    /// First maker: receives the taker's on-chain funds and forwards over
    /// Lightning. `None` picks one from the offerbook.
    pub first_maker: Option<String>,
    /// Second maker: receives Lightning and funds the taker's on-chain
    /// payout. `None` picks one from the offerbook.
    pub second_maker: Option<String>,
    /// Refund locktime of the second hop, in blocks. The first hop's is
    /// longer: it must also outlast the second maker's Lightning hold, which
    /// itself outlasts this locktime.
    pub locktime: Option<u16>,
    /// Confirmations required on each HTLC funding output.
    pub min_confirmations: u32,
}

/// One outstanding Lightning swap, as [`Taker::list_lightning_swaps`]
/// reports it.
///
/// Carries no key material: the preimage and the maker's authorization
/// secret appear only as whether they are held, since those are what decide
/// whether recovery can claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LnSwapStatus {
    /// The swap id. A routed swap keeps two records, suffixed `-in` and
    /// `-out`, one per hop.
    pub swap_id: String,
    /// `swap-in` when we funded the HTLC and the refund branch is ours,
    /// `swap-out` when we claim it with the preimage.
    pub direction: String,
    /// Relative locktime (blocks, CSV) of the refund branch.
    pub locktime: u16,
    /// The HTLC funding outpoint, once known. `None` means nothing was ever
    /// committed on-chain for this record, so recovery can simply drop it.
    pub funding_outpoint: Option<String>,
    /// The HTLC funding value in satoshis, once known.
    pub value_sat: Option<u64>,
    /// Whether we hold the preimage, which a swap-out claim needs.
    pub holds_preimage: bool,
    /// Whether the maker has released its authorization secret. Without it a
    /// swap-out whose script commits to the secret cannot be claimed, so it
    /// can only end in the maker's refund. A record from before authorized
    /// claims holds a preimage-only script, which recovery claims without it.
    pub claim_authorized: bool,
}

/// Outcome of a completed routed swap.
#[derive(Debug, Clone)]
pub struct LnRoutedSwapReport {
    /// Swap identifier (hex payment hash), shared by both hops.
    pub swap_id: String,
    /// Maker that took the on-chain funds and paid over Lightning.
    pub first_maker: String,
    /// Maker that received Lightning and paid out on-chain.
    pub second_maker: String,
    /// Total on-chain amount the taker committed (amount + both fees).
    pub sent: Amount,
    /// On-chain amount the taker received back.
    pub received: Amount,
    /// Fee charged by the first maker.
    pub first_fee: Amount,
    /// Fee charged by the second maker.
    pub second_fee: Amount,
    /// Outpoint the taker funded for the first hop.
    pub funding_outpoint: OutPoint,
    /// The taker's claim of the second hop's HTLC.
    pub claim_txid: Txid,
    /// Whether that claim has confirmed. A claim still in a mempool can be
    /// replaced or lose to the maker's refund, so the swap is not finished
    /// while this is `false`.
    pub claim_confirmed: bool,
}

/// Parameters of a Lightning payment funded with on-chain coins.
#[derive(Debug, Clone)]
pub struct LnPayParams {
    /// The BOLT11 invoice to pay. The amount and the payment hash the swap
    /// locks on are the invoice's to state, so neither is passed alongside
    /// it.
    pub invoice: String,
    /// Maker address; `None` picks the first suitable maker from the
    /// offerbook.
    pub maker_address: Option<String>,
    /// On-chain refund locktime override (blocks, CSV).
    pub locktime: Option<u16>,
    /// Confirmations required on the HTLC funding output.
    pub min_confirmations: u32,
}

/// Outcome of a Lightning payment funded with on-chain coins.
#[derive(Debug, Clone)]
pub struct LnPayReport {
    /// Swap identifier, which is the invoice's payment hash.
    pub swap_id: String,
    /// Maker that paid the invoice.
    pub maker: String,
    /// What the invoice asked for, which is what the payee receives.
    pub amount: Amount,
    /// Fee the maker charged, funded on top of the amount.
    pub fee: Amount,
    /// The on-chain HTLC funding outpoint.
    pub funding_outpoint: OutPoint,
    /// The preimage the maker published on-chain to take the HTLC: the
    /// invoice's proof of payment.
    ///
    /// `None` when no sweep had been seen by the time the command returned.
    /// That is not the payment failing — the maker may be about to sweep, or
    /// may have swept where we could not read it — so the record is kept
    /// either way, and `ln-recover` refunds it only if the locktime passes
    /// with the HTLC still unspent.
    pub preimage: Option<[u8; 32]>,
    /// The maker's sweep of the HTLC, once seen.
    pub sweep_txid: Option<Txid>,
}

/// Parameters of an on-chain payout taken from a Lightning payer.
#[derive(Debug, Clone)]
pub struct LnReceiveParams {
    /// On-chain amount to receive. The payer is asked for this plus the
    /// maker's fee.
    pub amount: Amount,
    /// Maker address; `None` picks the first suitable maker from the
    /// offerbook.
    pub maker_address: Option<String>,
    /// On-chain refund locktime override (blocks, CSV).
    pub locktime: Option<u16>,
    /// Confirmations required on the HTLC funding output.
    pub min_confirmations: u32,
    /// Longest to wait for a payer, and at most an hour whatever is asked
    /// for here.
    ///
    /// The wait that results is shorter again: it ends a few minutes before
    /// the maker's invoice expires, since the maker forgets an unpaid swap
    /// on a clock that started before this one. A value leaving a payer
    /// under two minutes to act is refused rather than honoured.
    pub wait: Option<Duration>,
}

/// The invoice a payer must settle for the taker to be paid on-chain,
/// handed to the caller as soon as the maker has written it.
#[derive(Debug, Clone)]
pub struct LnReceiveInvoice {
    /// Swap identifier (hex payment hash).
    pub swap_id: String,
    /// The maker's hold invoice, for the payer.
    pub invoice: String,
    /// On-chain amount the taker receives.
    pub amount: Amount,
    /// Fee the maker charges, which the payer covers on top of `amount`.
    pub fee: Amount,
    /// How long the payer has: the shorter of the invoice's own expiry and
    /// how long this call will wait for them. Reporting the invoice's
    /// window alone would promise a payer time the taker will not sit
    /// through -- and for an invoice with no expiry at all it would promise
    /// an absurdity.
    pub payable_for: Duration,
}

#[cfg(feature = "lightning")]
/// Builds the taker's Lightning backend from config. Shared with the maker
/// so a fix to one reaches both.
pub(crate) fn init_lightning_backend(
    config: &TakerInitConfig,
    network: bitcoin::Network,
) -> Option<Arc<dyn LightningBackend>> {
    crate::lightning::backend_from_settings(
        config.ldk_server_url.as_ref(),
        config.ldk_api_key_path.as_ref(),
        config.ldk_tls_cert_path.as_ref(),
        network,
    )
}

/// The maker's advertised fee for this amount; the accepted fee must not
/// exceed it. Must mirror the maker's own formula.
///
/// The percentage is peer-supplied, so the arithmetic is done in a way that
/// cannot produce a negative, NaN, or wrapped result: a nonsensical offer
/// yields a fee the caller will reject rather than a panic.
fn advertised_fee(offer: &LightningOffer, amount: Amount) -> Amount {
    let pct = if offer.amount_relative_fee_pct.is_finite() {
        offer.amount_relative_fee_pct.max(0.0)
    } else {
        f64::INFINITY
    };
    let relative = amount.to_sat() as f64 * pct / 100.0;
    let total = offer.base_fee as f64 + relative;
    if !total.is_finite() || total < 0.0 || total > u64::MAX as f64 {
        return Amount::MAX_MONEY;
    }
    Amount::from_sat(total.ceil() as u64)
}

/// The most this taker will pay a maker for a swap of `amount`, whatever
/// the offer says.
fn max_acceptable_fee(amount: Amount) -> Amount {
    Amount::from_sat(amount.to_sat().saturating_mul(MAX_FEE_PERCENT) / 100)
}

/// Rejects a quoted fee that exceeds either the maker's own advertised
/// terms or this taker's hard ceiling.
fn check_fee(quoted: Amount, advertised: Amount, amount: Amount) -> Result<(), TakerError> {
    if quoted > advertised {
        return Err(general(format!(
            "maker fee {quoted} exceeds its advertised {advertised}"
        )));
    }
    let ceiling = max_acceptable_fee(amount);
    if quoted > ceiling {
        return Err(general(format!(
            "maker fee {quoted} exceeds {MAX_FEE_PERCENT}% of the swap amount ({ceiling})"
        )));
    }
    Ok(())
}

/// Satoshis as millisatoshis. A swap amount large enough to overflow the
/// conversion is rejected rather than wrapped into a small one.
fn msat(amount: Amount) -> Result<u64, TakerError> {
    amount
        .to_sat()
        .checked_mul(1000)
        .ok_or_else(|| general(format!("{amount} is too large to express in millisatoshis")))
}

/// Whether `maker` advertises Lightning terms that serve `amount` in this
/// direction.
fn serves_lightning(maker: &OfferAndAddress, swap_in: bool, amount: Amount) -> bool {
    maker.offer.lightning.is_some_and(|ln| {
        let (served, max_size) = ln.direction_limits(swap_in);
        served && amount.to_sat() >= ln.min_size && amount.to_sat() <= max_size
    })
}

/// The first of `makers` that serves `amount` in this direction, skipping
/// the maker at `exclude`.
fn pick_lightning_maker(
    makers: &[OfferAndAddress],
    swap_in: bool,
    amount: Amount,
    exclude: Option<&str>,
) -> Option<String> {
    makers
        .iter()
        .filter(|maker| serves_lightning(maker, swap_in, amount))
        .map(|maker| maker.address.to_string())
        .find(|address| Some(address.as_str()) != exclude)
}

/// The first of `makers` that can take a routed swap's second hop for
/// `amount` and leave a different maker for the first hop. With `first`
/// given, that maker takes the first hop and is skipped here. Otherwise
/// some other maker must serve the swap-in of `amount` plus this maker's
/// advertised fee.
fn pick_routed_second_maker(
    makers: &[OfferAndAddress],
    amount: Amount,
    first: Option<&str>,
) -> Option<String> {
    makers
        .iter()
        .filter(|maker| serves_lightning(maker, false, amount))
        .filter_map(|maker| Some((maker.address.to_string(), maker.offer.lightning?)))
        .find(|(address, offer)| match first {
            Some(first) => first != address,
            None => amount
                .checked_add(advertised_fee(offer, amount))
                .and_then(|middle| pick_lightning_maker(makers, true, middle, Some(address)))
                .is_some(),
        })
        .map(|(address, _)| address)
}

/// `amount + fee`, rejected rather than panicking on overflow. The fee is
/// bounded by `check_fee` first, so this only fires on an absurd amount.
fn total_with_fee(amount: Amount, fee: Amount) -> Result<Amount, TakerError> {
    amount
        .checked_add(fee)
        .ok_or_else(|| general(format!("{amount} plus a fee of {fee} overflows")))
}

/// The refund locktime a payment of someone else's invoice needs for the
/// maker to be able to route it at all.
///
/// The maker bounds the whole payment's route at what is left of this
/// locktime, less its own safety margin. A route costs the invoice's final
/// delta *plus* the forwarding delta of every node between the maker and the
/// payee, and paying a stranger means there is at least one such node -- so
/// a locktime sized only for the final delta leaves a budget no route fits.
/// The payment then fails after the on-chain HTLC is funded, which is the
/// worst moment for it to fail: there is nothing to do but wait out the
/// refund.
///
/// Sized from the same allowance a routed swap budgets for the hops between
/// its makers, plus the confirmations the maker waits through before it pays
/// (that wait comes out of the same window) and the margin it keeps.
fn routable_pay_locktime(cltv_delta: u16) -> Result<u16, TakerError> {
    let allowance = <u16 as std::convert::TryFrom<u32>>::try_from(
        ROUTE_HOPS_CLTV_ALLOWANCE + FUNDING_CONF_BUDGET,
    )
    .ok()
    .and_then(|hops| hops.checked_add(CLTV_SAFETY_MARGIN));
    allowance
        .and_then(|allowance| cltv_delta.checked_add(allowance))
        .ok_or_else(|| {
            general(format!(
                "invoice cltv delta {cltv_delta} leaves no room for a locktime a route could fit"
            ))
        })
}

/// An invoice's final CLTV delta as a locktime-sized value. The wire
/// locktime is a `u16`, so a delta that does not fit cannot be covered by
/// any locktime we could send. Reject it rather than truncate: `as u16`
/// turns 65,536 into 0, which then passes every check below it.
fn cltv_delta_blocks(delta: u64) -> Result<u16, TakerError> {
    if delta > u16::MAX as u64 {
        return Err(general(format!(
            "invoice cltv delta {delta} exceeds the largest locktime this protocol can express"
        )));
    }
    Ok(delta as u16)
}

/// One status per recovery record, sorted by swap id.
fn ln_swap_statuses(
    records: &std::collections::HashMap<String, LnPendingSwap>,
) -> Vec<LnSwapStatus> {
    let mut swaps: Vec<_> = records
        .iter()
        .map(|(swap_id, record)| LnSwapStatus {
            swap_id: swap_id.clone(),
            direction: if record.is_swap_in {
                "swap-in".to_string()
            } else {
                "swap-out".to_string()
            },
            locktime: record.locktime,
            funding_outpoint: record.outpoint.map(|outpoint| outpoint.to_string()),
            value_sat: record.value.map(|value| value.to_sat()),
            // The secrets themselves stay in the wallet; what a caller
            // needs is whether recovery can act, and on which branch.
            holds_preimage: record.preimage.is_some(),
            claim_authorized: record.auth_secret.is_some(),
        })
        .collect();
    // A HashMap iterates arbitrarily; sort so repeated calls agree.
    swaps.sort_by(|a, b| a.swap_id.cmp(&b.swap_id));
    swaps
}

fn general(msg: impl Into<String>) -> TakerError {
    TakerError::General(msg.into())
}

/// Builds the claim of a swap-out HTLC at `fee_rate`: the authorized claim
/// when the record holds the maker's secret, otherwise the preimage-only one
/// an older script takes.
fn build_swap_out_claim(
    htlc: &SwapHtlc,
    record: &LnPendingSwap,
    preimage: &Preimage,
    (outpoint, value): (OutPoint, Amount),
    destination: bitcoin::ScriptBuf,
    fee_rate: f64,
) -> Result<bitcoin::Transaction, TakerError> {
    match record.auth_secret {
        Some(auth_secret) => htlc.create_authorized_hashlock_spend_at(
            outpoint,
            value,
            &record.privkey,
            preimage,
            &auth_secret,
            destination,
            fee_rate,
        ),
        None => htlc.create_hashlock_spend_at(
            outpoint,
            value,
            &record.privkey,
            preimage,
            destination,
            fee_rate,
        ),
    }
    .map_err(|e| general(format!("claim build: {e}")))
}

/// The feerate a lingering claim at `current` is replaced at, or `None` when
/// it already pays the most a claim may.
///
/// Doubling clears BIP 125's incremental-relay rule with room to spare at
/// every rate from 1 sat/vB up.
fn next_claim_fee_rate(current: f64) -> Option<f64> {
    let next = (current * 2.0).min(MAX_CLAIM_FEE_RATE);
    (next > current).then_some(next)
}

/// The feerate a lingering `claim` is replaced at on a pass at `tip`, or
/// `None` when it already pays the most a claim may.
///
/// Each step goes up from the higher of what the claim pays and the last
/// replacement tried and refused, so a node that refuses one rate (its
/// floor rose, say) is offered the next on a later block, up to
/// [`MAX_CLAIM_FEE_RATE`]; without that, every pass would start again from
/// the claim's own rate and offer the same refused replacement forever.
/// Within the block a refusal happened in, that rate is tried again, as a
/// refusal can be passing.
fn replacement_fee_rate(claim: &LnClaimBroadcast, tip: u64) -> Option<f64> {
    match claim.attempted {
        Some((rate, at)) if rate > claim.fee_rate => {
            if tip > at {
                // At the cap, the cap is offered again.
                next_claim_fee_rate(rate).or(Some(rate))
            } else {
                Some(rate)
            }
        }
        _ => next_claim_fee_rate(claim.fee_rate),
    }
}

/// Least a replacement claim must pay over the one it replaces, sat/vB.
/// Bitcoin Core's default `incrementalrelayfee` is 1 sat/vB (0.1 since
/// v28), and a replacement of the same size meets BIP 125 by paying that
/// much more per vbyte.
const MIN_CLAIM_RATE_STEP: f64 = 1.0;

/// The rate a claim replacement is built at when `proposed`, costing
/// `proposed_fee` sats, would spend more than `cap` sats: the highest rate
/// whose fee stays under `cap` (fees scale with the rate, at a fixed size),
/// rounded down to 0.1 sat/vB. `None` if that is not at least
/// [`MIN_CLAIM_RATE_STEP`] above `current`, the rate the claim on record
/// pays, so no valid replacement fits the cap.
fn capped_claim_rate(proposed: f64, proposed_fee: u64, cap: u64, current: f64) -> Option<f64> {
    if proposed_fee <= cap {
        return Some(proposed);
    }
    let clamped = (proposed * cap as f64 / proposed_fee as f64 * 10.0).floor() / 10.0;
    (clamped >= current + MIN_CLAIM_RATE_STEP).then_some(clamped)
}

/// The refund-proximity rule for a first swap-out claim: send it only while
/// the maker's refund branch opens more than [`CLAIM_REFUND_HEADROOM`] blocks
/// after the tip (`CLAIM_CONF_BUDGET` for the claim to confirm, plus
/// `SETTLE_MARGIN`).
///
/// A claim publishes the preimage the moment it is broadcast. A maker that
/// releases its secret late, or a claim that confirms slowly, can leave the
/// refund branch open while that claim is still in the mempool: the maker
/// then refunds and, holding the preimage, also settles our held payment,
/// and we lose both sides.
///
/// Withholding the claim instead costs only time. Without the preimage the
/// maker can settle nothing, so when it refunds our held payment fails back.
/// The rule therefore yields only where the preimage can no longer hurt us,
/// because there withholding would be pointless:
///
/// - A claim already broadcast (the record holds one the backend accepted,
///   see [`LnClaimBroadcast::sent`]) has made the preimage public, so it is
///   kept alive whatever the window, and replaced at a higher fee if it
///   lingers. Refusing then would hand the maker the HTLC as well as the
///   payment.
/// - Our own payment has settled (the maker already knows the preimage) or
///   failed for good (the preimage settles nothing). Claiming risks only a
///   fee. A routed swap's hop 2 has no payment of our own to look at, so
///   only the window applies there.
///
/// With the funding's confirmation height unknown (not on the active chain)
/// the window cannot be shown open, so the claim is withheld.
///
/// The record keeps the maker's secret either way, so recovery sends the
/// claim if one of the exceptions comes to apply, and forgets the record
/// once the maker's refund confirms.
fn claim_window_open(confirmed_at: u64, locktime: u16, tip: u64) -> bool {
    confirmed_at.saturating_add(locktime as u64) > tip.saturating_add(CLAIM_REFUND_HEADROOM)
}

/// The refund-proximity rule of [`claim_window_open`] for a first claim of
/// a swap-out with refund `locktime` funded at `funding`, read at the
/// decision point: the funding's confirmation height first, then the tip.
///
/// Read the other way round, a block mined during the height lookup would
/// leave the check on a tip lower than the current one, and admit a claim
/// with less headroom than the rule allows. Returns the tip it decided at,
/// and why the claim must wait, if it must.
fn refund_headroom_check(
    chain: &AnyBlockchain,
    locktime: u16,
    funding: &OutPoint,
) -> Result<(u64, Option<String>), TakerError> {
    let confirmed_at = chain.tx_block_height(&funding.txid)?;
    let tip = chain.get_block_count()?;
    let reason = match confirmed_at {
        Some(at) if claim_window_open(at, locktime, tip) => return Ok((tip, None)),
        Some(at) => format!(
            "the maker's refund opens at block {} (funding confirmed at {at} + locktime \
             {locktime}), not more than {CLAIM_REFUND_HEADROOM} blocks after the tip {tip}, so \
             a claim could lose the race and reveal the preimage for nothing",
            at.saturating_add(locktime as u64),
        ),
        None => "the funding is not confirmed on the active chain, so when the maker's \
                 refund opens is unknown"
            .to_string(),
    };
    Ok((tip, Some(reason)))
}

/// Why the maker can no longer gain from learning the preimage, judged by
/// the outcome of our payment to `payment_hash`: `"settled"` or `"failed"`,
/// or `None` while the payment may still settle. See [`claim_window_open`].
///
/// A settlement counts only with a preimage that hashes to `payment_hash`:
/// that is the proof we check ourselves, rather than the backend's word.
///
/// A fixed word, never the outcome itself: a settled outcome carries the
/// preimage, and the reason goes to the log.
#[cfg(feature = "lightning")]
fn preimage_harmless_because(
    outcome: &crate::lightning::PaymentOutcome,
    payment_hash: &sha256::Hash,
) -> Option<&'static str> {
    use crate::lightning::PaymentOutcome;
    match outcome {
        PaymentOutcome::Settled(preimage) if preimage.payment_hash() == *payment_hash => {
            Some("settled")
        }
        PaymentOutcome::Settled(_) => None,
        PaymentOutcome::Failed => Some("failed"),
        PaymentOutcome::Pending | PaymentOutcome::NotFound => None,
    }
}

/// Asks for a swap-out's authorization secret through `ask`, asking again
/// while the maker refuses with a retryable reason, until `deadline`.
///
/// `ask(reconnect, deadline)` sends one `SwapOutAuthRequest` and returns the
/// reply, all of it (reconnecting, sending, reading the whole reply) by
/// `deadline`; `reconnect` asks for a fresh connection first, after a failed
/// exchange on a retry. Returns the secret, or the reason of a final
/// refusal; any other reply, or a failed first exchange, is an error.
///
/// Whether to try again is decided after each exchange, so one that used up
/// the window is not followed by a pause and another request.
fn authorize_with_retries(
    swap_id: &str,
    deadline: Instant,
    pause: Duration,
    mut ask: impl FnMut(bool, Instant) -> Result<LightningMakerMessage, TakerError>,
) -> Result<Result<[u8; 32], String>, TakerError> {
    let mut reconnect = false;
    let mut retrying = false;
    loop {
        let reply = ask(reconnect, deadline);
        let can_retry = Instant::now() + pause < deadline;
        match reply {
            Ok(LightningMakerMessage::SwapOutAuthorized(auth)) if auth.swap_id == swap_id => {
                return Ok(Ok(auth.auth_secret))
            }
            Ok(LightningMakerMessage::Reject(reject))
                if can_retry
                    && reject.reason
                        == crate::protocol::lightning_messages::SWAP_OUT_AUTH_RETRY_REASON =>
            {
                log::info!(
                    "swap-out {swap_id}: maker asked us to repeat the authorization request: {}",
                    reject.reason
                );
                reconnect = false;
            }
            Ok(LightningMakerMessage::Reject(reject)) => return Ok(Err(reject.reason)),
            Ok(other) => return Err(general(format!("expected SwapOutAuthorized, got {other}"))),
            // A maker drops a peer it refused once the short pending window
            // passes; on a retry, a lost connection is worth one more try.
            Err(e) if retrying && can_retry => {
                log::info!("swap-out {swap_id}: authorization retry failed ({e:?}); reconnecting");
                reconnect = true;
            }
            Err(e) => return Err(e),
        }
        retrying = true;
        std::thread::sleep(pause);
    }
}

/// Waits for someone to pay the maker's invoice, and answers with the
/// funding the maker put up once they did.
///
/// The maker funds on its own sight of the held payment, never on the
/// taker's word, so a prompt is a request to look rather than a claim that
/// there is something to see: it looks for as long as its own inline wait
/// allows, then answers that it saw nothing. A payer who pays between two
/// prompts is picked up by the next one.
///
/// A refusal is therefore the ordinary answer here, and ends the wait only
/// once `deadline` has passed -- which the caller sets from how long the
/// invoice stays payable, because past that nobody can pay it any more.
fn await_lightning_payer(
    swap_id: &str,
    deadline: Instant,
    pause: Duration,
    timeout_advice: &str,
    mut prompt: impl FnMut(bool) -> Result<LightningMakerMessage, TakerError>,
) -> Result<LnHtlcFunded, TakerError> {
    let mut failures = 0;
    loop {
        let answer = match prompt(failures > 0) {
            Ok(answer) => {
                failures = 0;
                answer
            }
            // A prompt that failed is not an answer. The maker's reply is
            // slow by design once a payment arrives -- it funds the HTLC
            // and syncs its wallet before answering -- so a reply we did
            // not wait long enough for is worth asking again for: the
            // maker answers a repeated prompt out of its stored phase, and
            // a swap it has already funded announces that funding again.
            //
            // Giving up here instead abandons a swap the maker may have
            // funded, and this side cannot claim an HTLC whose outpoint it
            // never learned, so the payer's money then sits held until the
            // maker's hold expires.
            //
            // The retry asks for a reconnect, because the failure may well
            // be the connection: a dropped socket stays dropped, and a read
            // that died partway through a frame leaves nothing the next
            // read can resume from.
            Err(e) if failures + 1 < PAYER_PROMPT_ATTEMPTS && Instant::now() + pause < deadline => {
                failures += 1;
                log::warn!("ln-receive {swap_id}: asking the maker again after {e:?}");
                std::thread::sleep(pause);
                continue;
            }
            Err(e) => return Err(e),
        };
        match answer {
            LightningMakerMessage::SwapOutFunded(funded) if funded.swap_id == swap_id => {
                return Ok(funded)
            }
            LightningMakerMessage::SwapOutFunded(_) => {
                return Err(general("funding announced for a different swap"))
            }
            // An answer about another swap answers nothing about this one,
            // whatever it says.
            LightningMakerMessage::Reject(rejection) if rejection.swap_id != swap_id => {
                return Err(general(format!(
                    "the maker answered about swap {} while we asked about {}",
                    rejection.swap_id, swap_id
                )))
            }
            // The one refusal that means "nobody has paid yet", which is
            // the ordinary state of affairs for most of this wait.
            LightningMakerMessage::Reject(rejection)
                if rejection.reason == SWAP_OUT_UNPAID_REASON =>
            {
                if Instant::now() + pause >= deadline {
                    return Err(general(format!(
                        "nobody paid the invoice. {timeout_advice}"
                    )));
                }
                log::debug!("ln-receive {swap_id}: still waiting for a payer");
                std::thread::sleep(pause);
            }
            // Any other refusal is one no amount of waiting recovers from:
            // the maker has forgotten the swap, failed the payment back, or
            // judged its own hold window too narrow. Prompting again would
            // only ask a maker that has already answered, and would report
            // "nobody paid" at the end of it, which would be a lie.
            LightningMakerMessage::Reject(rejection) => {
                return Err(general(format!(
                    "the maker stopped serving this swap: {}. It cancels the invoice when it \
                     does that, so a payer who tries now is refused outright rather than left \
                     waiting -- but if they paid before it gave up, that payment has been \
                     failed back to them. Ask them which happened.",
                    rejection.reason
                )))
            }
            other => return Err(general(format!("expected SwapOutFunded, got {other}"))),
        }
    }
}

/// Applies `change` to the recovery record stored under `swap_id` and saves
/// the wallet. If the save fails the record is put back as it was, and the
/// error returned.
///
/// Memory must never hold what the disk lacks: the next recovery pass reads
/// the in-memory record. A first claim recorded but not saved is never
/// sent, and a pass that found it in memory would treat it as broadcast,
/// skipping the refund-proximity check a first claim must pass.
fn update_pending_swap(
    wallet: &mut crate::wallet::Wallet,
    swap_id: &str,
    change: impl FnOnce(&mut LnPendingSwap),
) -> Result<(), TakerError> {
    let record = wallet
        .store
        .ln_pending_swaps
        .get_mut(swap_id)
        .ok_or_else(|| general(format!("no recovery record for {swap_id}")))?;
    let before = record.clone();
    change(record);
    if let Err(e) = wallet.save_to_disk() {
        wallet
            .store
            .ln_pending_swaps
            .insert(swap_id.to_string(), before);
        return Err(e.into());
    }
    Ok(())
}

/// Applies `change` to the recovery record stored under `swap_id` and saves
/// the wallet, keeping the change in memory even when the save fails, and
/// returning the error.
///
/// The mirror of [`update_pending_swap`], for the one direction where
/// forgetting is the greater risk: something the network has already
/// decided. A claim the backend accepted is public whatever the disk says,
/// and a pass that read `sent: false` would judge it as a first claim again
/// and withhold it near the maker's refund -- the moment it most needs its
/// fee raised. Any later save writes the whole store, so the disk catches
/// up; a restart in between loses the mark, and recovery earns it back by
/// finding the claim on the node and adopting it.
fn update_pending_swap_keeping_change(
    wallet: &mut crate::wallet::Wallet,
    swap_id: &str,
    change: impl FnOnce(&mut LnPendingSwap),
) -> Result<(), TakerError> {
    let record = wallet
        .store
        .ln_pending_swaps
        .get_mut(swap_id)
        .ok_or_else(|| general(format!("no recovery record for {swap_id}")))?;
    change(record);
    wallet.save_to_disk()?;
    Ok(())
}

/// Whether the HTLC at `outpoint` (paying `script`) has a confirmed spend,
/// and if so where its record stands: `None` while it has none.
///
/// A swap-in's HTLC is resolved by any spend. A swap-out's pays us only if
/// one of our claims (`claim` and the claims it replaced) confirmed; any
/// other spend is the maker's refund.
fn confirmed_spend_state(
    chain: &AnyBlockchain,
    outpoint: &OutPoint,
    script: &bitcoin::Script,
    is_swap_in: bool,
    claim: Option<&LnClaimBroadcast>,
) -> Result<Option<RecordState>, TakerError> {
    if !chain.is_confirmed_spend(outpoint, script)? {
        return Ok(None);
    }
    if is_swap_in {
        return Ok(Some(RecordState::Resolved));
    }
    for txid in claim.into_iter().flat_map(LnClaimBroadcast::txids) {
        if chain.tx_block_height(&txid)?.is_some() {
            return Ok(Some(RecordState::ClaimConfirmed(txid)));
        }
    }
    Ok(Some(RecordState::LostToRefund))
}

/// Whether `record` belongs to a payment of somebody else's invoice rather
/// than a swap-in of the taker's own.
///
/// The preimage is what tells them apart: a swap-in generates it, so its
/// record carries it, while a payment locks onto a hash whose preimage is
/// the payee's and never this side's. Both fund an HTLC whose only branch
/// for this side is the refund, so nothing else in the record distinguishes
/// them.
fn pays_someone_elses_invoice(record: &LnPendingSwap) -> bool {
    record.is_swap_in && record.preimage.is_none()
}

/// What the taker can tell about a maker's claim on the HTLC it funded to
/// pay an invoice.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PaymentProof {
    /// The maker took the HTLC by publishing a preimage for this invoice,
    /// which is the payment's proof: the hashlock branch is the maker's
    /// alone, and the only preimage that satisfies it is the one the payee
    /// releases when the invoice is paid.
    Paid {
        /// The maker's sweep.
        sweep_txid: Txid,
        /// The preimage its witness carried.
        preimage: [u8; 32],
    },
    /// The HTLC is spent, by something no preimage could be read from. The
    /// payment may well have happened; what is missing is the proof of it.
    Swept {
        /// The spend that took it.
        sweep_txid: Txid,
    },
    /// Nothing has spent the HTLC yet.
    Unspent,
}

/// Reads the watcher's answer about a funded HTLC as the payment's proof.
///
/// Anything short of a spend reads as unspent, errors included: the watcher
/// not knowing is not the HTLC being gone, and the caller's own deadline is
/// what ends the wait.
fn read_payment_proof(
    htlc: &SwapHtlc,
    payment_hash: &sha256::Hash,
    answer: WatcherEvent,
) -> PaymentProof {
    let WatcherEvent::UtxoSpent { spending_tx, .. } = answer else {
        return PaymentProof::Unspent;
    };
    // A spend the watcher cannot produce is no spend as far as it knows --
    // the same reading the maker's `HtlcWatch` gives this answer. Calling it
    // a sweep would report coins as gone on the strength of a watch that
    // could not name what took them.
    let Some(tx) = spending_tx else {
        return PaymentProof::Unspent;
    };
    let sweep_txid = tx.compute_txid();
    match htlc.extract_preimage(&tx) {
        Some(preimage) if preimage.payment_hash() == *payment_hash => PaymentProof::Paid {
            sweep_txid,
            preimage: preimage.0,
        },
        // The script commits to this invoice's hash, so a witness that
        // satisfies the hashlock branch cannot carry a preimage for another
        // one. Checking anyway costs nothing and keeps the report's proof
        // tied to the invoice it is offered as proof of.
        _ => PaymentProof::Swept { sweep_txid },
    }
}

/// The record of `tx` replacing `claim` at `rate`, written before `tx` is
/// sent: `claim` joins the ones replaced, so whichever of them confirms reads
/// as our claim, not the maker's refund.
fn replacement_claim(
    claim: &LnClaimBroadcast,
    tx: bitcoin::Transaction,
    rate: f64,
    tip: u64,
) -> LnClaimBroadcast {
    let current = claim.tx.compute_txid();
    LnClaimBroadcast {
        tx,
        fee_rate: rate,
        broadcast_height: tip,
        replaced: claim.replaced.iter().copied().chain([current]).collect(),
        attempted: None,
        // A spend already seen unmatched keeps its clock: replacing the claim
        // does not make that spend any newer.
        unrecognized_spend_at: claim.unrecognized_spend_at,
        // Only a claim the backend accepted is ever replaced, so the
        // preimage may already be public whether or not this one goes out.
        sent: true,
    }
}

/// The swap-out whose recorded claim the taker is holding before it sends,
/// under `TakerBehavior::HoldRecordedClaimBeforeSending`. Published once the
/// claim is on record, so a test can move the chain rather than guess.
#[cfg(feature = "integration-test")]
static HELD_RECORDED_CLAIM: Mutex<Option<String>> = Mutex::new(None);

/// The swap-out whose recorded claim is held right now, if any.
#[cfg(feature = "integration-test")]
pub fn held_recorded_claim() -> Option<String> {
    HELD_RECORDED_CLAIM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Lets a held claim go on to the check that precedes its send.
#[cfg(feature = "integration-test")]
pub fn release_recorded_claim() {
    *HELD_RECORDED_CLAIM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

/// Like [`replacement_claim`], for a claim the backend never accepted: the
/// raise is a first claim too, so it stays unsent and faces the first-claim
/// rule again. The refused txid is kept all the same, since a send that
/// errored may still have reached the network.
fn raised_first_claim(
    claim: &LnClaimBroadcast,
    tx: bitcoin::Transaction,
    rate: f64,
    tip: u64,
) -> LnClaimBroadcast {
    LnClaimBroadcast {
        sent: false,
        ..replacement_claim(claim, tx, rate, tip)
    }
}

/// The transaction replacing `claim` at `rate`, and the rate it pays.
///
/// Never more than half the HTLC in fees: past that the claim's output nears
/// dust. A step that would cross that is clamped to the highest rate under
/// it rather than dropped, so a claim one doubling short of the cap still
/// gets every rate the cap allows. `None` when no rate under the ceiling is
/// a BIP 125 step above `claim`.
fn capped_claim_replacement(
    record: &LnPendingSwap,
    claim: &LnClaimBroadcast,
    preimage: &Preimage,
    funding: (OutPoint, Amount),
    htlc: &SwapHtlc,
    destination: bitcoin::ScriptBuf,
    rate: f64,
) -> Result<Option<(bitcoin::Transaction, f64)>, TakerError> {
    let value = funding.1;
    let build = |rate: f64| {
        build_swap_out_claim(htlc, record, preimage, funding, destination.clone(), rate)
    };
    let fee_of = |tx: &bitcoin::Transaction| (value - tx.output[0].value).to_sat();
    let tx = build(rate)?;
    if fee_of(&tx) <= value.to_sat() / 2 {
        return Ok(Some((tx, rate)));
    }
    match capped_claim_rate(rate, fee_of(&tx), value.to_sat() / 2, claim.fee_rate) {
        Some(clamped) => {
            let tx = build(clamped)?;
            Ok((fee_of(&tx) <= value.to_sat() / 2).then_some((tx, clamped)))
        }
        None => Ok(None),
    }
}

/// What a recovery pass does with the swap-out claim already on record.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RecordedClaimStep {
    /// The preimage may be public: rebroadcast the claim, replacing it if
    /// it lingers.
    KeepAlive,
    /// Never accepted, and the first-claim rule allows it now: send it.
    SendFirst,
    /// Never marked accepted, but the node already holds it, in its mempool
    /// or a block: a send that errored after all reached the network, so the
    /// preimage is public. Mark it sent and keep it alive.
    AdoptAsSent,
    /// Never accepted, unknown to the node, and the first-claim rule holds it
    /// back, for this reason. The record keeps it.
    Withhold(String),
}

/// Decides [`RecordedClaimStep`] for `claim`. A claim the backend accepted
/// is kept alive whatever the window, as [`claim_window_open`] describes.
/// One that never was (a send that errored, or a crash between recording
/// and sending) is still a first claim: `first_claim_gate` gives why it
/// must wait, if it must, and is consulted only then.
///
/// A send error is ambiguous: a timeout can follow a broadcast that went
/// through. So before withholding, `known_to_node` asks whether the node
/// holds the claim. If it does, the preimage is out, and withholding would
/// only stop the claim from being kept alive while the maker's refund nears.
/// A failed lookup is an error, never an answer either way.
fn recorded_claim_step(
    claim: &LnClaimBroadcast,
    first_claim_gate: impl FnOnce() -> Result<Option<String>, TakerError>,
    known_to_node: impl FnOnce() -> Result<bool, TakerError>,
) -> Result<RecordedClaimStep, TakerError> {
    if claim.sent {
        return Ok(RecordedClaimStep::KeepAlive);
    }
    Ok(match first_claim_gate()? {
        None => RecordedClaimStep::SendFirst,
        Some(_) if known_to_node()? => RecordedClaimStep::AdoptAsSent,
        Some(reason) => RecordedClaimStep::Withhold(reason),
    })
}

/// Whether the node holds any claim this record knows, `unknown` answering
/// for one txid at a time.
///
/// A raise keeps the claim it replaced on record and stays unsent itself
/// (see [`raised_first_claim`]), so the transaction the node took can be an
/// earlier txid. The preimage is out whichever of them reached the network,
/// and reading the current txid alone would withhold the claim with an
/// earlier one sitting in the mempool: never rebroadcast, never raised,
/// while the maker's refund nears. Newest first, and the first one known
/// settles it; a failed lookup is an error, never an answer either way.
fn claim_known_to_node(
    claim: &LnClaimBroadcast,
    mut unknown: impl FnMut(&Txid) -> Result<bool, TakerError>,
) -> Result<bool, TakerError> {
    for txid in claim.txids() {
        if !unknown(&txid)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `claim` back on record after the node refused its replacement `refused`:
/// `claim` stays the one rebroadcast, and `refused` stays known, since a send
/// that errored may still have reached the network.
fn claim_after_refusal(claim: &LnClaimBroadcast, refused: Txid) -> LnClaimBroadcast {
    let mut restored = claim.clone();
    restored.replaced.push(refused);
    restored
}

/// The txid of a spend we signed as `expected` and the backend answered for
/// with `reported`.
///
/// A backend's reply is not evidence of what it accepted: a txid other than
/// ours matches no transaction we hold, so reporting it as a success leaves
/// `mark_claim_sent` unable to match the record (the claim stays unsent) and
/// tells the maker the wrong txid to watch for.
///
/// The mismatch is treated as an ambiguous send, not a failure: `expected`
/// may well be on the node all the same. The claim stays recorded and
/// unsent, so the next pass asks the node and adopts it if it is there,
/// exactly as for a send that timed out.
fn verified_spend_txid(expected: Txid, reported: Txid) -> Result<Txid, TakerError> {
    if reported != expected {
        return Err(general(format!(
            "backend answered for the spend we signed as {expected} with {reported}; \
             treating the send as ambiguous"
        )));
    }
    Ok(expected)
}

/// `claim` once a pass has found the node holding it and marked the record
/// sent: the snapshot carried on from there has to say so too.
///
/// Left `false`, a replacement the node refuses restores the claim with that
/// stale value ([`claim_after_refusal`] keeps the rest of the snapshot), and
/// the next pass judges a claim whose preimage is already public under the
/// first-claim rule again. Near the maker's refund that rule withholds it,
/// which is exactly when it most needs its fee raised.
fn adopted_claim(claim: &LnClaimBroadcast) -> LnClaimBroadcast {
    LnClaimBroadcast {
        sent: true,
        ..claim.clone()
    }
}

/// What to make of a confirmed HTLC spend that none of our claims match,
/// at `tip`. With no claim on record it is the maker's refund. With one, the
/// node's transaction index may simply not show our claim yet, so the first
/// sighting is only marked, and the refund is concluded at a later block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnrecognizedSpend {
    /// Call it the maker's refund.
    LostToRefund,
    /// Keep the record; mark the first sighting at this tip.
    MarkAndWait(u64),
    /// Keep the record; already marked at this block.
    Wait,
}

fn judge_unrecognized_spend(claim: Option<&LnClaimBroadcast>, tip: u64) -> UnrecognizedSpend {
    match claim.map(|claim| claim.unrecognized_spend_at) {
        None => UnrecognizedSpend::LostToRefund,
        Some(None) => UnrecognizedSpend::MarkAndWait(tip),
        Some(Some(at)) if tip > at => UnrecognizedSpend::LostToRefund,
        Some(Some(_)) => UnrecognizedSpend::Wait,
    }
}

/// The chain tip as `(height, hash of the block at that height)`: what
/// [`on_stable_tip`] compares. A new block or a reorg changes it.
fn chain_tip_id(chain: &AnyBlockchain) -> Result<(u64, bitcoin::BlockHash), TakerError> {
    let height = chain.get_block_count()?;
    Ok((height, chain.get_block_hash(height)?))
}

/// Runs `check` between two reads of the chain tip through `tip`, and
/// returns its answer only if the tip was the same both times: `None` means
/// the chain moved while `check` read it, so its answer may mix two chains.
fn on_stable_tip<T, Tip: PartialEq>(
    mut tip: impl FnMut() -> Result<Tip, TakerError>,
    check: impl FnOnce() -> Result<T, TakerError>,
) -> Result<Option<T>, TakerError> {
    let before = tip()?;
    let answer = check()?;
    Ok((tip()? == before).then_some(answer))
}

/// Where a recovery record stands after a pass over it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordState {
    /// Still on record: no confirmed spend yet, or none could be shown.
    Pending,
    /// Gone, with nothing more to tell: nothing was ever committed, or a
    /// swap-in's HTLC was spent (our refund or the maker's claim).
    Resolved,
    /// Gone: our swap-out claim confirmed, in this transaction.
    ClaimConfirmed(Txid),
    /// Gone: a spend of the swap-out HTLC that is none of our claims
    /// confirmed, which can only be the maker's refund. Nothing was paid.
    LostToRefund,
}

/// How [`Taker::await_swap_out_claim`] saw a swap-out claim end.
enum ClaimWait {
    /// Our claim confirmed, in this transaction.
    Confirmed(Txid),
    /// The maker's refund confirmed instead.
    LostToRefund,
    /// Neither yet; the latest claim's txid, if one is on record. The
    /// record stays for recovery.
    Pending(Option<Txid>),
}

/// Runs `recover` over every record, whatever the others did, and returns
/// a line per record and how many failed. A failed record's line says so;
/// the record itself is left as it was.
fn recover_each<T>(
    records: &[(String, T)],
    mut recover: impl FnMut(&str, &T) -> Result<String, TakerError>,
) -> (Vec<String>, usize) {
    let mut failed = 0;
    let outcomes = records
        .iter()
        .map(|(swap_id, record)| {
            recover(swap_id, record).unwrap_or_else(|e| {
                failed += 1;
                format!("{swap_id}: recovery failed: {e:?}; the record is kept for the next run")
            })
        })
        .collect();
    (outcomes, failed)
}

/// What one pass did about a record's spend.
enum SpendStep {
    /// A swap-out whose script needs the maker's secret, which it never
    /// released: there is no claim to send.
    AwaitingAuthorization,
    /// A first claim held back under the refund-proximity rule (see
    /// [`claim_window_open`]), and why.
    Withheld(String),
    /// A spend was handed to the backend: the swap-in refund, or the
    /// swap-out claim (first broadcast, rebroadcast or replacement).
    Sent(Result<Txid, TakerError>),
    /// A swap-in whose HTLC already has a spend the backend knows of, so no
    /// refund was sent.
    SpendPending,
}

/// Reads the maker's reply to `GetOffer`.
fn read_offer(socket: &mut PeerStream) -> Result<Offer, TakerError> {
    let bytes = socket
        .read_frame(None)
        .map_err(|e| general(format!("offer reply: {e:?}")))?;
    let msg: MakerToTakerMessage =
        serde_cbor::from_slice(&bytes).map_err(|e| general(format!("bad offer: {e:?}")))?;
    match msg {
        MakerToTakerMessage::Offer(offer) => Ok(*offer),
        other => Err(general(format!("expected Offer, got {other:?}"))),
    }
}

/// A maker connection with the hello/offer handshake completed.
struct LnMakerConn {
    socket: PeerStream,
    address: String,
    /// The key the maker's offer advertised, which every reconnect must
    /// present again.
    tweakable_point: bitcoin::PublicKey,
    ln_offer: LightningOffer,
    /// Exact feature names this swap uses, sent in its request.
    pins: Vec<String>,
}

impl LnMakerConn {
    fn send(&mut self, msg: LightningTakerMessage) -> Result<(), TakerError> {
        self.socket
            .send_message(&TakerToMakerMessage::Lightning(Box::new(msg)))
            .map_err(|e| general(format!("send to maker failed: {e:?}")))
    }

    /// Listens briefly for an early rejection. A maker that refuses replies
    /// at once, while one that accepted stays silent until its side of the
    /// swap resolves, so silence here means "working on it".
    ///
    /// The caller must not read this connection again afterwards: a read
    /// that times out mid-frame would leave the stream unaligned.
    fn check_no_early_reject(&mut self, window: Duration) -> Result<(), TakerError> {
        let early = self.socket.read_frame(Some(Instant::now() + window));
        match early {
            Ok(bytes) => match serde_cbor::from_slice::<MakerToTakerMessage>(&bytes) {
                Ok(MakerToTakerMessage::Lightning(ln)) => match *ln {
                    LightningMakerMessage::Reject(reject) => {
                        Err(general(format!("maker rejected swap: {}", reject.reason)))
                    }
                    other => Err(general(format!("unexpected early reply: {other}"))),
                },
                Ok(MakerToTakerMessage::Unsupported(unsupported)) => Err(general(format!(
                    "maker does not support {}: {}",
                    unsupported.what, unsupported.reason
                ))),
                Ok(other) => Err(general(format!("unexpected early reply: {other:?}"))),
                Err(e) => Err(general(format!("bad maker message: {e:?}"))),
            },
            Err(e) => {
                log::debug!("no early reply from maker (expected): {e:?}");
                Ok(())
            }
        }
    }

    /// Reads the next Lightning-family reply, surfacing `Reject` and
    /// `Unsupported` as errors.
    fn read_ln(&mut self) -> Result<LightningMakerMessage, TakerError> {
        match self.read_ln_reply()? {
            LightningMakerMessage::Reject(reject) => {
                Err(general(format!("maker rejected swap: {}", reject.reason)))
            }
            other => Ok(other),
        }
    }

    /// Asks the maker to look for the payment a swap-out is waiting on, and
    /// hands back whatever it answers.
    ///
    /// Reads with [`Self::read_ln_reply`] rather than [`Self::read_ln`]: a
    /// refusal is an answer here, not an error. The maker funds on its own
    /// sight of the held payment, so "nobody has paid yet" is what it says
    /// for most of a wait on a third party, and `read_ln` would turn that
    /// into an error and end the wait on its first pass.
    fn prompt_for_payment(&mut self, swap_id: &str) -> Result<LightningMakerMessage, TakerError> {
        self.send(LightningTakerMessage::SwapOutPaid(LnSwapOutPaid {
            swap_id: swap_id.to_string(),
        }))?;
        // Bounded, because the stream's own timeout is half an hour and a
        // wait that outlives the window it promised a payer is no wait at
        // all. Bounded generously, because the answer is meant to be slow.
        self.read_ln_reply_until(Instant::now() + MAKER_LOOK_ALLOWANCE)
    }

    /// Like [`Self::read_ln`], but hands a `Reject` back as a message, for
    /// the exchanges where some refusals are worth retrying.
    fn read_ln_reply(&mut self) -> Result<LightningMakerMessage, TakerError> {
        let bytes = self
            .socket
            .read_frame(None)
            .map_err(|e| general(format!("read from maker failed: {e:?}")))?;
        Self::parse_ln_reply(&bytes)
    }

    /// Like [`Self::read_ln_reply`], but the reply's first byte must arrive
    /// by `deadline`, whatever the stream's own read timeout, and the rest of
    /// it by `deadline` too.
    fn read_ln_reply_until(
        &mut self,
        deadline: Instant,
    ) -> Result<LightningMakerMessage, TakerError> {
        let bytes = self
            .socket
            .read_frame(Some(deadline))
            .map_err(|e| general(format!("read from maker failed: {e:?}")))?;
        Self::parse_ln_reply(&bytes)
    }

    /// Sends `msg`, giving up if the write cannot finish by `deadline`. The
    /// stream's own write timeout is back in place afterwards.
    fn send_by(&mut self, msg: LightningTakerMessage, deadline: Instant) -> Result<(), TakerError> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(general("no time left to send to the maker"));
        }
        let timeout = self
            .socket
            .write_timeout()
            .map_err(|e| general(format!("socket: {e}")))?;
        self.socket
            .set_write_timeout(Some(left))
            .map_err(|e| general(format!("socket: {e}")))?;
        let sent = self.send(msg);
        let restored = self.socket.set_write_timeout(timeout);
        sent?;
        restored.map_err(|e| general(format!("socket: {e}")))
    }

    fn parse_ln_reply(bytes: &[u8]) -> Result<LightningMakerMessage, TakerError> {
        let msg: MakerToTakerMessage = serde_cbor::from_slice(bytes)
            .map_err(|e| general(format!("bad maker message: {e:?}")))?;
        match msg {
            MakerToTakerMessage::Lightning(ln) => Ok(*ln),
            MakerToTakerMessage::Unsupported(unsupported) => Err(general(format!(
                "maker does not support {}: {}",
                unsupported.what, unsupported.reason
            ))),
            other => Err(general(format!("unexpected maker message: {other:?}"))),
        }
    }
}

impl Taker {
    #[cfg(feature = "lightning")]
    /// Injects a Lightning backend (tests only).
    #[cfg(feature = "integration-test")]
    pub fn set_lightning_backend(&mut self, backend: Arc<dyn LightningBackend>) {
        self.lightning = Some(backend);
    }

    #[cfg(feature = "lightning")]
    fn ln_backend(&self) -> Result<Arc<dyn LightningBackend>, TakerError> {
        self.lightning
            .clone()
            .ok_or_else(|| general("no lightning backend configured (set ldk_server_url)"))
    }

    /// Picks a maker for a Lightning swap: the explicit address, or the
    /// first good offerbook maker advertising suitable Lightning terms other
    /// than `exclude`.
    fn select_lightning_maker(
        &self,
        explicit: Option<String>,
        swap_in: bool,
        amount: Amount,
        exclude: Option<&str>,
    ) -> Result<String, TakerError> {
        if let Some(address) = explicit {
            return Ok(address);
        }
        pick_lightning_maker(&self.offerbook.good_makers()?, swap_in, amount, exclude)
            .ok_or_else(|| general("no maker in the offerbook advertises suitable Lightning terms"))
    }

    /// Picks the second hop's maker for a routed swap: the explicit address,
    /// or a good offerbook maker that leaves a distinct first-hop maker able
    /// to forward the payout plus its advertised fee.
    fn select_routed_second_maker(
        &self,
        explicit: Option<String>,
        amount: Amount,
        first: Option<&str>,
    ) -> Result<String, TakerError> {
        if let Some(address) = explicit {
            return Ok(address);
        }
        pick_routed_second_maker(&self.offerbook.good_makers()?, amount, first).ok_or_else(|| {
            general("no two distinct makers in the offerbook advertise suitable Lightning terms")
        })
    }

    /// Connects, runs the hello/offer handshake and checks the maker's live
    /// Lightning terms cover this swap.
    fn connect_ln_maker(
        &self,
        address: &str,
        swap_in: bool,
        amount: Amount,
    ) -> Result<LnMakerConn, TakerError> {
        let flow = if swap_in { "ln-swap-in" } else { "ln-swap-out" };
        let (mut socket, features) = self
            .net_connect_with(address, &[flow.to_string()])
            .map_err(|e| general(format!("hello failed: {e:?}")))?;
        let pins = choose_pins(flow, &features);
        // Checked before anything is funded or paid.
        unmet_for_swap(&self.require_features, &pins, flow, socket.is_encrypted()).map_err(
            |missing| general(format!("maker cannot meet required features {missing:?}")),
        )?;

        socket
            .send_message(&TakerToMakerMessage::GetOffer(GetOffer))
            .map_err(|e| general(format!("get offer failed: {e:?}")))?;
        let offer = read_offer(&mut socket)?;
        // A maker from the verified offerbook must still present that offer's
        // key; otherwise whoever answered could substitute its own. An
        // explicit address not in the offerbook has no known key and is
        // trusted on first use, bound to the key in its own offer.
        if let Some(known) = self.offerbook.identity(address)? {
            if known != offer.tweakable_point {
                return Err(general("maker's offer key differs from the offerbook"));
            }
        }
        // Whoever answered must hold the key the offer advertises.
        socket
            .authenticate(&offer.tweakable_point)
            .map_err(|e| general(format!("maker failed channel authentication: {e:?}")))?;
        let ln_offer = offer
            .lightning
            .ok_or_else(|| general("maker does not offer Lightning swaps"))?;
        let (served, max_size) = ln_offer.direction_limits(swap_in);
        if !served {
            return Err(general("maker does not offer this swap direction"));
        }
        if amount.to_sat() < ln_offer.min_size || amount.to_sat() > max_size {
            return Err(general(format!(
                "amount {} outside maker's {} range [{}, {}]",
                amount,
                if swap_in { "swap-in" } else { "swap-out" },
                ln_offer.min_size,
                max_size
            )));
        }
        Ok(LnMakerConn {
            socket,
            address: address.to_string(),
            tweakable_point: offer.tweakable_point,
            ln_offer,
            pins,
        })
    }

    #[cfg(feature = "lightning")]
    /// Waits for a matching Lightning event on our own node.
    fn wait_ln_event(
        &self,
        ln: &Arc<dyn LightningBackend>,
        payment_hash: &sha256::Hash,
        mut matches: impl FnMut(&LnEvent) -> bool,
        what: &str,
    ) -> Result<LnEvent, TakerError> {
        let deadline = Instant::now() + LN_STEP_TIMEOUT;
        loop {
            match ln
                .poll_event()
                .map_err(|e| general(format!("lightning poll: {e:?}")))?
            {
                Some(event) => {
                    let event_hash = match &event {
                        LnEvent::PaymentClaimable { payment_hash, .. }
                        | LnEvent::PaymentSuccessful { payment_hash, .. }
                        | LnEvent::PaymentFailed { payment_hash, .. } => *payment_hash,
                        LnEvent::PaymentReceived { payment_hash, .. } => *payment_hash,
                        _ => None,
                    };
                    if event_hash == Some(*payment_hash) && matches(&event) {
                        return Ok(event);
                    }
                    log::debug!("ignoring lightning event: {event:?}");
                    // Checked here too: a backend emitting a steady stream of
                    // events for other payments would otherwise never reach
                    // the deadline, and never sleep either.
                    if Instant::now() > deadline {
                        return Err(general(format!("timed out waiting for {what}")));
                    }
                }
                None => {
                    if Instant::now() > deadline {
                        return Err(general(format!("timed out waiting for {what}")));
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }
    }

    /// Waits until a swap-out's funding is deep enough for the maker to
    /// authorize the claim. The maker refuses below [`AUTH_FUNDING_DEPTH`],
    /// and a refusal ends the swap, so asking at a shallower `min_confirmations`
    /// would fail every swap-out.
    ///
    /// [`AUTH_FUNDING_DEPTH`]: crate::lightning::swap_out::AUTH_FUNDING_DEPTH
    fn wait_for_authorization_depth(
        &self,
        funding: &Txid,
        min_confirmations: u32,
    ) -> Result<(), TakerError> {
        let depth = min_confirmations.max(crate::lightning::swap_out::AUTH_FUNDING_DEPTH);
        self.wait_for_confirmations(&[*funding], depth)
    }

    /// Waits for `txids` to reach `depth` on a fresh backend connection, so
    /// no wallet lock is held for a wait that can run for an hour: every
    /// wallet writer would block behind it. The coinswap flows wait the same
    /// way.
    fn wait_for_confirmations(&self, txids: &[Txid], depth: u32) -> Result<(), TakerError> {
        let chain = self.backend.connect()?;
        crate::wallet::wait_for_tx_confirmation(
            &chain,
            txids,
            depth,
            crate::utill::TX_BROADCAST_TIMEOUT,
            None,
            None,
        )?;
        Ok(())
    }

    /// Replaces a maker connection's socket with a fresh one.
    ///
    /// Waiting for the funding to reach [`AUTH_FUNDING_DEPTH`] takes about an
    /// hour on mainnet, with nothing sent meanwhile, and a maker drops a
    /// Lightning connection that has been quiet that long. The requests that
    /// follow (authorization, then the claim notice) are answered by swap id
    /// alone, so a bare handshake is enough: no offer or capacity check, which
    /// could refuse a swap that is already funded.
    ///
    /// [`AUTH_FUNDING_DEPTH`]: crate::lightning::swap_out::AUTH_FUNDING_DEPTH
    ///
    /// The connect and the whole handshake finish by `deadline`: the connect
    /// gets what is left of it (at most `CONNECT_TIMEOUT_SECS`), and the
    /// Hello reply what is left after that. Later reads keep the ordinary
    /// reply timeout.
    fn reconnect_ln_maker(
        &self,
        conn: &mut LnMakerConn,
        deadline: Instant,
    ) -> Result<(), TakerError> {
        let (socket, _) = self
            .net_connect_with_within(&conn.address, &["ln-swap-out".to_string()], deadline)
            .map_err(|e| general(format!("reconnecting to maker failed: {e:?}")))?;
        socket
            .authenticate(&conn.tweakable_point)
            .map_err(|e| general(format!("maker failed channel authentication: {e:?}")))?;
        conn.socket = socket;
        Ok(())
    }

    /// Asks the maker on `conn` for a swap-out's authorization secret, over a
    /// fresh connection (see [`Self::reconnect_ln_maker`]), repeating the
    /// request while it refuses with a retryable reason. Returns the secret
    /// or the reason of a final refusal.
    ///
    /// The whole exchange, every reconnect, send and reply read included,
    /// runs within [`AUTH_RETRY_WINDOW`]: a maker that goes quiet after a
    /// refusal cannot hold the swap for the ordinary reply timeout.
    fn request_swap_out_authorization(
        &self,
        conn: &mut LnMakerConn,
        swap_id: &str,
    ) -> Result<Result<[u8; 32], String>, TakerError> {
        let deadline = Instant::now() + AUTH_RETRY_WINDOW;
        self.reconnect_ln_maker(conn, deadline)?;
        authorize_with_retries(
            swap_id,
            deadline,
            AUTH_RETRY_PAUSE,
            |reconnect, deadline| {
                if reconnect {
                    self.reconnect_ln_maker(conn, deadline)?;
                }
                conn.send_by(
                    LightningTakerMessage::SwapOutAuthRequest(LnSwapOutAuthRequest {
                        swap_id: swap_id.to_string(),
                    }),
                    deadline,
                )?;
                conn.read_ln_reply_until(deadline)
            },
        )
    }

    /// How many Lightning recovery spends this taker has handed to its
    /// wallet backend, accepted or not.
    #[cfg(feature = "integration-test")]
    pub fn ln_recovery_submissions(&self) -> usize {
        self.ln_recovery_submissions
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Stores a recovery record as a swap would, so a test can put recovery
    /// in a state a live swap reaches only through a peer misbehaving.
    #[cfg(feature = "integration-test")]
    pub fn plant_pending_swap(
        &self,
        swap_id: &str,
        record: LnPendingSwap,
    ) -> Result<(), TakerError> {
        self.save_pending_swap(swap_id, record)
    }

    /// The recovery record stored under `swap_id`, secrets included, so a
    /// test can see what recovery left behind.
    #[cfg(feature = "integration-test")]
    pub fn pending_swap_record(&self, swap_id: &str) -> Result<Option<LnPendingSwap>, TakerError> {
        self.pending_swap(swap_id)
    }

    fn save_pending_swap(&self, swap_id: &str, record: LnPendingSwap) -> Result<(), TakerError> {
        let mut wallet = self.write_wallet()?;
        wallet
            .store
            .ln_pending_swaps
            .insert(swap_id.to_string(), record);
        wallet.save_to_disk()?;
        Ok(())
    }

    /// Records that this invoice's preimage has been published, so a second
    /// payment of it is refused.
    ///
    /// The entry stays in memory even if the save fails, which is the
    /// opposite of the rule a recorded claim follows. A claim held in memory
    /// but not on disk is dangerous because the next pass would act on it;
    /// this is a refusal, so the worst a memory-only entry does is refuse a
    /// payment this process already made. Keeping it also gives the next
    /// store write -- recovery saves one moments later -- a chance to
    /// persist it.
    fn remember_spent_payment_hash(&self, swap_id: &str) -> Result<(), TakerError> {
        let mut wallet = self.write_wallet()?;
        if !wallet
            .store
            .ln_spent_payment_hashes
            .insert(swap_id.to_string())
        {
            return Ok(());
        }
        wallet.save_to_disk()?;
        Ok(())
    }

    fn remove_pending_swap(&self, swap_id: &str) -> Result<(), TakerError> {
        let mut wallet = self.write_wallet()?;
        wallet.store.ln_pending_swaps.remove(swap_id);
        wallet.save_to_disk()?;
        Ok(())
    }

    fn pending_swap(&self, swap_id: &str) -> Result<Option<LnPendingSwap>, TakerError> {
        Ok(self
            .read_wallet()?
            .store
            .ln_pending_swaps
            .get(swap_id)
            .cloned())
    }

    /// Records `claim` as the swap-out claim to keep alive. On a failed save
    /// the record is left as it was; see [`update_pending_swap`].
    fn store_claim(&self, swap_id: &str, claim: LnClaimBroadcast) -> Result<(), TakerError> {
        let mut wallet = self.write_wallet()?;
        update_pending_swap(&mut wallet, swap_id, |record| record.claim = Some(claim))
    }

    /// Records that a replacement of the claim `current` at `rate` was not
    /// accepted at `tip`; see [`LnClaimBroadcast::attempted`]. Does nothing
    /// if the claim on record is no longer `current`.
    fn note_claim_attempt(
        &self,
        swap_id: &str,
        current: Txid,
        rate: f64,
        tip: u64,
    ) -> Result<(), TakerError> {
        let mut wallet = self.write_wallet()?;
        update_pending_swap(&mut wallet, swap_id, |record| {
            if let Some(claim) = &mut record.claim {
                if claim.tx.compute_txid() == current {
                    claim.attempted = Some((rate, tip));
                }
            }
        })
    }

    /// A backend connection of its own for Lightning recovery's chain reads
    /// and broadcasts, so no wallet guard is held across a network call: a
    /// slow backend would otherwise block every wallet writer behind it.
    /// [`Self::wait_for_confirmations`] connects the same way.
    fn ln_chain(&self) -> Result<AnyBlockchain, TakerError> {
        Ok(self.backend.connect()?)
    }

    /// Hands a Lightning HTLC spend to the backend, over `chain`, and
    /// returns its txid once the backend's answer is checked against the
    /// transaction we signed; see [`verified_spend_txid`].
    fn submit_ln_spend(
        &self,
        chain: &AnyBlockchain,
        tx: &bitcoin::Transaction,
    ) -> Result<Txid, TakerError> {
        #[cfg(feature = "integration-test")]
        self.ln_recovery_submissions
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let reported = chain.send_raw_transaction(tx)?;
        verified_spend_txid(tx.compute_txid(), reported)
    }

    /// Broadcasts the claim of the swap-out recorded under `swap_id`, after
    /// the maker's secret has been stored, and records it to keep alive.
    fn claim_swap_out(&self, swap_id: &str) -> Result<Txid, TakerError> {
        let record = self
            .pending_swap(swap_id)?
            .ok_or_else(|| general(format!("no recovery record for {swap_id}")))?;
        let funding = match (record.outpoint, record.value) {
            (Some(outpoint), Some(value)) => (outpoint, value),
            _ => return Err(general("swap-out record has no funding to claim")),
        };
        let htlc = SwapHtlc::from_redeemscript(record.redeemscript.clone(), record.locktime);
        let chain = self.ln_chain()?;
        match self.swap_out_spend_step(&chain, swap_id, &record, funding, &htlc)? {
            SpendStep::Sent(Ok(txid)) => Ok(txid),
            SpendStep::Sent(Err(e)) => Err(general(format!(
                "claim broadcast failed: {e:?}; the claim stays on record and recovery \
                 sends it while the refund-proximity rule allows"
            ))),
            SpendStep::AwaitingAuthorization => {
                Err(general("no authorization secret on record to claim with"))
            }
            SpendStep::SpendPending => Err(general("a spend of the HTLC is already pending")),
            SpendStep::Withheld(reason) => Err(general(format!(
                "refusing to claim: {reason}. The record and the maker's secret are kept: \
                 recovery claims if the preimage stops mattering, otherwise the maker \
                 refunds and our held payment fails back"
            ))),
        }
    }

    /// Why a first claim of this swap-out must wait, or `None` to send it
    /// now, under the rule [`claim_window_open`] describes, with the tip the
    /// decision was made at.
    fn claim_withheld_reason(
        &self,
        chain: &AnyBlockchain,
        record: &LnPendingSwap,
        funding: &OutPoint,
    ) -> Result<(u64, Option<String>), TakerError> {
        let (tip, reason) = refund_headroom_check(chain, record.locktime, funding)?;
        let Some(reason) = reason else {
            return Ok((tip, None));
        };
        #[cfg(feature = "lightning")]
        if let (Some(ln), Some(preimage)) = (&self.lightning, record.preimage) {
            let payment_hash = Preimage(preimage).payment_hash();
            match ln.payment_outcome(payment_hash) {
                Ok(outcome) => {
                    if let Some(status) = preimage_harmless_because(&outcome, &payment_hash) {
                        log::info!(
                            "claiming although {reason}: our payment {status}, so the \
                             preimage gains the maker nothing"
                        );
                        return Ok((tip, None));
                    }
                }
                Err(e) => log::warn!("could not read our payment's outcome: {e:?}"),
            }
        }
        Ok((tip, Some(reason)))
    }

    /// The swap-out half of a recovery pass: the first claim, or keeping an
    /// earlier one alive.
    fn swap_out_spend_step(
        &self,
        chain: &AnyBlockchain,
        swap_id: &str,
        record: &LnPendingSwap,
        funding: (OutPoint, Amount),
        htlc: &SwapHtlc,
    ) -> Result<SpendStep, TakerError> {
        let preimage = Preimage(
            record
                .preimage
                .ok_or_else(|| general("swap-out record without preimage"))?,
        );
        if let Some(claim) = &record.claim {
            let step = recorded_claim_step(
                claim,
                || Ok(self.claim_withheld_reason(chain, record, &funding.0)?.1),
                || claim_known_to_node(claim, |txid| Ok(chain.is_tx_unknown(txid)?)),
            )?;
            // The adopted snapshot replaces `claim` below: the record is
            // sent-marked from here on, and a refused replacement must not
            // put `sent: false` back on it.
            let adopted = (step == RecordedClaimStep::AdoptAsSent).then(|| {
                let txid = claim.tx.compute_txid();
                log::warn!(
                    "{swap_id}: claim {txid} was never marked accepted, but the node holds one \
                     of the transactions on record; the preimage is out, so keeping it alive"
                );
                self.mark_claim_sent(swap_id, txid);
                adopted_claim(claim)
            });
            let claim = adopted.as_ref().unwrap_or(claim);
            return Ok(match step {
                RecordedClaimStep::KeepAlive | RecordedClaimStep::AdoptAsSent => {
                    let tip = chain.get_block_count()?;
                    SpendStep::Sent(self.keep_claim_alive(
                        chain, swap_id, record, claim, &preimage, funding, htlc, tip,
                    ))
                }
                RecordedClaimStep::Withhold(reason) => {
                    log::warn!(
                        "{swap_id}: recorded claim {} was never accepted by the backend; \
                         withheld: {reason}",
                        claim.tx.compute_txid()
                    );
                    SpendStep::Withheld(reason)
                }
                RecordedClaimStep::SendFirst => {
                    let tip = chain.get_block_count()?;
                    self.send_first_claim_raising(
                        chain, swap_id, record, claim, &preimage, funding, htlc, tip,
                    )
                    // Reading the chain or recording the raise can fail; to
                    // the caller that is this pass's send failing, exactly
                    // as a refused broadcast is.
                    .unwrap_or_else(|e| SpendStep::Sent(Err(e)))
                }
            });
        }
        // A swap-out whose claim branch needs the maker's secret, which
        // the maker never released (it refused, or we crashed before the
        // reply): no witness we can build satisfies it. Building the
        // preimage-only claim anyway would hand `P` to the backend in a
        // spend consensus rejects, on every recovery run, and a maker that
        // learned `P` could settle our payment and still refund. So send
        // nothing; the maker refunds, our payment fails back, and recovery
        // forgets the record once that refund confirms.
        if record.auth_secret.is_none()
            && crate::protocol::contract::ln_swapout_claim_needs_auth(&record.redeemscript)
        {
            return Ok(SpendStep::AwaitingAuthorization);
        }
        let (tip, withheld) = self.claim_withheld_reason(chain, record, &funding.0)?;
        if let Some(reason) = withheld {
            log::warn!("{swap_id}: claim withheld: {reason}");
            return Ok(SpendStep::Withheld(reason));
        }
        let destination = self
            .write_wallet()?
            .get_next_external_address(AddressType::P2WPKH)?
            .script_pubkey();
        // Priced at the backend's estimate, so the claim can confirm before
        // the maker's refund opens, and never above the rate a replacement
        // stops at. A rate whose fee would pass half the HTLC, which a
        // replacement may not, is lowered to the highest rate within half,
        // and the record names the rate the claim pays.
        let market = htlc_spend_feerate(chain).min(MAX_CLAIM_FEE_RATE);
        let (tx, fee_rate) = spend_at_estimate(market, funding.1, funding.1 / 2, |rate| {
            build_swap_out_claim(htlc, record, &preimage, funding, destination.clone(), rate)
        })?;
        // On record before it reaches the network: from the broadcast on,
        // `P` may be public, and only a confirmed claim makes that safe. Not
        // yet `sent`, so until the backend accepts it a later pass puts it
        // through the first-claim rule again instead of rebroadcasting it.
        self.store_claim(
            swap_id,
            LnClaimBroadcast {
                tx: tx.clone(),
                fee_rate,
                broadcast_height: tip,
                replaced: Vec::new(),
                attempted: None,
                unrecognized_spend_at: None,
                sent: false,
            },
        )?;
        if let Some(reason) = self.withheld_after_recording(chain, swap_id, record, &funding.0)? {
            return Ok(SpendStep::Withheld(reason));
        }
        Ok(SpendStep::Sent(self.send_first_claim(chain, swap_id, &tx)))
    }

    /// Under `TakerBehavior::HoldRecordedClaimBeforeSending`, publishes
    /// `swap_id` as held and waits for a test to release it, bounded so a
    /// test that never does cannot wedge the pass. The claim is already on
    /// record: only what happens next waits, which is the window check and
    /// the send.
    #[cfg(feature = "integration-test")]
    fn hold_recorded_claim(&self, swap_id: &str) {
        if self.behavior != super::api::TakerBehavior::HoldRecordedClaimBeforeSending {
            return;
        }
        log::warn!("{swap_id}: test behavior, holding a recorded claim before its send");
        *HELD_RECORDED_CLAIM
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(swap_id.to_string());
        let deadline = Instant::now() + Duration::from_secs(60);
        while held_recorded_claim().is_some() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Why the first claim just recorded under `swap_id` must wait after
    /// all, or `None` to send it.
    ///
    /// The gate that allowed the claim read its tip before the claim was
    /// derived and recorded, and both take the wallet lock. A block mined in
    /// that interval can have closed the window, and sending then publishes
    /// `P` at or past the cutoff, where the maker can still settle our
    /// payment and refund the HTLC. The claim stays on record, unsent, for
    /// the next pass to judge again.
    ///
    /// This narrows the window to one backend read; it cannot close it,
    /// since the node accepts a claim at whatever height it arrives.
    fn withheld_after_recording(
        &self,
        chain: &AnyBlockchain,
        swap_id: &str,
        record: &LnPendingSwap,
        funding: &OutPoint,
    ) -> Result<Option<String>, TakerError> {
        let (_, withheld) = self.claim_withheld_reason(chain, record, funding)?;
        if let Some(reason) = &withheld {
            log::warn!("{swap_id}: claim recorded but withheld, {reason}");
        }
        Ok(withheld)
    }

    /// Sends the recorded first claim, raising its fee first if the backend
    /// never accepted it and it has lingered [`CLAIM_BUMP_INTERVAL`] blocks.
    ///
    /// A claim the node refused for paying too little would otherwise be
    /// resent unchanged on every pass: it never becomes `sent`, so it never
    /// reaches [`Self::keep_claim_alive`] and its fee never rises, and once
    /// the cutoff closes the rule withholds it for good. The raise is a
    /// first claim too, so it stays unsent and is judged by that rule again.
    ///
    /// Either claim is checked against the window once more immediately
    /// before it is sent: the gate that admitted this pass read the tip
    /// before the claim was derived, and the reads here take the wallet
    /// lock, so a block mined meanwhile can close the window; see
    /// [`Self::withheld_after_recording`].
    ///
    /// An error on the way is the send's: the caller reports it as a claim
    /// the backend did not take, which leaves it recorded and unsent.
    #[allow(clippy::too_many_arguments)]
    fn send_first_claim_raising(
        &self,
        chain: &AnyBlockchain,
        swap_id: &str,
        record: &LnPendingSwap,
        claim: &LnClaimBroadcast,
        preimage: &Preimage,
        funding: (OutPoint, Amount),
        htlc: &SwapHtlc,
        tip: u64,
    ) -> Result<SpendStep, TakerError> {
        let current = claim.tx.compute_txid();
        let lingering = tip >= claim.broadcast_height.saturating_add(CLAIM_BUMP_INTERVAL)
            && chain.tx_block_height(&current)?.is_none();
        let destination = claim.tx.output.first().map(|out| out.script_pubkey.clone());
        if let (true, Some(rate), Some(destination)) =
            (lingering, replacement_fee_rate(claim, tip), destination)
        {
            match capped_claim_replacement(
                record,
                claim,
                preimage,
                funding,
                htlc,
                destination,
                rate,
            ) {
                Ok(Some((tx, rate))) => {
                    log::info!(
                        "{swap_id}: first claim {current} was never accepted and is {} blocks \
                         old; trying {} at {rate} sat/vB",
                        tip.saturating_sub(claim.broadcast_height),
                        tx.compute_txid()
                    );
                    // Recorded before it is sent, as the first claim was: one
                    // that reaches the network unrecorded would read as the
                    // maker's refund.
                    self.store_claim(swap_id, raised_first_claim(claim, tx.clone(), rate, tip))?;
                    #[cfg(feature = "integration-test")]
                    self.hold_recorded_claim(swap_id);
                    if let Some(reason) =
                        self.withheld_after_recording(chain, swap_id, record, &funding.0)?
                    {
                        return Ok(SpendStep::Withheld(reason));
                    }
                    return Ok(SpendStep::Sent(self.send_first_claim(chain, swap_id, &tx)));
                }
                Ok(None) => log::warn!(
                    "{swap_id}: first claim {current} is unaccepted at {} sat/vB, and no raise \
                     a BIP 125 step above it stays under half the HTLC in fees; sending it as is",
                    claim.fee_rate
                ),
                Err(e) => log::warn!("{swap_id}: could not raise the first claim: {e:?}"),
            }
        }
        // Reached by a claim too young to raise, one no raise fits under the
        // fee ceiling, and one whose raise could not be built. The gate that
        // admitted this pass read the tip before the claim was derived, and
        // the reads above take the wallet lock, so a block mined meanwhile
        // can have closed the window on this claim too.
        #[cfg(feature = "integration-test")]
        self.hold_recorded_claim(swap_id);
        if let Some(reason) = self.withheld_after_recording(chain, swap_id, record, &funding.0)? {
            return Ok(SpendStep::Withheld(reason));
        }
        Ok(SpendStep::Sent(
            self.send_first_claim(chain, swap_id, &claim.tx),
        ))
    }

    /// Sends `tx`, the first claim recorded under `swap_id`, and marks it
    /// [`LnClaimBroadcast::sent`] once the backend accepts it.
    ///
    /// Any error leaves the claim unsent, so the next pass judges it under
    /// the first-claim rule again. That includes an ambiguous error (a
    /// timeout, a dropped connection) behind which the claim may in fact
    /// have reached the network: telling those apart from a node's refusal
    /// would lean on backend error strings, and getting it wrong the other
    /// way publishes the preimage past the cutoff. The cost of this choice
    /// is that such a claim is not rebroadcast or replaced while the rule
    /// withholds it; it stays on record, and still counts as ours if it
    /// confirms.
    fn send_first_claim(
        &self,
        chain: &AnyBlockchain,
        swap_id: &str,
        tx: &bitcoin::Transaction,
    ) -> Result<Txid, TakerError> {
        let txid = self.submit_ln_spend(chain, tx)?;
        self.mark_claim_sent(swap_id, txid);
        Ok(txid)
    }

    /// Marks the recorded claim `txid` as accepted by the backend. The claim
    /// is out either way; left unmarked, the next pass judges it as a first
    /// claim again, finds the node holding it, and marks it then.
    fn mark_claim_sent(&self, swap_id: &str, txid: Txid) {
        let marked = self
            .write_wallet()
            .map_err(|e| format!("{e:?}"))
            .and_then(|mut wallet| {
                // The backend has accepted it: the mark stays in memory even
                // if the save fails, or the next pass would withhold a claim
                // whose preimage is already out.
                update_pending_swap_keeping_change(&mut wallet, swap_id, |record| {
                    if let Some(claim) = &mut record.claim {
                        if claim.tx.compute_txid() == txid {
                            claim.sent = true;
                        }
                    }
                })
                .map_err(|e| format!("{e:?}"))
            });
        if let Err(e) = marked {
            log::warn!(
                "{swap_id}: claim {txid} accepted and marked sent in memory, but saving that \
                 failed: {e}; a later save persists it, and a restart before one recovers the \
                 mark by adoption"
            );
        }
    }

    /// Rebroadcasts a recorded claim, first replacing it at a higher fee if
    /// it has stayed unconfirmed [`CLAIM_BUMP_INTERVAL`] blocks.
    ///
    /// The claim may have been evicted, or may simply pay too little to be
    /// mined before the maker's refund opens. Either way the preimage is
    /// already out, so the only safe course is to get a claim confirmed. The
    /// claim branch is ours alone to sign, and the claim signals BIP 125, so
    /// a replacement to the same destination at a higher feerate is always
    /// ours to make.
    #[allow(clippy::too_many_arguments)]
    fn keep_claim_alive(
        &self,
        chain: &AnyBlockchain,
        swap_id: &str,
        record: &LnPendingSwap,
        claim: &LnClaimBroadcast,
        preimage: &Preimage,
        funding: (OutPoint, Amount),
        htlc: &SwapHtlc,
        tip: u64,
    ) -> Result<Txid, TakerError> {
        let current = claim.tx.compute_txid();
        let lingering = tip >= claim.broadcast_height.saturating_add(CLAIM_BUMP_INTERVAL)
            && chain.tx_block_height(&current)?.is_none();
        let destination = claim.tx.output.first().map(|out| out.script_pubkey.clone());
        if let (true, Some(rate), Some(destination)) =
            (lingering, replacement_fee_rate(claim, tip), destination)
        {
            let capped =
                capped_claim_replacement(record, claim, preimage, funding, htlc, destination, rate);
            match capped {
                Ok(None) => log::warn!(
                    "{swap_id}: claim {current} is unconfirmed at {} sat/vB, and no replacement \
                     a BIP 125 step above it stays under half the HTLC in fees; rebroadcasting \
                     it as is",
                    claim.fee_rate
                ),
                Ok(Some((tx, rate))) => {
                    let replacement_txid = tx.compute_txid();
                    // Recorded before it is sent: a replacement that goes out
                    // and confirms while unrecorded (a crash, a failed save)
                    // would read as the maker's refund, not our claim.
                    self.store_claim(swap_id, replacement_claim(claim, tx.clone(), rate, tip))?;
                    match self.submit_ln_spend(chain, &tx) {
                        Ok(txid) => {
                            log::info!(
                                "{swap_id}: claim {current} unconfirmed after {} blocks; \
                                 replaced by {txid} at {rate} sat/vB",
                                tip.saturating_sub(claim.broadcast_height)
                            );
                            return Ok(txid);
                        }
                        Err(e) => {
                            log::warn!(
                                "{swap_id}: replacement claim at {rate} sat/vB not accepted: \
                                 {e:?}; rebroadcasting {current}"
                            );
                            // Back to the claim that was accepted, which stays
                            // the one rebroadcast. The refused replacement's
                            // txid stays known: a send that errored may still
                            // have reached the network, and if it confirms it
                            // is our claim.
                            if let Err(e) = self
                                .store_claim(swap_id, claim_after_refusal(claim, replacement_txid))
                            {
                                log::warn!(
                                    "{swap_id}: could not restore claim {current} on record, \
                                     keeping the replacement there: {e:?}"
                                );
                            }
                            // Remembered, so a later block tries above it rather
                            // than this rate again. A failed save only costs
                            // that: the claim itself is unchanged.
                            if let Err(e) = self.note_claim_attempt(swap_id, current, rate, tip) {
                                log::warn!("{swap_id}: could not record the refused rate: {e:?}");
                            }
                        }
                    }
                }
                Err(e) => log::warn!("{swap_id}: could not build a replacement claim: {e:?}"),
            }
        }
        self.submit_ln_spend(chain, &claim.tx)
    }

    /// Resolves one recovery record as [`Self::recover_lightning_swaps`]
    /// describes, returning its outcome line and where the record stands.
    fn recover_ln_record(
        &self,
        chain: &AnyBlockchain,
        swap_id: &str,
        record: &LnPendingSwap,
    ) -> Result<(String, RecordState), TakerError> {
        let (outpoint, value) = match (record.outpoint, record.value) {
            (Some(outpoint), Some(value)) => (outpoint, value),
            _ => {
                // Nothing was ever committed on-chain.
                self.remove_pending_swap(swap_id)?;
                return Ok((
                    format!("{swap_id}: no on-chain commitment; forgotten"),
                    RecordState::Resolved,
                ));
            }
        };
        let htlc = SwapHtlc::from_redeemscript(record.redeemscript.clone(), record.locktime);
        let step = if record.is_swap_in {
            // The refund is priced at the backend's estimate, so a spend the
            // backend already knows of is left alone: priced at a newer rate,
            // a rebuild could replace our own earlier refund, or the maker's
            // sweep, and evict whatever spends its output. A failed lookup
            // skips the record until the next run.
            let script = htlc
                .script_pubkey()
                .map_err(|e| general(format!("htlc spk: {e}")))?;
            let pending = pending_htlc_spend(chain, &outpoint, &script);
            #[cfg(all(feature = "integration-test", feature = "lightning"))]
            let pending =
                if crate::maker::lightning_handlers::FAIL_PENDING_SPEND_LOOKUP.is_on_for(swap_id) {
                    Err(crate::wallet::WalletError::General(
                        "Test: pending spend lookup failed".to_string(),
                    ))
                } else {
                    pending
                };
            match pending {
                Ok(Some(_)) => SpendStep::SpendPending,
                Ok(None) => {
                    // Our money, refund branch (CSV-gated).
                    let destination = self
                        .write_wallet()?
                        .get_next_external_address(AddressType::P2WPKH)?
                        .script_pubkey();
                    let (spend, _) =
                        spend_at_estimate(htlc_spend_feerate(chain), value, value / 2, |rate| {
                            htlc.create_timelock_spend_at(
                                outpoint,
                                value,
                                &record.privkey,
                                destination.clone(),
                                rate,
                            )
                        })
                        .map_err(|e| general(format!("recovery spend build: {e}")))?;
                    SpendStep::Sent(self.submit_ln_spend(chain, &spend))
                }
                Err(e) => {
                    return Ok((
                        format!("{swap_id}: spend status unknown: {e:?}"),
                        RecordState::Pending,
                    ))
                }
            }
        } else {
            self.swap_out_spend_step(chain, swap_id, record, (outpoint, value), &htlc)?
        };
        match &step {
            SpendStep::Sent(Ok(txid)) => {
                log::info!("{swap_id}: recovery spend broadcast in {txid}")
            }
            SpendStep::Sent(Err(e)) => log::debug!("{swap_id}: recovery spend not accepted: {e:?}"),
            SpendStep::AwaitingAuthorization | SpendStep::Withheld(_) | SpendStep::SpendPending => {
            }
        }

        // A record is the only copy of the key that reaches this HTLC, so it
        // is dropped on one condition alone: the outpoint has a *confirmed*
        // spend. Neither a successful broadcast nor an ambiguous backend
        // error qualifies — a mempool spend can still be evicted or reorged
        // out, and deleting on one strands the HTLC for good.
        //
        // The check reads the chain more than once (Core: the funding is
        // mined, then its output is gone from the UTXO set), and a reorg
        // between those reads can pass both without a confirmed spend. So it
        // counts only if the tip stayed put around it; if the tip moved the
        // record stays and the next pass checks again.
        let script = htlc
            .script_pubkey()
            .map_err(|e| general(format!("htlc spk: {e}")))?;
        //
        // A swap-out's HTLC can go two ways, and which one matters: only our
        // claim confirming pays us. Any other spend is the maker's refund.
        //
        // The claim on record now: this pass may have replaced it.
        let claim = match self.pending_swap(swap_id)? {
            Some(now) => now.claim,
            None => record.claim.clone(),
        };
        let settled = on_stable_tip(
            || chain_tip_id(chain),
            || confirmed_spend_state(chain, &outpoint, &script, record.is_swap_in, claim.as_ref()),
        );
        // A spend none of our claims match may be our claim the node's
        // transaction index has not caught up with: conclude the refund only
        // at a later block than the first sighting.
        let settled = match settled {
            Ok(Some(Some(RecordState::LostToRefund))) => {
                match judge_unrecognized_spend(claim.as_ref(), chain.get_block_count()?) {
                    UnrecognizedSpend::LostToRefund => settled,
                    UnrecognizedSpend::MarkAndWait(tip) => {
                        let mut wallet = self.write_wallet()?;
                        update_pending_swap(&mut wallet, swap_id, |record| {
                            if let Some(claim) = &mut record.claim {
                                claim.unrecognized_spend_at.get_or_insert(tip);
                            }
                        })?;
                        return Ok((
                            format!(
                                "{swap_id}: the HTLC is spent by a transaction none of our \
                                 claims match yet; kept, and called the maker's refund only if \
                                 that still holds after the next block"
                            ),
                            RecordState::Pending,
                        ));
                    }
                    UnrecognizedSpend::Wait => {
                        return Ok((
                            format!(
                                "{swap_id}: the HTLC is spent by a transaction none of our \
                                 claims match yet; waiting a block before calling it the \
                                 maker's refund"
                            ),
                            RecordState::Pending,
                        ))
                    }
                }
            }
            other => other,
        };
        Ok(match settled {
            Ok(None) => (
                format!(
                    "{swap_id}: the chain tip moved while checking for a confirmed spend; \
                     kept, checked again on the next pass"
                ),
                RecordState::Pending,
            ),
            // The HTLC is spent for good, so the key in the record reaches
            // nothing any more, whichever way it went.
            Ok(Some(Some(state))) => {
                // A record this side holds no preimage for is a payment of
                // somebody else's invoice, and the record is about to go.
                // Whatever spent the HTLC, the hash must be remembered
                // before it does: if the maker swept it, the preimage is
                // public and a second payment of that invoice would be free
                // for any maker to take, and this is the last moment anyone
                // asks about this swap.
                //
                // A spend that was in fact our own refund is remembered too,
                // which costs a retry of an invoice that is almost certainly
                // expired by then -- the refund branch only opens a
                // locktime's worth of blocks after the funding. Cheap, next
                // to funding an HTLC against a published preimage.
                let receipt = if pays_someone_elses_invoice(record) {
                    if let Err(e) = self.remember_spent_payment_hash(swap_id) {
                        log::warn!(
                            "{swap_id}: could not record that this invoice's preimage may now be \
                             public: {e:?}. Paying it again would not be refused."
                        );
                    }
                    // The receipt, if the spend can still be read: this is
                    // the last moment anything knows where to look for it.
                    self.payment_receipt_from_spend(&htlc, outpoint, swap_id)
                } else {
                    None
                };
                self.remove_pending_swap(swap_id)?;
                if let Some(preimage) = &receipt {
                    // In the clear: the maker published it in a witness to
                    // take the HTLC, so it is on the chain already, and it
                    // is the one thing the payee recognises as a receipt.
                    return Ok((
                        format!(
                            "{swap_id}: the invoice was paid; proof of payment (preimage): {}",
                            preimage.to_hex()
                        ),
                        state,
                    ));
                }
                let line = match (state, step) {
                    (RecordState::ClaimConfirmed(txid), _) => {
                        format!("{swap_id}: recovered via our claim {txid}")
                    }
                    (RecordState::LostToRefund, _) => format!(
                        "{swap_id}: the maker's refund confirmed, not our claim; our Lightning \
                         payment fails back unless the maker learned the preimage"
                    ),
                    (_, SpendStep::Sent(Ok(txid))) => format!("{swap_id}: recovered via {txid}"),
                    _ => format!("{swap_id}: already resolved on-chain"),
                };
                (line, state)
            }
            Ok(Some(None)) => (
                match step {
                    SpendStep::AwaitingAuthorization => format!(
                        "{swap_id}: maker never authorized the claim; waiting for its refund \
                         and for our Lightning payment to fail back"
                    ),
                    SpendStep::Withheld(reason) => format!(
                        "{swap_id}: claim withheld: {reason}; waiting for the maker's refund \
                         and for our Lightning payment to fail back"
                    ),
                    SpendStep::Sent(Ok(txid)) => {
                        format!("{swap_id}: recovery {txid} broadcast, awaiting confirmation")
                    }
                    SpendStep::SpendPending => {
                        format!("{swap_id}: spend pending, awaiting confirmation")
                    }
                    SpendStep::Sent(Err(e)) if format!("{e:?}").contains("non-BIP68-final") => {
                        format!(
                            "{swap_id}: refund not yet mature (locktime {}); retry later",
                            record.locktime
                        )
                    }
                    SpendStep::Sent(Err(e)) => format!("{swap_id}: not yet recovered: {e:?}"),
                },
                RecordState::Pending,
            ),
            // The chain query itself failed, which says nothing about the
            // outpoint. Keep the record and retry later.
            Err(e) => (
                format!("{swap_id}: spend status unknown: {e:?}"),
                RecordState::Pending,
            ),
        })
    }

    /// Waits for the claim of the swap-out recorded under `swap_id` to
    /// confirm, rebroadcasting and replacing it as recovery would on each new
    /// block, for up to [`CLAIM_CONF_BUDGET`] blocks.
    ///
    /// Returns how the claim ended: confirmed (in which transaction), lost
    /// to the maker's refund, or still pending with the latest claim's txid.
    /// A pending one stays on record for recovery, which carries on the same
    /// way.
    fn await_swap_out_claim(&self, swap_id: &str) -> Result<ClaimWait, TakerError> {
        let chain = self.ln_chain()?;
        let start = chain.get_block_count()?;
        let deadline = Instant::now() + crate::utill::TX_CONFIRMATION_TIMEOUT;
        let mut latest: Option<LnClaimBroadcast> = None;
        let mut last_tip = None;
        loop {
            let tip = chain.get_block_count()?;
            if last_tip != Some(tip) {
                last_tip = Some(tip);
                let Some(record) = self.pending_swap(swap_id)? else {
                    // Another recovery pass resolved it, which it does only
                    // on a confirmed spend: ours if one of our claims is
                    // mined, the maker's refund otherwise.
                    for txid in latest.iter().flat_map(LnClaimBroadcast::txids) {
                        if chain.tx_block_height(&txid)?.is_some() {
                            return Ok(ClaimWait::Confirmed(txid));
                        }
                    }
                    return Ok(ClaimWait::LostToRefund);
                };
                latest = record.claim.clone().or(latest);
                let (outcome, state) = self.recover_ln_record(&chain, swap_id, &record)?;
                log::debug!("{outcome}");
                match state {
                    RecordState::ClaimConfirmed(txid) => return Ok(ClaimWait::Confirmed(txid)),
                    RecordState::LostToRefund => return Ok(ClaimWait::LostToRefund),
                    RecordState::Resolved | RecordState::Pending => {}
                }
                if let Some(record) = self.pending_swap(swap_id)? {
                    latest = record.claim.or(latest);
                }
            }
            if tip >= start.saturating_add(CLAIM_CONF_BUDGET as u64) || Instant::now() > deadline {
                let latest = latest.map(|claim| claim.tx.compute_txid());
                log::warn!(
                    "{swap_id}: claim {latest:?} not confirmed yet; the record is kept, and \
                     Lightning recovery keeps rebroadcasting the claim and raising its fee"
                );
                return Ok(ClaimWait::Pending(latest));
            }
            std::thread::sleep(CLAIM_POLL_INTERVAL);
        }
    }

    /// The plan that funds a swap-in HTLC holding `value`, and the feerate it
    /// is priced at: the backend's estimate, as the maker prices its swap-out
    /// funding, since at the relay floor a busy chain leaves the funding
    /// unconfirmed and the swap is abandoned. Refused, before the swap is
    /// recorded or any coin moves, when the funding's fee at that rate would
    /// pass half the HTLC.
    fn plan_htlc_funding(&self, value: Amount) -> Result<(Vec<SplitPlan>, f64), TakerError> {
        let feerate = htlc_funding_feerate(&self.ln_chain()?);
        // One split, one destination: an HTLC output is a single exact
        // payment, with no hop to reimburse and nothing to randomize.
        // A Lightning HTLC is a script-path P2WSH contract, priced like
        // the Legacy protocol's rather than Taproot's.
        let plan = self.read_wallet()?.plan_funding(
            value,
            1,
            feerate,
            u32::MAX,
            None,
            None,
            None,
            crate::protocol::ProtocolVersion::Legacy,
        )?;
        let vsize = plan
            .iter()
            .map(|split| funding_tx_vsize(split.utxos.len()))
            .sum();
        let fee = fee_at_rate_sats(vsize, feerate)
            .ok_or_else(|| general(format!("funding fee at {feerate} sat/vB overflows")))?;
        if fee > value.to_sat() / 2 {
            return Err(general(format!(
                "refusing the swap-in: funding the {value} HTLC at the {feerate} sat/vB \
                 estimate costs {fee} sat, more than half of it"
            )));
        }
        Ok((plan, feerate))
    }

    /// Funds `htlc` by `plan`, at `feerate`, from the wallet and returns the
    /// confirmed outpoint.
    fn fund_htlc_output(
        &self,
        htlc: &SwapHtlc,
        (plan, feerate): (Vec<SplitPlan>, f64),
        min_confirmations: u32,
        swap_id: &str,
    ) -> Result<(OutPoint, Amount), TakerError> {
        let network = self.read_wallet()?.store.network;
        let address = htlc
            .address(network)
            .map_err(|e| general(format!("htlc address: {e}")))?;
        let spk = address.script_pubkey();

        // Build and record the funding, then broadcast. The transaction fixes
        // its own outpoint before it reaches the network, and a crash between
        // a broadcast and its record would strand the HTLC: recovery treats a
        // record without an outpoint as "nothing was committed" and discards
        // the only copy of our branch key.
        let (outpoint, actual_value) = {
            let mut wallet = self.write_wallet()?;
            let result = wallet.execute_funding_plan(&plan, &[address], feerate)?;
            let tx = result
                .funding_txes
                .into_iter()
                .next()
                .ok_or_else(|| general("no funding tx created"))?;
            // Locate the HTLC by its script: a positional fallback could point
            // at the change output, whose value we cannot spend with the
            // HTLC's keys.
            let vout = tx
                .output
                .iter()
                .position(|output| output.script_pubkey == spk)
                .ok_or_else(|| general("funding tx has no HTLC output"))?
                as u32;
            let outpoint = OutPoint {
                txid: tx.compute_txid(),
                vout,
            };
            let actual_value = tx.output[vout as usize].value;
            if let Some(record) = wallet.store.ln_pending_swaps.get_mut(swap_id) {
                record.outpoint = Some(outpoint);
                record.value = Some(actual_value);
            }
            wallet.save_to_disk()?;
            wallet.send_tx(&tx)?;
            (outpoint, actual_value)
        };
        let _ = self.watch_service.register_watch_request(outpoint, spk);

        log::info!("HTLC funding broadcast: {outpoint}, waiting for {min_confirmations} conf");
        self.wait_for_confirmations(&[outpoint.txid], min_confirmations)?;
        Ok((outpoint, actual_value))
    }

    #[cfg(feature = "lightning")]
    /// Swap-in: pay on-chain BTC, receive Lightning balance.
    pub fn lightning_swap_in(&mut self, params: LnSwapParams) -> Result<LnSwapReport, TakerError> {
        let ln = self.ln_backend()?;
        let address =
            self.select_lightning_maker(params.maker_address.clone(), true, params.amount, None)?;
        let mut conn = self.connect_ln_maker(&address, true, params.amount)?;
        let expected_fee = advertised_fee(&conn.ln_offer, params.amount);

        // Fresh preimage, hold invoice on our node, refund key.
        let mut preimage_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut preimage_bytes);
        let preimage = Preimage(preimage_bytes);
        let payment_hash = preimage.payment_hash();
        let swap_id = payment_hash.to_string();
        let (timelock_pubkey, timelock_privkey) = generate_keypair();

        let invoice = ln
            .create_hold_invoice(
                payment_hash,
                InvoiceParams {
                    amount_msat: Some(msat(params.amount)?),
                    description: format!("swap-in {swap_id}"),
                    expiry_secs: 3600,
                    // Swap-in: we generated `P`, so nothing delays our claim
                    // and the backend's default window is enough.
                    min_final_cltv_expiry_delta: None,
                },
            )
            .map_err(|e| general(format!("hold invoice: {e:?}")))?;

        // The refund locktime must clear our own invoice's CLTV window; the
        // maker enforces the same bound on its side.
        let cltv_delta = cltv_delta_blocks(
            verify_invoice(&invoice.invoice, &payment_hash, msat(params.amount)?)
                .map_err(|e| general(format!("own invoice failed verification: {e}")))?
                .min_final_cltv_expiry_delta,
        )?;
        let locktime = match params.locktime {
            Some(locktime) => locktime,
            None => cltv_delta
                .checked_add(DEFAULT_LOCKTIME_HEADROOM)
                .ok_or_else(|| {
                    general(format!(
                        "invoice cltv delta {cltv_delta} leaves no room for a default locktime"
                    ))
                })?,
        };
        if locktime < cltv_delta.saturating_add(CLTV_SAFETY_MARGIN) {
            return Err(general(format!(
                "locktime {locktime} too short for invoice cltv delta {cltv_delta}"
            )));
        }

        conn.send(LightningTakerMessage::SwapInRequest(LnSwapInRequest {
            swap_id: swap_id.clone(),
            invoice: invoice.invoice,
            payment_hash,
            amount: params.amount,
            locktime,
            min_confirmations: params.min_confirmations,
            taker_timelock_pubkey: timelock_pubkey,
            features: conn.pins.clone(),
        }))?;
        // Read with the reason intact rather than as a bare error: a maker
        // that will not take these terms says why, and nothing is committed
        // yet, so the reason is what tells the user whether another maker
        // would serve it.
        let accept = match conn.read_ln_reply()? {
            LightningMakerMessage::SwapInAccept(accept) => accept,
            LightningMakerMessage::Reject(rejection) => {
                return Err(general(format!(
                    "the maker refused the swap: {}. Nothing was committed.",
                    rejection.reason
                )))
            }
            other => return Err(general(format!("expected SwapInAccept, got {other}"))),
        };
        if accept.swap_id != swap_id
            || accept.locktime != locktime
            || accept.min_confirmations != params.min_confirmations
        {
            return Err(general("maker echoed different terms"));
        }
        check_fee(accept.fee, expected_fee, params.amount)?;

        let htlc = SwapHtlc::new(
            &accept.maker_hashlock_pubkey,
            &timelock_pubkey,
            &payment_hash,
            locktime,
        );

        let funding = self.plan_htlc_funding(total_with_fee(params.amount, accept.fee)?)?;

        // Recovery record first, then commit funds.
        self.save_pending_swap(
            &swap_id,
            LnPendingSwap {
                is_swap_in: true,
                preimage: Some(preimage.0),
                redeemscript: htlc.redeemscript().clone(),
                locktime,
                privkey: timelock_privkey,
                outpoint: None,
                value: None,
                auth_secret: None,
                claim: None,
            },
        )?;
        let (outpoint, actual_value) =
            self.fund_htlc_output(&htlc, funding, params.min_confirmations, &swap_id)?;

        #[cfg(feature = "integration-test")]
        let announced_value = if self.behavior == super::api::TakerBehavior::ForgeSwapInFundedValue
        {
            actual_value + Amount::from_sat(1)
        } else {
            actual_value
        };
        #[cfg(not(feature = "integration-test"))]
        let announced_value = actual_value;
        conn.send(LightningTakerMessage::SwapInFunded(LnHtlcFunded {
            swap_id: swap_id.clone(),
            outpoint,
            value: announced_value,
        }))?;

        // The maker verifies and pays our hold invoice; claim it with the
        // preimage the moment it parks.
        self.wait_ln_event(
            &ln,
            &payment_hash,
            |event| matches!(event, LnEvent::PaymentClaimable { .. }),
            "maker's payment",
        )?;
        ln.claim_held_payment(&preimage)
            .map_err(|e| general(format!("claim held payment: {e:?}")))?;
        log::info!("Swap-in {swap_id}: Lightning payment claimed");

        // The maker's completion note is informational; a dropped socket
        // here does not affect our side.
        match conn.read_ln() {
            Ok(LightningMakerMessage::SwapInComplete(_)) => {}
            Ok(other) => log::warn!("unexpected closing message: {other}"),
            Err(e) => log::debug!("no completion message from maker: {e:?}"),
        }

        self.remove_pending_swap(&swap_id)?;
        Ok(LnSwapReport {
            swap_id,
            maker: conn.address,
            amount: params.amount,
            fee: accept.fee,
            funding_outpoint: outpoint,
            claim_txid: None,
            claim_confirmed: false,
        })
    }

    #[cfg(feature = "lightning")]
    /// Swap-out: pay Lightning balance, receive on-chain BTC.
    pub fn lightning_swap_out(&mut self, params: LnSwapParams) -> Result<LnSwapReport, TakerError> {
        let ln = self.ln_backend()?;
        let address =
            self.select_lightning_maker(params.maker_address.clone(), false, params.amount, None)?;
        let mut conn = self.connect_ln_maker(&address, false, params.amount)?;
        let expected_fee = advertised_fee(&conn.ln_offer, params.amount);

        let mut preimage_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut preimage_bytes);
        let preimage = Preimage(preimage_bytes);
        let payment_hash = preimage.payment_hash();
        let swap_id = payment_hash.to_string();
        let (hashlock_pubkey, hashlock_privkey) = generate_keypair();
        let locktime = params.locktime.unwrap_or(DEFAULT_SWAP_OUT_LOCKTIME);

        conn.send(LightningTakerMessage::SwapOutRequest(LnSwapOutRequest {
            swap_id: swap_id.clone(),
            payment_hash,
            amount: params.amount,
            locktime,
            min_confirmations: params.min_confirmations,
            taker_hashlock_pubkey: hashlock_pubkey,
            features: conn.pins.clone(),
        }))?;
        let accept = match conn.read_ln()? {
            LightningMakerMessage::SwapOutAccept(accept) => accept,
            other => return Err(general(format!("expected SwapOutAccept, got {other}"))),
        };
        if accept.swap_id != swap_id
            || accept.locktime != locktime
            || accept.min_confirmations != params.min_confirmations
        {
            return Err(general("maker echoed different terms"));
        }
        check_fee(accept.fee, expected_fee, params.amount)?;
        // Never pay an invoice we did not verify: it must commit to OUR
        // payment hash and the agreed amount, or the maker could settle
        // instantly without funding anything.
        let verified = verify_invoice(
            &accept.invoice,
            &payment_hash,
            msat(total_with_fee(params.amount, accept.fee)?)?,
        )
        .map_err(|e| general(format!("maker invoice failed verification: {e}")))?;
        // The hold must be wide enough for the maker to authorize our claim,
        // and no wider, so our payment is not locked longer than the swap
        // needs.
        let cltv_bound = swap_out_route_cltv_bound(verified.min_final_cltv_expiry_delta, locktime)
            .map_err(|e| general(format!("maker invoice hold window: {e}")))?;

        // A maker that commits to no authorization secret is offering the
        // construction where a late-confirming funding output stays
        // claimable after its held payment has failed back. We do not take
        // that side of the trade even though it would be ours to profit
        // from: it is the hole this flow was disabled for.
        let auth_hashvalue = accept.auth_hashvalue.ok_or_else(|| {
            general("maker offered a swap-out without an authorization commitment")
        })?;
        // The claim branch commits to the maker's authorization secret as
        // well as our preimage: we cannot spend until the maker publishes it,
        // which it only does once funding is safely confirmed.
        let htlc = SwapHtlc::new_swap_out(
            &hashlock_pubkey,
            &accept.maker_timelock_pubkey,
            &payment_hash,
            &auth_hashvalue,
            locktime,
        );
        self.save_pending_swap(
            &swap_id,
            LnPendingSwap {
                is_swap_in: false,
                preimage: Some(preimage.0),
                redeemscript: htlc.redeemscript().clone(),
                locktime,
                privkey: hashlock_privkey,
                outpoint: None,
                value: None,
                auth_secret: None,
                claim: None,
            },
        )?;

        // Pay the hold invoice: the payment parks at the maker (it cannot
        // settle without our preimage) and prompts it to fund the HTLC.
        //
        // The hold deliberately outlives the HTLC's refund window, because
        // the claim branch never expires and the maker must be able to
        // settle after any claim we could make. That costs us only time: the
        // maker can settle only with `P`, which only our own claim reveals,
        // so a payment still held when the maker refunds fails back.
        ln.pay_invoice(&accept.invoice, None, Some(cltv_bound))
            .map_err(|e| general(format!("pay invoice: {e:?}")))?;
        conn.send(LightningTakerMessage::SwapOutPaid(LnSwapOutPaid {
            swap_id: swap_id.clone(),
        }))?;
        let funded = match conn.read_ln()? {
            LightningMakerMessage::SwapOutFunded(funded) => funded,
            other => return Err(general(format!("expected SwapOutFunded, got {other}"))),
        };
        if funded.swap_id != swap_id {
            return Err(general("funding for a different swap"));
        }

        // Verify the funding against our own script derivation and record
        // it. That done, the funding is confirmed and verified, so ask the
        // maker to release the authorization secret. Until it does, the
        // claim branch cannot be satisfied at all; a refusal means the swap
        // unwinds through our Lightning refund and the maker's timelock.
        self.take_swap_out_funding(
            &htlc,
            &funded,
            &swap_id,
            params.amount,
            params.min_confirmations,
        )?;
        let auth_secret = match self.request_swap_out_authorization(&mut conn, &swap_id)? {
            Ok(secret) => secret,
            Err(reason) => {
                return Err(general(format!(
                    "maker refused to authorize the claim: {reason}; the held payment will fail \
                     back and the maker will refund on-chain"
                )))
            }
        };
        // Never trust the echo: a wrong secret would build a claim the script
        // rejects, and we would learn that only from a failed broadcast.
        if Hash160::hash(&auth_secret) != auth_hashvalue {
            return Err(general(
                "maker released a secret that does not match the hash the HTLC commits to",
            ));
        }
        {
            let mut wallet = self.write_wallet()?;
            if let Some(record) = wallet.store.ln_pending_swaps.get_mut(&swap_id) {
                record.auth_secret = Some(auth_secret);
            }
            wallet.save_to_disk()?;
        }

        let claim_txid = self.claim_swap_out(&swap_id)?;
        log::info!("Swap-out {swap_id}: on-chain claim broadcast: {claim_txid}");

        // Courtesy notification so the maker settles immediately.
        let _ = conn.send(LightningTakerMessage::SwapOutClaimed(LnSwapOutClaimed {
            swap_id: swap_id.clone(),
            claim_txid,
        }));
        match conn.read_ln_reply_until(Instant::now() + CLOSING_NOTICE_WAIT) {
            Ok(LightningMakerMessage::SwapOutComplete(_)) => {}
            Ok(other) => log::warn!("unexpected closing message: {other}"),
            Err(e) => log::debug!("no completion message from maker: {e:?}"),
        }

        // The record stays until the claim confirms; see `LnPendingSwap::claim`.
        let waited = self.await_swap_out_claim(&swap_id)?;
        // Our Lightning payment settles when the maker uses the on-chain
        // preimage; informational for the report, so it is observed only
        // once the claim is resolved. Waiting on it first would hold the
        // claim's own monitoring -- the rebroadcasts and fee bumps that run
        // off each new block -- behind a settlement that may never come.
        if let Err(e) = self.wait_ln_event(
            &ln,
            &payment_hash,
            |event| matches!(event, LnEvent::PaymentSuccessful { .. }),
            "payment settlement",
        ) {
            log::warn!("swap-out {swap_id}: settlement not observed: {e:?}");
        }
        self.run_ln_recovery("after a swap-out claim");
        self.sync_wallet_once()?;
        let claim_confirmed = matches!(waited, ClaimWait::Confirmed(_));
        let claim_txid = match waited {
            ClaimWait::Confirmed(txid) => txid,
            ClaimWait::Pending(latest) => latest.unwrap_or(claim_txid),
            // Never report a claim that lost as the payout.
            ClaimWait::LostToRefund => {
                return Err(general(format!(
                    "swap-out {swap_id}: the maker's refund confirmed instead of our claim \
                     {claim_txid}; nothing was received on-chain"
                )))
            }
        };
        Ok(LnSwapReport {
            swap_id,
            maker: conn.address,
            amount: params.amount,
            fee: accept.fee,
            funding_outpoint: funded.outpoint,
            claim_txid: Some(claim_txid),
            claim_confirmed,
        })
    }

    /// Routed swap: on-chain to maker 1, Lightning from maker 1 to maker 2,
    /// on-chain back to the taker. Needs no Lightning node on this side.
    ///
    /// The taker collects maker 2's hold invoice first and hands it to maker
    /// 1, so the single Lightning payment of the swap runs between the two
    /// makers. One preimage governs all three legs: the taker's claim of
    /// maker 2's HTLC publishes it on-chain, which lets maker 2 settle the
    /// held payment, which in turn releases it to maker 1 for its own claim.
    pub fn lightning_swap_routed(
        &mut self,
        params: LnRoutedSwapParams,
    ) -> Result<LnRoutedSwapReport, TakerError> {
        let mut preimage_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut preimage_bytes);
        let preimage = Preimage(preimage_bytes);
        let payment_hash = preimage.payment_hash();
        let swap_id = payment_hash.to_string();
        // Distinct keys: both hops share the payment hash, but each needs its
        // own recovery record (different branch, key and outpoint).
        let in_key = format!("{swap_id}-in");
        let out_key = format!("{swap_id}-out");
        // Hop 1 is ours to refund; hop 2 is ours to claim.
        let (timelock_pubkey, timelock_privkey) = generate_keypair();
        let (hashlock_pubkey, hashlock_privkey) = generate_keypair();
        let out_locktime = params.locktime.unwrap_or(DEFAULT_SWAP_OUT_LOCKTIME);

        if params.first_maker.is_some() && params.first_maker == params.second_maker {
            return Err(general(
                "routed swap needs two distinct makers; one maker would see both ends",
            ));
        }

        // ---- Hop 2 first: maker 1 cannot pay an invoice that does not exist ----
        let address2 = self.select_routed_second_maker(
            params.second_maker.clone(),
            params.amount,
            params.first_maker.as_deref(),
        )?;
        let mut conn2 = self.connect_ln_maker(&address2, false, params.amount)?;
        let expected_fee2 = advertised_fee(&conn2.ln_offer, params.amount);

        conn2.send(LightningTakerMessage::SwapOutRequest(LnSwapOutRequest {
            swap_id: swap_id.clone(),
            payment_hash,
            amount: params.amount,
            locktime: out_locktime,
            min_confirmations: params.min_confirmations,
            taker_hashlock_pubkey: hashlock_pubkey,
            features: conn2.pins.clone(),
        }))?;
        let accept2 = match conn2.read_ln()? {
            LightningMakerMessage::SwapOutAccept(accept) => accept,
            other => return Err(general(format!("expected SwapOutAccept, got {other}"))),
        };
        if accept2.swap_id != swap_id
            || accept2.locktime != out_locktime
            || accept2.min_confirmations != params.min_confirmations
        {
            return Err(general("second maker echoed different terms"));
        }
        check_fee(accept2.fee, expected_fee2, params.amount)?;

        // What maker 1 must forward over Lightning: our payout plus maker 2's
        // fee. Verified against the invoice we are about to hand over, since
        // maker 1 will check the same thing and reject a mismatch.
        let middle_amount = total_with_fee(params.amount, accept2.fee)?;
        let raw_delta = verify_invoice(&accept2.invoice, &payment_hash, msat(middle_amount)?)
            .map_err(|e| general(format!("second maker's invoice failed verification: {e}")))?
            .min_final_cltv_expiry_delta;
        // Same hold-window check as a direct swap-out: maker 2 must be able
        // to authorize our claim, and must not hold maker 1's payment (and so
        // our hop-1 refund) longer than the swap needs.
        let route_bound = swap_out_route_cltv_bound(raw_delta, out_locktime)
            .map_err(|e| general(format!("second maker's invoice hold window: {e}")))?;
        let route_bound =
            <u16 as std::convert::TryFrom<u32>>::try_from(route_bound).map_err(|_| {
                general(format!(
                    "route CLTV budget {route_bound} exceeds a locktime"
                ))
            })?;

        // The hop we fund must outlive the hop we claim from, and must also
        // cover the whole route maker 1 pays over: maker 2's hold, which
        // outlasts hop 2's refund window (see `hold_cltv_delta`), plus the
        // forwarding deltas of any nodes between the makers. Maker 1 bounds
        // its payment at what is left of this locktime minus its safety
        // margin, so anything less would fail the payment after we funded
        // and leave our coins locked until this refund. The routed-hop
        // margin covers maker 1's wait for our funding to confirm.
        let in_locktime = out_locktime
            .max(route_bound.saturating_add(CLTV_SAFETY_MARGIN))
            .saturating_add(ROUTED_HOP_TIMELOCK_MARGIN);

        // ---- Hop 1: hand maker 2's invoice to maker 1 ----
        let address1 = self.select_lightning_maker(
            params.first_maker.clone(),
            true,
            middle_amount,
            Some(&address2),
        )?;
        if address1 == address2 {
            return Err(general(
                "routed swap needs two distinct makers; one maker would see both ends",
            ));
        }
        let mut conn1 = self.connect_ln_maker(&address1, true, middle_amount)?;
        let expected_fee1 = advertised_fee(&conn1.ln_offer, middle_amount);

        conn1.send(LightningTakerMessage::SwapInRequest(LnSwapInRequest {
            swap_id: swap_id.clone(),
            invoice: accept2.invoice.clone(),
            payment_hash,
            amount: middle_amount,
            locktime: in_locktime,
            min_confirmations: params.min_confirmations,
            taker_timelock_pubkey: timelock_pubkey,
            features: conn1.pins.clone(),
        }))?;
        let accept1 = match conn1.read_ln()? {
            LightningMakerMessage::SwapInAccept(accept) => accept,
            other => return Err(general(format!("expected SwapInAccept, got {other}"))),
        };
        if accept1.swap_id != swap_id
            || accept1.locktime != in_locktime
            || accept1.min_confirmations != params.min_confirmations
        {
            return Err(general("first maker echoed different terms"));
        }
        check_fee(accept1.fee, expected_fee1, middle_amount)?;

        let htlc1 = SwapHtlc::new(
            &accept1.maker_hashlock_pubkey,
            &timelock_pubkey,
            &payment_hash,
            in_locktime,
        );
        // Hop 2 is a swap-out, so maker 2 commits its claim branch to an
        // authorization secret. Build the same script it funds, or our
        // derived scriptPubKey would not match the output and the swap would
        // fail verification.
        let auth_hashvalue2 = accept2.auth_hashvalue.ok_or_else(|| {
            general("second maker offered a swap-out without an authorization commitment")
        })?;
        let htlc2 = SwapHtlc::new_swap_out(
            &hashlock_pubkey,
            &accept2.maker_timelock_pubkey,
            &payment_hash,
            &auth_hashvalue2,
            out_locktime,
        );

        let sent = total_with_fee(middle_amount, accept1.fee)?;
        let funding = self.plan_htlc_funding(sent)?;

        // Recovery records before any value moves. Hop 2 has no outpoint yet;
        // it is filled in once maker 2 funds.
        self.save_pending_swap(
            &in_key,
            LnPendingSwap {
                is_swap_in: true,
                preimage: Some(preimage.0),
                redeemscript: htlc1.redeemscript().clone(),
                locktime: in_locktime,
                privkey: timelock_privkey,
                outpoint: None,
                value: None,
                auth_secret: None,
                claim: None,
            },
        )?;
        self.save_pending_swap(
            &out_key,
            LnPendingSwap {
                is_swap_in: false,
                preimage: Some(preimage.0),
                redeemscript: htlc2.redeemscript().clone(),
                locktime: out_locktime,
                privkey: hashlock_privkey,
                outpoint: None,
                value: None,
                auth_secret: None,
                claim: None,
            },
        )?;

        let (outpoint1, value1) =
            self.fund_htlc_output(&htlc1, funding, params.min_confirmations, &in_key)?;
        conn1.send(LightningTakerMessage::SwapInFunded(LnHtlcFunded {
            swap_id: swap_id.clone(),
            outpoint: outpoint1,
            value: value1,
        }))?;
        // Maker 1 goes quiet here until it learns the preimage — which cannot
        // happen until we claim hop 2 — so only a rejection would arrive now.
        // Nothing is read from this connection afterwards; maker 1 sweeps on
        // its own once the preimage reaches it over Lightning.
        conn1.check_no_early_reject(EARLY_REJECT_WINDOW)?;
        log::info!("routed swap {swap_id}: hop 1 funded at {outpoint1}");

        // ---- Maker 1 pays maker 2; maker 2 then funds our payout ----
        conn2.send(LightningTakerMessage::SwapOutPaid(LnSwapOutPaid {
            swap_id: swap_id.clone(),
        }))?;
        let funded2 = match conn2.read_ln()? {
            LightningMakerMessage::SwapOutFunded(funded) => funded,
            other => return Err(general(format!("expected SwapOutFunded, got {other}"))),
        };
        if funded2.swap_id != swap_id {
            return Err(general("funding announced for a different swap"));
        }
        // As in a swap-out, and by the same code: verified and screened
        // before it reaches the record, because recovery claims any outpoint
        // the record holds. Not claiming is what keeps the preimage from
        // maker 1.
        self.take_swap_out_funding(
            &htlc2,
            &funded2,
            &out_key,
            params.amount,
            params.min_confirmations,
        )?;

        // ---- Authorize hop 2 ----
        // Hop 2's funding is confirmed and verified, so ask maker 2 to
        // release the secret. A refusal means hop 2 unwinds through its own
        // refund paths; hop 1 is unaffected because the preimage stays
        // unpublished.
        let auth_secret2 = match self.request_swap_out_authorization(&mut conn2, &swap_id)? {
            Ok(secret) => secret,
            Err(reason) => {
                return Err(general(format!(
                    "second maker refused to authorize the claim: {reason}"
                )))
            }
        };
        if Hash160::hash(&auth_secret2) != auth_hashvalue2 {
            return Err(general(
                "second maker released a secret that does not match the hash its HTLC commits to",
            ));
        }
        {
            let mut wallet = self.write_wallet()?;
            if let Some(record) = wallet.store.ln_pending_swaps.get_mut(&out_key) {
                record.auth_secret = Some(auth_secret2);
            }
            wallet.save_to_disk()?;
        }

        // ---- Claim hop 2: publishes the preimage that unlocks hop 1 ----
        let claim_txid = self.claim_swap_out(&out_key)?;
        log::info!("routed swap {swap_id}: hop 2 claimed in {claim_txid}");

        let _ = conn2.send(LightningTakerMessage::SwapOutClaimed(LnSwapOutClaimed {
            swap_id: swap_id.clone(),
            claim_txid,
        }));
        match conn2.read_ln_reply_until(Instant::now() + CLOSING_NOTICE_WAIT) {
            Ok(LightningMakerMessage::SwapOutComplete(_)) => {}
            Ok(other) => log::warn!("unexpected closing message: {other}"),
            Err(e) => log::debug!("no completion message from second maker: {e:?}"),
        }

        // Hop 2's record stays until its claim confirms. Hop 1's goes with
        // it: once our claim confirms our payout is safe, and hop 1 is maker
        // 1's to sweep with the preimage that claim published. Until then
        // both stay, so recovery can still refund hop 1 if hop 2 unwinds,
        // and hop 1's stays for good if maker 2's refund took hop 2.
        let waited = self.await_swap_out_claim(&out_key)?;
        let claim_confirmed = matches!(waited, ClaimWait::Confirmed(_));
        if claim_confirmed {
            self.remove_pending_swap(&in_key)?;
        }
        self.run_ln_recovery("after a swap-out claim");
        self.sync_wallet_once()?;
        let claim_txid = match waited {
            ClaimWait::Confirmed(txid) => txid,
            ClaimWait::Pending(latest) => latest.unwrap_or(claim_txid),
            ClaimWait::LostToRefund => {
                return Err(general(format!(
                    "routed swap {swap_id}: the second maker's refund confirmed instead of our \
                     claim {claim_txid}; hop 1's record is kept, so recovery refunds it once its \
                     locktime passes"
                )))
            }
        };

        Ok(LnRoutedSwapReport {
            swap_id,
            first_maker: conn1.address.clone(),
            second_maker: conn2.address.clone(),
            sent,
            received: params.amount,
            first_fee: accept1.fee,
            second_fee: accept2.fee,
            funding_outpoint: outpoint1,
            claim_txid,
            claim_confirmed,
        })
    }

    /// Waits for the maker's claim on the HTLC this payment funded, and
    /// reads the preimage out of it.
    ///
    /// Asks the watcher, which already holds a watch on the outpoint from
    /// the funding, rather than the chain: the chain can say the output is
    /// gone, but only the spending transaction carries the preimage, and the
    /// preimage is the whole point of waiting.
    fn await_payment_proof(
        &self,
        htlc: &SwapHtlc,
        outpoint: OutPoint,
        payment_hash: &sha256::Hash,
        deadline: Instant,
    ) -> PaymentProof {
        loop {
            let answer = match self.watch_service.watch_request(outpoint) {
                Ok(answer) => answer,
                Err(e) => {
                    log::warn!("ln-pay: the watcher could not be asked about {outpoint}: {e:?}");
                    WatcherEvent::NoOutpoint
                }
            };
            match read_payment_proof(htlc, payment_hash, answer) {
                PaymentProof::Unspent if Instant::now() < deadline => {
                    std::thread::sleep(PAYMENT_PROOF_POLL)
                }
                proof => return proof,
            }
        }
    }

    /// Reads the preimage out of whatever spent `outpoint`, when the watcher
    /// can name the spend: the receipt for a payment whose sweep this side
    /// was not watching for.
    ///
    /// Asked once, on the way to forgetting the record. Recovery is the last
    /// thing that knows which outpoint and which script belonged to this
    /// payment, so a receipt not read here cannot be read afterwards.
    fn payment_receipt_from_spend(
        &self,
        htlc: &SwapHtlc,
        outpoint: OutPoint,
        swap_id: &str,
    ) -> Option<Preimage> {
        let payment_hash = swap_id.parse::<sha256::Hash>().ok()?;
        let answer = self.watch_service.watch_request(outpoint).ok()?;
        match read_payment_proof(htlc, &payment_hash, answer) {
            PaymentProof::Paid { preimage, .. } => Some(Preimage(preimage)),
            PaymentProof::Swept { .. } | PaymentProof::Unspent => None,
        }
    }

    /// Pays a Lightning invoice with on-chain coins, through a maker.
    ///
    /// The invoice is written by whoever is being paid, so the preimage
    /// behind it is theirs and not ours. That is what makes this a payment
    /// rather than a swap-in: the maker pays the invoice, the payee releases
    /// the preimage to settle it, and the preimage is exactly what lets the
    /// maker take the on-chain HTLC we funded. It cannot have the coins
    /// without having paid, and if it never pays, the HTLC comes back to us
    /// through the refund branch.
    ///
    /// Needs no Lightning node of our own. Nothing in the flow touches one:
    /// the invoice arrives as a string and the proof of payment comes back
    /// on-chain, in the witness of the maker's sweep.
    pub fn lightning_pay_invoice(
        &mut self,
        params: LnPayParams,
    ) -> Result<LnPayReport, TakerError> {
        let network = self.read_wallet()?.store.network;
        let demands = invoice_demands(&params.invoice, network)
            .map_err(|e| general(format!("invoice: {e}")))?;
        let amount = demands.amount;
        let payment_hash = demands.payment_hash;
        let swap_id = payment_hash.to_string();

        // An invoice is payable for only so long, and the swap spends that
        // window: the funding has to confirm before the maker will pay, and
        // the payment has to be attempted after that. An invoice too close
        // to its expiry to survive both buys nothing but an HTLC to refund,
        // so refuse before any coins are committed rather than after.
        let needed = window_for_confirmations(params.min_confirmations);
        let payable_for = demands.verified.payable_for(unix_now());
        if payable_for < needed {
            return Err(general(format!(
                "the invoice stays payable for another {}s, and a swap for it needs {}s: long \
                 enough for the funding to reach {} confirmation(s) and for the maker to pay \
                 after that. Ask the payee for an invoice with a longer expiry.",
                payable_for.as_secs(),
                needed.as_secs(),
                params.min_confirmations
            )));
        }

        // The swap is keyed by the invoice's payment hash, so a second
        // attempt at the same invoice would write over the first attempt's
        // record -- which holds the only key that can refund the HTLC it
        // funded. Checked here rather than enforced at the write: one
        // `Taker` is `&mut` for the length of a payment, so two attempts
        // cannot interleave inside it.
        if self.pending_swap(&swap_id)?.is_some() {
            return Err(general(format!(
                "this invoice already has a swap on record ({swap_id}); `ln-swaps` shows it \
                 and `ln-recover` resolves it"
            )));
        }
        // Paying it once published its preimage on-chain. Funding a second
        // HTLC on the same hash would offer a maker coins it can take with a
        // preimage it never had to pay for, since the chain already carries
        // it. An invoice is payable once in any case.
        if self
            .read_wallet()?
            .store
            .ln_spent_payment_hashes
            .contains(&swap_id)
        {
            return Err(general(format!(
                "this wallet has already funded a payment for {swap_id} and seen the HTLC \
                 taken, which published the preimage. Paying it again would let a maker take \
                 the coins with a preimage it never paid for. Ask the payee for a new invoice."
            )));
        }

        // The maker's Lightning limits apply to what it pays over Lightning,
        // which is the invoice's amount; its fee is funded on-chain on top.
        let address =
            self.select_lightning_maker(params.maker_address.clone(), true, amount, None)?;
        let mut conn = self.connect_ln_maker(&address, true, amount)?;
        let expected_fee = advertised_fee(&conn.ln_offer, amount);

        let (timelock_pubkey, timelock_privkey) = generate_keypair();
        // Our refund must not open while the payee can still be paid: the
        // maker pays over a route bounded by the invoice's own final delta,
        // and a refund spendable inside that window would let us take the
        // coins back from under a payment still in flight. The maker checks
        // the same bound before it accepts.
        let cltv_delta = cltv_delta_blocks(demands.verified.min_final_cltv_expiry_delta)?;
        let routable = routable_pay_locktime(cltv_delta)?;
        let locktime = params.locktime.unwrap_or(routable);
        if locktime < cltv_delta.saturating_add(CLTV_SAFETY_MARGIN) {
            return Err(general(format!(
                "locktime {locktime} too short for invoice cltv delta {cltv_delta}"
            )));
        }
        // Allowed, because a payee that is the maker's own channel peer needs
        // no forwarding allowance at all and a shorter refund window is
        // better for the payer. Said out loud, because the alternative is a
        // payment that funds and then cannot be routed.
        if locktime < routable {
            log::warn!(
                "ln-pay {swap_id}: locktime {locktime} leaves the maker a route budget of \
                 about {} blocks over the invoice's {cltv_delta}-block final delta. Anything \
                 but a direct channel to the payee needs more, and a payment that cannot be \
                 routed fails after the HTLC is funded. {routable} is what covers a forwarded \
                 route.",
                locktime.saturating_sub(cltv_delta.saturating_add(CLTV_SAFETY_MARGIN))
            );
        }

        conn.send(LightningTakerMessage::SwapInRequest(LnSwapInRequest {
            swap_id: swap_id.clone(),
            invoice: params.invoice.clone(),
            payment_hash,
            amount,
            locktime,
            min_confirmations: params.min_confirmations,
            taker_timelock_pubkey: timelock_pubkey,
            features: conn.pins.clone(),
        }))?;
        // Read with the reason intact: a refusal here is the likely answer
        // when the maker is already serving this invoice's hash, or finds it
        // expired, or will not take the amount, and the reason is the only
        // thing that tells the user whether to try another maker or to ask
        // the payee for a new invoice.
        let accept = match conn.read_ln_reply()? {
            LightningMakerMessage::SwapInAccept(accept) => accept,
            LightningMakerMessage::Reject(rejection) => {
                return Err(general(format!(
                    "the maker refused to pay this invoice: {}. Nothing was committed, so \
                     another maker can be asked with --maker-address.",
                    rejection.reason
                )))
            }
            other => return Err(general(format!("expected SwapInAccept, got {other}"))),
        };
        if accept.swap_id != swap_id
            || accept.locktime != locktime
            || accept.min_confirmations != params.min_confirmations
        {
            return Err(general("maker echoed different terms"));
        }
        check_fee(accept.fee, expected_fee, amount)?;
        // The window was measured before the maker was contacted, and
        // waiting for its answer spends the same clock. Measure again before
        // committing: an invoice that has gone short in the meantime would
        // fund an HTLC the maker will refuse to pay against.
        let left = demands.verified.payable_for(unix_now());
        if left < needed {
            return Err(general(format!(
                "the invoice was payable for long enough when this started, and is now down to \
                 {}s against the {}s a swap needs. Nothing was committed. Ask the payee for an \
                 invoice with a longer expiry.",
                left.as_secs(),
                needed.as_secs()
            )));
        }

        let htlc = SwapHtlc::new(
            &accept.maker_hashlock_pubkey,
            &timelock_pubkey,
            &payment_hash,
            locktime,
        );
        // Priced and planned before the record, as the other funding flows
        // are: a funding whose fee at the estimate would eat half the HTLC is
        // refused here, while nothing has been committed and the user can
        // still be told to wait for a cheaper chain.
        let funding = self.plan_htlc_funding(total_with_fee(amount, accept.fee)?)?;
        // Recovery record first, then commit funds. The preimage is the
        // payee's, so this record holds none: its only branch is the refund,
        // which is all this side can ever spend.
        self.save_pending_swap(
            &swap_id,
            LnPendingSwap {
                is_swap_in: true,
                preimage: None,
                redeemscript: htlc.redeemscript().clone(),
                locktime,
                privkey: timelock_privkey,
                outpoint: None,
                value: None,
                auth_secret: None,
                claim: None,
            },
        )?;
        let (outpoint, value) =
            self.fund_htlc_output(&htlc, funding, params.min_confirmations, &swap_id)?;
        conn.send(LightningTakerMessage::SwapInFunded(LnHtlcFunded {
            swap_id: swap_id.clone(),
            outpoint,
            value,
        }))?;
        log::info!("ln-pay {swap_id}: HTLC funded at {outpoint} with {value}");

        // Until the maker has paid, the only thing it has to say is a
        // refusal -- and a refusal is worth waiting for, because it means
        // the invoice will not be paid at all and the HTLC is ours to
        // refund. Its completion note arrives once it has paid and swept.
        let deadline = Instant::now() + PAYMENT_PROOF_WAIT;
        match conn.read_ln_reply_until(deadline) {
            Ok(LightningMakerMessage::SwapInComplete(_)) => {
                log::info!("ln-pay {swap_id}: the maker reports the invoice paid")
            }
            Ok(LightningMakerMessage::Reject(rejection)) => {
                return Err(general(format!(
                    "the maker refused the funded swap: {}. Nothing was paid; the HTLC is ours \
                     to refund once its {locktime}-block locktime passes, which `ln-recover` \
                     does.",
                    rejection.reason
                )))
            }
            Ok(other) => log::warn!("ln-pay {swap_id}: unexpected message from the maker: {other}"),
            Err(e) => log::debug!("ln-pay {swap_id}: no word from the maker: {e:?}"),
        }

        // Its own budget, not what is left of the message read's: a payee
        // using a hold invoice can leave the maker's payment in flight for
        // minutes, and a sweep that lands after a deadline already spent
        // waiting for the maker's word would be reported as no sweep at all.
        let proof = self.await_payment_proof(
            &htlc,
            outpoint,
            &payment_hash,
            Instant::now() + PAYMENT_PROOF_WAIT,
        );
        let (preimage, sweep_txid) = match proof {
            PaymentProof::Paid {
                sweep_txid,
                preimage,
            } => {
                // Logged in the clear on purpose: the maker put it in a
                // witness to take the HTLC, so it is public already, and it
                // is the one thing the payee will recognise as a receipt.
                log::info!(
                    "ln-pay {swap_id}: paid. The maker's sweep {sweep_txid} published the \
                     preimage {}, which is this invoice's receipt.",
                    Preimage(preimage).to_hex()
                );
                (Some(preimage), Some(sweep_txid))
            }
            PaymentProof::Swept { sweep_txid } => {
                log::warn!(
                    "ln-pay {swap_id}: the HTLC was taken in {sweep_txid}, but no preimage could \
                     be read from that spend, so this reports no receipt. The payee is the one \
                     to ask whether the payment arrived."
                );
                (None, Some(sweep_txid))
            }
            PaymentProof::Unspent => {
                // "No spend seen" and "could not be asked" arrive here as
                // one: a watcher that errors is reported as unspent so the
                // wait keeps going. Say both rather than assert the HTLC is
                // still there.
                log::warn!(
                    "ln-pay {swap_id}: no spend of the HTLC has been seen, either because the \
                     maker has not taken it or because the watcher could not say. It can still \
                     be taken at any time before the locktime passes, so the record is kept: \
                     `ln-swaps` shows it, and `ln-recover` refunds it only if the locktime \
                     passes with the HTLC unspent."
                );
                (None, None)
            }
        };
        // A spend that is not our own refund took the HTLC through the
        // hashlock branch, which publishes the preimage whether or not we
        // could read it. Remember the hash: it is what stops a second
        // payment of this invoice being free for the maker.
        if sweep_txid.is_some() {
            // Best-effort, deliberately: by here the payment is made and its
            // receipt is in hand, and this is a guard against paying the
            // same invoice twice rather than part of the payment. Failing
            // the command over it would throw away the receipt it earned.
            if let Err(e) = self.remember_spent_payment_hash(&swap_id) {
                log::warn!(
                    "ln-pay {swap_id}: could not record that this invoice's preimage is now \
                     public: {e:?}. Paying it again would not be refused."
                );
            }
        }
        // The record goes when a spend of the HTLC has *confirmed*, which is
        // recovery's rule rather than ours to shortcut here: a sweep sitting
        // in a mempool can still be evicted, and this record holds the only
        // key that could refund the HTLC if it were.
        self.run_ln_recovery("after paying an invoice");

        Ok(LnPayReport {
            swap_id,
            maker: conn.address,
            amount,
            fee: accept.fee,
            funding_outpoint: outpoint,
            preimage,
            sweep_txid,
        })
    }

    /// Receives on-chain coins from a Lightning payer, through a maker.
    ///
    /// The mirror of [`Self::lightning_pay_invoice`]: here the preimage is
    /// ours, the maker writes a hold invoice on it, and whoever pays that
    /// invoice pays the maker. The maker funds an on-chain HTLC to us, we
    /// claim it with the preimage, and the preimage we publish doing so is
    /// what lets the maker settle the payment it is holding. If we never
    /// claim, the maker refunds and the payer's money fails back to them.
    ///
    /// Needs no Lightning node of our own: the invoice is the maker's, and
    /// `invoice_ready` is called with it as soon as it exists, which is
    /// before this blocks waiting for someone to pay it.
    ///
    /// The payer is a stranger to the swap and may never pay. The wait is
    /// bounded by the invoice's own expiry, after which the maker's node
    /// stops accepting the payment and nothing was committed on either side.
    pub fn lightning_receive_onchain(
        &mut self,
        params: LnReceiveParams,
        invoice_ready: &dyn Fn(&LnReceiveInvoice),
    ) -> Result<LnSwapReport, TakerError> {
        let address =
            self.select_lightning_maker(params.maker_address.clone(), false, params.amount, None)?;
        let mut conn = self.connect_ln_maker(&address, false, params.amount)?;
        let expected_fee = advertised_fee(&conn.ln_offer, params.amount);

        let mut preimage_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut preimage_bytes);
        let preimage = Preimage(preimage_bytes);
        let payment_hash = preimage.payment_hash();
        let swap_id = payment_hash.to_string();
        let (hashlock_pubkey, hashlock_privkey) = generate_keypair();
        let locktime = params.locktime.unwrap_or(DEFAULT_SWAP_OUT_LOCKTIME);
        // Checked before asking, not after: a locktime this long makes the
        // maker's hold invoice wider than a default payer's whole route
        // budget, so nobody could pay it. The check happens again against
        // the invoice we are returned, but by then the maker has written one
        // and stored a swap for it.
        if locktime > MAX_SWAP_OUT_LOCKTIME {
            return Err(general(format!(
                "locktime {locktime} is above the {MAX_SWAP_OUT_LOCKTIME} a payer's route can \
                 cover; the invoice would be unpayable"
            )));
        }

        conn.send(LightningTakerMessage::SwapOutRequest(LnSwapOutRequest {
            swap_id: swap_id.clone(),
            payment_hash,
            amount: params.amount,
            locktime,
            min_confirmations: params.min_confirmations,
            taker_hashlock_pubkey: hashlock_pubkey,
            features: conn.pins.clone(),
        }))?;
        let accept = match conn.read_ln_reply()? {
            LightningMakerMessage::SwapOutAccept(accept) => accept,
            LightningMakerMessage::Reject(rejection) => {
                return Err(general(format!(
                    "the maker refused to write the invoice: {}. Nothing was committed.",
                    rejection.reason
                )))
            }
            other => return Err(general(format!("expected SwapOutAccept, got {other}"))),
        };
        if accept.swap_id != swap_id
            || accept.locktime != locktime
            || accept.min_confirmations != params.min_confirmations
        {
            return Err(general("maker echoed different terms"));
        }
        check_fee(accept.fee, expected_fee, params.amount)?;
        // The invoice we are about to hand to a payer must commit to OUR
        // payment hash and the agreed amount. One committing to another hash
        // would let the maker take the payer's money and settle it without
        // funding anything to us.
        let asked = total_with_fee(params.amount, accept.fee)?;
        let verified = verify_invoice(&accept.invoice, &payment_hash, msat(asked)?)
            .map_err(|e| general(format!("maker invoice failed verification: {e}")))?;
        // The same hold-window check a swap-out makes before paying. We are
        // not the payer here, but the window is the maker's promise about
        // how long it can still settle, and our claim has to fit inside it.
        swap_out_route_cltv_bound(verified.min_final_cltv_expiry_delta, locktime)
            .map_err(|e| general(format!("maker invoice hold window: {e}")))?;
        let auth_hashvalue = accept.auth_hashvalue.ok_or_else(|| {
            general("maker offered a swap-out without an authorization commitment")
        })?;
        let htlc = SwapHtlc::new_swap_out(
            &hashlock_pubkey,
            &accept.maker_timelock_pubkey,
            &payment_hash,
            &auth_hashvalue,
            locktime,
        );
        // How long a payer really has. The invoice's own window comes first,
        // less a margin: the maker forgets an unpaid swap on a clock that
        // started before ours, so a wait that runs to the very end of the
        // invoice would have its last prompts answered "unknown swap"
        // instead of "nobody has paid".
        let invoice_window = verified
            .payable_for(unix_now())
            .saturating_sub(PAYER_WAIT_MARGIN);
        let our_wait = params.wait.unwrap_or(MAX_PAYER_WAIT).min(MAX_PAYER_WAIT);
        let payable_for = invoice_window.min(our_wait);
        // An invoice nobody could pay in time is not worth handing to
        // anyone, and this is checked before the record is written so that
        // the refusal really does leave nothing behind. Which of the two
        // windows is the short one decides whose problem it is.
        if payable_for < MIN_PAYER_WINDOW {
            // Nothing was committed on this side -- no record, no coins --
            // but the maker wrote a swap and an invoice to answer the
            // request, and keeps both until its own deadline passes. The
            // invoice was never handed to anyone, so nobody can pay it.
            return Err(general(if our_wait <= invoice_window {
                format!(
                    "a payer is being given {}s to pay, and needs at least {}s to be asked and \
                     to act; allow a longer wait. This side committed nothing; the maker drops \
                     the invoice it wrote when its own deadline passes.",
                    our_wait.as_secs(),
                    MIN_PAYER_WINDOW.as_secs()
                )
            } else {
                format!(
                    "the maker's invoice leaves a payer only {}s once the {}s margin before the \
                     maker gives up is allowed for, and they need at least {}s; try another \
                     maker. This side committed nothing; the maker drops the invoice it wrote \
                     when its own deadline passes.",
                    invoice_window.as_secs(),
                    PAYER_WAIT_MARGIN.as_secs(),
                    MIN_PAYER_WINDOW.as_secs()
                )
            }));
        }
        self.save_pending_swap(
            &swap_id,
            LnPendingSwap {
                is_swap_in: false,
                preimage: Some(preimage.0),
                redeemscript: htlc.redeemscript().clone(),
                locktime,
                privkey: hashlock_privkey,
                outpoint: None,
                value: None,
                auth_secret: None,
                claim: None,
            },
        )?;
        invoice_ready(&LnReceiveInvoice {
            swap_id: swap_id.clone(),
            invoice: accept.invoice.clone(),
            amount: params.amount,
            fee: accept.fee,
            payable_for,
        });
        log::info!(
            "ln-receive {swap_id}: waiting for a payer; the invoice is payable for {}s",
            payable_for.as_secs()
        );

        // What to say if nobody pays. Our own wait running out first leaves
        // the maker's invoice live, and a payer who settles it then has
        // their money held for nothing, so that case has to be said out
        // loud.
        let timeout_advice = if our_wait <= invoice_window {
            "This run stopped waiting before the maker's invoice expired, so it can still be \
             paid: tell your payer not to pay it, or they will have their payment held until it \
             expires and then failed back."
        } else {
            "This run stopped a few minutes short of the maker's invoice expiring, so it may \
             still be payable for a moment: tell your payer not to pay it."
        };
        let wait_until = Instant::now() + payable_for;
        let funded = await_lightning_payer(
            &swap_id,
            wait_until,
            PAYER_POLL_PAUSE,
            timeout_advice,
            |reconnect| {
                if reconnect {
                    // Within the wait, not the prompt's own budget: a
                    // reconnect that cannot be made before the payer window
                    // closes has nothing left to ask for.
                    self.reconnect_ln_maker(&mut conn, wait_until)?;
                }
                conn.prompt_for_payment(&swap_id)
            },
        )?;
        let outpoint = self.take_swap_out_funding(
            &htlc,
            &funded,
            &swap_id,
            params.amount,
            params.min_confirmations,
        )?;
        let auth_secret = match self.request_swap_out_authorization(&mut conn, &swap_id)? {
            Ok(secret) => secret,
            Err(reason) => {
                return Err(general(format!(
                    "the maker refused to authorize the claim: {reason}; the payment it holds \
                     will fail back to the payer and the maker will refund its HTLC on-chain"
                )))
            }
        };
        if Hash160::hash(&auth_secret) != auth_hashvalue {
            return Err(general(
                "maker released a secret that does not match the hash the HTLC commits to",
            ));
        }
        {
            let mut wallet = self.write_wallet()?;
            if let Some(record) = wallet.store.ln_pending_swaps.get_mut(&swap_id) {
                record.auth_secret = Some(auth_secret);
            }
            wallet.save_to_disk()?;
        }

        let claim_txid = self.claim_swap_out(&swap_id)?;
        log::info!("ln-receive {swap_id}: on-chain claim broadcast: {claim_txid}");
        let _ = conn.send(LightningTakerMessage::SwapOutClaimed(LnSwapOutClaimed {
            swap_id: swap_id.clone(),
            claim_txid,
        }));
        match conn.read_ln_reply_until(Instant::now() + CLOSING_NOTICE_WAIT) {
            Ok(LightningMakerMessage::SwapOutComplete(_)) => {}
            Ok(other) => log::warn!("unexpected closing message: {other}"),
            Err(e) => log::debug!("no completion message from maker: {e:?}"),
        }

        let waited = self.await_swap_out_claim(&swap_id)?;
        self.run_ln_recovery("after a received payment");
        let _ = self.write_wallet()?.sync_and_save(&Default::default());
        let claim_confirmed = matches!(waited, ClaimWait::Confirmed(_));
        let claim_txid = match waited {
            ClaimWait::Confirmed(txid) => txid,
            ClaimWait::Pending(latest) => latest.unwrap_or(claim_txid),
            ClaimWait::LostToRefund => {
                return Err(general(format!(
                    "ln-receive {swap_id}: the maker's refund confirmed instead of our claim \
                     {claim_txid}; nothing was received on-chain. The claim was broadcast, so \
                     the maker may have read the preimage from it and settled the payment it \
                     was holding: do not tell the payer their money is coming back without \
                     checking with them."
                )))
            }
        };
        Ok(LnSwapReport {
            swap_id,
            maker: conn.address,
            amount: params.amount,
            fee: accept.fee,
            funding_outpoint: outpoint,
            claim_txid: Some(claim_txid),
            claim_confirmed,
        })
    }

    /// Checks the maker's HTLC against the script we derived, screens the
    /// transaction that carries it, and records the outpoint the claim will
    /// spend.
    ///
    /// Recovery claims any outpoint this records, so nothing reaches the
    /// record until it has been shown to be the agreed HTLC for the agreed
    /// value and to come from a source the wallet accepts.
    fn take_swap_out_funding(
        &self,
        htlc: &SwapHtlc,
        funded: &LnHtlcFunded,
        swap_id: &str,
        amount: Amount,
        min_confirmations: u32,
    ) -> Result<OutPoint, TakerError> {
        self.wait_for_confirmations(&[funded.outpoint.txid], min_confirmations)?;
        let funding_tx = self
            .ln_chain()?
            .get_raw_transaction(&funded.outpoint.txid, None)?;
        let output = funding_tx
            .output
            .get(funded.outpoint.vout as usize)
            .ok_or_else(|| general("funding vout out of range"))?
            .clone();
        if funded.value != output.value {
            return Err(general("announced funding value mismatch"));
        }
        htlc.validate_funding_output(&output, amount)
            .map_err(|e| general(format!("bad funding output: {e}")))?;
        self.screen_funding_tx(&funding_tx)?;
        {
            let mut wallet = self.write_wallet()?;
            if let Some(record) = wallet.store.ln_pending_swaps.get_mut(swap_id) {
                record.outpoint = Some(funded.outpoint);
                record.value = Some(output.value);
            }
            wallet.save_to_disk()?;
        }
        self.wait_for_authorization_depth(&funded.outpoint.txid, min_confirmations)?;
        Ok(funded.outpoint)
    }

    /// Runs [`Self::recover_lightning_swaps`] if the wallet holds any
    /// Lightning record, logging what it did. Never fails: a recovery error
    /// leaves every record in place for the next run or `ln-recover`.
    ///
    /// Runs at startup and after each swap-out claim, so a claim left
    /// unconfirmed, or a refund that has matured, is acted on without the
    /// user having to ask.
    pub(crate) fn run_ln_recovery(&self, when: &str) {
        match self.read_wallet() {
            Ok(wallet) if wallet.store.ln_pending_swaps.is_empty() => return,
            Ok(_) => {}
            Err(e) => {
                log::warn!("Lightning recovery ({when}): wallet unavailable: {e:?}");
                return;
            }
        }
        match self.recover_lightning_swaps() {
            Ok(outcomes) => {
                for outcome in outcomes {
                    log::info!("Lightning recovery ({when}): {outcome}");
                }
            }
            Err(e) => log::error!(
                "Lightning recovery ({when}) failed: {e:?}; its records are kept, run \
                 `ln-recover` to retry"
            ),
        }
    }

    /// Lists the Lightning swaps this taker still has records for, without
    /// touching any of them.
    ///
    /// [`Self::recover_lightning_swaps`] is the other way to learn what is
    /// outstanding, but it resolves what it finds — claiming, refunding or
    /// forgetting each record — so it cannot answer "what is outstanding?"
    /// without also changing the answer. This can.
    pub fn list_lightning_swaps(&self) -> Result<Vec<LnSwapStatus>, TakerError> {
        Ok(ln_swap_statuses(
            &self.read_wallet()?.store.ln_pending_swaps,
        ))
    }

    /// [`Taker::list_lightning_swaps`] read straight from the wallet file,
    /// without starting a taker.
    ///
    /// Starting one runs coinswap recovery, which can broadcast claims and
    /// refunds; a listing must not. The file is read without upgrading it,
    /// so nothing is written either.
    pub fn list_lightning_swaps_from_file(
        path: &std::path::Path,
        password: zeroize::Zeroizing<String>,
    ) -> Result<Vec<LnSwapStatus>, TakerError> {
        Ok(ln_swap_statuses(
            &crate::wallet::Wallet::ln_pending_swaps_from_file(path, password)?,
        ))
    }

    /// Resolves persisted Lightning swap records: claims with the preimage
    /// where we hold it, refunds through the timelock otherwise. Returns a
    /// human-readable line per record describing what happened.
    ///
    /// A swap-out claim already broadcast is rebroadcast, and replaced at a
    /// higher fee once it has stayed unconfirmed `CLAIM_BUMP_INTERVAL` (3)
    /// blocks. Every record stays until a spend of its HTLC confirms.
    ///
    /// One record failing (a backend lookup erroring, say) does not stop the
    /// others: it is reported, kept, and the rest still get their pass. If
    /// any failed, the result is an error carrying every record's line, so
    /// `ln-recover` exits non-zero only after all of them ran.
    pub fn recover_lightning_swaps(&self) -> Result<Vec<String>, TakerError> {
        let records: Vec<(String, LnPendingSwap)> = self
            .read_wallet()?
            .store
            .ln_pending_swaps
            .iter()
            .map(|(id, record)| (id.clone(), record.clone()))
            .collect();
        if records.is_empty() {
            return Ok(Vec::new());
        }

        let chain = self.ln_chain()?;
        let (outcomes, failed) = recover_each(&records, |swap_id, record| {
            Ok(self.recover_ln_record(&chain, swap_id, record)?.0)
        });
        self.sync_wallet_once()?;
        if failed > 0 {
            return Err(general(format!(
                "Lightning recovery failed for {failed} of {} record(s); every record was \
                 tried, and the failed ones are kept:\n{}",
                outcomes.len(),
                outcomes.join("\n")
            )));
        }
        Ok(outcomes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bip324_stream::{loopback_pair, Bip324Stream, MESSAGE_ASSEMBLY_TIMEOUT},
        lightning::swap::SPEND_FEE_RATE,
    };

    fn ln_maker(id: &str, swap_in: bool, swap_out: bool, max: u64) -> OfferAndAddress {
        use crate::taker::offers::{
            tests::{addr, dummy_offer},
            MakerProtocol, MakerState,
        };
        let address = addr(id);
        let mut offer = dummy_offer(&address.to_string());
        offer.lightning = Some(LightningOffer {
            swap_in,
            swap_out,
            base_fee: 1_000,
            amount_relative_fee_pct: 0.0,
            min_size: 10_000,
            max_swap_in: max,
            max_swap_out: max,
        });
        OfferAndAddress {
            offer,
            address,
            state: MakerState::Good,
            protocol: MakerProtocol::Taproot,
            features: Vec::new(),
        }
    }

    /// Two makers serving both directions: an auto-picked route must not
    /// put both hops on the first one.
    #[test]
    fn routed_auto_pick_uses_two_distinct_dual_direction_makers() {
        let makers = [
            ln_maker("6102", true, true, 100_000),
            ln_maker("16102", true, true, 100_000),
        ];
        let amount = Amount::from_sat(50_000);
        let second = pick_routed_second_maker(&makers, amount, None).unwrap();
        let middle = amount + advertised_fee(&makers[0].offer.lightning.unwrap(), amount);
        let first = pick_lightning_maker(&makers, true, middle, Some(&second)).unwrap();
        assert_ne!(first, second);
    }

    /// Only the first-listed maker serves swap-in, so it must take the first
    /// hop and the other maker the second, not the first maker both.
    #[test]
    fn routed_auto_pick_leaves_the_only_swap_in_maker_for_the_first_hop() {
        let makers = [
            ln_maker("6102", true, true, 100_000),
            ln_maker("16102", false, true, 100_000),
        ];
        let amount = Amount::from_sat(50_000);
        let second = pick_routed_second_maker(&makers, amount, None).unwrap();
        assert_eq!(second, makers[1].address.to_string());
    }

    /// The first hop forwards the payout plus the second maker's fee, so a
    /// maker whose swap-in limit covers only the payout cannot take it.
    #[test]
    fn routed_auto_pick_checks_the_first_hop_against_the_second_makers_fee() {
        let amount = Amount::from_sat(50_000);
        let makers = [
            ln_maker("6102", false, true, 100_000),
            ln_maker("16102", true, false, amount.to_sat()),
        ];
        assert_eq!(pick_routed_second_maker(&makers, amount, None), None);
    }

    /// A caller-chosen maker for one hop is skipped when picking the other.
    #[test]
    fn routed_auto_pick_skips_the_caller_chosen_maker() {
        let makers = [
            ln_maker("6102", true, true, 100_000),
            ln_maker("16102", true, true, 100_000),
        ];
        let amount = Amount::from_sat(50_000);
        let first = makers[0].address.to_string();
        let second = makers[1].address.to_string();
        assert_eq!(
            pick_routed_second_maker(&makers, amount, Some(&first)),
            Some(second.clone())
        );
        assert_eq!(
            pick_lightning_maker(&makers, true, amount, Some(&first)),
            Some(second)
        );
        assert_eq!(
            pick_routed_second_maker(&makers[..1], amount, Some(&first)),
            None
        );
    }

    #[cfg(feature = "lightning")]
    /// The delta is a `u64` on the invoice but the wire locktime is a
    /// `u16`. A truncating cast maps 65,536 to 0, which then satisfies
    /// every locktime check and lets a counterparty hand us an invoice
    /// whose real claim window outlives our on-chain refund.
    #[test]
    fn cltv_delta_above_u16_is_rejected_not_truncated() {
        assert_eq!(cltv_delta_blocks(42).unwrap(), 42);
        assert_eq!(cltv_delta_blocks(u16::MAX as u64).unwrap(), u16::MAX);
        assert!(cltv_delta_blocks(u16::MAX as u64 + 1).is_err());
        assert!(cltv_delta_blocks(u64::MAX).is_err());
    }

    /// A first claim goes out only while the refund opens more than the
    /// claim budget plus the settle margin after the tip.
    #[test]
    fn first_claim_needs_the_refund_beyond_the_headroom() {
        assert_eq!(CLAIM_REFUND_HEADROOM, 18);
        // Funding at 100, locktime 30: the refund opens at 130.
        assert!(claim_window_open(100, 30, 111));
        assert!(!claim_window_open(100, 30, 112));
        assert!(!claim_window_open(100, 30, 130));
        assert!(!claim_window_open(100, 30, 500));
        assert!(!claim_window_open(u64::MAX, u16::MAX, u64::MAX));
    }

    /// The rule yields only when our payment can no longer be settled
    /// against us: settled already, or failed for good. The reason it gives
    /// is a fixed word, since it is logged: a settled outcome carries the
    /// preimage.
    #[cfg(feature = "lightning")]
    #[test]
    fn preimage_matters_only_while_our_payment_can_still_settle() {
        use crate::lightning::PaymentOutcome;
        let preimage = Preimage([1; 32]);
        let hash = preimage.payment_hash();
        assert_eq!(
            preimage_harmless_because(&PaymentOutcome::Settled(preimage), &hash),
            Some("settled")
        );
        assert_eq!(
            preimage_harmless_because(&PaymentOutcome::Failed, &hash),
            Some("failed")
        );
        assert_eq!(
            preimage_harmless_because(&PaymentOutcome::Pending, &hash),
            None
        );
        assert_eq!(
            preimage_harmless_because(&PaymentOutcome::NotFound, &hash),
            None
        );
    }

    /// A settlement whose preimage does not hash to our payment proves
    /// nothing, so the claim stays withheld.
    #[cfg(feature = "lightning")]
    #[test]
    fn a_settlement_with_the_wrong_preimage_does_not_lift_the_rule() {
        use crate::lightning::PaymentOutcome;
        let ours = Preimage([1; 32]).payment_hash();
        let other = PaymentOutcome::Settled(Preimage([2; 32]));
        assert_eq!(preimage_harmless_because(&other, &ours), None);
    }

    /// A swap-out record with funding on record and no claim yet.
    fn sample_swap_out() -> LnPendingSwap {
        LnPendingSwap {
            is_swap_in: false,
            preimage: Some([8; 32]),
            redeemscript: bitcoin::ScriptBuf::from_bytes(vec![0x51]),
            locktime: 30,
            privkey: bitcoin::secp256k1::SecretKey::from_slice(&[9; 32]).unwrap(),
            outpoint: Some(OutPoint::new(Txid::from_byte_array([3; 32]), 0)),
            value: Some(Amount::from_sat(50_000)),
            auth_secret: None,
            claim: None,
        }
    }

    fn sample_claim(fee_rate: f64, broadcast_height: u64) -> LnClaimBroadcast {
        LnClaimBroadcast {
            tx: bitcoin::Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: Vec::new(),
                output: Vec::new(),
            },
            fee_rate,
            broadcast_height,
            replaced: Vec::new(),
            attempted: None,
            unrecognized_spend_at: None,
            sent: true,
        }
    }

    /// A claim recorded but never accepted by the backend (a send that
    /// errored, or a crash between recording and sending) may never have
    /// made the preimage public, so it must pass the first-claim rule before
    /// its witness is sent: near the refund it is withheld and kept on
    /// record. One the backend accepted is kept alive without consulting
    /// the rule at all.
    #[test]
    fn a_recorded_claim_never_accepted_must_pass_the_first_claim_rule() {
        let near_refund = || Ok(Some("the maker's refund opens too soon".to_string()));
        let unknown = || Ok(false);
        let not_asked = || -> Result<bool, TakerError> {
            panic!("the node is asked only when the rule would withhold")
        };
        let mut claim = sample_claim(SPEND_FEE_RATE, 100);
        claim.sent = false;
        assert_eq!(
            recorded_claim_step(&claim, near_refund, unknown).unwrap(),
            RecordedClaimStep::Withhold("the maker's refund opens too soon".into())
        );
        assert_eq!(
            recorded_claim_step(&claim, || Ok(None), not_asked).unwrap(),
            RecordedClaimStep::SendFirst
        );
        // The rule's own failure is not taken as leave to send.
        assert!(recorded_claim_step(&claim, || Err(general("tip unknown")), not_asked).is_err());

        claim.sent = true;
        assert_eq!(
            recorded_claim_step(
                &claim,
                || -> Result<Option<String>, TakerError> {
                    panic!("an accepted claim must not be judged again")
                },
                not_asked,
            )
            .unwrap(),
            RecordedClaimStep::KeepAlive
        );
    }

    /// A send can error yet reach the network. A claim never marked accepted
    /// that the node already holds has made the preimage public, so near the
    /// refund it is kept alive, not withheld; a failed lookup decides nothing.
    #[test]
    fn an_unmarked_claim_the_node_holds_is_kept_alive() {
        let near_refund = || Ok(Some("the maker's refund opens too soon".to_string()));
        let mut claim = sample_claim(SPEND_FEE_RATE, 100);
        claim.sent = false;
        assert_eq!(
            recorded_claim_step(&claim, near_refund, || Ok(true)).unwrap(),
            RecordedClaimStep::AdoptAsSent
        );
        assert!(
            recorded_claim_step(&claim, near_refund, || Err(general("node unreachable"))).is_err()
        );
    }

    /// A replacement is only made of a claim already accepted, so the
    /// preimage may be public: its record is sent-marked from the start,
    /// and restoring the replaced claim after a refusal keeps that mark.
    #[test]
    fn replacement_claim_records_count_as_sent() {
        let claim = sample_claim(SPEND_FEE_RATE, 100);
        let replaced = replacement_claim(&claim, claim.tx.clone(), 4.0, 103);
        assert!(replaced.sent);
        let restored = claim_after_refusal(&claim, replaced.tx.compute_txid());
        assert!(restored.sent);
    }

    /// A first claim the backend never accepted is raised as a first claim:
    /// still unsent, so the refund-proximity rule judges it again, and the
    /// refused txid is kept in case that send reached the network after all.
    /// Without the raise such a claim is resent at the same rate for ever.
    #[test]
    fn a_raised_first_claim_stays_unsent_and_keeps_the_refused_txid() {
        let near_refund = || Ok(Some("the maker's refund opens too soon".to_string()));
        let mut claim = sample_claim(SPEND_FEE_RATE, 100);
        claim.sent = false;
        let refused = claim.tx.compute_txid();
        let raised = raised_first_claim(&claim, claim.tx.clone(), 4.0, 103);
        assert!(!raised.sent, "a claim never accepted must stay unsent");
        assert!(
            raised.replaced.contains(&refused),
            "the refused txid must stay known"
        );
        assert_eq!(raised.fee_rate, 4.0);
        assert_eq!(raised.broadcast_height, 103);
        assert_eq!(
            recorded_claim_step(&raised, near_refund, || Ok(false)).unwrap(),
            RecordedClaimStep::Withhold("the maker's refund opens too soon".to_string())
        );
    }

    /// A backend's answer is checked against the spend we signed. A txid we
    /// do not recognize matches no transaction we hold, so it cannot stand
    /// as a success: the send is ambiguous, leaving the claim recorded and
    /// unsent for the next pass to adopt if the node turns out to hold it.
    #[test]
    fn a_spend_txid_the_backend_did_not_sign_is_not_a_success() {
        let signed = Txid::from_byte_array([9; 32]);
        assert_eq!(verified_spend_txid(signed, signed).unwrap(), signed);
        let err = verified_spend_txid(signed, Txid::all_zeros()).unwrap_err();
        let shown = format!("{:?}", err);
        assert!(shown.contains("ambiguous"), "{}", shown);
    }

    /// Adoption marks the wallet, and the snapshot carried on from it: a
    /// replacement the node refuses restores the claim through
    /// `claim_after_refusal`, and a stale `sent: false` there would put a
    /// claim whose preimage is already public back under the first-claim
    /// rule, which withholds it exactly when the maker's refund is near.
    #[test]
    fn an_adopted_claim_stays_sent_through_a_refused_replacement() {
        let near_refund = || Ok(Some("the maker's refund opens too soon".to_string()));
        let mut claim = sample_claim(SPEND_FEE_RATE, 100);
        claim.sent = false;
        let adopted = adopted_claim(&claim);
        assert!(adopted.sent);
        // The rest of the snapshot is the claim's own.
        assert_eq!(adopted.broadcast_height, claim.broadcast_height);
        assert_eq!(adopted.tx.compute_txid(), claim.tx.compute_txid());
        let restored = claim_after_refusal(&adopted, Txid::all_zeros());
        assert!(restored.sent);
        assert_eq!(
            recorded_claim_step(&restored, near_refund, || Ok(false)).unwrap(),
            RecordedClaimStep::KeepAlive
        );
    }

    /// A raise keeps the claim it replaced on record and stays unsent
    /// itself, so the transaction the node took can be an earlier txid.
    /// Judging adoption on the current one alone would withhold a claim
    /// whose preimage is already public, leaving it unbumped and
    /// unrebroadcast while the maker's refund nears.
    #[test]
    fn a_claim_the_node_holds_under_a_replaced_txid_is_adopted() {
        let near_refund = || Ok(Some("the maker's refund opens too soon".to_string()));
        let earlier = Txid::all_zeros();
        let mut claim = sample_claim(SPEND_FEE_RATE, 100);
        claim.sent = false;
        claim.replaced = vec![earlier];
        // The node holds the claim this one replaced, not this one.
        assert_eq!(
            recorded_claim_step(&claim, near_refund, || claim_known_to_node(
                &claim,
                |txid| Ok(*txid != earlier)
            ))
            .unwrap(),
            RecordedClaimStep::AdoptAsSent
        );
        // Nothing on record reached the node: the rule still withholds it.
        assert!(matches!(
            recorded_claim_step(&claim, near_refund, || claim_known_to_node(&claim, |_| Ok(
                true
            )))
            .unwrap(),
            RecordedClaimStep::Withhold(_)
        ));
    }

    /// A Core backend over a mock RPC served by `answer`.
    fn mock_chain(
        answer: impl Fn(&str, &serde_json::Value) -> Result<serde_json::Value, serde_json::Value>
            + Send
            + Sync
            + 'static,
    ) -> AnyBlockchain {
        let (url, _) = crate::watch_tower::watcher::tests::mock_core_rpc(answer);
        AnyBlockchain::CoreRPC(
            crate::wallet::CoreRPC::new(&crate::wallet::CoreRpcConfig {
                url,
                ..Default::default()
            })
            .unwrap(),
        )
    }

    /// Core's answers for a transaction mined at `height` in block `block`.
    fn mined_at(method: &str, height: u64, block: [u8; 32]) -> Option<serde_json::Value> {
        use bitcoin::consensus::encode::serialize_hex;
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: Vec::new(),
        };
        let block = bitcoin::BlockHash::from_byte_array(block);
        match method {
            "getrawtransaction" => Some(serde_json::json!({
                "hex": serialize_hex(&tx),
                "txid": tx.compute_txid(),
                "hash": tx.compute_wtxid(),
                "size": tx.total_size(),
                "vsize": tx.vsize(),
                "version": 2,
                "locktime": 0,
                "vin": [{ "txid": tx.input[0].previous_output.txid, "vout": 0, "sequence": tx.input[0].sequence.0 }],
                "vout": [],
                "blockhash": block,
                "confirmations": 1,
            })),
            "getblockheader" => Some(serde_json::json!({
                "hash": block,
                "confirmations": 1,
                "height": height,
                "version": 0x2000_0000,
                "merkleroot": tx.compute_txid(),
                "time": 0,
                "mediantime": 0,
                "nonce": 0,
                "bits": "207fffff",
                "difficulty": 1.0,
                "chainwork": "00",
                "nTx": 1,
            })),
            _ => None,
        }
    }

    /// The first-claim check must use the tip current when it decides, read
    /// after the funding's height. Here a block arrives during the height
    /// lookup: with funding at 100 and locktime 30 the refund opens at 130,
    /// which a stale tip of 111 would admit and the current 112 must not.
    #[test]
    fn first_claim_check_reads_the_tip_after_the_funding_height() {
        use std::sync::{
            atomic::{AtomicBool, Ordering::SeqCst},
            Arc,
        };
        let looked_up = Arc::new(AtomicBool::new(false));
        let chain = mock_chain({
            let looked_up = looked_up.clone();
            move |method, _| match method {
                "getblockcount" if looked_up.load(SeqCst) => Ok(serde_json::json!(112)),
                "getblockcount" => Ok(serde_json::json!(111)),
                other => {
                    looked_up.store(true, SeqCst);
                    mined_at(other, 100, [7; 32])
                        .ok_or_else(|| serde_json::json!({"code": -32601, "message": "unexpected"}))
                }
            }
        });
        let funding = OutPoint::new(Txid::from_byte_array([3; 32]), 0);
        let (tip, reason) = refund_headroom_check(&chain, 30, &funding).unwrap();
        assert_eq!(tip, 112);
        assert!(
            reason.as_deref().is_some_and(|r| r.contains("tip 112")),
            "{:?}",
            reason
        );
    }

    /// Core answers "spent and confirmed" from two reads: the funding is
    /// mined, then its output is gone from the UTXO set. A reorg between
    /// them passes both with no spend at all; here the funding's block is
    /// replaced at the same height while the check runs. The answer must
    /// not count, so the record is kept for the next pass.
    #[test]
    fn a_spend_check_across_a_reorg_does_not_count() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering::SeqCst},
            Arc,
        };
        let hash_reads = Arc::new(AtomicUsize::new(0));
        let chain = mock_chain({
            let hash_reads = hash_reads.clone();
            move |method, _| match method {
                "getblockcount" => Ok(serde_json::json!(120)),
                // The tip block at 120 is replaced between the two reads.
                "getblockhash" => {
                    let byte = if hash_reads.fetch_add(1, SeqCst) == 0 {
                        1
                    } else {
                        2
                    };
                    Ok(serde_json::json!(bitcoin::BlockHash::from_byte_array(
                        [byte; 32]
                    )))
                }
                // The funding reads as mined, its output as gone.
                "gettxout" => Ok(serde_json::Value::Null),
                other => mined_at(other, 100, [7; 32])
                    .ok_or_else(|| serde_json::json!({"code": -32601, "message": "unexpected"})),
            }
        });
        let outpoint = OutPoint::new(Txid::from_byte_array([3; 32]), 0);
        let script = bitcoin::ScriptBuf::new();
        assert!(chain.is_confirmed_spend(&outpoint, &script).unwrap());
        let settled = on_stable_tip(
            || chain_tip_id(&chain),
            || Ok(chain.is_confirmed_spend(&outpoint, &script)?),
        )
        .unwrap();
        assert_eq!(settled, None, "a check across a reorg counted");

        // On a tip that holds still, the answer stands.
        let calls = std::cell::Cell::new(0);
        let held = on_stable_tip(
            || Ok(7),
            || {
                calls.set(calls.get() + 1);
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!((held, calls.get()), (Some(true), 1));
    }

    /// A confirmed spend of a swap-out HTLC pays us only if it is one of our
    /// claims, the current one or one it replaced. Any other spend is the
    /// maker's refund, which a routed swap must not take as its payout.
    #[test]
    fn a_confirmed_spend_is_ours_only_if_one_of_our_claims_is_mined() {
        let funding = OutPoint::new(Txid::from_byte_array([3; 32]), 0);
        let earlier = Txid::from_byte_array([4; 32]);
        let mut claim = sample_claim(4.0, 100);
        claim.replaced = vec![earlier];
        let current = claim.tx.compute_txid();
        let script = bitcoin::ScriptBuf::new();
        let state = |mined: Vec<Txid>, is_swap_in: bool, claim: Option<&LnClaimBroadcast>| {
            let chain = mock_chain(move |method, params| {
                let mined_tx = mined
                    .iter()
                    .chain([&funding.txid])
                    .any(|txid| params[0] == serde_json::json!(txid));
                match method {
                    // The funding's output is gone from the UTXO set.
                    "gettxout" => Ok(serde_json::Value::Null),
                    "getrawtransaction" if !mined_tx => {
                        Err(serde_json::json!({"code": -5, "message": "No such transaction"}))
                    }
                    other => mined_at(other, 100, [7; 32]).ok_or_else(
                        || serde_json::json!({"code": -32601, "message": "unexpected"}),
                    ),
                }
            });
            confirmed_spend_state(&chain, &funding, &script, is_swap_in, claim).unwrap()
        };
        assert_eq!(
            state(Vec::new(), false, Some(&claim)),
            Some(RecordState::LostToRefund)
        );
        assert_eq!(
            state(Vec::new(), false, None),
            Some(RecordState::LostToRefund)
        );
        assert_eq!(
            state(vec![current], false, Some(&claim)),
            Some(RecordState::ClaimConfirmed(current))
        );
        assert_eq!(
            state(vec![earlier], false, Some(&claim)),
            Some(RecordState::ClaimConfirmed(earlier))
        );
        assert_eq!(state(Vec::new(), true, None), Some(RecordState::Resolved));
    }

    /// A replacement claim is on record before it is sent, and a refused one
    /// stays known: if either confirms, recovery reads our claim, not the
    /// maker's refund. The cases are a crash between recording and sending
    /// (the record already names the replacement) and a send that errored
    /// but reached the network (the restored record still names it).
    #[test]
    fn a_replacement_claim_is_ours_whether_or_not_its_send_was_seen() {
        let funding = OutPoint::new(Txid::from_byte_array([3; 32]), 0);
        let original = sample_claim(2.0, 100);
        let mut bumped_tx = original.tx.clone();
        bumped_tx.lock_time = bitcoin::absolute::LockTime::from_consensus(1);
        let bumped = bumped_tx.compute_txid();

        let recorded = replacement_claim(&original, bumped_tx, 4.0, 103);
        assert_eq!(recorded.tx.compute_txid(), bumped);
        assert_eq!(recorded.replaced, vec![original.tx.compute_txid()]);
        assert_eq!(recorded.broadcast_height, 103);

        let restored = claim_after_refusal(&original, bumped);
        assert_eq!(
            restored.tx, original.tx,
            "the accepted claim stays rebroadcast"
        );
        assert_eq!(restored.replaced, vec![bumped]);

        let script = bitcoin::ScriptBuf::new();
        for record in [&recorded, &restored] {
            let chain = mock_chain(move |method, params| {
                let mined = [bumped, funding.txid]
                    .iter()
                    .any(|txid| params[0] == serde_json::json!(txid));
                match method {
                    "gettxout" => Ok(serde_json::Value::Null),
                    "getrawtransaction" if !mined => {
                        Err(serde_json::json!({"code": -5, "message": "No such transaction"}))
                    }
                    other => mined_at(other, 100, [7; 32]).ok_or_else(
                        || serde_json::json!({"code": -32601, "message": "unexpected"}),
                    ),
                }
            });
            assert_eq!(
                confirmed_spend_state(&chain, &funding, &script, false, Some(record)).unwrap(),
                Some(RecordState::ClaimConfirmed(bumped))
            );
        }
    }

    /// A replacement that would spend over half the HTLC is clamped to the
    /// highest rate under that, not dropped, as long as the clamped rate is
    /// still a valid replacement. Codex's example: a 30,000 sat HTLC whose
    /// 150 vB claim pays 64 sat/vB doubles to 128 (19,200 sats, over the
    /// 15,000 cap); 100 sat/vB fits and must be offered.
    #[test]
    fn a_claim_step_over_the_fee_cap_is_clamped_to_it() {
        let vsize = 150.0;
        let fee = |rate: f64| (rate * vsize).ceil() as u64;
        assert_eq!(
            capped_claim_rate(128.0, fee(128.0), 15_000, 64.0),
            Some(100.0)
        );
        // Under the cap, the proposed rate stands.
        assert_eq!(capped_claim_rate(32.0, fee(32.0), 15_000, 16.0), Some(32.0));
        // At the cap already, nothing a BIP 125 step above fits.
        assert_eq!(capped_claim_rate(200.0, fee(200.0), 15_000, 100.0), None);
        assert_eq!(capped_claim_rate(200.0, fee(200.0), 15_000, 99.5), None);
        assert_eq!(
            capped_claim_rate(200.0, fee(200.0), 15_000, 99.0),
            Some(100.0)
        );
        // A clamped rate never costs more than the cap.
        for (proposed, cap) in [(128.0, 15_000), (77.7, 9_999), (500.0, 1_234)] {
            if let Some(rate) = capped_claim_rate(proposed, fee(proposed), cap, 1.0) {
                assert!(
                    fee(rate) <= cap,
                    "{} sat/vB costs {} over {}",
                    rate,
                    fee(rate),
                    cap
                );
            }
        }
    }

    /// An HTLC spend none of our claims match is the maker's refund only if
    /// no claim is on record, or once it has stayed unmatched past the block
    /// it was first seen at: the node's transaction index can lag its UTXO
    /// set, so a claim that paid us may not resolve on the first pass.
    #[test]
    fn an_unmatched_spend_is_called_a_refund_only_a_block_later() {
        assert_eq!(
            judge_unrecognized_spend(None, 100),
            UnrecognizedSpend::LostToRefund
        );
        let mut claim = sample_claim(2.0, 90);
        assert_eq!(
            judge_unrecognized_spend(Some(&claim), 100),
            UnrecognizedSpend::MarkAndWait(100)
        );
        claim.unrecognized_spend_at = Some(100);
        assert_eq!(
            judge_unrecognized_spend(Some(&claim), 100),
            UnrecognizedSpend::Wait
        );
        assert_eq!(
            judge_unrecognized_spend(Some(&claim), 101),
            UnrecognizedSpend::LostToRefund
        );
        // Replacing the claim does not restart the clock.
        let replaced = replacement_claim(&claim, claim.tx.clone(), 4.0, 100);
        assert_eq!(replaced.unrecognized_spend_at, Some(100));
    }

    /// A claim whose save fails must not stay in memory: the next recovery
    /// pass would take it as broadcast and skip the refund-proximity check,
    /// though it never reached the network.
    #[test]
    fn a_claim_that_fails_to_save_is_not_kept_in_memory() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("w");
        let mut wallet = crate::wallet::test_wallet(&path);
        wallet
            .store
            .ln_pending_swaps
            .insert("s".into(), sample_swap_out());
        update_pending_swap(&mut wallet, "s", |r| r.locktime = 31).unwrap();

        // A directory where the wallet file was, so the next save fails.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(path.join("occupied")).unwrap();
        let claimed = update_pending_swap(&mut wallet, "s", |r| {
            r.claim = Some(sample_claim(SPEND_FEE_RATE, 100))
        });
        assert!(claimed.is_err());
        let record = &wallet.store.ln_pending_swaps["s"];
        assert!(record.claim.is_none(), "an unsaved claim stayed in memory");
        assert_eq!(record.locktime, 31, "the saved change must stay");
    }

    /// A claim the backend accepted is public whatever the disk says, so the
    /// sent mark stays in memory when the save fails -- the opposite of a
    /// claim recorded before it is sent, which is rolled back. Forgetting it
    /// would judge an already-public claim as a first claim again and
    /// withhold it near the maker's refund.
    #[test]
    fn an_accepted_claims_mark_survives_a_failed_save() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("w");
        let mut wallet = crate::wallet::test_wallet(&path);
        let mut record = sample_swap_out();
        let mut claim = sample_claim(SPEND_FEE_RATE, 100);
        claim.sent = false;
        record.claim = Some(claim);
        wallet.store.ln_pending_swaps.insert("s".into(), record);

        // A directory where the wallet file was, so the next save fails.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(path.join("occupied")).unwrap();
        let marked = update_pending_swap_keeping_change(&mut wallet, "s", |r| {
            if let Some(claim) = &mut r.claim {
                claim.sent = true;
            }
        });
        assert!(marked.is_err(), "the failed save must still be reported");
        assert!(
            wallet.store.ln_pending_swaps["s"]
                .claim
                .as_ref()
                .expect("the claim stays on record")
                .sent,
            "an accepted claim's mark must outlive a failed save"
        );
    }

    /// One record's failure must not cost the others their pass: each still
    /// runs, and the failure is counted and reported, not raised.
    #[test]
    fn one_failing_record_does_not_stop_the_others() {
        let records = vec![("a".to_string(), 1), ("b".to_string(), 2)];
        let mut ran = Vec::new();
        let (outcomes, failed) = recover_each(&records, |swap_id, n| {
            ran.push(swap_id.to_string());
            if *n == 1 {
                Err(general("funding lookup failed"))
            } else {
                Ok(format!("{swap_id}: done"))
            }
        });
        assert_eq!(ran, ["a", "b"]);
        assert_eq!(failed, 1);
        assert!(
            outcomes[0].starts_with("a: recovery failed"),
            "{:?}",
            outcomes
        );
        assert_eq!(outcomes[1], "b: done");
    }

    /// Each replacement at least doubles the claim's rate, so it clears the
    /// incremental-relay rule, and stops at the cap rather than passing it.
    #[test]
    fn claim_replacements_double_up_to_the_cap() {
        assert_eq!(next_claim_fee_rate(SPEND_FEE_RATE), Some(4.0));
        assert_eq!(next_claim_fee_rate(300.0), Some(MAX_CLAIM_FEE_RATE));
        assert_eq!(next_claim_fee_rate(MAX_CLAIM_FEE_RATE), None);
    }

    /// A refused replacement must not be offered again on every later pass:
    /// the next block tries the step above it. A node that refuses 2 and 4
    /// sat/vB but takes 8 gets 8, though the claim on record still pays 2.
    #[test]
    fn a_refused_claim_replacement_is_followed_by_a_higher_one() {
        let mut claim = sample_claim(SPEND_FEE_RATE, 100);
        assert_eq!(replacement_fee_rate(&claim, 103), Some(4.0));
        // 4 sat/vB refused at 103: tried again within that block, then 8.
        claim.attempted = Some((4.0, 103));
        assert_eq!(replacement_fee_rate(&claim, 103), Some(4.0));
        assert_eq!(replacement_fee_rate(&claim, 104), Some(8.0));
        // Still within the cap, and the cap is offered again once reached.
        claim.attempted = Some((300.0, 104));
        assert_eq!(replacement_fee_rate(&claim, 105), Some(MAX_CLAIM_FEE_RATE));
        claim.attempted = Some((MAX_CLAIM_FEE_RATE, 105));
        assert_eq!(replacement_fee_rate(&claim, 106), Some(MAX_CLAIM_FEE_RATE));
        // An attempt at or below what the claim pays says nothing new.
        claim.fee_rate = 16.0;
        claim.attempted = Some((8.0, 103));
        assert_eq!(replacement_fee_rate(&claim, 104), Some(32.0));
    }

    /// Claim records written before the replaced claims and the refused
    /// rate were kept still load, with neither.
    #[test]
    fn claim_records_from_before_the_attempt_field_load() {
        #[derive(serde::Serialize)]
        struct OldClaim {
            tx: bitcoin::Transaction,
            fee_rate: f64,
            broadcast_height: u64,
        }
        let claim = sample_claim(4.0, 100);
        let old = serde_cbor::to_vec(&OldClaim {
            tx: claim.tx.clone(),
            fee_rate: 4.0,
            broadcast_height: 100,
        })
        .unwrap();
        let read: LnClaimBroadcast = serde_cbor::from_slice(&old).unwrap();
        assert_eq!(read, claim);
        let round = serde_cbor::to_vec(&LnClaimBroadcast {
            attempted: Some((8.0, 101)),
            ..claim.clone()
        })
        .unwrap();
        let read: LnClaimBroadcast = serde_cbor::from_slice(&round).unwrap();
        assert_eq!(read.attempted, Some((8.0, 101)));
    }

    /// A claim record from before the `sent` field may have been broadcast,
    /// so it must load as sent and be kept alive, never withheld; one
    /// written unsent must read back unsent.
    #[test]
    fn claim_records_from_before_the_sent_field_load_as_sent() {
        #[derive(serde::Serialize)]
        struct OldClaim {
            tx: bitcoin::Transaction,
            fee_rate: f64,
            broadcast_height: u64,
            replaced: Vec<Txid>,
            attempted: Option<(f64, u64)>,
            unrecognized_spend_at: Option<u64>,
        }
        let claim = sample_claim(4.0, 100);
        let old = serde_cbor::to_vec(&OldClaim {
            tx: claim.tx.clone(),
            fee_rate: 4.0,
            broadcast_height: 100,
            replaced: Vec::new(),
            attempted: None,
            unrecognized_spend_at: None,
        })
        .unwrap();
        let read: LnClaimBroadcast = serde_cbor::from_slice(&old).unwrap();
        assert!(read.sent, "a legacy claim must count as possibly broadcast");
        let unsent = serde_cbor::to_vec(&LnClaimBroadcast {
            sent: false,
            ..claim
        })
        .unwrap();
        let read: LnClaimBroadcast = serde_cbor::from_slice(&unsent).unwrap();
        assert!(!read.sent);
    }

    /// `amount + fee` and the millisatoshi conversion both take an amount
    /// that arrives unbounded from the CLI.
    #[test]
    fn oversized_amounts_are_rejected_not_wrapped() {
        assert_eq!(msat(Amount::from_sat(1)).unwrap(), 1000);
        assert!(msat(Amount::from_sat(u64::MAX)).is_err());
        assert_eq!(
            total_with_fee(Amount::from_sat(10), Amount::from_sat(5)).unwrap(),
            Amount::from_sat(15)
        );
        assert!(total_with_fee(Amount::from_sat(u64::MAX), Amount::from_sat(1)).is_err());
    }

    /// A maker connection whose peer sends `message` one byte every 3 s,
    /// starting at once. The connection's read timeout is 5 s, so each byte
    /// lands inside it. The peer stops once the reader hangs up.
    /// An HTLC of the shape a payment funds, with the keys both branches
    /// need, so a test can build the maker's sweep of it.
    fn pay_htlc(payment_hash: &sha256::Hash) -> (SwapHtlc, bitcoin::secp256k1::SecretKey) {
        let (hashlock_pubkey, hashlock_privkey) = generate_keypair();
        let (timelock_pubkey, _) = generate_keypair();
        (
            SwapHtlc::new(&hashlock_pubkey, &timelock_pubkey, payment_hash, 100),
            hashlock_privkey,
        )
    }

    fn funding() -> (OutPoint, Amount) {
        (
            OutPoint::new(
                "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
                    .parse()
                    .unwrap(),
                0,
            ),
            Amount::from_sat(100_000),
        )
    }

    /// A payment's receipt is the preimage in the maker's sweep, and
    /// nothing else: the sweep is the only place it can come from, because
    /// the hashlock branch is the maker's and satisfying it publishes the
    /// preimage the payee released. A spend we cannot read one from is
    /// reported as a spend, never as a payment.
    #[test]
    fn the_receipt_is_the_preimage_the_makers_sweep_publishes() {
        let preimage = Preimage([3; 32]);
        let payment_hash = preimage.payment_hash();
        let (htlc, hashlock_privkey) = pay_htlc(&payment_hash);
        let (outpoint, value) = funding();
        let sweep = htlc
            .create_hashlock_spend(
                outpoint,
                value,
                &hashlock_privkey,
                &preimage,
                bitcoin::ScriptBuf::new_op_return([]),
            )
            .unwrap();
        let spent = |spending_tx| WatcherEvent::UtxoSpent {
            outpoint,
            spending_tx,
        };

        assert_eq!(
            read_payment_proof(&htlc, &payment_hash, spent(Some(sweep.clone()))),
            PaymentProof::Paid {
                sweep_txid: sweep.compute_txid(),
                preimage: preimage.0,
            }
        );

        // A spend the watcher cannot produce is not a spend it can vouch
        // for, and the maker's own watch reads the same answer the same way.
        // Reporting it as a sweep would call coins gone on the strength of a
        // watch that could not say what took them.
        assert_eq!(
            read_payment_proof(&htlc, &payment_hash, spent(None)),
            PaymentProof::Unspent
        );

        // A spend of some other shape -- here our own refund, the one spend
        // of this HTLC that carries no preimage at all.
        let (_, refund_privkey) = generate_keypair();
        let refund = htlc
            .create_timelock_spend(
                outpoint,
                value,
                &refund_privkey,
                bitcoin::ScriptBuf::new_op_return([]),
            )
            .unwrap();
        assert_eq!(
            read_payment_proof(&htlc, &payment_hash, spent(Some(refund.clone()))),
            PaymentProof::Swept {
                sweep_txid: refund.compute_txid(),
            }
        );

        // Nothing has spent it, and an unanswerable watcher says no more
        // than that: both must leave the caller waiting rather than
        // concluding anything.
        for answer in [
            WatcherEvent::NoOutpoint,
            WatcherEvent::Error("the backend did not answer".to_string()),
        ] {
            assert_eq!(
                read_payment_proof(&htlc, &payment_hash, answer),
                PaymentProof::Unspent
            );
        }
    }

    fn funded(swap_id: &str) -> LightningMakerMessage {
        LightningMakerMessage::SwapOutFunded(LnHtlcFunded {
            swap_id: swap_id.to_string(),
            outpoint: funding().0,
            value: funding().1,
        })
    }

    /// The default locktime a payment asks for has to leave the maker a
    /// route budget, not just cover the invoice's own final delta: the
    /// maker caps the whole route at what is left of the locktime less its
    /// margin, and a payee that is not its channel peer needs a forwarding
    /// allowance on top. Too small and the payment funds, then cannot be
    /// routed.
    #[test]
    fn the_default_pay_locktime_leaves_room_for_a_forwarded_route() {
        let delta = 42;
        let locktime = routable_pay_locktime(delta).unwrap();
        // What the maker will allow the route, once it has waited out the
        // confirmations and kept its margin back.
        let budget = u32::from(locktime)
            - u32::from(CLTV_SAFETY_MARGIN)
            - crate::lightning::swap_out::FUNDING_CONF_BUDGET;
        assert!(
            budget >= u32::from(delta) + crate::lightning::swap_out::ROUTE_HOPS_CLTV_ALLOWANCE,
            "a {}-block invoice got a {}-block locktime, leaving {} for a route that needs \
             the delta plus the hop allowance",
            delta,
            locktime,
            budget
        );
        // The old default sized on the final delta alone did not.
        assert!(
            locktime > delta + 48,
            "a route allowance must be more than the swap-in headroom"
        );
        assert!(routable_pay_locktime(u16::MAX).is_err(), "no silent wrap");
    }

    /// A payment's record is told from a swap-in's by the preimage, and
    /// recovery decides on that alone when it remembers a hash whose
    /// preimage may now be public. If a payment ever started storing one,
    /// recovery would stop recording it and a second payment of the same
    /// invoice would go through unrefused.
    #[test]
    fn a_payment_record_is_the_one_holding_no_preimage() {
        let record = |is_swap_in, preimage| LnPendingSwap {
            is_swap_in,
            preimage,
            redeemscript: bitcoin::ScriptBuf::new(),
            locktime: 90,
            privkey: generate_keypair().1,
            outpoint: None,
            value: None,
            auth_secret: None,
            claim: None,
        };
        assert!(pays_someone_elses_invoice(&record(true, None)));
        assert!(
            !pays_someone_elses_invoice(&record(true, Some([7; 32]))),
            "a swap-in generates its own preimage, and its invoice is its own"
        );
        assert!(
            !pays_someone_elses_invoice(&record(false, None)),
            "a swap-out claims the HTLC rather than funding it"
        );
    }

    /// The prompt must hand a refusal back as a message. `read_ln` turns a
    /// `Reject` into an error, and the maker's answer for most of a wait on
    /// a stranger *is* a refusal -- "nobody has paid yet" -- so a prompt
    /// built on `read_ln` would end the wait on its first pass and abandon
    /// an invoice already in a payer's hands. The loop below is tested with
    /// an injected closure, which cannot catch that; this tests the wiring.
    #[test]
    fn a_prompt_for_payment_reads_a_refusal_as_an_answer() {
        let (mut conn, peer) = answering_maker(refused(SWAP_OUT_UNPAID_REASON));
        match conn.prompt_for_payment("s") {
            Ok(LightningMakerMessage::Reject(rejection)) => {
                assert_eq!(rejection.reason, SWAP_OUT_UNPAID_REASON)
            }
            other => panic!("a refusal must come back as a message, got {:?}", other),
        }
        peer.join().unwrap();
    }

    /// Waiting for a stranger to pay is a loop over refusals: the maker
    /// answering "no payment held" is the normal state of affairs, not an
    /// error, and only the invoice running out ends the wait.
    #[test]
    fn waiting_for_a_payer_ends_at_the_funding_or_the_invoices_expiry() {
        let pause = Duration::from_millis(1);
        let window = Duration::from_secs(5);

        let mut replies = vec![
            refused(SWAP_OUT_UNPAID_REASON),
            refused(SWAP_OUT_UNPAID_REASON),
            funded("s"),
        ]
        .into_iter();
        let mut prompts = 0;
        let got = await_lightning_payer("s", Instant::now() + window, pause, "", |_| {
            prompts += 1;
            Ok(replies.next().unwrap())
        })
        .unwrap();
        assert_eq!(got.swap_id, "s");
        assert_eq!(prompts, 3, "each refusal is prompted past, not given up on");

        // An expiry already behind us: the refusal becomes the answer, and
        // the maker is asked exactly once, since asking again could only
        // reach it after nobody can pay any more. The caller's advice about
        // what that means is carried through to the error.
        let mut prompts = 0;
        let expired = await_lightning_payer(
            "s",
            Instant::now(),
            pause,
            "tell your payer not to pay it",
            |_| {
                prompts += 1;
                Ok(refused(SWAP_OUT_UNPAID_REASON))
            },
        );
        assert!(
            matches!(&expired, Err(e) if format!("{e:?}").contains("nobody paid the invoice")
                && format!("{e:?}").contains("tell your payer")),
            "{:?}",
            expired
        );
        assert_eq!(prompts, 1);

        // A prompt that fails is asked again, and asked over a fresh
        // connection: the failure is as likely to be the socket as the
        // maker, and a dropped one stays dropped. Without the reconnect the
        // retry asks a dead connection six times and abandons a swap the
        // maker may already have funded.
        let mut asked = Vec::new();
        let mut replies = vec![Err(general("read from maker failed")), Ok(funded("s"))].into_iter();
        let recovered =
            await_lightning_payer("s", Instant::now() + window, pause, "", |reconnect| {
                asked.push(reconnect);
                replies.next().unwrap()
            })
            .expect("the retry must recover the funding the maker already sent");
        assert_eq!(recovered.swap_id, "s");
        assert_eq!(
            asked,
            vec![false, true],
            "the first ask is on the open connection, the retry on a fresh one"
        );

        // Any other refusal ends the wait there and then: the maker has
        // forgotten the swap or failed the payment back, and prompting a
        // maker that has already given up would only end in "nobody paid",
        // which would not be what happened.
        let mut prompts = 0;
        let gone = await_lightning_payer("s", Instant::now() + window, pause, "", |_| {
            prompts += 1;
            Ok(refused("unknown swap"))
        });
        assert!(
            matches!(&gone, Err(e) if format!("{e:?}").contains("stopped serving this swap")),
            "{:?}",
            gone
        );
        assert_eq!(prompts, 1, "a terminal refusal is not prompted past");

        // An answer about someone else's swap answers nothing about ours,
        // whether it refuses or funds. Asserted on the reason and the prompt
        // count, not merely on failure: without the arm that checks the id
        // this refusal would read as "nobody has paid yet", and the wait
        // running out is also an error, which a weaker assertion would
        // accept.
        let mut prompts = 0;
        let elsewhere = await_lightning_payer("s", Instant::now() + window, pause, "", |_| {
            prompts += 1;
            Ok(refused_for("t", SWAP_OUT_UNPAID_REASON))
        });
        assert!(
            matches!(&elsewhere, Err(e) if format!("{e:?}").contains("answered about swap t")),
            "{:?}",
            elsewhere
        );
        assert_eq!(prompts, 1);
        assert!(
            await_lightning_payer("s", Instant::now() + window, pause, "", |_| Ok(funded("t")))
                .is_err()
        );
        // Nor is a message from another part of the protocol an answer here.
        assert!(
            await_lightning_payer("s", Instant::now() + window, pause, "", |_| Ok(authorized(
                "s"
            )))
            .is_err()
        );
    }

    /// A maker that waits for one message and answers it with `message`,
    /// promptly: the prompt-and-reply exchanges are about what comes back,
    /// not about how slowly it arrives.
    fn answering_maker(
        message: LightningMakerMessage,
    ) -> (LnMakerConn, std::thread::JoinHandle<()>) {
        let (socket, mut maker) = loopback_pair(Some(Duration::from_secs(10)));
        let peer = std::thread::spawn(move || {
            maker.read_frame(None).expect("the prompt to arrive");
            maker
                .send_message(&MakerToTakerMessage::Lightning(Box::new(message)))
                .expect("the answer to go out");
        });
        (maker_conn(socket), peer)
    }

    fn slow_maker(message: LightningMakerMessage) -> (LnMakerConn, std::thread::JoinHandle<()>) {
        let (socket, peer) = slow_peer(MakerToTakerMessage::Lightning(Box::new(message)));
        (maker_conn(socket), peer)
    }

    fn maker_conn(socket: crate::bip324_stream::Bip324Stream) -> LnMakerConn {
        LnMakerConn {
            socket: socket.into(),
            address: String::new(),
            tweakable_point: generate_keypair().0,
            ln_offer: LightningOffer {
                swap_in: true,
                swap_out: true,
                base_fee: 0,
                amount_relative_fee_pct: 0.0,
                min_size: 0,
                max_swap_in: 0,
                max_swap_out: 0,
            },
            pins: Vec::new(),
        }
    }

    /// A stream whose peer sends `message` as `slow_maker` describes.
    fn slow_peer(message: MakerToTakerMessage) -> (Bip324Stream, std::thread::JoinHandle<()>) {
        let (socket, mut maker) = loopback_pair(Some(Duration::from_secs(5)));
        let peer = std::thread::spawn(move || {
            maker.send_message_slowly_for_test(&message, Duration::from_secs(3));
        });
        (socket, peer)
    }

    fn authorized(swap_id: &str) -> LightningMakerMessage {
        LightningMakerMessage::SwapOutAuthorized(
            crate::protocol::lightning_messages::LnSwapOutAuthorized {
                swap_id: swap_id.to_string(),
                auth_secret: [9; 32],
            },
        )
    }

    /// A refusal that names `swap_id`, for the checks that the answer is
    /// about the swap we asked about.
    fn refused_for(swap_id: &str, reason: &str) -> LightningMakerMessage {
        LightningMakerMessage::Reject(crate::protocol::lightning_messages::LnReject {
            swap_id: swap_id.to_string(),
            reason: reason.to_string(),
        })
    }

    fn refused(reason: &str) -> LightningMakerMessage {
        LightningMakerMessage::Reject(crate::protocol::lightning_messages::LnReject {
            swap_id: "s".to_string(),
            reason: reason.to_string(),
        })
    }

    /// A refusal that says to ask again is retried on the same swap, and
    /// the secret that follows is accepted. Every other refusal ends the
    /// exchange at once.
    #[test]
    fn authorization_retries_only_ask_again_refusals() {
        use crate::protocol::lightning_messages::SWAP_OUT_AUTH_RETRY_REASON;
        let retry = SWAP_OUT_AUTH_RETRY_REASON.to_string();
        let window = Duration::from_secs(5);
        let pause = Duration::from_millis(1);

        let mut replies = vec![refused(&retry), refused(&retry), authorized("s")].into_iter();
        let mut asked = 0;
        let secret = authorize_with_retries("s", Instant::now() + window, pause, |reconnect, _| {
            assert!(!reconnect);
            asked += 1;
            Ok(replies.next().unwrap())
        })
        .unwrap();
        assert_eq!(secret, Ok([9; 32]));
        assert_eq!(asked, 3);

        let mut asked = 0;
        let refusal = authorize_with_retries("s", Instant::now() + window, pause, |_, _| {
            asked += 1;
            Ok(refused(
                "refusing to authorize: our refund branch opens at 130",
            ))
        })
        .unwrap();
        assert!(matches!(refusal, Err(reason) if reason.contains("refund branch")));
        assert_eq!(asked, 1);

        // Only the exact reason is retried, not one that merely ends alike.
        let mut asked = 0;
        let near_miss = format!("something else; {}", "ask again");
        let refusal = authorize_with_retries("s", Instant::now() + window, pause, |_, _| {
            asked += 1;
            Ok(refused(&near_miss))
        })
        .unwrap();
        assert_eq!(refusal, Err(near_miss.clone()));
        assert_eq!(asked, 1);

        // A secret for another swap is not ours to use.
        assert!(
            authorize_with_retries("s", Instant::now() + window, pause, |_, _| Ok(authorized(
                "t"
            )))
            .is_err()
        );
    }

    /// Retrying is bounded: a maker that never stops saying "ask again"
    /// gets its refusal back as final once the window runs out. A dropped
    /// connection on a retry is reopened; on the first ask it is an error.
    #[test]
    fn authorization_retries_stop_at_the_window() {
        use crate::protocol::lightning_messages::SWAP_OUT_AUTH_RETRY_REASON;
        let retry = SWAP_OUT_AUTH_RETRY_REASON.to_string();
        let start = Instant::now();
        let refusal = authorize_with_retries(
            "s",
            start + Duration::from_millis(200),
            Duration::from_millis(20),
            |_, _| Ok(refused(&retry)),
        )
        .unwrap();
        assert_eq!(refusal, Err(retry.clone()));
        assert!(start.elapsed() < Duration::from_secs(2));

        assert!(authorize_with_retries(
            "s",
            Instant::now() + Duration::from_secs(5),
            Duration::from_millis(1),
            |_, _| Err(general("connection reset")),
        )
        .is_err());

        let mut replies = vec![
            Ok(refused(&retry)),
            Err(general("connection reset")),
            Ok(authorized("s")),
        ]
        .into_iter();
        let mut reconnects = Vec::new();
        let secret = authorize_with_retries(
            "s",
            Instant::now() + Duration::from_secs(5),
            Duration::from_millis(1),
            |reconnect, _| {
                reconnects.push(reconnect);
                replies.next().unwrap()
            },
        )
        .unwrap();
        assert_eq!(secret, Ok([9; 32]));
        assert_eq!(reconnects, [false, false, true]);
    }

    /// Every exchange gets the window's deadline, and one that runs past it
    /// is not followed by a pause and another request: the window bounds
    /// the network exchange, not just the decision to retry.
    #[test]
    fn authorization_exchanges_run_within_the_window() {
        use crate::protocol::lightning_messages::SWAP_OUT_AUTH_RETRY_REASON;
        let retry = SWAP_OUT_AUTH_RETRY_REASON.to_string();
        let deadline = Instant::now() + Duration::from_millis(300);
        let mut seen = Vec::new();
        let refusal = authorize_with_retries("s", deadline, Duration::from_millis(10), |_, by| {
            seen.push(by);
            // A slow exchange that ends after the window closed.
            std::thread::sleep(Duration::from_millis(400));
            Ok(refused(&retry))
        })
        .unwrap();
        assert_eq!(refusal, Err(retry));
        assert_eq!(seen, [deadline], "asked again after the window closed");
    }

    /// The authorization reply read is bound by the deadline it is given,
    /// not by the stream's own read timeout: a maker that goes quiet cannot
    /// hold it open.
    #[test]
    fn authorization_reply_read_stops_at_its_deadline() {
        let (socket, _silent) = loopback_pair(Some(Duration::from_secs(60)));
        let mut conn = maker_conn(socket);
        let start = Instant::now();
        let read = conn.read_ln_reply_until(start + Duration::from_millis(300));
        assert!(read.is_err(), "{:?}", read);
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "took {:?}",
            start.elapsed()
        );
        assert!(conn
            .send_by(
                LightningTakerMessage::SwapOutAuthRequest(LnSwapOutAuthRequest {
                    swap_id: "s".into(),
                }),
                start,
            )
            .is_err());
    }

    /// Longer than `MESSAGE_ASSEMBLY_TIMEOUT` at one byte every 3 s.
    fn long_swap_id() -> String {
        "a".repeat(64)
    }

    /// A maker reply sent one byte at a time, each inside the read timeout,
    /// fails once the message assembly limit passes, instead of holding the
    /// swap until the maker finishes. Takes about a minute.
    #[test]
    fn ln_reply_sent_slowly_fails_within_the_assembly_limit() {
        let assembly = MESSAGE_ASSEMBLY_TIMEOUT;
        let (mut conn, peer) = slow_maker(LightningMakerMessage::SwapOutComplete(
            crate::protocol::lightning_messages::LnSwapOutComplete {
                swap_id: long_swap_id(),
            },
        ));
        let start = Instant::now();
        let read = conn.read_ln();
        let took = start.elapsed();
        drop(conn);
        peer.join().unwrap();
        assert!(read.is_err(), "{:?}", read);
        assert!(
            took >= assembly && took < assembly + Duration::from_secs(10),
            "took {:?}",
            took
        );
    }

    /// The first byte arrives late, then the peer stalls in the length
    /// prefix or the packet body.
    #[test]
    fn early_reject_window_is_not_stretched_by_a_slow_reply() {
        let window = Duration::from_millis(400);
        for partial in [2, 5] {
            let (socket, mut peer) = loopback_pair(None);
            let mut conn = maker_conn(socket);
            let (start_tx, start_rx) = std::sync::mpsc::channel();
            let sender = std::thread::spawn(move || {
                start_rx.recv().unwrap();
                std::thread::sleep(Duration::from_millis(250));
                peer.send_partial_for_test(partial);
                peer
            });
            let start = Instant::now();
            start_tx.send(()).unwrap();
            let early = conn.check_no_early_reject(window);
            let took = start.elapsed();
            let _peer = sender.join().unwrap();
            assert!(early.is_ok(), "{:?}", early);
            assert!(
                took >= window && took < window + Duration::from_millis(150),
                "took {:?}",
                took
            );
        }
    }

    #[test]
    fn early_reject_silence_and_complete_rejection() {
        let (socket, mut peer) = loopback_pair(Some(Duration::from_secs(2)));
        let mut conn = maker_conn(socket);
        let window = Duration::from_millis(100);
        let start = Instant::now();
        conn.check_no_early_reject(window).unwrap();
        assert!(start.elapsed() >= window);
        let complete = LightningMakerMessage::SwapOutComplete(
            crate::protocol::lightning_messages::LnSwapOutComplete {
                swap_id: long_swap_id(),
            },
        );
        peer.send_message(&MakerToTakerMessage::Lightning(Box::new(complete)))
            .unwrap();
        assert!(matches!(
            conn.read_ln().unwrap(),
            LightningMakerMessage::SwapOutComplete(_)
        ));

        let (socket, mut peer) = loopback_pair(Some(Duration::from_secs(2)));
        let mut conn = maker_conn(socket);
        let reject = LightningMakerMessage::Reject(crate::protocol::lightning_messages::LnReject {
            swap_id: long_swap_id(),
            reason: "funding refused".into(),
        });
        peer.send_message(&MakerToTakerMessage::Lightning(Box::new(reject)))
            .unwrap();
        let err = conn.check_no_early_reject(window).unwrap_err();
        assert!(format!("{err:?}").contains("maker rejected swap: funding refused"));
    }

    /// An offer reply sent one byte at a time, each inside the read timeout,
    /// fails once the message assembly limit passes. The read gives up
    /// before decoding, so the message sent does not need to be an offer.
    /// Takes about a minute.
    #[test]
    fn offer_sent_slowly_fails_within_the_assembly_limit() {
        let assembly = MESSAGE_ASSEMBLY_TIMEOUT;
        let (socket, peer) = slow_peer(MakerToTakerMessage::Lightning(Box::new(
            LightningMakerMessage::SwapOutComplete(
                crate::protocol::lightning_messages::LnSwapOutComplete {
                    swap_id: long_swap_id(),
                },
            ),
        )));
        let start = Instant::now();
        let mut socket = PeerStream::from(socket);
        let offer = read_offer(&mut socket);
        let took = start.elapsed();
        drop(socket);
        peer.join().unwrap();
        let error = format!("{:?}", offer.unwrap_err());
        assert!(error.contains("ReadDeadlineExpired"), "{}", error);
        assert!(
            took >= assembly && took < assembly + Duration::from_secs(10),
            "took {:?}",
            took
        );
    }

    /// The wallet sync that ends a swap or a recovery pass is best-effort.
    /// Each test takes the wallet's server down before it: the call must
    /// still return, with the wallet unlocked, instead of retrying under the
    /// write lock until the server is back.
    #[cfg(feature = "lightning")]
    mod final_sync {
        use super::*;
        use crate::{
            bip324_stream::PlaintextStream,
            lightning::{swap_out::hold_cltv_delta, MockLightningBackend},
            protocol::{
                common_messages::Hello,
                lightning_messages::{
                    LnSwapInAccept, LnSwapOutAccept, LnSwapOutAuthorized, LnSwapOutComplete,
                },
            },
            wallet::{
                blockchain::{mock_electrum, scripthash, BackendConnector, MockElectrum},
                BackendConfig, Electrum, ElectrumConfig,
            },
        };
        use bitcoin::{
            absolute::LockTime, consensus::encode::serialize_hex, transaction::Version,
            Transaction, TxIn, TxOut,
        };
        use serde_json::{json, Value};
        use std::{
            net::TcpListener,
            path::Path,
            sync::{mpsc, Mutex},
            thread,
        };

        const AMOUNT: Amount = Amount::from_sat(50_000);
        const LOCKTIME: u16 = 30;
        const AUTH_SECRET: [u8; 32] = [6; 32];
        /// Where every mined transaction sits, and the first tip at which
        /// that is deep enough for a claim to be authorized.
        const MINED: u64 = 100;
        const TIP: u64 = MINED + crate::lightning::swap_out::AUTH_FUNDING_DEPTH as u64 - 1;

        /// The transactions the mock servers know, each with its height (0 in
        /// the mempool), and the height a broadcast one is put at.
        #[derive(Default)]
        struct Chain {
            txs: Vec<(Transaction, u64)>,
            broadcast_height: u64,
        }

        impl Chain {
            fn spender(&self, outpoint: &OutPoint) -> Option<Transaction> {
                let spends = |tx: &Transaction| {
                    tx.input
                        .iter()
                        .any(|input| input.previous_output == *outpoint)
                };
                self.txs
                    .iter()
                    .map(|(tx, _)| tx)
                    .find(|tx| spends(tx))
                    .cloned()
            }

            fn touches(&self, tx: &Transaction, hash: &str) -> bool {
                let pays = |output: &TxOut| scripthash(&output.script_pubkey) == hash;
                tx.output.iter().any(pays)
                    || tx.input.iter().any(|input| {
                        let spent = input.previous_output;
                        self.txs.iter().any(|(known, _)| {
                            known.compute_txid() == spent.txid
                                && known.output.get(spent.vout as usize).is_some_and(pays)
                        })
                    })
            }

            fn answer(&mut self, method: &str, params: &Value) -> Result<Value, Value> {
                let key = params[0].as_str().unwrap_or_default();
                match method {
                    "blockchain.scripthash.get_history" => Ok(self
                        .txs
                        .iter()
                        .filter(|(tx, _)| self.touches(tx, key))
                        .map(|(tx, height)| json!({ "tx_hash": tx.compute_txid(), "height": height }))
                        .collect()),
                    "blockchain.transaction.get" => self
                        .txs
                        .iter()
                        .find(|(tx, _)| tx.compute_txid().to_string() == key)
                        .map(|(tx, _)| json!(serialize_hex(tx)))
                        .ok_or_else(|| {
                            json!({ "code": 2, "message": "No such mempool or blockchain transaction" })
                        }),
                    "blockchain.transaction.broadcast" => {
                        let tx: Transaction =
                            bitcoin::consensus::encode::deserialize_hex(key).unwrap();
                        if self.spender(&tx.input[0].previous_output).is_some() {
                            return Err(json!({ "code": -26, "message": "txn-mempool-conflict" }));
                        }
                        let txid = tx.compute_txid();
                        self.txs.push((tx, self.broadcast_height));
                        Ok(json!(txid))
                    }
                    _ => Ok(Value::Null),
                }
            }
        }

        fn serve(chain: &Arc<Mutex<Chain>>) -> (Arc<MockElectrum>, ElectrumConfig) {
            let chain = chain.clone();
            let server =
                mock_electrum(move |method, params| chain.lock().unwrap().answer(method, params));
            set_tip(&server, TIP);
            let config = ElectrumConfig {
                url: server.url.clone(),
                max_retries: 0,
                ..Default::default()
            };
            (Arc::new(server), config)
        }

        fn set_tip(server: &MockElectrum, tip: u64) {
            let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
            server.set_tip(tip, &genesis.header);
        }

        /// A taker, the server its wallet syncs from, and the one its chain
        /// checks use, which stays up. Both serve `chain`.
        fn taker_on(
            dir: &Path,
            chain: &Arc<Mutex<Chain>>,
        ) -> (Taker, Arc<MockElectrum>, Arc<MockElectrum>) {
            let (wallet_server, wallet_config) = serve(chain);
            let (chain_server, chain_config) = serve(chain);
            let mut wallet = crate::wallet::test_wallet(&dir.join("w"));
            wallet.blockchain = AnyBlockchain::Electrum(Electrum::new(&wallet_config).unwrap());
            let mut taker = Taker::for_test(wallet, dir);
            taker.backend =
                BackendConnector::new(BackendConfig::Electrum(chain_config), Default::default());
            (taker, wallet_server, chain_server)
        }

        /// Runs `step` and returns its result, failing the test if it has not
        /// returned in a minute or has left the wallet locked. The taker comes
        /// back too, since dropping it takes the wallet lock.
        fn returns<T: Send + 'static>(
            mut taker: Taker,
            step: impl FnOnce(&mut Taker) -> Result<T, TakerError> + Send + 'static,
        ) -> (T, Taker) {
            let wallet = taker.wallet.clone();
            let (done, returned) = mpsc::channel();
            thread::spawn(move || {
                let result = step(&mut taker);
                let _ = done.send((result, taker));
            });
            let (result, taker) = returned
                .recv_timeout(Duration::from_secs(60))
                .expect("still retrying the wallet sync");
            assert!(wallet.try_write().is_ok(), "the wallet is still locked");
            (result.unwrap(), taker)
        }

        fn on_disk(dir: &Path, swap_id: &str) -> Option<LnPendingSwap> {
            let password = Some("test-password".to_string());
            let (store, _) =
                crate::wallet::WalletStore::read_from_disk(&dir.join("w"), password).unwrap();
            store.ln_pending_swaps.get(swap_id).cloned()
        }

        /// A maker serving `flow` in plaintext, as a release before BIP324
        /// does, that answers each Lightning message with `answer`.
        fn maker(
            flow: &'static str,
            answer: impl Fn(LightningTakerMessage) -> Option<LightningMakerMessage>
                + Send
                + Sync
                + 'static,
        ) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap().to_string();
            let answer = Arc::new(answer);
            thread::spawn(move || {
                // The taker opens its next connection before it drops the last.
                for socket in listener.incoming() {
                    let (socket, answer) = (socket.unwrap(), answer.clone());
                    thread::spawn(move || {
                        let mut peer = PlaintextStream::new(socket).unwrap();
                        while let Ok(frame) = peer.read_frame(None) {
                            let reply = match serde_cbor::from_slice(&frame).unwrap() {
                                TakerToMakerMessage::Hello(_) => {
                                    Some(MakerToTakerMessage::Hello(Hello {
                                        features: vec![flow.to_string()],
                                        ..Default::default()
                                    }))
                                }
                                TakerToMakerMessage::GetOffer(_) => {
                                    let offer = ln_maker("maker", true, true, 1_000_000).offer;
                                    Some(MakerToTakerMessage::Offer(Box::new(offer)))
                                }
                                TakerToMakerMessage::Lightning(msg) => answer(*msg)
                                    .map(|msg| MakerToTakerMessage::Lightning(Box::new(msg))),
                                other => panic!("unexpected message {:?}", other),
                            };
                            if let Some(reply) = reply {
                                peer.send_frame(&serde_cbor::to_vec(&reply).unwrap())
                                    .unwrap();
                            }
                        }
                    });
                }
            });
            address
        }

        /// Serves a swap-out: funds the HTLC at [`MINED`] once told the
        /// invoice is paid, releases [`AUTH_SECRET`], and settles on `ln` with
        /// the preimage the claim reveals. `on_claim` runs when the taker
        /// announces its claim, which it has broadcast by then.
        fn swap_out_maker(
            chain: &Arc<Mutex<Chain>>,
            ln: Arc<MockLightningBackend>,
            on_claim: impl Fn() + Send + Sync + 'static,
        ) -> String {
            let chain = chain.clone();
            let swap = Mutex::new(None::<(SwapHtlc, Transaction)>);
            maker("ln-swap-out", move |msg| {
                let mut swap = swap.lock().unwrap();
                Some(match msg {
                    LightningTakerMessage::SwapOutRequest(request) => {
                        let invoice = ln
                            .create_hold_invoice(
                                request.payment_hash,
                                InvoiceParams {
                                    amount_msat: Some(request.amount.to_sat() * 1000),
                                    min_final_cltv_expiry_delta: Some(hold_cltv_delta(
                                        request.locktime,
                                    )),
                                    ..Default::default()
                                },
                            )
                            .unwrap();
                        let (maker_timelock_pubkey, _) = generate_keypair();
                        let auth_hashvalue = Hash160::hash(&AUTH_SECRET);
                        let htlc = SwapHtlc::new_swap_out(
                            &request.taker_hashlock_pubkey,
                            &maker_timelock_pubkey,
                            &request.payment_hash,
                            &auth_hashvalue,
                            request.locktime,
                        );
                        let funding = Transaction {
                            version: Version::TWO,
                            lock_time: LockTime::ZERO,
                            input: vec![TxIn::default()],
                            output: vec![TxOut {
                                value: request.amount,
                                script_pubkey: htlc.script_pubkey().unwrap(),
                            }],
                        };
                        *swap = Some((htlc, funding));
                        LightningMakerMessage::SwapOutAccept(LnSwapOutAccept {
                            swap_id: request.swap_id,
                            invoice: invoice.invoice,
                            fee: Amount::ZERO,
                            maker_timelock_pubkey,
                            auth_hashvalue: Some(auth_hashvalue),
                            locktime: request.locktime,
                            min_confirmations: request.min_confirmations,
                        })
                    }
                    LightningTakerMessage::SwapOutPaid(paid) => {
                        let (_, funding) = swap.as_ref().unwrap();
                        chain.lock().unwrap().txs.push((funding.clone(), MINED));
                        LightningMakerMessage::SwapOutFunded(LnHtlcFunded {
                            swap_id: paid.swap_id,
                            outpoint: OutPoint::new(funding.compute_txid(), 0),
                            value: funding.output[0].value,
                        })
                    }
                    LightningTakerMessage::SwapOutAuthRequest(request) => {
                        LightningMakerMessage::SwapOutAuthorized(LnSwapOutAuthorized {
                            swap_id: request.swap_id,
                            auth_secret: AUTH_SECRET,
                        })
                    }
                    LightningTakerMessage::SwapOutClaimed(claimed) => {
                        let (htlc, funding) = swap.as_ref().unwrap();
                        let funded = OutPoint::new(funding.compute_txid(), 0);
                        let claim = chain.lock().unwrap().spender(&funded).unwrap();
                        assert_eq!(claim.compute_txid(), claimed.claim_txid);
                        on_claim();
                        // Nothing is held here when another node was to pay.
                        let _ = ln.claim_held_payment(&htlc.extract_preimage(&claim).unwrap());
                        LightningMakerMessage::SwapOutComplete(LnSwapOutComplete {
                            swap_id: claimed.swap_id,
                        })
                    }
                    other => panic!("unexpected message {}", other),
                })
            })
        }

        #[test]
        fn recovery_returns_while_the_wallet_backend_is_down() {
            let dir = bitcoind::tempfile::tempdir().unwrap();
            let (taker, wallet_server, _chain_server) = taker_on(dir.path(), &Default::default());
            // Nothing on chain to resolve, so the pass goes straight to the sync.
            let record = LnPendingSwap {
                outpoint: None,
                ..sample_swap_out()
            };
            taker.save_pending_swap("s", record).unwrap();
            wallet_server.set_down(true);

            let (outcomes, _taker) = returns(taker, |taker| taker.recover_lightning_swaps());
            assert_eq!(outcomes, ["s: no on-chain commitment; forgotten"]);
        }

        /// The claim stays in the mempool, so its record must stay on disk.
        #[test]
        fn swap_out_returns_while_the_wallet_backend_is_down() {
            let dir = bitcoind::tempfile::tempdir().unwrap();
            let chain = Arc::new(Mutex::new(Chain::default()));
            let (mut taker, wallet_server, chain_server) = taker_on(dir.path(), &chain);
            let (maker_ln, taker_ln) = MockLightningBackend::new_pair();
            taker.lightning = Some(taker_ln);
            let maker = swap_out_maker(&chain, maker_ln, move || {
                wallet_server.set_down(true);
                // Blocks pass without the claim until the taker stops waiting.
                let chain_server = chain_server.clone();
                thread::spawn(move || {
                    for tip in TIP + 1..TIP + 500 {
                        thread::sleep(Duration::from_millis(200));
                        set_tip(&chain_server, tip);
                    }
                });
            });

            let (report, _taker) = returns(taker, move |taker| {
                taker.lightning_swap_out(LnSwapParams {
                    amount: AMOUNT,
                    maker_address: Some(maker),
                    locktime: Some(LOCKTIME),
                    min_confirmations: 1,
                })
            });
            let claim = chain
                .lock()
                .unwrap()
                .spender(&report.funding_outpoint)
                .unwrap();
            assert_eq!(report.claim_txid, Some(claim.compute_txid()));
            let kept = on_disk(dir.path(), &report.swap_id).expect("the record is kept");
            assert_eq!(kept.outpoint, Some(report.funding_outpoint));
            assert_eq!(kept.claim.expect("the claim is kept").tx, claim);
        }

        /// The claim is mined, which resolves both hops' records.
        #[test]
        fn routed_swap_returns_while_the_wallet_backend_is_down() {
            let dir = bitcoind::tempfile::tempdir().unwrap();
            let chain = Arc::new(Mutex::new(Chain {
                broadcast_height: MINED,
                ..Default::default()
            }));
            let (taker, wallet_server, _chain_server) = taker_on(dir.path(), &chain);
            crate::wallet::add_seed_coin(
                &mut taker.write_wallet().unwrap(),
                OutPoint::new(Txid::from_byte_array([9; 32]), 0),
                Amount::from_sat(200_000),
            );
            let first = maker("ln-swap-in", |msg| match msg {
                LightningTakerMessage::SwapInRequest(request) => {
                    Some(LightningMakerMessage::SwapInAccept(LnSwapInAccept {
                        swap_id: request.swap_id,
                        maker_hashlock_pubkey: generate_keypair().0,
                        fee: Amount::ZERO,
                        locktime: request.locktime,
                        min_confirmations: request.min_confirmations,
                    }))
                }
                // Quiet from here on, as it is until it learns the preimage.
                _ => None,
            });
            let second = swap_out_maker(&chain, Arc::new(MockLightningBackend::new()), move || {
                wallet_server.set_down(true)
            });

            let (report, _taker) = returns(taker, move |taker| {
                taker.lightning_swap_routed(LnRoutedSwapParams {
                    amount: AMOUNT,
                    first_maker: Some(first),
                    second_maker: Some(second),
                    locktime: Some(LOCKTIME),
                    min_confirmations: 1,
                })
            });
            assert_eq!(report.received, AMOUNT);
            assert!(chain
                .lock()
                .unwrap()
                .txs
                .iter()
                .any(|(tx, height)| tx.compute_txid() == report.claim_txid && *height == MINED));
            for hop in ["in", "out"] {
                let key = format!("{}-{hop}", report.swap_id);
                assert!(on_disk(dir.path(), &key).is_none(), "{} was kept", hop);
            }
        }
    }
}
