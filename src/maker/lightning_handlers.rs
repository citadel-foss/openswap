//! Maker-side handlers for Lightning submarine swaps.
//!
//! Message flow (all initiated by the taker; the maker only replies):
//!
//! Swap-in (taker: on-chain BTC -> Lightning):
//! 1. `SwapInRequest`  -> validate terms + invoice, build HTLC -> `SwapInAccept`
//! 2. `SwapInFunded`   -> verify funding, pay hold invoice, learn preimage
//!    from settlement, sweep the HTLC on-chain -> `SwapInComplete`
//!
//! Swap-out (taker: Lightning -> on-chain BTC):
//! 1. `SwapOutRequest` -> validate terms, create hold invoice, build HTLC
//!    -> `SwapOutAccept`
//! 2. `SwapOutPaid`    -> verify the held payment arrived, fund the HTLC
//!    from the wallet -> `SwapOutFunded`
//! 3. `SwapOutClaimed` -> extract preimage from the claim tx, settle the
//!    held payment -> `SwapOutComplete`
//!
//! The connection-independent safety net lives in `ln_watchdog_tick`: it
//! settles swaps whose final message never arrived (crashed taker, dropped
//! connection) by watching the chain and the Lightning event stream, and
//! refunds expired swap-out HTLCs through the timelock branch.

use std::{
    collections::{HashMap, VecDeque},
    convert::TryFrom,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use bitcoin::{
    hashes::{sha256, Hash as _},
    secp256k1::SecretKey,
    Amount, OutPoint,
};

use crate::{
    lightning::{
        swap::{spend_at_estimate, SwapHtlc, SPEND_FEE_RATE, SPEND_TX_VSIZE},
        swap_out::{
            hold_cltv_delta, AUTH_FUNDING_DEPTH, CLAIM_CONF_BUDGET, CLAIM_REFUND_HEADROOM,
            FUNDING_CONF_BUDGET, MAX_SWAP_OUT_LOCKTIME, POST_REFUND_SETTLE_WINDOW,
            REFUND_FINALITY_DEPTH, SETTLE_MARGIN,
        },
        ChannelInfo, LightningBackend, LnEvent, PaymentOutcome, Preimage,
    },
    protocol::{
        common_messages::MakerToTakerMessage,
        features::check_pins,
        lightning_messages::{
            LightningMakerMessage, LightningTakerMessage, LnHtlcFunded, LnReject, LnSwapInAccept,
            LnSwapInComplete, LnSwapInRequest, LnSwapOutAccept, LnSwapOutAuthorized,
            LnSwapOutComplete, LnSwapOutRequest, SWAP_OUT_AUTH_RETRY_REASON,
            SWAP_OUT_UNPAID_REASON,
        },
        Hash160,
    },
    utill::{fee_at_rate_sats, generate_keypair, MIN_RELAY_FEE_RATE},
    wallet::{FeePriority, LnMakerSwapRecord, LnRefundBroadcast},
    watch_tower::watcher::WatcherEvent,
};

use super::{
    api::MakerServer,
    error::MakerError,
    handlers::{ConnectionState, Maker, SwapPhase},
};

/// How long a message handler waits for a Lightning event before giving up
/// and leaving the swap to the watchdog.
const INLINE_EVENT_TIMEOUT: Duration = Duration::from_secs(120);

/// Safety margin (blocks) the on-chain locktime must clear beyond the
/// invoice's final CLTV delta for a swap-in to be acceptable.
const CLTV_SAFETY_MARGIN: u64 = 12;

/// A swap-out taker gets this long to pay the hold invoice before the maker
/// cancels it and forgets the swap.
const SWAP_OUT_PAYMENT_DEADLINE: Duration = Duration::from_secs(3600);

/// The watchdog leaves states younger than this to their connection handler,
/// so inline waits and the watchdog never race for the same event.
const WATCHDOG_MIN_IDLE: Duration = Duration::from_secs(300);

/// Most confirmations a peer may demand on an HTLC funding output. The wait
/// pins a connection thread and burns the CSV window, so an unbounded value
/// is a denial of service; this is already far past any honest setting.
const MAX_MIN_CONFIRMATIONS: u32 = 12;

/// Blocks of CSV window the maker insists are still unspent before it
/// commits to a swap-in. Enough to notice the funding and get a sweep
/// confirmed after the preimage arrives.
const MIN_REMAINING_LOCKTIME: u32 = 24;

/// Blocks a swap-out taker is allowed, once the funding is deep enough, to
/// ask for the authorization secret before the near-refund cutoff refuses it.
const AUTH_REQUEST_ALLOWANCE: u32 = 6;

/// Blocks past a taker's refund maturity before the maker gives up on a
/// swap-in it never learned the preimage for. Generous: dropping too early
/// would discard a sweep that could still land.
const REFUND_GRACE_BLOCKS: u32 = 12;

// Swap-out timing (`CLAIM_CONF_BUDGET`, `SETTLE_MARGIN`,
// `REFUND_FINALITY_DEPTH`, `hold_cltv_delta`, ...) is shared with the taker
// and lives in `crate::lightning::swap_out`, next to the invariant it serves.
//
// `REFUND_FINALITY_DEPTH` is also the depth the swap-out refund needs before
// the maker closes the swap. Closing fails the held Lightning payment and
// deletes the record holding the only copy of the refund key, and neither
// can be undone. A shallower refund can still be reorged out, and the
// taker's hashlock claim, which never expires, can confirm in its place;
// with the payment already failed the maker would lose both sides. The hold
// is sized to stay settleable until that depth is reached.

/// Assumed blocks for the swap-out refund to be mined once its CSV opens.
///
/// The refund can be mined no earlier than `locktime` blocks after the
/// funding confirms, and a busy mempool can hold it back further. Admission
/// budgets this delay so the refund can still reach [`REFUND_FINALITY_DEPTH`]
/// before the held payment's claim deadline.
///
/// This is an assumed mining latency, not a guarantee. The refund is
/// fee-bumped each block it misses, up to a cap (see
/// [`CLAIM_CONF_BUDGET`]), but a fee spike beyond that cap after the CSV
/// opens can still keep it unmined past this budget. If the tip then reaches
/// the claim deadline, the node fails the held payment back while the taker
/// can still claim the funding by hashlock.
const REFUND_MINING_BUDGET: u32 = 6;

/// Direction of a swap and how far it has progressed. Defined alongside the
/// wallet's persisted record so the live state and the on-disk state cannot
/// drift apart.
pub use crate::wallet::{LnMakerDirection as LnDirection, LnMakerPhase};

/// Maker-side state of one Lightning swap.
///
/// `Debug` is written by hand: the derived one would print the timelock key,
/// the preimage and the authorization secret, the last before it is ever
/// released. As in `LnMakerSwapRecord`, the secrets show only whether they
/// are held.
#[derive(Clone)]
pub struct LnMakerSwap {
    /// Direction of the swap.
    pub direction: LnDirection,
    /// Current phase.
    pub phase: LnMakerPhase,
    /// Lightning payment hash (doubles as swap id in hex).
    pub payment_hash: sha256::Hash,
    /// Swap amount (what the taker receives).
    pub amount: Amount,
    /// Maker fee on top of `amount`.
    pub fee: Amount,
    /// On-chain refund locktime (blocks, CSV).
    pub locktime: u16,
    /// Confirmations required on the HTLC funding output.
    pub min_confirmations: u32,
    /// The on-chain HTLC both sides derived.
    pub htlc: SwapHtlc,
    /// The maker's branch key: hashlock (swap-in) or timelock (swap-out).
    pub privkey: SecretKey,
    /// The invoice: the taker's hold invoice (swap-in) or ours (swap-out).
    pub invoice: String,
    /// The swap preimage, once learned. Lets a sweep be rebuilt.
    pub preimage: Option<Preimage>,
    /// Txid of our current refund, recorded before it is broadcast. Names it
    /// only: whether it was sent or confirmed is read from the chain.
    pub refund_txid: Option<bitcoin::Txid>,
    /// Swap-out only: the feerate and timing of the current refund, and the
    /// earlier refunds it replaced, any of which may still confirm. Persisted
    /// beside the record, in the wallet's `ln_maker_refunds`.
    pub refund_bump: Option<LnRefundBroadcast>,
    /// Feerate (sat/vB) our pending swap-in sweep was built at, so a rebuild
    /// at it is the same transaction; a bump records its new rate. `None` on
    /// a swept record means it was built at [`SPEND_FEE_RATE`].
    pub sweep_feerate: Option<f64>,
    /// Chain tip when the swap was accepted.
    pub accepted_height: Option<u32>,
    /// Where this swap pays out, fixed on first use.
    pub payout_script: Option<bitcoin::ScriptBuf>,
    /// The confirmed/broadcast HTLC funding output, once known.
    pub funding: Option<(OutPoint, Amount)>,
    /// For swap-ins, the block that confirmed the funding and started the
    /// taker's CSV refund window. For swap-outs, the tip at funding broadcast
    /// or the confirmation height if recovered later. Swap-out refund timing
    /// uses the funding output's live confirmations.
    pub funding_height: Option<u32>,
    /// Swap-out only: the height by which the held payment must be settled,
    /// as the node reported it. Gates the release of `auth_secret`.
    pub claim_deadline: Option<u32>,
    /// Swap-out only: the authorization secret the HTLC's claim branch
    /// commits to. The taker cannot claim without it.
    pub auth_secret: Option<[u8; 32]>,
    /// Swap-out only: the height at which `auth_secret` was released.
    pub authorized_height: Option<u32>,
    /// Last phase-change time; the watchdog only touches idle states.
    pub updated_at: Instant,
}

impl std::fmt::Debug for LnMakerSwap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LnMakerSwap")
            .field("direction", &self.direction)
            .field("phase", &self.phase)
            .field("payment_hash", &self.payment_hash)
            .field("amount", &self.amount)
            .field("fee", &self.fee)
            .field("locktime", &self.locktime)
            .field("min_confirmations", &self.min_confirmations)
            .field("preimage", &self.preimage.map(|_| "<redacted>"))
            .field("auth_secret", &self.auth_secret.map(|_| "<redacted>"))
            .field("authorized_height", &self.authorized_height)
            .field("refund_txid", &self.refund_txid)
            .field("refund_bump", &self.refund_bump)
            .field("accepted_height", &self.accepted_height)
            .field("funding", &self.funding)
            .field("funding_height", &self.funding_height)
            .field("claim_deadline", &self.claim_deadline)
            .finish_non_exhaustive()
    }
}

impl LnMakerSwap {
    pub(super) fn touch(&mut self) {
        self.updated_at = Instant::now();
    }

    /// Every refund this swap has recorded, the current one first.
    pub fn refund_txids(&self) -> Vec<bitcoin::Txid> {
        let mut txids: Vec<_> = self.refund_txid.into_iter().collect();
        if let Some(bump) = &self.refund_bump {
            for txid in std::iter::once(bump.txid).chain(bump.replaced.iter().rev().copied()) {
                if !txids.contains(&txid) {
                    txids.push(txid);
                }
            }
        }
        txids
    }

    /// The persistable form of this swap. Drops only `updated_at`, which is
    /// a watchdog pacing hint rather than swap state.
    pub(super) fn to_record(&self) -> LnMakerSwapRecord {
        let (funding_outpoint, funding_value) = match self.funding {
            Some((outpoint, value)) => (Some(outpoint), Some(value)),
            None => (None, None),
        };
        LnMakerSwapRecord {
            direction: self.direction,
            phase: self.phase,
            payment_hash: self.payment_hash,
            amount: self.amount,
            fee: self.fee,
            locktime: self.locktime,
            min_confirmations: self.min_confirmations,
            redeemscript: self.htlc.redeemscript().clone(),
            privkey: self.privkey,
            invoice: self.invoice.clone(),
            preimage: self.preimage.map(|p| p.0),
            refund_txid: self.refund_txid,
            sweep_feerate: self.sweep_feerate,
            accepted_height: self.accepted_height,
            payout_script: self.payout_script.clone(),
            funding_outpoint,
            funding_value,
            funding_height: self.funding_height,
            claim_deadline: self.claim_deadline,
            auth_secret: self.auth_secret,
            authorized_height: self.authorized_height,
        }
    }

    /// Rebuilds a swap from its persisted record, and the refund bookkeeping
    /// stored beside it, after a restart. The watchdog treats it as freshly
    /// touched, giving any reconnecting peer a grace period before it
    /// resolves the swap unilaterally.
    pub(super) fn from_record(
        record: LnMakerSwapRecord,
        refund_bump: Option<LnRefundBroadcast>,
    ) -> Self {
        Self {
            direction: record.direction,
            phase: record.phase,
            payment_hash: record.payment_hash,
            amount: record.amount,
            fee: record.fee,
            locktime: record.locktime,
            min_confirmations: record.min_confirmations,
            htlc: SwapHtlc::from_redeemscript(record.redeemscript, record.locktime),
            privkey: record.privkey,
            invoice: record.invoice,
            preimage: record.preimage.map(Preimage),
            refund_txid: record.refund_txid,
            refund_bump,
            sweep_feerate: record.sweep_feerate,
            accepted_height: record.accepted_height,
            payout_script: record.payout_script,
            funding: record.funding_outpoint.zip(record.funding_value),
            funding_height: record.funding_height,
            claim_deadline: record.claim_deadline,
            auth_secret: record.auth_secret,
            authorized_height: record.authorized_height,
            updated_at: Instant::now(),
        }
    }
}

/// Routes Lightning node events into per-payment-hash mailboxes.
///
/// The backend's `poll_event` is a single at-most-once queue; with multiple
/// concurrent swaps, whoever polls steals everyone else's events. A single
/// pump thread drains the backend through [`LnEventRouter::pump_once`] and
/// files each event under its payment hash; swap logic reads only its own
/// mailbox.
pub struct LnEventRouter {
    ln: Arc<dyn LightningBackend>,
    mailboxes: Mutex<HashMap<sha256::Hash, VecDeque<LnEvent>>>,
}

impl LnEventRouter {
    /// Creates a router over the given backend.
    pub fn new(ln: Arc<dyn LightningBackend>) -> Arc<Self> {
        Arc::new(Self {
            ln,
            mailboxes: Mutex::new(HashMap::new()),
        })
    }

    /// Opens a mailbox for a payment hash. Idempotent.
    pub fn subscribe(&self, payment_hash: sha256::Hash) {
        if let Ok(mut boxes) = self.mailboxes.lock() {
            boxes.entry(payment_hash).or_default();
        }
    }

    /// Drops a mailbox and everything still queued in it.
    pub fn unsubscribe(&self, payment_hash: &sha256::Hash) {
        if let Ok(mut boxes) = self.mailboxes.lock() {
            boxes.remove(payment_hash);
        }
    }

    /// Takes the oldest undelivered event for a payment hash, if any.
    pub fn take_event(&self, payment_hash: &sha256::Hash) -> Option<LnEvent> {
        self.mailboxes
            .lock()
            .ok()
            .and_then(|mut boxes| boxes.get_mut(payment_hash).and_then(VecDeque::pop_front))
    }

    /// Drains the backend's event queue into the mailboxes. Returns how many
    /// events were moved; the pump thread sleeps when this is zero.
    pub fn pump_once(&self) -> usize {
        let mut moved = 0;
        loop {
            let event = match self.ln.poll_event() {
                Ok(Some(event)) => event,
                Ok(None) => break,
                Err(e) => {
                    log::warn!("lightning event poll failed: {e:?}");
                    break;
                }
            };
            let hash = match event_payment_hash(&event) {
                Some(hash) => hash,
                None => {
                    log::debug!("lightning event without payment hash dropped: {event:?}");
                    continue;
                }
            };
            let mut boxes = match self.mailboxes.lock() {
                Ok(boxes) => boxes,
                Err(_) => return moved,
            };
            match boxes.get_mut(&hash) {
                Some(mailbox) => {
                    mailbox.push_back(event);
                    moved += 1;
                }
                None => log::debug!("lightning event for unknown payment {hash} dropped"),
            }
        }
        moved
    }
}

fn event_payment_hash(event: &LnEvent) -> Option<sha256::Hash> {
    match event {
        LnEvent::PaymentReceived { payment_hash, .. } => *payment_hash,
        LnEvent::PaymentSuccessful { payment_hash, .. } => *payment_hash,
        LnEvent::PaymentFailed { payment_hash, .. } => *payment_hash,
        LnEvent::PaymentClaimable { payment_hash, .. } => *payment_hash,
        _ => None,
    }
}

/// What the maker can honestly offer in each direction right now.
pub(super) struct LnCapacity {
    /// Whether swap-ins are servable at all.
    pub swap_in: bool,
    /// Largest servable swap-in.
    pub max_swap_in: u64,
    /// Whether swap-outs are servable at all.
    pub swap_out: bool,
    /// Largest servable swap-out.
    pub max_swap_out: u64,
}

/// Derives the two directional limits from live channel state.
///
/// The directions draw on opposite sides of the same channels, which is why
/// one number cannot describe both: a swap-in has the maker paying over
/// Lightning, so it is bounded by *outbound* capacity, while a swap-out has
/// the maker receiving over Lightning and paying from the on-chain wallet,
/// so it is bounded by *inbound* capacity and by `wallet_max`. Channels that
/// are not usable contribute nothing either way.
///
/// A swap-out's hold invoice asks for the amount *plus* the maker fee, so the
/// fee has to fit in the inbound capacity too; `base_fee` and
/// `amount_relative_fee_pct` are the terms that fee is charged at.
pub(super) fn directional_limits(
    channels: &[ChannelInfo],
    wallet_max: u64,
    min_size: u64,
    base_fee: u64,
    amount_relative_fee_pct: f64,
) -> LnCapacity {
    let (outbound_msat, inbound_msat) = channels.iter().filter(|channel| channel.is_usable).fold(
        (0u64, 0u64),
        |(outbound, inbound), channel| {
            (
                outbound.saturating_add(channel.outbound_capacity_msat),
                inbound.saturating_add(channel.inbound_capacity_msat),
            )
        },
    );
    let max_swap_in = outbound_msat / 1000;
    let max_swap_out =
        max_receivable_amount(inbound_msat / 1000, base_fee, amount_relative_fee_pct)
            .min(wallet_max);
    LnCapacity {
        swap_in: max_swap_in >= min_size,
        max_swap_in,
        swap_out: max_swap_out >= min_size,
        max_swap_out,
    }
}

/// Largest amount whose invoice, the amount plus [`ln_fee`] on it, still fits
/// in `inbound_sat`. The fee never decreases as the amount grows, so a binary
/// search over the amount finds the exact boundary.
fn max_receivable_amount(inbound_sat: u64, base_fee: u64, amount_relative_fee_pct: f64) -> u64 {
    let fits = |amount: u64| {
        let fee = ln_fee(base_fee, amount_relative_fee_pct, Amount::from_sat(amount));
        amount.saturating_add(fee.to_sat()) <= inbound_sat
    };
    // Invariant: `low` is zero or fits, and nothing above `high` fits.
    let (mut low, mut high) = (0, inbound_sat);
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        if fits(mid) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    low
}

/// The maker fee charged on a Lightning swap of `amount`, in either direction.
fn ln_fee(base_fee: u64, amount_relative_fee_pct: f64, amount: Amount) -> Amount {
    let fee = base_fee as f64 + amount.to_sat() as f64 * amount_relative_fee_pct / 100.0;
    Amount::from_sat(fee.ceil() as u64)
}

/// Everything the Lightning handlers need from the maker; bails with a
/// graceful reject when the maker has no backend configured.
struct LnContext {
    ln: Arc<dyn LightningBackend>,
    router: Arc<LnEventRouter>,
}

fn ln_context<M: Maker>(maker: &Arc<M>) -> Option<LnContext> {
    Some(LnContext {
        ln: maker.lightning()?,
        router: maker.ln_router()?,
    })
}

/// Swap-out authorization requests seen per swap id, so a test can tell a
/// repeated ask from the first one.
#[cfg(feature = "integration-test")]
static SWAP_OUT_AUTH_REQUESTS: Mutex<Option<HashMap<String, usize>>> = Mutex::new(None);

/// How many swap-out authorization requests `swap_id` has made.
#[cfg(feature = "integration-test")]
pub fn swap_out_auth_requests(swap_id: &str) -> usize {
    SWAP_OUT_AUTH_REQUESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .and_then(|seen| seen.get(swap_id).copied())
        .unwrap_or(0)
}

/// Counts this swap's authorization request, so a test can prove the taker
/// asked once and no more.
#[cfg(feature = "integration-test")]
fn count_swap_out_auth_request(swap_id: &str) {
    *SWAP_OUT_AUTH_REQUESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert_with(Default::default)
        .entry(swap_id.to_string())
        .or_insert(0) += 1;
}

/// The swap-out whose authorization reply the maker is holding under
/// `MakerBehavior::DelaySwapOutAuthorization`. Set once the handler has
/// reached the hold, so a test can wait for it rather than guess.
#[cfg(feature = "integration-test")]
static HELD_SWAP_OUT_AUTH: Mutex<Option<String>> = Mutex::new(None);

/// The swap-out whose authorization reply is held right now, if any.
#[cfg(feature = "integration-test")]
pub fn held_swap_out_auth() -> Option<String> {
    HELD_SWAP_OUT_AUTH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Lets a held authorization reply go.
#[cfg(feature = "integration-test")]
pub fn release_swap_out_auth() {
    *HELD_SWAP_OUT_AUTH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

/// Under `MakerBehavior::DelaySwapOutAuthorization`, publishes `swap_id`
/// as held and waits for a test to release it, bounded so a test that never
/// does cannot wedge the maker. The authorization itself is already
/// recorded: only the reply waits, which is what a maker answering late
/// leaves the taker with.
#[cfg(feature = "integration-test")]
fn hold_swap_out_auth<M: Maker>(maker: &Arc<M>, swap_id: &str) {
    if maker.behavior() != super::handlers::MakerBehavior::DelaySwapOutAuthorization {
        return;
    }
    log::warn!("Test behavior: holding swap-out {swap_id}'s authorization reply");
    *HELD_SWAP_OUT_AUTH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(swap_id.to_string());
    let deadline = Instant::now() + Duration::from_secs(60);
    while held_swap_out_auth().is_some() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn reject(swap_id: &str, reason: impl Into<String>) -> Option<MakerToTakerMessage> {
    Some(MakerToTakerMessage::Lightning(Box::new(
        LightningMakerMessage::Reject(LnReject {
            swap_id: swap_id.to_string(),
            reason: reason.into(),
        }),
    )))
}

/// Entry point: routed here from `handle_message` for every
/// `TakerToMakerMessage::Lightning`.
pub fn handle_lightning_message<M: Maker>(
    maker: &Arc<M>,
    state: &mut ConnectionState,
    message: LightningTakerMessage,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    // Lightning swaps ride on the plain hello/offer handshake; any
    // post-hello phase is acceptable because reconnects re-enter at
    // AwaitingOfferRequest while first requests arrive at
    // AwaitingSwapDetails.
    state.expect_phase(&[
        SwapPhase::AwaitingOfferRequest,
        SwapPhase::AwaitingSwapDetails,
    ])?;

    let swap_id = message.swap_id().to_string();
    log::info!(
        "[{}] Dispatching Lightning message: {} (swap_id: {})",
        maker.network_port(),
        message,
        swap_id
    );

    let Some(ctx) = ln_context(maker) else {
        return Ok(Some(MakerToTakerMessage::Unsupported(
            crate::protocol::common_messages::UnsupportedMessage {
                what: "Lightning".to_string(),
                reason: "maker has no lightning backend configured".to_string(),
            },
        )));
    };

    state.check_swap_id(&swap_id)?;

    let response = match message {
        LightningTakerMessage::SwapInRequest(req) => handle_swap_in_request(maker, &ctx, req),
        LightningTakerMessage::SwapInFunded(funded) => handle_swap_in_funded(maker, &ctx, funded),
        LightningTakerMessage::SwapOutRequest(req) => handle_swap_out_request(maker, &ctx, req),
        LightningTakerMessage::SwapOutPaid(paid) => {
            handle_swap_out_paid(maker, &ctx, &paid.swap_id)
        }
        LightningTakerMessage::SwapOutClaimed(claimed) => {
            handle_swap_out_claimed(maker, &ctx, &claimed.swap_id, claimed.claim_txid)
        }
        LightningTakerMessage::SwapOutAuthRequest(req) => {
            handle_swap_out_auth_request(maker, &req.swap_id)
        }
    };

    // Binding the connection to a swap is what promotes it out of the
    // server's pending bucket, where it would be dropped after
    // PENDING_CONNECTION_TIMEOUT, into a slot it can hold for
    // IDLE_CONNECTION_TIMEOUT. Only a swap we took on earns that: otherwise
    // any peer naming a swap id we never heard of could hold every inbound
    // slot for a quarter of an hour at no cost. A rejected peer keeps the
    // short pending deadline, which is the same budget an unidentified
    // connection gets.
    if !is_rejection(&response) {
        state.swap_id = Some(swap_id);
    }
    response
}

/// True when the handler declined the message, rather than advancing a swap.
fn is_rejection(response: &Result<Option<MakerToTakerMessage>, MakerError>) -> bool {
    matches!(
        response,
        Ok(Some(MakerToTakerMessage::Lightning(msg))) if matches!(**msg, LightningMakerMessage::Reject(_))
    )
}

/// Most Lightning swaps the maker keeps in flight at once. Each one holds a
/// hold invoice, a mailbox, and a persisted record, so an uncapped peer can
/// exhaust node and disk resources for free.
const MAX_CONCURRENT_LN_SWAPS: usize = 16;

/// The wire format states that the swap id is the hex payment hash, but
/// nothing on the wire enforces it. Checking keeps the two from disagreeing,
/// which would route a swap's messages to state built under another key.
fn swap_id_matches_hash(swap_id: &str, payment_hash: &sha256::Hash) -> Result<(), String> {
    if swap_id == payment_hash.to_string() {
        Ok(())
    } else {
        Err("swap id does not match the payment hash".to_string())
    }
}

/// The script this swap pays out to, chosen once and then reused.
///
/// Deriving a fresh address per attempt would make each rebuild a
/// different transaction — conflicting with whatever is already in the
/// mempool — and would walk the wallet past its address gap limit while a
/// slow spend confirms.
fn payout_script<M: Maker>(
    maker: &Arc<M>,
    swap_id: &str,
    swap: &mut LnMakerSwap,
) -> Result<bitcoin::ScriptBuf, MakerError> {
    if let Some(script) = &swap.payout_script {
        return Ok(script.clone());
    }
    let script = maker.get_receive_address()?.script_pubkey();
    // Written through the caller's own value, not just to storage: a later
    // store of their copy would otherwise write the script back out as
    // None, and every rebuild would take a fresh address again.
    swap.payout_script = Some(script.clone());
    maker.store_ln_swap(swap_id, swap.clone())?;
    Ok(script)
}

/// A request's pins must name exactly `flow` and meet our requirements for it.
fn check_flow_pins<M: Maker>(maker: &Arc<M>, pins: &[String], flow: &str) -> Result<(), String> {
    match check_pins(pins, &maker.get_config().require_features)? {
        pinned if pinned == flow => Ok(()),
        pinned => Err(format!("pins name {pinned}, not {flow}")),
    }
}

/// Refuses a swap id that already has state, so a second connection cannot
/// overwrite an in-flight swap's record — which holds the only copy of the
/// branch key needed to sweep or refund its HTLC.
fn reject_if_swap_exists<M: Maker>(maker: &Arc<M>, swap_id: &str) -> Result<(), String> {
    match maker.get_ln_swap(swap_id) {
        Ok(Some(_)) => return Err("a swap with this id is already in progress".to_string()),
        Ok(None) => {}
        Err(e) => return Err(format!("cannot check for an existing swap: {e:?}")),
    }
    // A maker that `maker-cli stop` is draining would break the new swap when
    // it shuts down, so the taker should pick another maker now.
    if maker.is_draining() {
        return Err("the maker is stopping and takes no new swaps".to_string());
    }
    if maker.ln_swap_count() >= MAX_CONCURRENT_LN_SWAPS {
        return Err(format!(
            "maker is already serving {MAX_CONCURRENT_LN_SWAPS} lightning swaps"
        ));
    }
    Ok(())
}

/// Terms validation shared by both directions. Returns the maker fee.
fn validate_terms<M: Maker>(
    maker: &Arc<M>,
    direction: LnDirection,
    amount: Amount,
    locktime: u16,
    min_confirmations: u32,
) -> Result<Amount, String> {
    let config = maker.get_config();
    let Some(offer) = maker.lightning_offer() else {
        return Err("lightning swaps not offered".to_string());
    };
    // Re-read against live capacity rather than whatever the taker saw when
    // it fetched the offer, and against this direction's limit specifically.
    let swap_in = direction == LnDirection::SwapIn;
    let (served, max_size) = offer.direction_limits(swap_in);
    let label = if swap_in { "swap-in" } else { "swap-out" };
    if !served {
        return Err(format!("maker is not currently serving {label} swaps"));
    }
    if amount.to_sat() < offer.min_size || amount.to_sat() > max_size {
        return Err(format!(
            "amount {} outside the {label} range [{}, {}]",
            amount, offer.min_size, max_size
        ));
    }
    if locktime < super::handlers::MIN_CONTRACT_REACTION_TIME {
        return Err(format!(
            "locktime {} below minimum reaction time {}",
            locktime,
            super::handlers::MIN_CONTRACT_REACTION_TIME
        ));
    }
    // A swap-out's hold scales with its locktime. Past this the hold plus a
    // route's hops exceeds what a default node will pay, and the taker would
    // only see an opaque routing failure after we had created the invoice.
    if !swap_in && locktime > MAX_SWAP_OUT_LOCKTIME {
        return Err(format!(
            "swap-out locktime {locktime} exceeds {MAX_SWAP_OUT_LOCKTIME}: its hold invoice \
             would not fit a payer's route budget"
        ));
    }
    // The peer picks this, and both extremes hurt us: zero would have us act
    // on an unconfirmed funding the peer can still double-spend, while a huge
    // value pins a connection thread and eats the refund window while we wait.
    let required = config.required_confirms;
    if min_confirmations < required || min_confirmations > MAX_MIN_CONFIRMATIONS {
        return Err(format!(
            "min_confirmations {min_confirmations} outside the accepted range \
             [{required}, {MAX_MIN_CONFIRMATIONS}]"
        ));
    }
    // A swap-out claim is authorized only once the funding is
    // AUTH_FUNDING_DEPTH deep (or `min_confirmations`, if more), and only
    // while the refund is more than CLAIM_REFUND_HEADROOM blocks from
    // opening: the cutoff the taker's first claim uses too. Leave the taker
    // AUTH_REQUEST_ALLOWANCE blocks under it to ask and claim once the depth
    // is reached.
    if !swap_in {
        let depth = min_confirmations.max(AUTH_FUNDING_DEPTH);
        // Saturating, so the floor is safe to compute whatever the peer sent;
        // the range check above has already bounded `min_confirmations`.
        let floor = CLAIM_REFUND_HEADROOM
            .saturating_add(depth)
            .saturating_sub(1)
            .saturating_add(AUTH_REQUEST_ALLOWANCE);
        if (locktime as u32) <= floor {
            return Err(format!(
                "swap-out locktime {locktime} leaves no time to authorize the claim: it must \
                 exceed {floor} ({CLAIM_REFUND_HEADROOM} blocks the taker keeps before the \
                 refund + {depth} confirmations - 1 + {AUTH_REQUEST_ALLOWANCE} blocks for the \
                 request)"
            ));
        }
    }
    // Every confirmation we wait for spends part of the CSV window we later
    // need to sweep in, so the locktime has to cover both.
    if (locktime as u32) < min_confirmations + MIN_REMAINING_LOCKTIME {
        return Err(format!(
            "locktime {locktime} leaves under {MIN_REMAINING_LOCKTIME} blocks \
             after {min_confirmations} confirmation(s)"
        ));
    }
    Ok(ln_fee(
        offer.base_fee,
        offer.amount_relative_fee_pct,
        amount,
    ))
}

fn store_swap<M: Maker>(
    maker: &Arc<M>,
    swap_id: &str,
    swap: LnMakerSwap,
) -> Result<(), MakerError> {
    maker.store_ln_swap(swap_id, swap)
}

// ---------------------------------------------------------------------------
// Swap-in (taker: on-chain -> Lightning; maker pays the invoice)
// ---------------------------------------------------------------------------

fn handle_swap_in_request<M: Maker>(
    maker: &Arc<M>,
    ctx: &LnContext,
    req: LnSwapInRequest,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    if let Err(reason) = swap_id_matches_hash(&req.swap_id, &req.payment_hash)
        .and_then(|()| check_flow_pins(maker, &req.features, "ln-swap-in"))
        .and_then(|()| reject_if_swap_exists(maker, &req.swap_id))
    {
        return Ok(reject(&req.swap_id, reason));
    }
    let fee = match validate_terms(
        maker,
        LnDirection::SwapIn,
        req.amount,
        req.locktime,
        req.min_confirmations,
    ) {
        Ok(fee) => fee,
        Err(reason) => return Ok(reject(&req.swap_id, reason)),
    };

    // The invoice must commit to the hash and amount we swap on, and the
    // on-chain locktime must outlast the Lightning claim window or the taker
    // could claim the payment while its refund is spendable.
    let verified = match crate::lightning::invoice::verify_invoice(
        &req.invoice,
        &req.payment_hash,
        req.amount.to_sat() * 1000,
    ) {
        Ok(verified) => verified,
        Err(reason) => return Ok(reject(&req.swap_id, reason)),
    };
    // An expired invoice cannot be paid, so taking the swap on would promise
    // the taker a payment that no route can deliver and leave it waiting out
    // a refund for nothing. Whose invoice it is makes no difference here: a
    // taker's own hold invoice and a third party's both stop being payable.
    if verified
        .payable_for(crate::lightning::invoice::unix_now())
        .is_zero()
    {
        return Ok(reject(&req.swap_id, "the invoice has expired"));
    }
    let cltv_delta = verified.min_final_cltv_expiry_delta;
    if (req.locktime as u64) < cltv_delta.saturating_add(CLTV_SAFETY_MARGIN) {
        return Ok(reject(
            &req.swap_id,
            format!(
                "locktime {} too short for invoice cltv delta {} + margin {}",
                req.locktime, cltv_delta, CLTV_SAFETY_MARGIN
            ),
        ));
    }

    // Refuse a hash the node already has a record of, before storing anything:
    // an old outbound preimage would read as this swap's settlement. Runs after
    // the local checks, so a request they refuse costs no lookup.
    match ctx.ln.has_payment_record(req.payment_hash) {
        Ok(false) => {}
        Ok(true) => return Ok(reject(&req.swap_id, "payment hash already used")),
        Err(e) => {
            log::warn!(
                "swap-in {}: payment record lookup failed: {e:?}",
                req.swap_id
            );
            return Err(MakerError::General("payment record lookup failed"));
        }
    }

    let (hashlock_pubkey, hashlock_privkey) = generate_keypair();
    let htlc = SwapHtlc::new(
        &hashlock_pubkey,
        &req.taker_timelock_pubkey,
        &req.payment_hash,
        req.locktime,
    );

    ctx.router.subscribe(req.payment_hash);
    store_swap(
        maker,
        &req.swap_id,
        LnMakerSwap {
            direction: LnDirection::SwapIn,
            phase: LnMakerPhase::InAccepted,
            payment_hash: req.payment_hash,
            amount: req.amount,
            fee,
            locktime: req.locktime,
            min_confirmations: req.min_confirmations,
            htlc,
            privkey: hashlock_privkey,
            invoice: req.invoice.clone(),
            preimage: None,
            refund_txid: None,
            refund_bump: None,
            sweep_feerate: None,
            accepted_height: maker.get_current_height().ok(),
            payout_script: None,
            funding: None,
            funding_height: None,
            claim_deadline: None,
            // Swap-in's claim is the maker's own and needs no authorization.
            auth_secret: None,
            authorized_height: None,
            updated_at: Instant::now(),
        },
    )?;

    log::info!(
        "[{}] Accepted swap-in {} amount={} fee={}",
        maker.network_port(),
        req.swap_id,
        req.amount,
        fee
    );
    Ok(Some(MakerToTakerMessage::Lightning(Box::new(
        LightningMakerMessage::SwapInAccept(LnSwapInAccept {
            swap_id: req.swap_id,
            maker_hashlock_pubkey: hashlock_pubkey,
            fee,
            locktime: req.locktime,
            min_confirmations: req.min_confirmations,
        }),
    ))))
}

fn handle_swap_in_funded<M: Maker>(
    maker: &Arc<M>,
    ctx: &LnContext,
    funded: LnHtlcFunded,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    let mut swap = match maker.get_ln_swap(&funded.swap_id)? {
        Some(swap) if swap.phase == LnMakerPhase::InAccepted => swap,
        Some(_) => return Err(MakerError::General("swap-in not awaiting funding")),
        None => return Ok(reject(&funded.swap_id, "unknown swap")),
    };

    // Wait for the announced funding to confirm, then verify it against the
    // HTLC we derived ourselves — script and exact value.
    maker.wait_for_htlc_confirmation(&funded.outpoint.txid, swap.min_confirmations)?;
    let funding_tx = maker.get_raw_transaction(&funded.outpoint.txid)?;
    let output = funding_tx
        .output
        .get(funded.outpoint.vout as usize)
        .ok_or(MakerError::General("funding vout out of range"))?;
    let expected = swap.amount + swap.fee;
    // Until the output is shown to pay this swap's HTLC, the announcement
    // could come from anyone who knows the swap id, such as the next maker
    // on a routed swap. Reject without forgetting the swap, so a forged
    // announcement cannot drop the honest taker's swap.
    if funded.value != output.value {
        return Ok(reject(&funded.swap_id, "announced value mismatch"));
    }
    if let Err(e) = swap.htlc.validate_funding_output(output, expected) {
        return Ok(reject(&funded.swap_id, format!("bad funding output: {e}")));
    }
    // Our blocklist is local policy, not taker misbehaviour: refuse without
    // paying, and keep the matched entry out of the reply.
    if let Err(e) = maker.screen_funding_tx(&funding_tx) {
        log::warn!(
            "[{}] Swap-in {}: funding refused: {e:?}",
            maker.network_port(),
            funded.swap_id
        );
        return refuse_swap_in(maker, &funded.swap_id, "funding refused");
    }
    // Value and script are not enough. The taker chose this outpoint, so it
    // may be one whose refund is already spendable — or already spent. Paying
    // against either loses the Lightning amount outright.
    let (unspent, age) = maker.htlc_unspent_and_age(&funded.outpoint)?;
    if !unspent {
        return refuse_swap_in(maker, &funded.swap_id, "funding output is already spent");
    }
    let remaining = (swap.locktime as u32).saturating_sub(age);
    if remaining < MIN_REMAINING_LOCKTIME {
        return refuse_swap_in(
            maker,
            &funded.swap_id,
            format!(
                "only {remaining} of {} locktime blocks remain after {age} elapsed",
                swap.locktime
            ),
        );
    }
    // The route budget derived below is `remaining - margin`. If that falls
    // under the invoice's own final delta no route can satisfy it, so the
    // payment would fail and leave the swap idling until the watchdog drops
    // it. Refuse now instead, while the taker can still refund promptly.
    let verified = crate::lightning::invoice::verify_invoice(
        &swap.invoice,
        &swap.payment_hash,
        swap.amount.to_sat() * 1000,
    );
    // The invoice was payable when the swap was accepted; the confirmation
    // wait we just came out of is time its clock was running down. Paying is
    // the next step, so an invoice that has expired since cannot be paid at
    // all: refuse while the taker can still refund promptly, rather than
    // reach `pay_invoice` and fail there, which would leave the swap idling
    // until the watchdog drops it.
    if verified.as_ref().is_ok_and(|verified| {
        verified
            .payable_for(crate::lightning::invoice::unix_now())
            .is_zero()
    }) {
        return refuse_swap_in(
            maker,
            &funded.swap_id,
            "the invoice expired while the funding was confirming",
        );
    }
    let invoice_delta = verified
        .map(|verified| verified.min_final_cltv_expiry_delta)
        // Saturate: a truncated delta could wrap to 0 and pass the check below.
        .map_or(0u32, |delta| u32::try_from(delta).unwrap_or(u32::MAX));
    if remaining < invoice_delta.saturating_add(CLTV_SAFETY_MARGIN as u32) {
        return refuse_swap_in(
            maker,
            &funded.swap_id,
            format!(
                "{remaining} blocks left after {age} elapsed cannot cover the invoice's \
                 {invoice_delta}-block final delta plus the {CLTV_SAFETY_MARGIN}-block margin"
            ),
        );
    }

    let htlc_spk = swap.htlc.script_pubkey().map_err(|e| {
        log::warn!("lightning: htlc script build failed: {e}");
        MakerError::General("htlc script build failed")
    })?;

    // The taker's CSV refund window opens `locktime` blocks after the block
    // that confirmed the funding, and the watchdog times it from
    // `funding_height`. Without that block it could never tell when an
    // unsettled swap is past its window, so stop while the swap is still
    // InAccepted, where the unfunded expiry frees it, rather than pay.
    let Some(funding_height) = maker.tx_confirmation_height(&funded.outpoint.txid)? else {
        return Err(MakerError::General(
            "swap-in funding has no confirmation height",
        ));
    };

    swap.funding = Some((funded.outpoint, output.value));
    swap.funding_height = Some(funding_height);
    swap.phase = LnMakerPhase::InPaid;
    swap.touch();
    // `swap` was read before the confirmation wait. Another connection for
    // the same swap may have paid it since, or the watchdog expired it, so
    // move it on only if it is still awaiting funding. Paying from a stale
    // copy would pay twice or pay a swap no one is waiting on.
    if !maker.store_ln_swap_if_phase(&funded.swap_id, LnMakerPhase::InAccepted, swap.clone())? {
        return Err(MakerError::General("swap-in no longer awaiting funding"));
    }
    // Watch only once the swap is ours to pay. If this fails, the swap stays
    // InPaid without a payment, like a failed pay_invoice below. The node then
    // has no record of the payment, which the watchdog cannot tell from one
    // the node lost, so it keeps the swap until the taker's refund confirms.
    // A restart rebuilds the watch from the stored funding.
    maker.register_watch_outpoint(funded.outpoint, htlc_spk)?;

    // The on-chain money is locked to our hashlock; paying the invoice is
    // now safe. The settlement event hands us the preimage.
    //
    // Bound the route's CLTV budget: we only learn the preimage when the
    // payment settles, and a settlement after our own refund window closes
    // would let the taker reclaim the HTLC we already paid for. The budget is
    // what is left of the window, not the whole locktime — blocks spent
    // waiting for confirmations are already gone.
    let cltv_bound = remaining.saturating_sub(CLTV_SAFETY_MARGIN as u32);
    ctx.ln
        .pay_invoice(&swap.invoice, None, Some(cltv_bound))
        .map_err(|e| {
            log::warn!("lightning: pay_invoice failed: {e:?}");
            MakerError::General("pay_invoice failed")
        })?;
    log::info!(
        "[{}] Swap-in {}: invoice paid, awaiting settlement",
        maker.network_port(),
        funded.swap_id
    );

    let preimage = wait_for_preimage(maker, ctx, &swap.payment_hash)?;
    sweep_swap_in(maker, &funded.swap_id, &swap, &preimage)?;
    Ok(Some(MakerToTakerMessage::Lightning(Box::new(
        LightningMakerMessage::SwapInComplete(LnSwapInComplete {
            swap_id: funded.swap_id,
        }),
    ))))
}

/// Refuses a funded swap-in. Callers must first validate the outpoint, proving
/// it pays this swap's HTLC: until then anyone who knows the swap id could have
/// sent the announcement, so reply with a plain `reject` and keep the swap.
/// Only refusals after that validation reach here, and every one comes before
/// `handle_swap_in_funded` pays the invoice or watches the HTLC, so a swap
/// still awaiting funding holds nothing the maker would need later: the taker
/// refunds its HTLC on its own. Forget such a swap now, so it does not hold one
/// of the concurrent swap slots until the watchdog expires it.
fn refuse_swap_in<M: Maker>(
    maker: &Arc<M>,
    swap_id: &str,
    reason: impl Into<String>,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    let reason = reason.into();
    log::info!(
        "[{}] Swap-in {swap_id}: refused: {reason}",
        maker.network_port()
    );
    // The refusal was decided on a copy read before the confirmation wait. If
    // another connection has paid the swap since, its record holds the HTLC
    // key and its mailbox is where the preimage arrives, so both must stay.
    match maker.remove_ln_swap_if_phase(swap_id, LnMakerPhase::InAccepted) {
        Ok(true) => {}
        Ok(false) => log::info!(
            "[{}] Swap-in {swap_id}: refused this funding; the swap is no longer awaiting \
             funding, so it is left as it is",
            maker.network_port()
        ),
        // The refusal stands either way. The wallet record goes after the
        // in-memory one, so if only the disk write failed the slot is already
        // free. A record left on disk is restored at the next start, where the
        // watchdog expires it like any swap-in that never got past acceptance.
        Err(e) => log::warn!(
            "[{}] Swap-in {swap_id}: could not forget the refused swap: {e:?}",
            maker.network_port()
        ),
    }
    Ok(reject(swap_id, reason))
}

/// Runs the swap-in refusal for `swap_id` as a funded-message handler would
/// after its confirmation wait, whatever state the swap has reached since.
#[cfg(feature = "integration-test")]
pub fn refuse_swap_in_after_wait(
    maker: &Arc<MakerServer>,
    swap_id: &str,
    reason: &str,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    refuse_swap_in(maker, swap_id, reason)
}

/// Blocks until the settlement for `payment_hash` reveals the preimage, the
/// payment fails, or the inline timeout passes (the watchdog then owns the
/// swap).
fn wait_for_preimage<M: Maker>(
    maker: &Arc<M>,
    ctx: &LnContext,
    payment_hash: &sha256::Hash,
) -> Result<Preimage, MakerError> {
    let deadline = Instant::now() + INLINE_EVENT_TIMEOUT;
    loop {
        while let Some(event) = ctx.router.take_event(payment_hash) {
            match event {
                LnEvent::PaymentSuccessful {
                    preimage: Some(preimage),
                    ..
                } => {
                    if preimage.payment_hash() != *payment_hash {
                        return Err(MakerError::General("settlement preimage mismatch"));
                    }
                    return Ok(preimage);
                }
                LnEvent::PaymentFailed { payment_id, .. } => {
                    log::warn!("lightning payment {payment_id} failed");
                    return Err(MakerError::General("lightning payment failed"));
                }
                other => log::debug!("ignoring event while waiting for settlement: {other:?}"),
            }
        }
        if Instant::now() > deadline || maker.shutdown_requested() {
            return Err(MakerError::General(
                "timed out waiting for settlement; watchdog will finish the sweep",
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Sweeps a settled swap-in's HTLC to the wallet and forgets the swap.
fn sweep_swap_in<M: Maker>(
    maker: &Arc<M>,
    swap_id: &str,
    swap: &LnMakerSwap,
    preimage: &Preimage,
) -> Result<(), MakerError> {
    let (outpoint, value) = swap
        .funding
        .ok_or(MakerError::General("swap-in sweep without funding"))?;
    let mut swap = swap.clone();
    // Not payout_script(), whose store is unconditional: on a stale paid copy
    // it would write that copy back over a swept swap. The guarded store
    // below writes the script with the swept phase.
    let destination = match &swap.payout_script {
        Some(script) => script.clone(),
        None => {
            let script = maker.get_receive_address()?.script_pubkey();
            swap.payout_script = Some(script.clone());
            script
        }
    };
    let (claim_tx, rate) =
        spend_at_estimate(maker.htlc_spend_feerate(), value, value / 2, |rate| {
            swap.htlc.create_hashlock_spend_at(
                outpoint,
                value,
                &swap.privkey,
                preimage,
                destination.clone(),
                rate,
            )
        })
        .map_err(|e| {
            log::warn!("lightning: claim build failed: {e}");
            MakerError::General("claim build failed")
        })?;
    swap.sweep_feerate = Some(rate);
    // Record the preimage and the swept phase before broadcasting: the
    // record is what lets the watchdog rebuild this sweep if the broadcast
    // is evicted, and it must not be dropped until the sweep confirms.
    let mut swept = swap.clone();
    swept.preimage = Some(*preimage);
    swept.phase = LnMakerPhase::InSwept;
    swept.touch();
    // The inline handler and the watchdog can both get here for one swap.
    // Only the first moves it to swept and sends: a second sweep, priced at
    // a newer rate, could replace the first.
    if !maker.store_ln_swap_if_phase(swap_id, LnMakerPhase::InPaid, swept)? {
        log::info!("Swap-in {swap_id}: already swept; keeping the first sweep");
        return Ok(());
    }

    let claim_txid = maker.broadcast_transaction(&claim_tx)?;
    log::info!(
        "[{}] Swap-in {} settled; on-chain sweep broadcast: {} (held until confirmed)",
        maker.network_port(),
        swap_id,
        claim_txid
    );
    let _ = maker.sync_and_save_wallet();
    Ok(())
}

/// Finishes a swept swap-in once its sweep confirms, rebroadcasting while it
/// has not. Removing on the broadcast alone would discard the branch key
/// while the spend could still be evicted or reorged away.
fn watchdog_finish_sweep<M: Maker>(
    maker: &Arc<M>,
    ctx: &LnContext,
    swap_id: &str,
    swap: &LnMakerSwap,
) -> Result<(), MakerError> {
    let (outpoint, value) = swap
        .funding
        .ok_or(MakerError::General("swept swap without funding"))?;
    let spk = swap.htlc.script_pubkey().map_err(|e| {
        log::warn!("lightning: htlc script build failed: {e}");
        MakerError::General("htlc script build failed")
    })?;
    if maker.is_htlc_spend_confirmed(&outpoint, &spk)? {
        log::info!("Swap-in {swap_id}: sweep confirmed; closing the swap");
        maker.unwatch_outpoint(outpoint, spk);
        ctx.router.unsubscribe(&swap.payment_hash);
        return maker.remove_ln_swap(swap_id);
    }
    // Still unconfirmed. What spends the HTLC now is read from the node,
    // not from the record: our sweep pending in the mempool is resent, or
    // bumped once the market clears its rate and nothing spends its output;
    // with nothing pending, evicted or never sent, the sweep goes out again
    // at the market rate when that is higher. A spend that is not ours is
    // the taker's refund racing the sweep, which the sweep outbids, as the
    // recorded sweep when a swap builds on its output and it still wins.
    let Some(preimage) = swap.preimage else {
        return Err(MakerError::General("swept swap without a preimage"));
    };
    let mut swap = swap.clone();
    let destination = payout_script(maker, swap_id, &mut swap)?;
    let built_at = swap.sweep_feerate.unwrap_or(SPEND_FEE_RATE);
    let sweep = |rate| {
        swap.htlc.create_hashlock_spend_at(
            outpoint,
            value,
            &swap.privkey,
            &preimage,
            destination.clone(),
            rate,
        )
    };
    let rebuild_failed = |e| {
        log::warn!("lightning: claim rebuild failed: {e}");
        MakerError::General("claim rebuild failed")
    };
    // Up to the whole HTLC: a contest outbids the taker's refund whatever it
    // pays, and the recorded sweep can be one such bid.
    let build = |rate| {
        spend_at_estimate(rate, value, value, sweep)
            .map(|(tx, _)| tx)
            .map_err(rebuild_failed)
    };
    // The market rate while a sweep at it pays at most half the HTLC, as
    // the first sweep; past that, the highest rate within half.
    let (_, market) = spend_at_estimate(maker.htlc_spend_feerate(), value, value / 2, sweep)
        .map_err(rebuild_failed)?;
    // Only the maker signs the hashlock branch, so a spend revealing the
    // preimage is our sweep.
    let pending = maker.htlc_pending_spend(&outpoint, &spk);
    #[cfg(feature = "integration-test")]
    let pending = if FAIL_PENDING_SPEND_LOOKUP.is_on_for(swap_id) {
        Err(MakerError::General("Test: pending spend lookup failed"))
    } else {
        pending
    };
    let pending = match pending {
        Ok(Some(tx)) if swap.htlc.extract_preimage(&tx).is_some() => Some(tx),
        Ok(None) => None,
        Ok(Some(refund)) => {
            // The taker's refund is racing the sweep. The invoice is already
            // paid, so the sweep outbids it.
            let fees = maker.mempool_package_fee(&refund.compute_txid());
            #[cfg(feature = "integration-test")]
            let fees = if FAIL_REFUND_FAMILY_LOOKUP.is_on_for(swap_id) {
                Err(MakerError::General("Test: refund family lookup failed"))
            } else {
                fees
            };
            let (family, read_own) = match fees {
                Ok(Some(fees)) => fees,
                // Gone since it was read: the next pass sees what replaced it.
                Ok(None) => return Ok(()),
                Err(e) => {
                    log::warn!(
                        "Swap-in {swap_id}: cannot read what spends from the taker's refund: {e:?}"
                    );
                    (None, None)
                }
            };
            // The taker signs the refund and can add inputs of its own, so its
            // fee is read from all of them, unless the family read gave it.
            let own = read_own.or_else(|| {
                refund_fee(&refund, outpoint, value, |txid| {
                    maker.read_refund_input(txid)
                })
            });
            let Some((refund_paid, to_beat, _)) = refund_bid(family, own) else {
                log::warn!(
                    "Swap-in {swap_id}: cannot read what the taker's refund {} pays, \
                     contesting it next pass",
                    refund.compute_txid()
                );
                return Ok(());
            };
            let increment = maker.htlc_replacement_increment();
            let bid = |floor_rate| {
                outbid_refund(
                    build,
                    value,
                    floor_rate,
                    increment,
                    &refund,
                    refund_paid,
                    to_beat,
                )
            };
            let mut outbid = bid(built_at.max(market))?;
            // A sweep with a new txid leaves whatever builds on the recorded
            // sweep's output spending nothing: a swap holding it to fund, or
            // funding a swap committed to. That sweep is sent instead when it
            // still replaces the refund; when it cannot, the HTLC comes first,
            // and the output leaves the wallet while the swap keeps its hold.
            // With no new bid that fits, the recorded sweep goes out when it
            // still replaces the refund.
            let mut hold = ReplacementHold::new(maker, swap_id);
            let recorded_sweep = build(built_at)?;
            let recorded = recorded_sweep.compute_txid();
            if let Some((sweep, _)) = &outbid {
                let output = OutPoint::new(recorded, 0);
                if sweep.compute_txid() != recorded && !hold.take(&output) {
                    if replaces_spend(
                        &recorded_sweep,
                        value,
                        increment,
                        &refund,
                        refund_paid,
                        to_beat,
                    ) {
                        outbid = Some((recorded_sweep, built_at));
                    } else {
                        hold.displace(&output);
                    }
                }
            } else if replaces_spend(
                &recorded_sweep,
                value,
                increment,
                &refund,
                refund_paid,
                to_beat,
            ) {
                outbid = Some((recorded_sweep, built_at));
            }
            let Some((sweep, rate)) = outbid else {
                log::warn!(
                    "Swap-in {swap_id}: the HTLC cannot pay enough to replace the taker's \
                     refund {}, which pays {to_beat}",
                    refund.compute_txid()
                );
                return Ok(());
            };
            // A sweep other than the recorded one has its rate recorded
            // before it is sent, a lower one too, as when the market rate
            // would leave dust, so a rebuild after an eviction gives the
            // sweep whose output the wallet reads in. So is a bid on a family
            // it could not read: an error can hide a send the node took.
            let new_sweep = sweep.compute_txid() != recorded;
            if new_sweep {
                let mut next = swap.clone();
                next.sweep_feerate = Some(rate);
                if !maker.store_ln_swap_if_phase(swap_id, LnMakerPhase::InSwept, next)? {
                    return Ok(());
                }
            }
            log::info!(
                "Swap-in {swap_id}: contesting the taker's refund {} at {rate} sat/vB",
                refund.compute_txid()
            );
            let sent = maker.broadcast_transaction(&sweep);
            if let Err(e) = &sent {
                log::warn!("Swap-in {swap_id}: sweep did not replace the taker's refund: {e:?}")
            }
            // The replaced sweep's output leaves the wallet either way.
            if new_sweep {
                settle_replaced(maker.as_ref(), swap_id, hold, sent.is_ok());
            } else if sent.is_ok() {
                read_new_output_in(maker.as_ref(), swap_id);
            }
            return Ok(());
        }
        Err(e) => {
            // The record can be ahead of what is pending, so resending it
            // could replace a spend whose output something builds on. Send
            // nothing until a lookup works.
            log::warn!(
                "Swap-in {swap_id}: cannot read what spends the HTLC, \
                 sending nothing this pass: {e:?}"
            );
            return Ok(());
        }
    };
    // A pending sweep that is not the record's while a swap builds on the
    // recorded sweep's output, as after a bump the node took and later
    // dropped while the older sweep came back: the recorded sweep replaces
    // it, whatever the market, since any other sweep leaves that swap's
    // funding without its parent. The hold the check takes is kept through
    // planning, so no swap claims the recorded output meanwhile, and once
    // the record moves off the recorded sweep, its output leaves the wallet.
    let mut hold = ReplacementHold::new(maker, swap_id);
    let mut abandoned = None;
    if let Some(older) = &pending {
        let recorded = build(built_at)?;
        if recorded.compute_txid() != older.compute_txid() {
            let Some(replaces) = replaces_for_a_holder(maker, &mut hold, &recorded, older, value)
            else {
                log::warn!("Swap-in {swap_id}: cannot read what spends the older sweep, sending nothing this pass");
                return Ok(());
            };
            if replaces {
                let sent = maker.broadcast_transaction(&recorded);
                match &sent {
                    Ok(txid) => log::info!("Swap-in {swap_id}: recorded sweep {txid} sent again"),
                    Err(e) => log::debug!("Swap-in {swap_id}: recorded sweep rejected: {e:?}"),
                }
                settle_replaced(maker.as_ref(), swap_id, hold, sent.is_ok());
                return Ok(());
            }
            abandoned = Some(OutPoint::new(recorded.compute_txid(), 0));
        }
    }
    let had_pending = pending.is_some();
    let (claim_tx, replaced) = match plan_spend(
        build,
        value,
        built_at,
        market,
        maker.htlc_replacement_increment(),
        pending,
        |txid, pending| {
            // Replacing a spend invalidates whatever spends its output: a
            // swap of ours that holds it to fund and, while the spend is
            // pending, a transaction in the mempool. The hold comes first,
            // so a swap's funding sent just before it still reads as a spend.
            let output = OutPoint::new(txid, 0);
            hold.take(&output) && (!pending || maker.is_output_unspent(&output).unwrap_or(false))
        },
    )? {
        // A pending sweep that is not the record's, as after a bump saved
        // but never sent: the record follows it, so a rebuild after an
        // eviction gives the same sweep and asks about its output.
        PlannedSpend::Resend(tx) => {
            let mut moved = false;
            if had_pending && tx.compute_txid() != build(built_at)?.compute_txid() {
                if let Some(rate) = rate_rebuilding(build, &tx, value) {
                    let mut next = swap.clone();
                    next.sweep_feerate = Some(rate);
                    if !maker.store_ln_swap_if_phase(swap_id, LnMakerPhase::InSwept, next)? {
                        return Ok(());
                    }
                    moved = true;
                }
            }
            match abandoned.filter(|_| moved) {
                Some(output) => {
                    hold.keep(&OutPoint::new(tx.compute_txid(), 0));
                    hold.include(&output);
                    (tx, true)
                }
                None => (tx, false),
            }
        }
        PlannedSpend::New { tx, rate, .. } => {
            let mut next = swap.clone();
            next.sweep_feerate = Some(rate);
            if !maker.store_ln_swap_if_phase(swap_id, LnMakerPhase::InSwept, next)? {
                return Ok(());
            }
            log::info!("Swap-in {swap_id}: sweep sent at {rate} sat/vB, up from {built_at}");
            if let Some(output) = abandoned {
                hold.include(&output);
            }
            // The bump can be the recorded sweep itself, whose output stays.
            hold.keep(&OutPoint::new(tx.compute_txid(), 0));
            (tx, true)
        }
    };
    let sent = maker.broadcast_transaction(&claim_tx);
    match &sent {
        Ok(txid) => log::info!("Swap-in {swap_id}: sweep rebroadcast as {txid}"),
        Err(e) => log::debug!("Swap-in {swap_id}: sweep rebroadcast rejected: {e:?}"),
    }
    if replaced {
        settle_replaced(maker.as_ref(), swap_id, hold, sent.is_ok());
    }
    Ok(())
}

/// Once a replacement of our pending spend was sent, the replaced output
/// leaves the wallet as the hold goes and stays out until mined, also after
/// a failed broadcast, which can hide a replacement the node took. An
/// accepted replacement's output is read in with one sync.
fn settle_replaced<M: Maker>(maker: &M, swap_id: &str, hold: ReplacementHold<'_, M>, sent: bool) {
    hold.release_replaced();
    if sent {
        read_new_output_in(maker, swap_id);
    }
}

/// Reads a new spend's output into the wallet with one sync, no retry, so a
/// backend outage can't hold the watchdog or the wallet.
fn read_new_output_in<M: Maker>(maker: &M, swap_id: &str) {
    if let Err(e) = maker.sync_wallet_once() {
        log::debug!(
            "Swap {swap_id}: wallet sync after the spend failed, a later one reads it in: {e:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Swap-out (taker: Lightning -> on-chain; maker funds the HTLC)
// ---------------------------------------------------------------------------

fn handle_swap_out_request<M: Maker>(
    maker: &Arc<M>,
    ctx: &LnContext,
    req: LnSwapOutRequest,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    // First, so a refused request leaves no invoice, mailbox or record.
    if let Err(reason) = swap_id_matches_hash(&req.swap_id, &req.payment_hash)
        .and_then(|()| check_flow_pins(maker, &req.features, "ln-swap-out"))
        .and_then(|()| reject_if_swap_exists(maker, &req.swap_id))
    {
        return Ok(reject(&req.swap_id, reason));
    }
    let fee = match validate_terms(
        maker,
        LnDirection::SwapOut,
        req.amount,
        req.locktime,
        req.min_confirmations,
    ) {
        Ok(fee) => fee,
        Err(reason) => return Ok(reject(&req.swap_id, reason)),
    };

    let invoice_amount = req.amount + fee;
    let invoice = match ctx.ln.create_hold_invoice(
        req.payment_hash,
        crate::lightning::InvoiceParams {
            amount_msat: Some(invoice_amount.to_sat() * 1000),
            description: format!("swap-out {}", req.swap_id),
            expiry_secs: SWAP_OUT_PAYMENT_DEADLINE.as_secs() as u32,
            // We settle only after reading `P` off the taker's claim, and
            // once authorized that claim can land at any moment until our
            // refund is final, so the hold must outlast the refund window,
            // not just a claim's confirmation. See `hold_cltv_delta`.
            //
            // Derived from the same constants the payment and authorization
            // checks use, so the window we request and the windows we demand
            // cannot drift apart. A backend that cannot honour it rejects the
            // request, which is the honest outcome: the alternative is an
            // invoice whose hold expires while the claim branch is open.
            min_final_cltv_expiry_delta: Some(hold_cltv_delta(req.locktime)),
        },
    ) {
        Ok(invoice) => invoice,
        Err(e) => return Ok(reject(&req.swap_id, format!("hold invoice failed: {e:?}"))),
    };

    let (timelock_pubkey, timelock_privkey) = generate_keypair();
    // The claim branch commits to a secret only this maker knows. It is
    // published once funding has confirmed and the held payment can still be
    // collected, so a late-confirming output never becomes claimable after
    // the maker has lost its own side. See `create_ln_swapout_redeemscript`.
    let mut auth_secret = [0u8; 32];
    bitcoin::secp256k1::rand::RngCore::fill_bytes(
        &mut bitcoin::secp256k1::rand::thread_rng(),
        &mut auth_secret,
    );
    let auth_hashvalue = Hash160::hash(&auth_secret);
    let htlc = SwapHtlc::new_swap_out(
        &req.taker_hashlock_pubkey,
        &timelock_pubkey,
        &req.payment_hash,
        &auth_hashvalue,
        req.locktime,
    );

    ctx.router.subscribe(req.payment_hash);
    store_swap(
        maker,
        &req.swap_id,
        LnMakerSwap {
            direction: LnDirection::SwapOut,
            phase: LnMakerPhase::OutAccepted,
            payment_hash: req.payment_hash,
            amount: req.amount,
            fee,
            locktime: req.locktime,
            min_confirmations: req.min_confirmations,
            htlc,
            privkey: timelock_privkey,
            invoice: invoice.invoice.clone(),
            preimage: None,
            refund_txid: None,
            refund_bump: None,
            sweep_feerate: None,
            accepted_height: maker.get_current_height().ok(),
            payout_script: None,
            funding: None,
            funding_height: None,
            claim_deadline: None,
            // Persisted before anything is funded: it is the only copy, and
            // a restart must answer a reconnecting taker with the same
            // secret the funded script commits to.
            auth_secret: Some(auth_secret),
            authorized_height: None,
            updated_at: Instant::now(),
        },
    )?;

    log::info!(
        "[{}] Accepted swap-out {} amount={} fee={}",
        maker.network_port(),
        req.swap_id,
        req.amount,
        fee
    );
    Ok(Some(MakerToTakerMessage::Lightning(Box::new(
        LightningMakerMessage::SwapOutAccept(LnSwapOutAccept {
            swap_id: req.swap_id,
            invoice: invoice.invoice,
            fee,
            maker_timelock_pubkey: timelock_pubkey,
            auth_hashvalue: Some(auth_hashvalue),
            locktime: req.locktime,
            min_confirmations: req.min_confirmations,
        }),
    ))))
}

fn handle_swap_out_paid<M: Maker>(
    maker: &Arc<M>,
    ctx: &LnContext,
    swap_id: &str,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    let mut swap = match maker.get_ln_swap(swap_id)? {
        Some(swap) if swap.phase == LnMakerPhase::OutAccepted => swap,
        Some(swap) if swap.phase == LnMakerPhase::OutFunded => {
            // Retransmission after a dropped connection: repeat the answer.
            let (outpoint, value) = swap.funding.expect("OutFunded always has funding");
            return Ok(Some(MakerToTakerMessage::Lightning(Box::new(
                LightningMakerMessage::SwapOutFunded(LnHtlcFunded {
                    swap_id: swap_id.to_string(),
                    outpoint,
                    value,
                }),
            ))));
        }
        Some(_) => return Err(MakerError::General("swap-out not awaiting payment")),
        None => return Ok(reject(swap_id, "unknown swap")),
    };

    // Never fund on the taker's word alone: the held payment must actually
    // be parked at our node.
    let deadline = Instant::now() + INLINE_EVENT_TIMEOUT;
    let held = loop {
        if let Some(event) = ctx.router.take_event(&swap.payment_hash) {
            match event {
                LnEvent::PaymentClaimable { claim_deadline, .. } => break Some(claim_deadline),
                other => log::debug!("ignoring event while waiting for held payment: {other:?}"),
            }
        } else if Instant::now() > deadline || maker.shutdown_requested() {
            break None;
        } else {
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    let Some(claim_deadline) = held else {
        return Ok(reject(swap_id, SWAP_OUT_UNPAID_REASON));
    };

    // This is a liveness check, not the safety boundary. The claim branch
    // also needs our authorization secret, which we publish only once
    // funding has confirmed and a claim can still be settled in time (see
    // `handle_swap_out_auth_request`). So slow funding costs us the funding
    // fees, never the swap amount, and we do not have to guarantee the
    // worst-case window up front the way an unauthorized claim branch would
    // demand.
    //
    // What we do refuse is a hold that cannot work at all. Authorization
    // needs the hold to outlast the refund window, which opens `locktime`
    // blocks after the funding confirms, and the funding cannot confirm
    // before the next block. A deadline short of that would fail
    // authorization for certain.
    let tip = maker.get_current_height()?;
    // Worst case: our funding takes the whole confirmation budget, so the
    // CSV clock starts that late and the taker can claim until then plus
    // the locktime.
    let claim_window_ends = tip
        .saturating_add(FUNDING_CONF_BUDGET)
        .saturating_add(swap.locktime as u32);
    // If the taker never claims, our refund opens when its claim window
    // closes. The payment must outlive the refund reaching finality: once the
    // node fails it back, a reorg that swaps the refund for the taker's claim
    // leaves us with neither side. A refund mined at height R is
    // REFUND_FINALITY_DEPTH deep at R + REFUND_FINALITY_DEPTH - 1, and the
    // node fails the payment when the tip reaches the deadline, so the
    // deadline must be past that.
    let refund_final_by = claim_window_ends
        .saturating_add(REFUND_MINING_BUDGET)
        .saturating_add(REFUND_FINALITY_DEPTH);
    let required = claim_window_ends
        .saturating_add(SETTLE_MARGIN)
        .max(refund_final_by);
    // A refused swap-out must not keep the taker's payment held until the
    // watchdog's timer runs out. The record stays, so the watchdog retries
    // the cancellation if this one fails.
    match claim_deadline {
        Some(deadline) if deadline >= required => {}
        Some(deadline) => {
            let _ = ctx.ln.fail_held_payment(swap.payment_hash);
            return Ok(reject(
                swap_id,
                format!(
                    "lightning claim deadline {deadline} is before {required}: the on-chain \
                     claim window closes at {claim_window_ends} (tip {tip} + \
                     {FUNDING_CONF_BUDGET} confirmation budget + {} locktime), and the hold \
                     must outlast both a {SETTLE_MARGIN}-block settle margin and our refund \
                     being mined within {REFUND_MINING_BUDGET} blocks and reaching \
                     {REFUND_FINALITY_DEPTH} confirmations; the node's hold window is too \
                     narrow for this locktime",
                    swap.locktime
                ),
            ));
        }
        None => {
            let _ = ctx.ln.fail_held_payment(swap.payment_hash);
            return Ok(reject(
                swap_id,
                "backend reported no claim deadline, so the hold window cannot be checked",
            ));
        }
    }

    // Fund the HTLC from the wallet with exactly `amount` (the fee is
    // collected on the Lightning side).
    let address = swap.htlc.address(maker.network()).map_err(|e| {
        log::warn!("lightning: htlc address build failed: {e}");
        MakerError::General("htlc address build failed")
    })?;
    let htlc_spk = swap.htlc.script_pubkey().map_err(|e| {
        log::warn!("lightning: htlc script build failed: {e}");
        MakerError::General("htlc script build failed")
    })?;
    let (funding_tx, _) = maker.fund_htlc(swap_id, swap.amount, address)?;
    // By script, never by position: a positional fallback can land on the
    // change output, which our HTLC keys cannot spend.
    let vout = funding_tx
        .output
        .iter()
        .position(|output| output.script_pubkey == htlc_spk)
        .ok_or(MakerError::General("funding tx has no HTLC output"))? as u32;
    let output = &funding_tx.output[vout as usize];
    // The built transaction already fixes the outpoint, so record it before
    // broadcasting. Crashing after a broadcast we had not persisted would
    // leave the swap looking unfunded, and the watchdog would then drop the
    // record holding the only copy of the refund key.
    let outpoint = OutPoint {
        txid: funding_tx.compute_txid(),
        vout,
    };
    let value = output.value;
    swap.funding = Some((outpoint, value));
    swap.funding_height = maker.get_current_height().ok();
    swap.claim_deadline = claim_deadline;
    swap.phase = LnMakerPhase::OutFunded;
    swap.touch();
    // On the phase, as the swap-in side does. `swap` was read before the
    // wait for the held payment, which can run the whole inline timeout, and
    // the watchdog expires an unfunded swap-out on its own clock: it may
    // have failed this payment back and forgotten the swap while we waited.
    // Writing unconditionally would then put the record back and broadcast
    // an HTLC funded against a hold that no longer exists.
    if !maker.store_ln_swap_if_phase(swap_id, LnMakerPhase::OutAccepted, swap.clone())? {
        // The funding was built, and its inputs reserved, before this check.
        // It will not be broadcast, so the coins have to be handed back here:
        // the reservation is keyed by a swap that no longer exists, and
        // nothing else releases one while the process runs.
        if let Err(e) = maker.release_htlc_funding(swap_id) {
            log::warn!(
                "swap-out {swap_id}: could not release the coins its unbroadcast funding \
                 reserved: {e:?}"
            );
        }
        return Err(MakerError::General(
            "swap-out is no longer awaiting payment; its funding was not broadcast",
        ));
    }

    // If either of these fails the funding never reached the network, so the
    // stored `OutFunded` would describe a transaction nobody can see: a
    // retransmission would re-announce it and the watchdog would try to
    // refund an output that does not exist. Put the swap back.
    let committed = maker
        .register_watch_outpoint(outpoint, htlc_spk)
        .and_then(|()| maker.broadcast_transaction(&funding_tx).map(|_| ()));
    if let Err(e) = committed {
        // An error is not proof the transaction never reached the network:
        // a timeout or an "already known" reply can follow a successful
        // relay. Rolling back then would drop `funding`, and the watchdog
        // would later delete the only copy of the refund key while the HTLC
        // was live. Only unwind when the backend positively does not know
        // the transaction.
        // A failed query is itself ambiguous, so it counts as "might be out
        // there" and keeps the swap funded.
        let known = maker.is_transaction_known(&outpoint.txid).unwrap_or(true);
        if known {
            log::warn!(
                "swap-out {swap_id}: funding broadcast failed but the transaction is known; \
                 keeping the swap funded: {e:?}"
            );
            return Err(e);
        }
        log::warn!("swap-out {swap_id}: funding never reached the network, rolling back: {e:?}");
        let mut reverted = swap.clone();
        reverted.funding = None;
        reverted.funding_height = None;
        reverted.phase = LnMakerPhase::OutAccepted;
        reverted.touch();
        store_swap(maker, swap_id, reverted)?;
        return Err(e);
    }
    let _ = maker.sync_and_save_wallet();

    log::info!(
        "[{}] Swap-out {}: HTLC funded at {}",
        maker.network_port(),
        swap_id,
        outpoint
    );
    Ok(Some(MakerToTakerMessage::Lightning(Box::new(
        LightningMakerMessage::SwapOutFunded(LnHtlcFunded {
            swap_id: swap_id.to_string(),
            outpoint,
            value,
        }),
    ))))
}

/// How many times [`swap_out_chain_snapshot`] reads the chain before giving
/// up on a consistent view. A block or a reorg landing mid-read is rare, and
/// several in a row within a few backend round trips rarer still.
const SNAPSHOT_ATTEMPTS: usize = 3;

/// The chain a swap-out authorization was judged on: the funding, the
/// height it confirmed at and the tip, as the authorization handler's chain
/// snapshot read them. `authorize_ln_swap_out` checks it is still the chain before it
/// records the authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapOutChainView {
    /// The HTLC funding transaction.
    pub funding_txid: bitcoin::Txid,
    /// The height the funding confirmed at.
    pub confirmed_at: u32,
    /// The chain tip.
    pub tip: u32,
}

/// What `authorize_ln_swap_out` decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapOutAuthorization {
    /// The claim is authorized, now or by an earlier request.
    Authorized,
    /// The stored swap is no longer a funded swap-out, or a refund is under
    /// way.
    Refused,
    /// The chain no longer matches the view the request was judged on: a
    /// block or a reorg arrived while it waited for the wallet. Nothing was
    /// recorded; the request can be asked again and judged afresh.
    ChainMoved,
}

/// The funding's confirmation height and the tip, as one chain saw them.
enum ChainSnapshot {
    /// Both reads agreed with a re-read of each, so they describe one chain.
    Consistent { confirmed_at: u32, tip: u32 },
    /// The funding is not confirmed on the active chain.
    Unconfirmed,
    /// The chain moved between reads on every attempt.
    KeptMoving,
}

/// Reads the funding's confirmation height and the tip so that both describe
/// the same chain, retrying a few times if a block or reorg lands between the
/// reads.
///
/// The two are separate backend reads. A reorg between them would pair a
/// stale height with a fresh tip, and every authorization check would be
/// judged on a chain that no longer exists. So the height is read again once
/// the tip is known, then the tip again, then the height a last time. The
/// second tip read catches blocks above the funding disconnected while the
/// funding block survives, which leaves the height unchanged but makes the
/// first tip too high, overstating the depth. The last height read catches
/// a reorg that replaces the funding block while the tip height stays the
/// same: compared only on its tip, that chain would be paired with the old
/// funding height and an early refund opening. Only when every re-read
/// matches is the pair returned, and the funding height is the last read.
fn swap_out_chain_snapshot<M: Maker>(
    maker: &Arc<M>,
    txid: &bitcoin::Txid,
) -> Result<ChainSnapshot, MakerError> {
    for _ in 0..SNAPSHOT_ATTEMPTS {
        // Active-chain only: `tx_confirmation_height` answers `None` for a
        // transaction whose block was reorged out, which must read as "not
        // confirmed" rather than as a height.
        let Some(confirmed_at) = maker.tx_confirmation_height(txid)? else {
            return Ok(ChainSnapshot::Unconfirmed);
        };
        let tip = maker.get_current_height()?;
        if maker.tx_confirmation_height(txid)? != Some(confirmed_at) {
            continue;
        }
        if maker.get_current_height()? != tip {
            continue;
        }
        if maker.tx_confirmation_height(txid)? != Some(confirmed_at) {
            continue;
        }
        return Ok(ChainSnapshot::Consistent { confirmed_at, tip });
    }
    Ok(ChainSnapshot::KeptMoving)
}

/// Releases the claim branch's authorization secret, or refuses.
///
/// This is where swap-out safety is decided. The claim branch cannot be
/// satisfied without this secret, so until it is published a late-confirming
/// funding output is simply unclaimable and the worst case is that both sides
/// unwind: the taker's held payment fails back and the maker refunds through
/// the timelock branch.
///
/// Three things must hold before releasing it:
///
/// 1. The funding must be confirmed on the **active chain**. A height from a
///    reorged-out block would let the maker authorize against a confirmation
///    that no longer exists.
/// 2. It must be the agreed `min_confirmations` deep, and never less than
///    [`AUTH_FUNDING_DEPTH`]. The checks below are judged
///    against its confirmation height, and a released secret cannot be taken
///    back: a funding reorged out and re-mined later would open the refund
///    later too, possibly past the held payment's deadline.
/// 3. The held payment must still be settleable after the **latest** claim
///    the secret makes possible. The claim branch never expires, so once the
///    secret is out the taker can wait for the held payment to fail back and
///    claim afterwards, any time until our refund is final. That needs
///    `deadline >= refund_opens + POST_REFUND_SETTLE_WINDOW`, with
///    `refund_opens = confirmed_at + locktime`. Comparing the deadline only
///    with the tip is not enough: a taker need not claim promptly.
///
/// Also refused once the refund branch is close to opening: within
/// `CLAIM_REFUND_HEADROOM` blocks, the cutoff a taker's first claim uses. An
/// honest claim broadcast then would race our refund with `P` already in the
/// mempool, and a taker that lost the race would have revealed `P` for
/// nothing; an honest taker would not send one, so the secret would go
/// unused.
///
/// A repeat request passes the same checks as the first, because the taker
/// may be learning the secret for the first time: the first reply may never
/// have arrived. While they hold it gets the same secret back, which costs
/// nothing if it already had it; once they fail, a repeat is refused too.
fn handle_swap_out_auth_request<M: Maker>(
    maker: &Arc<M>,
    swap_id: &str,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    #[cfg(feature = "integration-test")]
    count_swap_out_auth_request(swap_id);
    #[cfg(feature = "integration-test")]
    if maker.behavior() == super::handlers::MakerBehavior::AskAgainOnFirstSwapOutAuth
        && !ASKED_AGAIN.is_on_for(swap_id)
    {
        ASKED_AGAIN.turn_on(swap_id);
        return Ok(reject(swap_id, SWAP_OUT_AUTH_RETRY_REASON));
    }
    // A snapshot for the checks below. The authorization itself is written
    // through `authorize_ln_swap_out`, never by storing this copy back: the
    // chain calls below leave the watchdog time to record a refund, which a
    // stale copy would erase.
    let swap = match maker.get_ln_swap(swap_id)? {
        Some(swap)
            if swap.direction == LnDirection::SwapOut && swap.phase == LnMakerPhase::OutFunded =>
        {
            swap
        }
        Some(_) => return Ok(reject(swap_id, "not a funded swap-out")),
        None => return Ok(reject(swap_id, "unknown swap")),
    };

    let Some(auth_secret) = swap.auth_secret else {
        return Ok(reject(
            swap_id,
            "this swap-out predates authorized claims and has no secret to release",
        ));
    };

    let Some((outpoint, _)) = swap.funding else {
        return Ok(reject(swap_id, "swap-out has no funding on record"));
    };
    let Some(deadline) = swap.claim_deadline else {
        return Ok(reject(
            swap_id,
            "the held payment's claim deadline is unknown, so releasing the secret \
             cannot be shown to be safe",
        ));
    };

    // Every check below is judged on this one snapshot of the chain.
    let (confirmed_at, tip) = match swap_out_chain_snapshot(maker, &outpoint.txid)? {
        ChainSnapshot::Consistent { confirmed_at, tip } => (confirmed_at, tip),
        ChainSnapshot::Unconfirmed => {
            return Ok(reject(
                swap_id,
                "funding is not confirmed on the active chain yet",
            ))
        }
        ChainSnapshot::KeptMoving => return Ok(reject(swap_id, SWAP_OUT_AUTH_RETRY_REASON)),
    };
    // The agreed terms may ask for more confirmations than the floor; the
    // secret waits for whichever is deeper.
    let required_depth = swap.min_confirmations.max(AUTH_FUNDING_DEPTH);
    let depth = tip.saturating_sub(confirmed_at).saturating_add(1);
    if depth < required_depth {
        return Ok(reject(
            swap_id,
            format!(
                "funding is {depth} confirmation(s) deep; the claim is authorized only at \
                 {required_depth} (the agreed {} confirmation(s), and at least \
                 {AUTH_FUNDING_DEPTH} so a reorg cannot move the refund past the held \
                 payment's deadline)",
                swap.min_confirmations
            ),
        ));
    }
    // The taker's cutoff, not ours alone: a taker sends a first claim only
    // while the refund opens more than CLAIM_REFUND_HEADROOM blocks out, so
    // a secret released closer than that would go unused and the swap could
    // only unwind. CLAIM_REFUND_HEADROOM covers our CLAIM_CONF_BUDGET.
    let refund_opens = confirmed_at.saturating_add(swap.locktime as u32);
    if refund_opens <= tip.saturating_add(CLAIM_REFUND_HEADROOM) {
        return Ok(reject(
            swap_id,
            format!(
                "refusing to authorize: our refund branch opens at {refund_opens} (funding \
                 confirmed at {confirmed_at} + {} locktime), not more than \
                 {CLAIM_REFUND_HEADROOM} blocks after the tip {tip}, so a claim released now \
                 could not reliably beat it",
                swap.locktime
            ),
        ));
    }
    // The last moment a claim enabled by this secret can confirm is when our
    // refund becomes final; the held payment must outlive that. With
    // `refund_opens > tip + CLAIM_REFUND_HEADROOM` above, this also implies a
    // claim made right now can be settled.
    let settle_by = refund_opens.saturating_add(POST_REFUND_SETTLE_WINDOW);
    if deadline < settle_by {
        return Ok(reject(
            swap_id,
            format!(
                "refusing to authorize: the held payment must be settled by {deadline}, but a \
                 claim stays possible until our refund is final, so settlement could be \
                 needed as late as {settle_by} (refund opens {refund_opens} + \
                 {CLAIM_CONF_BUDGET} confirmation budget + {REFUND_FINALITY_DEPTH} finality + \
                 {SETTLE_MARGIN} margin)"
            ),
        ));
    }

    // The checks ran on a snapshot; record the decision on the stored swap
    // only if nothing has moved it on since, such as a refund the watchdog
    // recorded meanwhile (see `authorize_ln_swap_out`). A repeat keeps the
    // first authorization's height. The secret never changes after
    // acceptance, so the one read above is the one the script commits to.
    //
    // The authorization waits for the wallet lock, which a wallet sync can
    // hold for a long time, and blocks can pass the checks' bounds in the
    // meantime. So once it holds the lock it reads the tip and the funding
    // height again, and records nothing unless they still match the view
    // judged above. A changed chain is refused with the retry reason: the
    // taker's next request takes a fresh snapshot and every check runs on it.
    let repeat = swap.authorized_height.is_some();
    let view = SwapOutChainView {
        funding_txid: outpoint.txid,
        confirmed_at,
        tip,
    };
    match maker.authorize_ln_swap_out(swap_id, view)? {
        SwapOutAuthorization::Authorized => {}
        SwapOutAuthorization::Refused => {
            return Ok(reject(
                swap_id,
                "refusing to authorize: our refund is under way, or the swap-out changed \
                 while being checked",
            ))
        }
        SwapOutAuthorization::ChainMoved => {
            return Ok(reject(swap_id, SWAP_OUT_AUTH_RETRY_REASON));
        }
    }
    if !repeat {
        log::info!(
            "[{}] Authorized swap-out {} claim at height {} (funding confirmed {}, hold \
             deadline {})",
            maker.network_port(),
            swap_id,
            tip,
            confirmed_at,
            deadline
        );
    }
    #[cfg(feature = "integration-test")]
    hold_swap_out_auth(maker, swap_id);
    Ok(Some(MakerToTakerMessage::Lightning(Box::new(
        LightningMakerMessage::SwapOutAuthorized(LnSwapOutAuthorized {
            swap_id: swap_id.to_string(),
            auth_secret,
        }),
    ))))
}

fn handle_swap_out_claimed<M: Maker>(
    maker: &Arc<M>,
    ctx: &LnContext,
    swap_id: &str,
    claim_txid: bitcoin::Txid,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    // Before the settlement and the reply both, so neither reaches the
    // taker: the connection stays open and nothing comes back on it.
    #[cfg(feature = "integration-test")]
    if maker.behavior() == super::handlers::MakerBehavior::SilentAfterSwapOutClaim {
        log::warn!("Test behavior: answering nothing after swap-out {swap_id}'s claim");
        SILENT_AFTER_CLAIM.turn_on(swap_id);
        return Ok(None);
    }
    let swap = match maker.get_ln_swap(swap_id)? {
        Some(swap) if swap.phase == LnMakerPhase::OutFunded => swap,
        Some(_) => return Err(MakerError::General("swap-out not awaiting claim")),
        None => return Ok(reject(swap_id, "unknown swap")),
    };

    let claim_tx = maker.get_raw_transaction(&claim_txid)?;
    settle_swap_out_from_spend(maker, ctx, swap_id, &swap, &claim_tx)?;
    Ok(Some(MakerToTakerMessage::Lightning(Box::new(
        LightningMakerMessage::SwapOutComplete(LnSwapOutComplete {
            swap_id: swap_id.to_string(),
        }),
    ))))
}

/// Extracts the preimage from a spend of the swap-out HTLC and settles the
/// held Lightning payment with it.
fn settle_swap_out_from_spend<M: Maker>(
    maker: &Arc<M>,
    ctx: &LnContext,
    swap_id: &str,
    swap: &LnMakerSwap,
    spend_tx: &bitcoin::Transaction,
) -> Result<(), MakerError> {
    let preimage = swap
        .htlc
        .extract_preimage(spend_tx)
        .ok_or(MakerError::General("spend reveals no preimage"))?;
    if preimage.payment_hash() != swap.payment_hash {
        return Err(MakerError::General("revealed preimage does not match"));
    }
    ctx.ln.claim_held_payment(&preimage).map_err(|e| {
        log::warn!("lightning: claim_held_payment failed: {e:?}");
        MakerError::General("claim held payment failed")
    })?;
    log::info!(
        "[{}] Swap-out {} settled from on-chain preimage",
        maker.network_port(),
        swap_id
    );
    if let (Some((outpoint, _)), Ok(spk)) = (swap.funding, swap.htlc.script_pubkey()) {
        maker.unwatch_outpoint(outpoint, spk);
    }
    ctx.router.unsubscribe(&swap.payment_hash);
    maker.remove_ln_swap(swap_id)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Watchdog: connection-independent settlement and refunds
// ---------------------------------------------------------------------------

/// One pass over all Lightning swaps whose final message never arrived.
/// Runs on a maker background thread; states touched recently are left to
/// their connection handler.
pub(crate) fn ln_watchdog_tick(maker: &Arc<MakerServer>) {
    ln_watchdog_pass(maker, Some(WATCHDOG_MIN_IDLE));
}

/// Runs one watchdog pass over every swap, however recently it was touched,
/// and reports how many it examined.
///
/// The background watchdog skips a swap touched within `WATCHDOG_MIN_IDLE`,
/// on the assumption that its connection handler is still on it. That is the
/// right default and the wrong one for an operator who can see a swap is
/// stuck: the alternative used to be restarting the server, which drops every
/// connection in progress to nudge one swap. This is what `maker-cli
/// ln-recover` calls.
///
/// It still leaves alone a swap touched within `INLINE_EVENT_TIMEOUT`: the
/// longest an inline handler waits for its Lightning event, so a swap that
/// recent may have a handler waiting on the very event this pass would
/// consume. A swap stuck long enough for an operator to notice is past it.
///
/// Safe to call at any time: passes never overlap (see
/// `MakerServer::ln_watchdog_pass`), a pass acts only where the recorded
/// phase says there is something to do, and each step is idempotent — a
/// sweep or refund already broadcast is recognised and rebroadcast rather
/// than duplicated.
pub fn ln_recover_now(maker: &Arc<MakerServer>) -> usize {
    ln_watchdog_pass(maker, Some(INLINE_EVENT_TIMEOUT))
}

/// Runs one watchdog pass over every swap, however recently it was touched.
/// Tests use this instead of waiting out `WATCHDOG_MIN_IDLE`.
#[cfg(feature = "integration-test")]
pub fn ln_watchdog_tick_now(maker: &Arc<MakerServer>) {
    ln_watchdog_pass(maker, None);
}

/// One watchdog pass over the Lightning swaps. With `min_idle`, swaps touched
/// more recently than that are skipped; with `None`, every swap is checked.
///
/// Returns how many swaps the pass examined, which is what an operator-driven
/// pass reports back.
fn ln_watchdog_pass(maker: &Arc<MakerServer>, min_idle: Option<Duration>) -> usize {
    let (Some(ctx_ln), Some(router)) = (maker.lightning.clone(), maker.ln_router.clone()) else {
        return 0;
    };
    // One pass at a time. Two passes snapshotting the same matured swap-out
    // would each derive their own refund and record their own txid, and the
    // swap could then wait forever on the losing one. A poisoned lock only
    // means a previous pass panicked; the next must still run.
    let _pass = maker
        .ln_watchdog_pass
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let ctx = LnContext { ln: ctx_ln, router };

    let swaps: Vec<(String, LnMakerSwap)> = match maker.ln_swaps.lock() {
        Ok(swaps) => swaps
            .iter()
            .filter(|(_, s)| min_idle.is_none_or(|idle| s.updated_at.elapsed() > idle))
            .map(|(id, s)| (id.clone(), s.clone()))
            .collect(),
        Err(_) => return 0,
    };

    let examined = swaps.len();
    for (swap_id, swap) in swaps {
        let result = match (swap.direction, swap.phase) {
            // The invoice was paid but the settlement was missed inline:
            // watch the mailbox and finish the sweep when it lands.
            (LnDirection::SwapIn, LnMakerPhase::InPaid) => {
                watchdog_finish_swap_in(maker, &ctx, &swap_id, &swap)
            }
            // Swept but not yet confirmed: confirm or rebroadcast.
            (LnDirection::SwapIn, LnMakerPhase::InSwept) => {
                watchdog_finish_sweep(maker, &ctx, &swap_id, &swap)
            }
            // A swap-in's taker cannot announce funding until it has the
            // confirmations we ourselves demanded, which is block time, not
            // wall-clock time. Expiring on a timer would fail swaps the
            // taker did everything right on — and strand its HTLC until the
            // CSV refund. Measure that one in blocks.
            (LnDirection::SwapIn, LnMakerPhase::InAccepted) => {
                watchdog_expire_swap_in(maker, &swap_id, &swap)
            }
            // A swap-out's taker only has to pay an invoice, so the timer is
            // the right measure there.
            (_, LnMakerPhase::InAccepted) | (_, LnMakerPhase::OutAccepted) => {
                if swap.updated_at.elapsed() > SWAP_OUT_PAYMENT_DEADLINE {
                    // On the phase this pass read, as the swap-in expiry
                    // does: the snapshot predates the pass, and a
                    // connection handler funding the swap meanwhile runs
                    // outside this lock. Removing it then would discard the
                    // only copy of the refund key for an HTLC just
                    // broadcast, and failing the held payment would give
                    // away the hold that HTLC was funded against -- both
                    // sides lost to a swap that was in fact working. The
                    // wait for a third-party payer is what brings prompts
                    // right up against this deadline.
                    //
                    // No `unsubscribe` here: the removal closes the mailbox
                    // itself, while it still holds the swap-map lock, which
                    // is what keeps it from closing the mailbox of a new
                    // swap admitted under the same payment hash.
                    let forgotten = maker.remove_ln_swap_if_phase(&swap_id, swap.phase);
                    let cancel_the_hold = match &forgotten {
                        Ok(true) => {
                            log::info!("Lightning swap {swap_id} expired unfunded; forgetting");
                            true
                        }
                        // A handler moved it on while this pass held an
                        // older snapshot. Both the swap and its payment are
                        // that handler's business now.
                        Ok(false) => false,
                        // The removal mutates before it persists, so the
                        // swap may already be gone from memory with nothing
                        // left to retry this. Ask what state it is in
                        // rather than guess: a swap that is gone, or still
                        // unfunded past its deadline, has a hold nobody
                        // will honour, while a funded one needs that hold
                        // kept.
                        Err(e) => {
                            log::warn!(
                                "Lightning swap {swap_id} expired unfunded, but could not be \
                                 forgotten cleanly: {e:?}"
                            );
                            matches!(
                                maker.get_ln_swap(&swap_id),
                                Ok(None)
                                    | Ok(Some(LnMakerSwap {
                                        phase: LnMakerPhase::InAccepted | LnMakerPhase::OutAccepted,
                                        ..
                                    }))
                            )
                        }
                    };
                    if cancel_the_hold && swap.direction == LnDirection::SwapOut {
                        let _ = ctx.ln.fail_held_payment(swap.payment_hash);
                    }
                }
                Ok(())
            }
            // Funded swap-out: settle from the claim spend, or refund once
            // the timelock has passed.
            (LnDirection::SwapOut, LnMakerPhase::OutFunded) => {
                watchdog_resolve_swap_out(maker, &ctx, &swap_id, &swap)
            }
            _ => Ok(()),
        };
        if let Err(e) = result {
            log::warn!("Lightning watchdog on swap {swap_id}: {e:?}");
        }
    }
    examined
}

/// Forgets a swap-in whose funding never arrived within its budget. `swap`
/// is the watchdog's snapshot: a funded-message handler may have paid the
/// swap since, so only a swap still awaiting funding is removed, and only a
/// removed swap loses its mailbox.
fn watchdog_expire_swap_in(
    maker: &Arc<MakerServer>,
    swap_id: &str,
    swap: &LnMakerSwap,
) -> Result<(), MakerError> {
    let expired = match (swap.accepted_height, maker.get_current_height().ok()) {
        (Some(accepted), Some(tip)) => {
            tip > accepted
                .saturating_add(swap.min_confirmations)
                .saturating_add(FUNDING_CONF_BUDGET)
        }
        // Without heights to compare, fall back to the timer rather than
        // keeping the swap open forever.
        _ => swap.updated_at.elapsed() > SWAP_OUT_PAYMENT_DEADLINE,
    };
    if expired && maker.remove_ln_swap_if_phase(swap_id, LnMakerPhase::InAccepted)? {
        log::info!("Lightning swap {swap_id} expired unfunded; forgetting");
    }
    Ok(())
}

/// Runs the watchdog's expiry of an unfunded swap-in on a snapshot the test
/// supplies, whatever state the stored swap has reached since.
#[cfg(feature = "integration-test")]
pub fn watchdog_expire_swap_in_snapshot(
    maker: &Arc<MakerServer>,
    swap_id: &str,
    swap: &LnMakerSwap,
) -> Result<(), MakerError> {
    watchdog_expire_swap_in(maker, swap_id, swap)
}

/// Recovers a swap-in preimage, or releases its state after the refund window
/// only when payment failure or a confirmed refund leaves nothing to sweep.
fn watchdog_finish_swap_in(
    maker: &Arc<MakerServer>,
    ctx: &LnContext,
    swap_id: &str,
    swap: &LnMakerSwap,
) -> Result<(), MakerError> {
    while let Some(event) = ctx.router.take_event(&swap.payment_hash) {
        if let LnEvent::PaymentSuccessful {
            preimage: Some(preimage),
            ..
        } = event
        {
            if preimage.payment_hash() == swap.payment_hash {
                return sweep_swap_in(maker, swap_id, swap, &preimage);
            }
        }
    }
    // No settlement event waiting. It may simply not have happened yet — or
    // it may have been delivered while this maker was down, since event
    // delivery is at-most-once. Ask the node directly, which is the only way
    // a restarted swap-in maker can still reach the preimage it needs.
    let outcome = ctx.ln.payment_outcome(swap.payment_hash).map_err(|e| {
        log::warn!("swap-in {swap_id}: payment lookup failed: {e:?}");
        MakerError::General("payment lookup failed")
    })?;
    if let PaymentOutcome::Settled(preimage) = outcome {
        if preimage.payment_hash() == swap.payment_hash {
            log::info!("Swap-in {swap_id}: recovered preimage from the node's payment store");
            return sweep_swap_in(maker, swap_id, swap, &preimage);
        }
    }

    // Not settled. Once the taker's refund window has closed, a swap whose
    // payment can no longer settle has nothing left for us to sweep. Without
    // this an `InPaid` swap whose payment failed would be polled forever.
    let funded_at = match swap.funding_height {
        Some(height) => height,
        None => match recover_funding_height(maker, swap_id, swap, LnMakerPhase::InPaid)? {
            FundingHeightRecovery::Saved(height) => height,
            FundingHeightRecovery::Unavailable | FundingHeightRecovery::SwapChanged => {
                return Ok(())
            }
        },
    };
    if let Ok(tip) = maker.get_current_height() {
        let refundable_at = funded_at.saturating_add(swap.locktime as u32);
        if tip > refundable_at.saturating_add(REFUND_GRACE_BLOCKS) {
            // The payment's route budget ends before the window does, but an
            // HTLC that outlives its expiry is resolved on-chain, and until
            // then the payee can still claim it with the preimage. That
            // preimage sweeps the HTLC for as long as the taker has not
            // refunded it, and only this record holds the key. So the
            // window is not enough. Drop the swap only once the node reports
            // the payment failed, which LDK does only once no HTLC of it is
            // pending, or once the taker's refund has confirmed and there is
            // nothing left for the key to reach.
            let reason = match outcome {
                PaymentOutcome::Failed => "its payment failed",
                // No record is no proof: ldk-node records a payment only
                // after LDK has taken it on, so a crash or a failed write in
                // between leaves a payment in flight that it knows nothing
                // of. Wait for the taker's refund instead.
                PaymentOutcome::Pending | PaymentOutcome::NotFound => {
                    if !swap_in_htlc_refunded(maker, swap)? {
                        log::warn!(
                            "Swap-in {swap_id}: past the taker's refund window, but the payment \
                             is {}; keeping the swap until it settles, fails, or the taker's \
                             refund confirms",
                            if outcome == PaymentOutcome::Pending {
                                "still in flight"
                            } else {
                                "not on record, which does not prove it was never sent"
                            }
                        );
                        return Ok(());
                    }
                    "the taker's refund confirmed"
                }
                // A preimage for another hash: the node's answer is wrong,
                // so keep the swap.
                PaymentOutcome::Settled(_) => return Ok(()),
            };
            // `swap` is this pass's snapshot. If the swap has moved on since,
            // say to InSwept with the preimage, its record is what reaches
            // the money, so drop it only while it is still InPaid.
            if maker.remove_ln_swap_if_phase(swap_id, LnMakerPhase::InPaid)? {
                log::info!(
                    "Swap-in {swap_id}: never settled, {reason}, and the taker's refund window \
                     has passed; dropped the swap"
                );
                if let (Some((outpoint, _)), Ok(spk)) = (swap.funding, swap.htlc.script_pubkey()) {
                    maker.unwatch_outpoint(outpoint, spk);
                }
            }
        }
    }
    Ok(())
}

/// Whether an InPaid swap-in's HTLC has a confirmed spend. The maker never
/// spent it: a sweep moves the swap to InSwept before it is broadcast. So the
/// spend is the taker's refund, and the swap's key has nothing left to reach.
fn swap_in_htlc_refunded(maker: &Arc<MakerServer>, swap: &LnMakerSwap) -> Result<bool, MakerError> {
    let Some((outpoint, _)) = swap.funding else {
        return Ok(false);
    };
    let spk = swap.htlc.script_pubkey().map_err(|e| {
        log::warn!("lightning: htlc script build failed: {e}");
        MakerError::General("htlc script build failed")
    })?;
    maker.is_htlc_spend_confirmed(&outpoint, &spk)
}

enum FundingHeightRecovery {
    Saved(u32),
    Unavailable,
    SwapChanged,
}

/// Fills a missing funding height while the phase and outpoint still match.
fn recover_funding_height(
    maker: &Arc<MakerServer>,
    swap_id: &str,
    swap: &LnMakerSwap,
    phase: LnMakerPhase,
) -> Result<FundingHeightRecovery, MakerError> {
    let Some((outpoint, _)) = swap.funding else {
        return Ok(FundingHeightRecovery::Unavailable);
    };
    let Some(height) = maker.tx_confirmation_height(&outpoint.txid)? else {
        log::warn!("Swap {swap_id}: funding {outpoint} has no confirmation height");
        return Ok(FundingHeightRecovery::Unavailable);
    };
    if !maker.fill_ln_funding_height(swap_id, phase, outpoint, height)? {
        return Ok(FundingHeightRecovery::SwapChanged);
    }
    log::info!("Swap {swap_id}: recovered funding height {height} from the chain");
    Ok(FundingHeightRecovery::Saved(height))
}

/// Runs the watchdog's pass over an InPaid swap-in on a snapshot the test
/// supplies, whatever state the stored swap has reached since.
#[cfg(feature = "integration-test")]
pub fn watchdog_finish_swap_in_snapshot(
    maker: &Arc<MakerServer>,
    swap_id: &str,
    swap: &LnMakerSwap,
) -> Result<(), MakerError> {
    let (Some(ln), Some(router)) = (maker.lightning.clone(), maker.ln_router.clone()) else {
        return Err(MakerError::General("lightning is not configured"));
    };
    watchdog_finish_swap_in(maker, &LnContext { ln, router }, swap_id, swap)
}

/// Settles a funded swap-out from its claim, or refunds an unclaimed HTLC
/// after its CSV window, keeping the record until the refund is
/// [`REFUND_FINALITY_DEPTH`] blocks deep.
fn watchdog_resolve_swap_out(
    maker: &Arc<MakerServer>,
    ctx: &LnContext,
    swap_id: &str,
    swap: &LnMakerSwap,
) -> Result<(), MakerError> {
    let (outpoint, value) = swap
        .funding
        .ok_or(MakerError::General("OutFunded without funding"))?;

    let answer = maker.watch_service.watch_request(outpoint);
    #[cfg(feature = "integration-test")]
    let answer = if HIDE_HTLC_SPENDS.is_on_for(swap_id) {
        Ok(WatcherEvent::UtxoSpent {
            outpoint,
            spending_tx: None,
        })
    } else {
        answer
    };
    // A watch can miss a claim without noticing the notification loss, or
    // stay stuck reconciling it. Re-arming does not force a chain read.
    // Recover before the CSV gate, even with no saved funding height: the
    // held Lightning payment has its own deadline and cannot wait for CSV.
    let answer = match &answer {
        Ok(WatcherEvent::UtxoSpent {
            spending_tx: Some(tx),
            ..
        }) if swap.htlc.extract_preimage(tx).is_some() => answer,
        // The watcher holds our recorded refund, and it is mined: no claim can
        // confirm against it, so the lookup could only return this refund,
        // and on Core it reads every block since funding to do so. Unmined,
        // or if the check fails, the lookup still runs to find a rival claim.
        Ok(WatcherEvent::UtxoSpent {
            spending_tx: Some(tx),
            ..
        }) if is_our_refund(swap, tx)
            && matches!(maker.tx_confirmations(&tx.compute_txid()), Ok(Some(_))) =>
        {
            answer
        }
        _ => {
            warn_swap_out_claim_deadline(maker, swap_id, swap);
            let spk = swap
                .htlc
                .script_pubkey()
                .map_err(|_| MakerError::General("htlc script build failed"))?;
            let spend = maker
                .backend
                .connect()
                .and_then(|chain| chain.spending_transaction(&outpoint, &spk, None))
                .map_err(|e| {
                    log::warn!(
                        "Swap-out {swap_id}: direct preimage recovery failed: {e:?}; \
                        retrying before the held Lightning payment expires"
                    );
                    MakerError::Wallet(e)
                });
            match spend {
                Ok(Some(tx)) => {
                    if !tx
                        .input
                        .iter()
                        .any(|input| input.previous_output == outpoint)
                    {
                        return Err(MakerError::General(
                            "lookup returned a different HTLC spend",
                        ));
                    }
                    Ok(WatcherEvent::UtxoSpent {
                        outpoint,
                        spending_tx: Some(tx),
                    })
                }
                Ok(None) => answer,
                // A failed lookup says nothing about the HTLC, so fall back
                // to the watcher's answer and look again next pass. A refund
                // still needs the chain to show the exact outpoint unspent,
                // and closing still needs our refund final on the chain.
                Err(_) => answer,
            }
        }
    };
    // Chain I/O may have outlived the swap. Never act on a removed record,
    // a different funding outpoint, or a phase another handler advanced.
    if !maker.get_ln_swap(swap_id)?.is_some_and(|current| {
        current.direction == LnDirection::SwapOut
            && current.phase == LnMakerPhase::OutFunded
            && current.funding == swap.funding
            && current.payment_hash == swap.payment_hash
    }) {
        return Ok(());
    }
    let answer = answer.map_err(|e| {
        log::warn!("swap-out {swap_id}: watch request failed: {e:?}");
        MakerError::General("watch request failed")
    })?;
    match HtlcWatch::from_answer(answer)? {
        HtlcWatch::Spent(spending_tx) => {
            let spk = swap.htlc.script_pubkey().map_err(|e| {
                log::warn!("lightning: htlc script build failed: {e}");
                MakerError::General("htlc script build failed")
            })?;
            // Settling on a preimage we can see is safe even before the
            // spend confirms — learning it early only helps us.
            let reveals_preimage = swap.htlc.extract_preimage(&spending_tx).is_some();
            if reveals_preimage {
                settle_swap_out_from_spend(maker, ctx, swap_id, swap, &spending_tx)?;
                // `settle_swap_out_from_spend` removes the record once the
                // Lightning side is settled, which is the value we care
                // about here; the on-chain side is the taker's.
                return Ok(());
            }
            // No preimage in the snapshot we were handed — but that snapshot
            // can be stale. The watcher may report our mempool refund while
            // the taker's claim is what actually confirms, and
            // `is_htlc_spend_confirmed` only says the outpoint has *some*
            // confirmed spend, not whose. Treating that as our refund would
            // fail the hold invoice while the confirmed transaction carried
            // the preimage, handing the taker both sides.
            if !maker.is_htlc_spend_confirmed(&outpoint, &spk)? {
                // Our refund, unconfirmed, may have left the mempool while
                // the watcher keeps it on record, or be stuck below what
                // miners take. Nothing else would send it again, so do that
                // here, fee-bumped once it has missed a block; a duplicate is
                // harmless.
                if is_our_refund(swap, &spending_tx) {
                    if swap.payout_script.is_some() {
                        let tip = maker.get_current_height()?;
                        return send_swap_out_refund(
                            maker,
                            swap_id,
                            swap.clone(),
                            outpoint,
                            value,
                            tip,
                        );
                    }
                    // A refund recorded without its payout script cannot be
                    // rebuilt; send the one on record as it is.
                    match maker.broadcast_transaction(&spending_tx) {
                        Ok(txid) => log::info!("Swap-out {swap_id}: refund rebroadcast as {txid}"),
                        Err(e) => {
                            log::debug!("Swap-out {swap_id}: refund rebroadcast rejected: {e:?}")
                        }
                    }
                }
                return Ok(());
            }
            // Any refund we sent may be the one that confirmed: a
            // replacement does not reach every miner, and a reorg can bring
            // back one it replaced.
            let mut refund_depth = None;
            for txid in swap.refund_txids() {
                if let Some(depth) = maker.tx_confirmations(&txid)? {
                    refund_depth = Some(depth);
                    break;
                }
            }
            let Some(depth) = refund_depth else {
                // Someone else won the outpoint, which can only be the
                // taker's claim. Keep the swap and retry until we hold the
                // confirmed spender and can take its preimage.
                log::warn!(
                    "Swap-out {swap_id}: HTLC spent by a transaction that is not our refund; \
                     retrying for the preimage"
                );
                return Ok(());
            };
            if depth < REFUND_FINALITY_DEPTH {
                // Ours, but a reorg can still put the taker's claim in its
                // place. Keep the held payment and the record until then.
                log::info!(
                    "Swap-out {swap_id}: our refund has {depth} of {REFUND_FINALITY_DEPTH} \
                     confirmations; keeping the swap until it is final"
                );
                return Ok(());
            }
            log::info!("Swap-out {swap_id}: our refund is {depth} blocks deep; closing");
            let _ = ctx.ln.fail_held_payment(swap.payment_hash);
            maker.unwatch_outpoint(outpoint, spk);
            ctx.router.unsubscribe(&swap.payment_hash);
            maker.remove_ln_swap(swap_id)?;
            let _ = maker.sync_and_save_wallet();
            Ok(())
        }
        HtlcWatch::Unwatched => {
            // Not "unspent" — the watcher has no entry for this outpoint at
            // all, which happens when a startup rescan failed. Treating it
            // as unspent would hide a taker claim forever. Re-arm and read
            // the real state next tick.
            let spk = swap.htlc.script_pubkey().map_err(|e| {
                log::warn!("lightning: htlc script build failed: {e}");
                MakerError::General("htlc script build failed")
            })?;
            log::warn!("Swap-out {swap_id}: HTLC was not being watched; re-arming");
            maker.register_watch_outpoint(outpoint, spk)?;
            Ok(())
        }
        HtlcWatch::Unspent => {
            let mut funding_height = swap.funding_height;
            if funding_height.is_none() {
                match recover_funding_height(maker, swap_id, swap, LnMakerPhase::OutFunded) {
                    Ok(FundingHeightRecovery::SwapChanged) => return Ok(()),
                    Ok(FundingHeightRecovery::Saved(height)) => funding_height = Some(height),
                    Ok(FundingHeightRecovery::Unavailable) => {}
                    // The refund does not need the height, but a failed
                    // lookup or wallet save is still the operator's to see.
                    Err(e) => {
                        log::warn!("Swap-out {swap_id}: funding height recovery failed: {e:?}")
                    }
                }
            }

            // Read the tip first: on Electrum this drops a tip and script
            // answers cached before a reorg, which the read below would
            // otherwise count confirmations from.
            let tip = maker.get_current_height()?;
            // One mempool-aware UTXO read proves both liveness and CSV
            // maturity. A funding with `locktime` confirmations can be
            // refunded in the next block. Recording the refund disables
            // claim authorization, so wait until the chain shows it is due.
            let Some(confirmations) = maker.htlc_output_confirmations(&outpoint)? else {
                // The saved height is an estimate, so it only picks the log
                // level: a funding that has not reached this node, or left
                // its mempool, would otherwise warn on every pass.
                let may_be_due = funding_height
                    .is_none_or(|height| tip >= height.saturating_add(u32::from(swap.locktime)));
                let level = if may_be_due {
                    log::Level::Warn
                } else {
                    log::Level::Debug
                };
                log::log!(
                    level,
                    "Swap-out {swap_id}: HTLC {outpoint} is not an unspent output and no spend \
                     of it was found: its funding may be missing from the chain and mempool, or \
                     a claim not visible yet; not refunding, checking again next pass"
                );
                return Ok(());
            };
            if confirmations == 0 || confirmations < u32::from(swap.locktime) {
                return Ok(());
            }
            send_swap_out_refund(maker, swap_id, swap.clone(), outpoint, value, tip)
        }
    }
}

/// Builds, records and broadcasts the swap-out refund, replacing the current
/// one at a higher feerate once it has been in the mempool for a block
/// without confirming.
///
/// The hold window assumes the refund confirms within [`CLAIM_CONF_BUDGET`]
/// blocks of its branch opening: until it does the taker's claim stays
/// possible, and a claim after the held payment's deadline costs the maker
/// the swap amount. A refund at a fixed feerate cannot keep that promise on
/// a busy chain, so each missed block raises the feerate, by at least the
/// BIP125 increment and towards [`refund_feerate_cap`] as the budget runs
/// out (see [`refund_feerate`]).
///
/// Called only while the HTLC has no confirmed spend, and either once its
/// output has `locktime` confirmations, so the refund is valid in the next
/// block, or to send again a refund recorded at that point.
fn send_swap_out_refund(
    maker: &Arc<MakerServer>,
    swap_id: &str,
    mut swap: LnMakerSwap,
    outpoint: OutPoint,
    value: Amount,
    tip: u32,
) -> Result<(), MakerError> {
    // Not payout_script(), whose store is unconditional: a new script
    // changes the refund txid, so the guarded store below writes both.
    let destination = match &swap.payout_script {
        Some(script) => script.clone(),
        None => {
            let script = maker.get_receive_address()?.script_pubkey();
            swap.payout_script = Some(script.clone());
            script
        }
    };
    // The bookkeeping describes the current refund only if it names it. A
    // refund recorded without it (an older build, or one that rebuilt the
    // refund) was built at the fixed feerate older builds use.
    let current = swap
        .refund_bump
        .clone()
        .filter(|bump| swap.refund_txid == Some(bump.txid));
    let budget_start = match &swap.refund_bump {
        Some(bump) => bump.budget_start,
        None => refund_budget_start(maker, &outpoint, swap.locktime, tip),
    };
    let waited = tip.saturating_sub(budget_start);
    let cap = refund_feerate_cap(value, &destination);
    let feerate = match (&swap.refund_txid, &current) {
        (None, _) => refund_feerate(
            None,
            waited,
            refund_market_feerate(maker, FeePriority::High),
            0.0,
            cap,
        ),
        (Some(_), None) => SPEND_FEE_RATE,
        (Some(_), Some(bump)) if bump.missed_a_block(tip) => {
            let increment = maker
                .wallet
                .read()
                .map(|wallet| wallet.blockchain.replacement_increment_rate())
                .unwrap_or(MIN_RELAY_FEE_RATE);
            let market = refund_market_feerate(maker, FeePriority::Urgent);
            let next = refund_feerate(Some(bump.feerate), waited, market, increment, cap);
            // A refund recorded above the cap (by a build without the
            // broadcast ceiling) is one a node at its default `maxfeerate`
            // refuses on every pass, so it is rebuilt at the cap rather than
            // resent — but only if it never got out. One that was accepted
            // before this build existed is in a mempool and is the one that
            // can still confirm; a rebuild at the cap pays less than it does,
            // so it could not replace it, and promoting it would abandon the
            // refund that is actually live for one that cannot go out.
            let refused_for_its_fee = bump.feerate > cap && !bump.sent;
            if next >= bump.feerate + increment || refused_for_its_fee {
                next
            } else {
                // Nothing better can be offered: either the refund is at the
                // cap, or it is above it and already in a mempool. Keep
                // sending what we have.
                log::warn!(
                    "Swap-out {swap_id}: refund {} at {} sat/vB (cap {cap}) is still unconfirmed \
                     {waited} blocks into its {CLAIM_CONF_BUDGET}-block budget",
                    bump.txid,
                    bump.feerate
                );
                bump.feerate
            }
        }
        (Some(_), Some(bump)) => bump.feerate,
    };
    let refund_tx = swap
        .htlc
        .create_timelock_spend_at(outpoint, value, &swap.privkey, destination, feerate)
        .map_err(|e| {
            log::warn!("lightning: refund build failed: {e}");
            MakerError::General("refund build failed")
        })?;
    // Recorded before it can reach the network, so a crash after the
    // broadcast still leaves a record that knows the spend is ours. It names
    // the refund, nothing more: whether it was sent or confirmed is read
    // from the chain. A rebuild at the same feerate is the same transaction,
    // so this is written once per feerate. Every refund it replaces stays on
    // record as ours.
    let refund_txid = refund_tx.compute_txid();
    if swap.refund_txid != Some(refund_txid) || current.is_none() {
        let mut replaced = Vec::new();
        if let Some(bump) = &swap.refund_bump {
            replaced.extend(bump.replaced.iter().copied());
            replaced.push(bump.txid);
        }
        replaced.extend(swap.refund_txid);
        replaced.retain(|txid| *txid != refund_txid);
        replaced.dedup();
        if let (Some(previous), Some(bump)) = (swap.refund_txid, &current) {
            if previous != refund_txid {
                log::info!(
                    "Swap-out {swap_id}: refund {previous} at {} sat/vB missed a block; \
                     replacing it at {feerate} sat/vB ({waited} of {CLAIM_CONF_BUDGET} \
                     blocks used)",
                    bump.feerate
                );
            }
        }
        swap.refund_bump = Some(LnRefundBroadcast {
            txid: refund_txid,
            feerate,
            height: tip,
            sent: false,
            refused: false,
            budget_start,
            replaced,
        });
        swap.refund_txid = Some(refund_txid);
        // A claim may have closed the swap since the snapshot. Only the
        // refund is written: an authorization recorded since the snapshot
        // is kept, not overwritten with this copy's.
        if !maker.store_ln_swap_out_refund(swap_id, swap.clone())? {
            return Ok(());
        }
    }
    #[cfg(feature = "integration-test")]
    if INTERRUPT_REFUND.is_on_for(swap_id) {
        return Err(MakerError::General("Test: refund interrupted"));
    }
    // Broadcast but keep the record: the refund is only ours once it is
    // final, and until then this record holds the only key that can rebuild
    // it. The confirmed-spend branch of the watchdog closes the swap and
    // fails the held payment on a later tick.
    match maker.broadcast_transaction(&refund_tx) {
        Ok(txid) => {
            let Some(bump) = swap.refund_bump.as_mut().filter(|bump| !bump.sent) else {
                log::debug!("Swap-out {swap_id}: refund {txid} sent again");
                return Ok(());
            };
            log::info!(
                "Swap-out {swap_id} refund broadcast: {txid} at {feerate} sat/vB (held until \
                 confirmed)"
            );
            // Its block clock starts once it is tried: a refund recorded but
            // never tried has missed no block. The clock runs from the tip
            // read before the send, not one read after it, so a block mined
            // during the send that leaves the refund out counts as missed.
            bump.sent = true;
            bump.height = tip;
            if bump.replaced.is_empty() {
                swap.touch();
            }
            maker.store_ln_swap_out_refund(swap_id, swap)?;
        }
        Err(e) => {
            log::debug!("swap-out {swap_id} refund not yet broadcastable: {e:?}");
            // The first refusal starts the block clock as a send would: if
            // the next block passes with the node still refusing it, the
            // refund is replaced at a higher feerate. Without this a first
            // refund below the node's fee floor would be rebuilt at the
            // same feerate, and refused, every block.
            let Some(bump) = swap
                .refund_bump
                .as_mut()
                .filter(|bump| !bump.sent && !bump.refused)
            else {
                return Ok(());
            };
            bump.refused = true;
            bump.height = tip;
            maker.store_ln_swap_out_refund(swap_id, swap)?;
        }
    }
    Ok(())
}

/// Largest share of the HTLC value the maker spends on its refund's fee: half.
///
/// A refund that misses its budget can cost the maker the whole swap amount,
/// so near the end of the budget paying much of it in fees is still the
/// better outcome. Only one refund ever confirms, so the fee is paid once.
const REFUND_FEE_CAP_DIVISOR: u64 = 2;

/// Factor each fee bump multiplies the feerate by, at least. With the ramp in
/// [`refund_feerate`] the schedule reaches the cap (see
/// [`refund_feerate_cap`]: half the value, bounded by
/// [`REFUND_FEERATE_CEILING`] so a node will still relay it) within
/// [`CLAIM_CONF_BUDGET`], but a refund within one replacement increment of
/// the cap has no valid replacement left, so the refund on the network can
/// stop up to that increment below the cap, and is resent as it is.
const REFUND_BUMP_FACTOR: f64 = 1.5;

/// Highest real feerate (sat/vB) a node relays by default. Bitcoin Core's
/// `sendrawtransaction` refuses a transaction paying more than its
/// `maxfeerate`, 0.10 BTC/kvB by default, with `max-fee-exceeded`, and an
/// Electrum server relays through its own bitcoind with the same default.
const BROADCAST_MAX_FEERATE: f64 = 10_000.0;

/// Highest feerate (sat/vB of [`SPEND_TX_VSIZE`]) a refund is ever built
/// at, so it stays under [`BROADCAST_MAX_FEERATE`]. A refund is priced on
/// [`SPEND_TX_VSIZE`], an upper bound on its real size, so its real feerate
/// is higher than the one it is priced at: the smallest refund (a P2WPKH
/// payout) is about 133 vB, and 8,500 sat/vB of 150 vB is under 9,600
/// sat/vB of that.
///
/// Capped here rather than broadcast with `maxfeerate=0`: Core would allow
/// that, but an Electrum backend offers no such override, and a refund the
/// node refuses on every pass never confirms, leaving the claim branch open
/// to the taker until the held payment expires.
const REFUND_FEERATE_CEILING: f64 = BROADCAST_MAX_FEERATE - 1_500.0;

/// The highest feerate (sat/vB of [`SPEND_TX_VSIZE`]) the refund of an HTLC
/// holding `value` may pay: [`REFUND_FEE_CAP_DIVISOR`] of the value, never
/// so much that the output paid to `destination` is dust, and never above
/// [`REFUND_FEERATE_CEILING`], past which no node would relay it. Never
/// below [`SPEND_FEE_RATE`], the rate refunds were always built at.
fn refund_feerate_cap(value: Amount, destination: &bitcoin::Script) -> f64 {
    let spendable = value
        .checked_sub(destination.minimal_non_dust())
        .unwrap_or(Amount::ZERO);
    let max_fee = (value / REFUND_FEE_CAP_DIVISOR).min(spendable);
    ((max_fee.to_sat() / SPEND_TX_VSIZE) as f64).clamp(SPEND_FEE_RATE, REFUND_FEERATE_CEILING)
}

/// Feerate for the next refund, `waited` blocks into the confirmation budget.
///
/// The first refund (`last` is `None`) pays the market rate, at least
/// [`SPEND_FEE_RATE`]. A replacement of one paying `last` pays at least
/// `last + increment` (BIP125 needs that much more) and `last` times
/// [`REFUND_BUMP_FACTOR`], and at least the market rate. Either way the rate
/// is no lower than a ramp that climbs quadratically from zero to `cap`
/// over [`CLAIM_CONF_BUDGET`] blocks: cheap while there is time, everything
/// the cap allows at the end. Never above `cap`.
fn refund_feerate(
    last: Option<f64>,
    waited: u32,
    market: Option<f64>,
    increment: f64,
    cap: f64,
) -> f64 {
    let progress = waited.min(CLAIM_CONF_BUDGET) as f64 / CLAIM_CONF_BUDGET as f64;
    let ramp = cap * progress * progress;
    let floor = match last {
        None => SPEND_FEE_RATE,
        Some(last) => (last + increment).max(last * REFUND_BUMP_FACTOR),
    };
    floor.max(market.unwrap_or(0.0)).max(ramp).min(cap)
}

/// The height the refund's confirmation budget runs from: where its CSV
/// branch opened, if the funding's height can be read, else `tip`.
fn refund_budget_start(
    maker: &Arc<MakerServer>,
    outpoint: &OutPoint,
    locktime: u16,
    tip: u32,
) -> u32 {
    match maker.tx_confirmation_height(&outpoint.txid) {
        Ok(Some(confirmed_at)) => confirmed_at.saturating_add(locktime as u32).min(tip),
        _ => tip,
    }
}

/// The backend's fee estimate for `priority`, if it has one. Regtest and a
/// fresh node have none; the schedule then runs on its own floor and ramp.
fn refund_market_feerate(maker: &Arc<MakerServer>, priority: FeePriority) -> Option<f64> {
    use crate::wallet::Blockchain;
    let wallet = maker.wallet.read().ok()?;
    match wallet.blockchain.estimate_feerate(priority) {
        Ok(rate) if rate.is_finite() && rate > 0.0 => Some(rate),
        other => {
            log::debug!("lightning: no {priority:?} fee estimate for a refund: {other:?}");
            None
        }
    }
}

/// Warn before a potentially slow lookup. This is observational only: neither
/// an approaching deadline nor a failed height read authorizes a refund.
fn warn_swap_out_claim_deadline(maker: &Arc<MakerServer>, swap_id: &str, swap: &LnMakerSwap) {
    let Some(deadline) = swap.claim_deadline else {
        // Runs on every pass, healthy or not. A failed lookup or an unseen
        // spend warns on its own path; without a deadline there is nothing
        // more to warn about here.
        log::debug!(
            "Swap-out {swap_id}: held Lightning claim deadline is unknown in this legacy \
            record; checking the chain for the claim without a deadline estimate"
        );
        return;
    };
    match maker.get_current_height() {
        Ok(current) if current.saturating_add(SETTLE_MARGIN) >= deadline => {
            log::warn!(
                "Swap-out {swap_id}: preimage unrecovered; hold-invoice claim deadline \
                is height {deadline}, current height {current}, {} blocks remaining",
                deadline.saturating_sub(current)
            );
        }
        Ok(_) => {}
        Err(e) => log::warn!(
            "Swap-out {swap_id}: preimage unrecovered; hold-invoice claim \
            deadline is height {deadline}, current height unavailable: {e:?}"
        ),
    }
}

/// Runs the watchdog's pass over an OutFunded swap-out on a snapshot the test
/// supplies, whatever state the stored swap has reached since.
#[cfg(feature = "integration-test")]
pub fn watchdog_resolve_swap_out_snapshot(
    maker: &Arc<MakerServer>,
    swap_id: &str,
    swap: &LnMakerSwap,
) -> Result<(), MakerError> {
    let (Some(ln), Some(router)) = (maker.lightning.clone(), maker.ln_router.clone()) else {
        return Err(MakerError::General("lightning is not configured"));
    };
    watchdog_resolve_swap_out(maker, &LnContext { ln, router }, swap_id, swap)
}

/// A fault a test injects into the watchdog, for the swaps it names.
///
/// Keyed by swap id rather than a plain `AtomicBool`, because the integration
/// tests share one process and run in parallel. A global flag here reaches
/// every concurrent test's swaps: one test simulating a crash mid-refund
/// would interrupt an unrelated test's refund, and two tests holding the same
/// flag would clear it for each other as the first of them finished. Both
/// read as load-dependent flakiness, since whether the windows overlap
/// depends on timing.
#[cfg(feature = "integration-test")]
#[derive(Debug)]
pub struct SwapSwitch(std::sync::Mutex<Vec<String>>);

#[cfg(feature = "integration-test")]
impl SwapSwitch {
    /// A switch that is on for no swap.
    pub const fn new() -> Self {
        Self(std::sync::Mutex::new(Vec::new()))
    }

    /// Turns the switch on for `swap_id`, leaving every other swap's state
    /// alone. Repeated calls for one id are idempotent.
    pub fn turn_on(&self, swap_id: &str) {
        let mut on = self.0.lock().expect("test switch poisoned");
        if !on.iter().any(|id| id == swap_id) {
            on.push(swap_id.to_string());
        }
    }

    /// Turns the switch off for `swap_id` only.
    pub fn turn_off(&self, swap_id: &str) {
        self.0
            .lock()
            .expect("test switch poisoned")
            .retain(|id| id != swap_id);
    }

    /// Whether the switch is on for `swap_id`.
    pub fn is_on_for(&self, swap_id: &str) -> bool {
        self.0
            .lock()
            .expect("test switch poisoned")
            .iter()
            .any(|id| id == swap_id)
    }
}

#[cfg(feature = "integration-test")]
impl Default for SwapSwitch {
    fn default() -> Self {
        Self::new()
    }
}

/// Stops the watchdog's swap-out refund between its two steps, recording it
/// and broadcasting it, as a crash there would. Set by tests.
#[cfg(feature = "integration-test")]
pub static INTERRUPT_REFUND: SwapSwitch = SwapSwitch::new();

/// Makes the watchdog read a swap-out HTLC as watched with no spend on
/// record, as the watcher answers while a Core re-check after lost
/// notifications is still pending. Set by tests.
#[cfg(feature = "integration-test")]
pub static HIDE_HTLC_SPENDS: SwapSwitch = SwapSwitch::new();

/// Fails the lookup of what spends a swap-in's HTLC, the watchdog's for a
/// swept one and the taker's in recovery, as a backend error would. Set by
/// tests.
#[cfg(feature = "integration-test")]
pub static FAIL_PENDING_SPEND_LOOKUP: SwapSwitch = SwapSwitch::new();

/// Fails the watchdog's read of what spends from the taker's refund, as a
/// backend error would. Set by tests.
#[cfg(feature = "integration-test")]
pub static FAIL_REFUND_FAMILY_LOOKUP: SwapSwitch = SwapSwitch::new();

/// The swaps a maker with `AskAgainOnFirstSwapOutAuth` has told to ask again.
#[cfg(feature = "integration-test")]
pub static ASKED_AGAIN: SwapSwitch = SwapSwitch::new();

/// The swaps a maker with `SilentAfterSwapOutClaim` has answered nothing
/// for: no completion message, and no settlement from the handler. The
/// watchdog may still settle one later from the spend it finds on-chain,
/// which is its job, so this records only what the handler withheld.
#[cfg(feature = "integration-test")]
pub static SILENT_AFTER_CLAIM: SwapSwitch = SwapSwitch::new();

/// Whether `spend` is a refund this swap built: the current one or one it
/// replaced. Lacking the preimage does not make a spend ours; only the
/// persisted refund txids do.
fn is_our_refund(swap: &LnMakerSwap, spend: &bitcoin::Transaction) -> bool {
    swap.refund_txids().contains(&spend.compute_txid())
}

/// What a spend of an HTLC holding `value` pays in fees: zero when its
/// outputs add up to more than `value`, or overflow.
fn fee_paid(tx: &bitcoin::Transaction, value: Amount) -> Amount {
    outputs_total(tx)
        .and_then(|out| value.checked_sub(out))
        .unwrap_or(Amount::ZERO)
}

/// The sum of `tx`'s outputs, `None` when it overflows.
fn outputs_total(tx: &bitcoin::Transaction) -> Option<Amount> {
    tx.output
        .iter()
        .try_fold(Amount::ZERO, |sum, output| sum.checked_add(output.value))
}

/// What the sweep bids against for the taker's refund, from `family` (what
/// the refund and anything spending from it pay) and `own` (the refund's
/// own fee), each when read: the refund's own fee, the fee to beat, and
/// whether the family was read.
///
/// With the family read and the own fee not, the family's fee stands in for
/// the refund's: it is at least as much, so the feerate step is met however
/// much of it is the refund's. With only the own fee, the sweep bids against
/// the refund alone. That can only replace a refund nothing spends from.
/// `None` when neither was read.
pub(crate) fn refund_bid(
    family: Option<Amount>,
    own: Option<Amount>,
) -> Option<(Amount, Amount, bool)> {
    match (family, own) {
        (Some(family), Some(own)) => Some((own, family.max(own), true)),
        (Some(family), None) => Some((family, family, true)),
        (None, Some(own)) => Some((own, own, false)),
        (None, None) => None,
    }
}

/// The most transactions read to price the taker's own inputs to a refund.
const MAX_REFUND_FUNDING_READS: usize = 16;

/// What the taker's `refund` pays in fees, from every input it spends: the
/// HTLC at `htlc` holds `value`, and any other is read from the transaction
/// it spends, through `read_tx`, each transaction once and at most
/// [`MAX_REFUND_FUNDING_READS`] of them. `None` when an input cannot be read
/// or the amounts do not add up.
pub(crate) fn refund_fee(
    refund: &bitcoin::Transaction,
    htlc: OutPoint,
    value: Amount,
    read_tx: impl Fn(&bitcoin::Txid) -> Option<bitcoin::Transaction>,
) -> Option<Amount> {
    let mut read = std::collections::HashMap::new();
    let mut inputs = Amount::ZERO;
    for input in &refund.input {
        let spent = input.previous_output;
        let paid = if spent == htlc {
            value
        } else {
            if !read.contains_key(&spent.txid) {
                if read.len() >= MAX_REFUND_FUNDING_READS {
                    return None;
                }
                read.insert(spent.txid, read_tx(&spent.txid)?);
            }
            read[&spent.txid].output.get(spent.vout as usize)?.value
        };
        inputs = inputs.checked_add(paid)?;
    }
    inputs.checked_sub(outputs_total(refund)?)
}

/// The sweep that replaces `refund`, the taker's pending refund paying
/// `refund_paid`, with its rate. It pays `to_beat`, the fee of the refund and
/// anything spending from it, plus the replacement step for
/// [`SPEND_TX_VSIZE`]. It also pays more per vbyte than the refund by that
/// step, since a replacement must, and the sweep is the larger of the two.
/// It takes `floor_rate`, the market or recorded rate, when that is more and
/// the HTLC affords it. `None` when the HTLC cannot pay even the least that
/// replaces the refund.
pub(crate) fn outbid_refund<E>(
    build: impl Fn(f64) -> Result<bitcoin::Transaction, E>,
    value: Amount,
    floor_rate: f64,
    increment: f64,
    refund: &bitcoin::Transaction,
    refund_paid: Amount,
    to_beat: Amount,
) -> Result<Option<(bitcoin::Transaction, f64)>, E> {
    let refund_rate = refund_paid.to_sat() as f64 / refund.vsize() as f64;
    let needed = (to_beat.to_sat() as f64 / SPEND_TX_VSIZE as f64 + increment)
        .max(refund_rate + increment)
        .max(SPEND_FEE_RATE);
    // The market or recorded rate when the HTLC affords it, else the least
    // that still replaces the refund. A build the dust fallback undid pays
    // less than its rate asks, so it is never sent.
    let mut rates = vec![floor_rate.max(needed)];
    if floor_rate > needed {
        rates.push(needed);
    }
    for rate in rates {
        let sweep = build(rate)?;
        if rate_paid(&sweep, value, rate) == rate {
            return Ok(Some((sweep, rate)));
        }
    }
    Ok(None)
}

/// Whether `sweep` replaces `pending`, the taker's refund or an older sweep,
/// which pays `pending_paid` and, with what spends from it, `to_beat`, as the
/// node decides: it pays `to_beat` plus `increment` for its own size, and
/// more per vbyte than `pending` in [`sat_per_kvb`].
fn replaces_spend(
    sweep: &bitcoin::Transaction,
    value: Amount,
    increment: f64,
    pending: &bitcoin::Transaction,
    pending_paid: Amount,
    to_beat: Amount,
) -> bool {
    let fee = fee_paid(sweep, value);
    fee.to_sat() as f64 >= to_beat.to_sat() as f64 + increment * sweep.vsize() as f64
        && sat_per_kvb(fee, sweep.vsize()) > sat_per_kvb(pending_paid, pending.vsize())
}

/// A feerate in sat/kvB rounded down, as Bitcoin Core up to 29 compares a
/// replacement with what it replaces: a longer signature can leave a higher
/// fee at a lower feerate, and two rates a hair apart can tie. Core 30 and
/// later compare the exact rates, so a rate higher here is higher there too.
fn sat_per_kvb(fee: Amount, vsize: usize) -> u64 {
    fee.to_sat() * 1000 / vsize as u64
}

/// Whether `recorded`, our spend of an HTLC, goes out to replace `pending`,
/// an older spend of ours the node holds instead, as after a bump the node
/// took and later dropped: when a swap holds the recorded spend's output and
/// the recorded one replaces the older by the node's rules. The
/// older one's output is then held like any replaced output, settled once
/// the recorded spend is sent, and must be unspent. Checked before
/// `plan_spend`. `None` when that last lookup fails: the record must not
/// move on a failed lookup, so the caller sends nothing that pass.
fn replaces_for_a_holder<M: Maker>(
    maker: &Arc<M>,
    hold: &mut ReplacementHold<'_, M>,
    recorded: &bitcoin::Transaction,
    pending: &bitcoin::Transaction,
    value: Amount,
) -> Option<bool> {
    let paid = fee_paid(pending, value);
    let increment = maker.htlc_replacement_increment();
    if !replaces_spend(recorded, value, increment, pending, paid, paid)
        || hold.take(&OutPoint::new(recorded.compute_txid(), 0))
    {
        return Some(false);
    }
    // The hold comes first, as for any replacement, so a swap's funding
    // sent just before it still reads as a spend.
    let older = OutPoint::new(pending.compute_txid(), 0);
    if !hold.take(&older) {
        return Some(false);
    }
    maker.is_output_unspent(&older).ok()
}

/// The rate at which `build` makes `tx` again, from the fee `tx` pays, or
/// `None` when no rate does. A fee divided back into a rate can round up by a
/// satoshi, so half a satoshi less is tried too.
fn rate_rebuilding(
    build: impl Fn(f64) -> Result<bitcoin::Transaction, MakerError>,
    tx: &bitcoin::Transaction,
    value: Amount,
) -> Option<f64> {
    let fee = fee_paid(tx, value).to_sat() as f64;
    [fee, fee - 0.5]
        .iter()
        .map(|sats| sats / SPEND_TX_VSIZE as f64)
        .find(|rate| build(*rate).is_ok_and(|built| built.compute_txid() == tx.compute_txid()))
}

/// The rate `tx` pays: `rate`, or the floor when the dust fallback stood in
/// for it, so a record never claims a rate its spend did not pay.
fn rate_paid(tx: &bitcoin::Transaction, value: Amount, rate: f64) -> f64 {
    match fee_at_rate_sats(SPEND_TX_VSIZE, rate) {
        Some(asked) if fee_paid(tx, value).to_sat() >= asked => rate,
        _ => SPEND_FEE_RATE,
    }
}

/// A hold on the output of a pending spend of ours while the spend is
/// replaced, so no swap claims that output in between. Released when
/// dropped.
struct ReplacementHold<'a, M: Maker> {
    maker: &'a Arc<M>,
    key: String,
    /// The outputs that leave the wallet once the spend is replaced: held
    /// under `key`, or displaced while a swap holds them.
    outputs: Vec<OutPoint>,
    /// Whether anything is reserved under `key`, to release when dropped.
    reserved: bool,
}

impl<'a, M: Maker> ReplacementHold<'a, M> {
    fn new(maker: &'a Arc<M>, swap_id: &str) -> Self {
        Self {
            maker,
            key: format!("ln-replace:{swap_id}"),
            outputs: Vec::new(),
            reserved: false,
        }
    }

    /// Holds `output`; `false` when a swap already holds it.
    fn take(&mut self, output: &OutPoint) -> bool {
        let held = self
            .maker
            .hold_for_replacement(&self.key, output)
            .unwrap_or(false);
        if held {
            self.outputs.push(*output);
            self.reserved = true;
        }
        held
    }

    /// Marks `output`, which a swap holds, to leave the wallet once the
    /// spend that created it is replaced, as a held output does. The swap
    /// keeps its reservation.
    fn displace(&mut self, output: &OutPoint) {
        self.outputs.push(*output);
    }

    /// Adds `output` to what leaves the wallet: held when no swap holds it,
    /// displaced otherwise.
    fn include(&mut self, output: &OutPoint) {
        if !self.outputs.contains(output) && !self.take(output) {
            self.displace(output);
        }
    }

    /// Keeps `output` in the wallet, as the output of the spend that stays
    /// pending. It stays held until the hold is released.
    fn keep(&mut self, output: &OutPoint) {
        self.outputs.retain(|held| held != output);
    }

    /// Releases the hold once the spend that created the output was
    /// replaced, taking the output out of the wallet in the same step and
    /// keeping it out across syncs while it is listed unconfirmed.
    fn release_replaced(mut self) {
        let outputs = std::mem::take(&mut self.outputs);
        if self.reserved || !outputs.is_empty() {
            self.reserved = false;
            self.maker.release_replacement_hold(&self.key, &outputs);
        }
    }
}

impl<M: Maker> Drop for ReplacementHold<'_, M> {
    fn drop(&mut self) {
        if self.reserved {
            self.outputs.clear();
            self.maker.release_replacement_hold(&self.key, &[]);
        }
    }
}

/// What the watchdog sends for an unconfirmed HTLC spend of ours.
#[derive(Debug, PartialEq)]
enum PlannedSpend {
    /// Send this again: the spend already pending, or the recorded one.
    Resend(bitcoin::Transaction),
    /// Send this spend at `rate`, recording it first. `replaces` is the
    /// pending spend it replaces, if any.
    New {
        tx: bitcoin::Transaction,
        rate: f64,
        replaces: Option<bitcoin::Txid>,
    },
}

/// Decides what to send from the node's view of the HTLC. `pending` is our
/// unconfirmed spend in the mempool; `None` means nothing of ours is
/// pending, evicted or never sent, so a spend at the market rate goes out
/// once the market clears the recorded rate by the replacement step. A
/// pending spend is bumped once the market clears the rate it actually pays,
/// read from its fee, by the replacement step. Either way a spend is given
/// up only while `replaceable` says nothing builds on its output: asked with
/// the spend's txid, and whether it is pending.
fn plan_spend(
    build: impl Fn(f64) -> Result<bitcoin::Transaction, MakerError>,
    value: Amount,
    built_at: f64,
    market: f64,
    increment: f64,
    pending: Option<bitcoin::Transaction>,
    replaceable: impl FnOnce(bitcoin::Txid, bool) -> bool,
) -> Result<PlannedSpend, MakerError> {
    let Some(pending) = pending else {
        let recorded = build(built_at)?;
        if market >= built_at + increment {
            let tx = build(market)?;
            // A rate the dust fallback undoes keeps the recorded spend, and
            // so does a swap whose funding builds on the recorded spend's
            // output: a new txid would leave that funding spending nothing.
            if fee_paid(&tx, value) > fee_paid(&recorded, value)
                && replaceable(recorded.compute_txid(), false)
            {
                let rate = rate_paid(&tx, value, market);
                return Ok(PlannedSpend::New {
                    tx,
                    rate,
                    replaces: None,
                });
            }
        }
        return Ok(PlannedSpend::Resend(recorded));
    };
    let paid = fee_paid(&pending, value);
    let paying = paid.to_sat() as f64 / SPEND_TX_VSIZE as f64;
    if market < paying + increment {
        return Ok(PlannedSpend::Resend(pending));
    }
    let txid = pending.compute_txid();
    if !replaceable(txid, true) {
        return Ok(PlannedSpend::Resend(pending));
    }
    let tx = build(market)?;
    // The node takes the bump only if it pays more per vbyte than the
    // pending spend.
    if sat_per_kvb(fee_paid(&tx, value), tx.vsize()) <= sat_per_kvb(paid, pending.vsize()) {
        return Ok(PlannedSpend::Resend(pending));
    }
    let rate = rate_paid(&tx, value, market);
    Ok(PlannedSpend::New {
        tx,
        rate,
        replaces: Some(txid),
    })
}

/// A swap-out HTLC as the watcher's answer describes it.
#[derive(Debug, PartialEq)]
enum HtlcWatch {
    /// Spent by this transaction.
    Spent(bitcoin::Transaction),
    /// Watched, with no spend on record.
    Unspent,
    /// The watcher has no watch on it.
    Unwatched,
}

impl HtlcWatch {
    /// `UtxoSpent` names the spend whenever one is on record, so one without
    /// it is unspent as far as the watcher knows; the refund still asks the
    /// chain. An answer the watcher could not give is an error.
    fn from_answer(answer: WatcherEvent) -> Result<Self, MakerError> {
        match answer {
            WatcherEvent::UtxoSpent {
                spending_tx: Some(tx),
                ..
            } => Ok(Self::Spent(tx)),
            WatcherEvent::UtxoSpent {
                spending_tx: None, ..
            } => Ok(Self::Unspent),
            WatcherEvent::NoOutpoint => Ok(Self::Unwatched),
            WatcherEvent::Error(e) => {
                log::warn!("watcher could not answer for a swap-out HTLC: {e}");
                Err(MakerError::General("watch request failed"))
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::maker::api::tests::compat_test_maker;
    use bitcoin::ScriptBuf;

    /// Exercise the real watchdog and Core lookup with a watcher that never
    /// learns the spend. A missing transaction or RPC error must keep the
    /// held invoice and durable swap available for the next pass.
    #[test]
    fn unseen_swap_out_claim_retries_and_settles_before_csv() {
        use crate::{
            lightning::{InvoiceParams, MockLightningBackend},
            wallet::{blockchain::BackendConnector, BackendConfig, CoreRpcConfig},
            watch_tower::{service::answering, watcher::tests::mock_core_rpc},
        };
        use bitcoin::consensus::encode::serialize_hex;
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};

        for answer in [
            WatcherEvent::UtxoSpent {
                outpoint: OutPoint::default(),
                spending_tx: None,
            },
            WatcherEvent::Error("reconciliation pending".into()),
            WatcherEvent::NoOutpoint,
        ] {
            let dir = bitcoind::tempfile::tempdir().unwrap();
            let mut maker = compat_test_maker(dir.path(), vec![]);
            let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
            let preimage = swap.preimage.unwrap();
            let (outpoint, value) = swap.funding.unwrap();
            let claim = swap
                .htlc
                .create_hashlock_spend(outpoint, value, &swap.privkey, &preimage, ScriptBuf::new())
                .unwrap();
            swap.preimage = None;
            if matches!(answer, WatcherEvent::Error(_)) {
                swap.funding_height = None;
            }
            let mode = Arc::new(AtomicUsize::new(0));
            let (url, _) = mock_core_rpc({
                let mode = mode.clone();
                move |method, _| match method {
                    "gettxspendingprevout" => match mode.load(Ordering::SeqCst) {
                        0 => Ok(json!([])),
                        1 => Err(json!({"code": -28, "message": "backend unavailable"})),
                        _ => Ok(json!([{"txid": outpoint.txid, "vout": outpoint.vout,
                            "spendingtxid": claim.compute_txid()}])),
                    },
                    "getrawtransaction" if mode.load(Ordering::SeqCst) == 0 => {
                        Err(json!({"code": -5, "message": "transaction unavailable"}))
                    }
                    "getrawtransaction" => {
                        let mut tx = claim.clone();
                        match mode.load(Ordering::SeqCst) {
                            2 => tx.input[0].previous_output.vout ^= 1,
                            3 => {
                                let witness: Vec<_> = tx.input[0].witness.iter().collect();
                                tx.input[0].witness = bitcoin::Witness::from_slice(&[
                                    witness[0],
                                    &[0x55; 32],
                                    witness[2],
                                ]);
                            }
                            _ => {}
                        }
                        Ok(json!(serialize_hex(&tx)))
                    }
                    "gettxout" => Ok(json!(null)),
                    "getblockcount" => Ok(json!(1)),
                    other => panic!("unexpected RPC {}", other),
                }
            });
            let watcher_fails = matches!(answer, WatcherEvent::Error(_));
            let inner = Arc::get_mut(&mut maker).unwrap();
            inner.watch_service.shutdown();
            inner.watch_service = answering(answer);
            let config = CoreRpcConfig {
                url,
                ..Default::default()
            };
            inner.wallet.write().unwrap().blockchain = crate::wallet::AnyBlockchain::CoreRPC(
                crate::wallet::CoreRPC::new(&config).unwrap(),
            );
            inner.backend = BackendConnector::new(
                BackendConfig::CoreRpc(config),
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
            );
            let ln = Arc::new(MockLightningBackend::new());
            ln.create_hold_invoice(swap.payment_hash, InvoiceParams::default())
                .unwrap();
            ln.simulate_htlc_arrival(swap.payment_hash, 40_000_000);
            let ctx = LnContext {
                ln: ln.clone(),
                router: LnEventRouter::new(ln.clone()),
            };
            let id = swap.payment_hash.to_string();
            maker.store_ln_swap(&id, swap.clone()).unwrap();
            // Drain the arrival: only settlement should release a preimage.
            while ln.poll_event().unwrap().is_some() {}
            for state in [0, 1, 2, 3] {
                mode.store(state, Ordering::SeqCst);
                let result = watchdog_resolve_swap_out(&maker, &ctx, &id, &swap);
                match state {
                    // A failed lookup falls back to the watcher's answer,
                    // which is an error only when the watcher failed.
                    1 => assert_eq!(result.is_err(), watcher_fails, "state 1: {:?}", result),
                    2 => assert!(
                        matches!(&result, Err(MakerError::General(msg))
                            if *msg == "lookup returned a different HTLC spend"),
                        "state 2: {:?}",
                        result
                    ),
                    3 => assert!(result.is_err(), "state 3: {:?}", result),
                    _ => {}
                }
                assert!(maker.get_ln_swap(&id).unwrap().is_some());
                assert!(ln.poll_event().unwrap().is_none());
                assert!(maker
                    .get_ln_swap(&id)
                    .unwrap()
                    .unwrap()
                    .refund_txid
                    .is_none());
            }
            mode.store(4, Ordering::SeqCst);
            let mut changed = swap.clone();
            changed.phase = LnMakerPhase::OutAccepted;
            maker.store_ln_swap(&id, changed).unwrap();
            watchdog_resolve_swap_out(&maker, &ctx, &id, &swap).unwrap();
            assert!(ln.poll_event().unwrap().is_none());
            assert_eq!(
                maker.get_ln_swap(&id).unwrap().unwrap().phase,
                LnMakerPhase::OutAccepted
            );
            maker.store_ln_swap(&id, swap.clone()).unwrap();
            watchdog_resolve_swap_out(&maker, &ctx, &id, &swap).unwrap();
            assert!(
                maker.get_ln_swap(&id).unwrap().is_none(),
                "unseen claim was never recovered"
            );
            assert!(
                matches!(ln.poll_event().unwrap(), Some(LnEvent::PaymentSuccessful {
                preimage: Some(p), .. }) if p == preimage)
            );
            while ln.poll_event().unwrap().is_some() {}
            // The old snapshot cannot re-settle a removed swap.
            watchdog_resolve_swap_out(&maker, &ctx, &id, &swap).unwrap();
            assert!(ln.poll_event().unwrap().is_none());
            maker.watch_service.shutdown();
        }
    }

    /// A `lightning` build whose backend is missing or unreachable must not
    /// serve while Lightning swaps are in flight, and must say why; with no
    /// swaps, or with a backend, it serves as before.
    #[test]
    fn a_maker_without_a_backend_refuses_lightning_swaps_in_flight() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let mut maker = compat_test_maker(dir.path(), vec![]);
        assert!(maker.lightning.is_none());
        // Lightning off and nothing in flight: on-chain business goes on.
        maker.refuse_unserved_ln_swaps().unwrap();

        let swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        maker
            .ln_swaps
            .lock()
            .unwrap()
            .insert(swap.payment_hash.to_string(), swap);
        let refusal = format!("{:?}", maker.refuse_unserved_ln_swaps().unwrap_err());
        assert!(refusal.contains("1 Lightning swap(s)"), "{}", refusal);
        assert!(refusal.contains("ldk_server_url is not set"), "{}", refusal);

        let inner = Arc::get_mut(&mut maker).unwrap();
        inner.ln_unavailable =
            Some("Lightning backend at https://127.0.0.1:1 is unreachable".to_string());
        let refusal = format!("{:?}", maker.refuse_unserved_ln_swaps().unwrap_err());
        assert!(refusal.contains("is unreachable"), "{}", refusal);

        let inner = Arc::get_mut(&mut maker).unwrap();
        inner.lightning = Some(Arc::new(crate::lightning::MockLightningBackend::new()));
        inner.ln_unavailable = None;
        maker.refuse_unserved_ln_swaps().unwrap();
        maker.watch_service.shutdown();
    }

    #[test]
    fn compat_lightning_pins_require_exact_direction_and_requirements() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), vec![]);
        for flow in ["ln-swap-in", "ln-swap-out"] {
            assert!(check_flow_pins(&maker, &[flow.into()], flow).is_ok());
            for pins in [
                vec![],
                vec!["taproot".into()],
                vec![flow.into(), flow.into()],
                vec![flow.into(), "future-v1".into()],
            ] {
                assert!(check_flow_pins(&maker, &pins, flow).is_err());
            }
        }
        assert!(check_flow_pins(&maker, &["ln-swap-in".into()], "ln-swap-out").is_err());
        maker.watch_service.shutdown();
        let maker = compat_test_maker(&dir.path().join("required"), vec!["future-v1".into()]);
        assert!(check_flow_pins(&maker, &["ln-swap-out".into()], "ln-swap-out").is_err());
        maker.watch_service.shutdown();
    }

    /// A drain refuses new Lightning swaps too, in both directions, since both
    /// request handlers go through this gate.
    #[test]
    fn a_draining_maker_refuses_new_lightning_swaps() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), vec![]);
        assert!(reject_if_swap_exists(&maker, "new-swap").is_ok());

        maker.start_drain();
        let reason = reject_if_swap_exists(&maker, "new-swap").unwrap_err();
        assert!(reason.contains("stopping"), "{}", reason);
        maker.watch_service.shutdown();
    }

    /// A watched HTLC with no spend on record is unspent. Read as "spent,
    /// tx not known yet", it kept the watchdog from ever refunding.
    #[test]
    fn watched_htlc_without_a_spend_is_unspent() {
        let outpoint = bitcoin::OutPoint::null();
        assert_eq!(
            HtlcWatch::from_answer(WatcherEvent::UtxoSpent {
                outpoint,
                spending_tx: None,
            })
            .unwrap(),
            HtlcWatch::Unspent
        );
        assert_eq!(
            HtlcWatch::from_answer(WatcherEvent::NoOutpoint).unwrap(),
            HtlcWatch::Unwatched
        );
        // Refunding on an answer the watcher could not give would race a
        // claim it never saw.
        assert!(HtlcWatch::from_answer(WatcherEvent::Error("not subscribed".into())).is_err());
    }

    /// A spend on record is served as spent; the chain check never sees it.
    #[test]
    fn recorded_spend_stays_spent() {
        let spend = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: Vec::new(),
        };
        assert_eq!(
            HtlcWatch::from_answer(WatcherEvent::UtxoSpent {
                outpoint: bitcoin::OutPoint::null(),
                spending_tx: Some(spend.clone()),
            })
            .unwrap(),
            HtlcWatch::Spent(spend)
        );
    }

    /// Only the refund whose txid the swap recorded is ours to send again.
    #[test]
    fn only_the_recorded_refund_is_ours() {
        let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        let spend = |lock_time| bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::from_consensus(lock_time),
            input: Vec::new(),
            output: Vec::new(),
        };
        let (refund, rival) = (spend(0), spend(1));
        assert!(!is_our_refund(&swap, &refund), "nothing recorded yet");
        swap.refund_txid = Some(refund.compute_txid());
        assert!(is_our_refund(&swap, &refund));
        assert!(!is_our_refund(&swap, &rival));
    }

    /// A fee bump replaces the current refund, but the one it replaced can
    /// still confirm, so it stays ours. A bookkeeping entry that names an
    /// older refund than the record (an older build rebuilt it) keeps both.
    #[test]
    fn replaced_refunds_stay_ours() {
        let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        let spend = |lock_time| bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::from_consensus(lock_time),
            input: Vec::new(),
            output: Vec::new(),
        };
        let (first, second, current, rival) = (spend(0), spend(1), spend(2), spend(3));
        swap.refund_txid = Some(current.compute_txid());
        swap.refund_bump = Some(LnRefundBroadcast {
            txid: second.compute_txid(),
            feerate: 3.0,
            height: 100,
            sent: true,
            refused: false,
            budget_start: 99,
            replaced: vec![first.compute_txid()],
        });
        for refund in [&first, &second, &current] {
            assert!(is_our_refund(&swap, refund));
        }
        assert!(!is_our_refund(&swap, &rival));
        assert_eq!(
            swap.refund_txids(),
            vec![
                current.compute_txid(),
                second.compute_txid(),
                first.compute_txid()
            ],
            "the current refund comes first, then newest to oldest"
        );
    }

    /// The fee schedule: a first refund at the market rate or the old fixed
    /// rate, each bump at least the BIP125 increment and the bump factor
    /// above the last, a ramp that leaves nothing below the cap at the end
    /// of the budget, and never more than the cap.
    #[test]
    fn refund_feerate_escalates_to_the_cap_within_the_budget() {
        let cap = 100.0;
        assert_eq!(refund_feerate(None, 0, None, 0.0, cap), SPEND_FEE_RATE);
        assert_eq!(refund_feerate(None, 0, Some(7.5), 0.0, cap), 7.5);
        assert_eq!(refund_feerate(None, 0, Some(500.0), 0.0, cap), cap);
        // A first refund sent late in the budget starts on the ramp.
        assert_eq!(
            refund_feerate(None, CLAIM_CONF_BUDGET / 2, None, 0.0, cap),
            cap / 4.0
        );
        // The increment dominates a low rate, the factor a higher one.
        assert_eq!(refund_feerate(Some(2.0), 0, None, 1.0, cap), 3.0);
        assert_eq!(refund_feerate(Some(10.0), 0, None, 1.0, cap), 15.0);
        assert_eq!(refund_feerate(Some(10.0), 0, Some(40.0), 1.0, cap), 40.0);
        assert_eq!(refund_feerate(Some(90.0), 0, None, 1.0, cap), cap);
        // A refund stuck every block reaches the cap by the end of the
        // budget, and each step is a valid replacement of the one before.
        let mut rate = refund_feerate(None, 0, None, 0.0, cap);
        for waited in 1..=CLAIM_CONF_BUDGET {
            let next = refund_feerate(Some(rate), waited, None, 1.0, cap);
            assert!(
                next >= rate + 1.0 || next == cap,
                "block {}: {} after {}",
                waited,
                next,
                rate
            );
            assert!(next <= cap);
            rate = next;
        }
        assert_eq!(rate, cap, "the cap is reached within the budget");
    }

    /// The cap spends at most half the HTLC on fees and never leaves a dust
    /// output, and never drops below the rate refunds were always built at.
    #[test]
    fn refund_feerate_cap_keeps_half_the_value_and_no_dust() {
        let p2wpkh = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([1; 20]));
        let cap = refund_feerate_cap(Amount::from_sat(40_000), &p2wpkh);
        assert_eq!(cap, (20_000 / SPEND_TX_VSIZE) as f64);
        let fee = crate::utill::fee_at_rate_sats(SPEND_TX_VSIZE, cap).unwrap();
        assert!(fee <= 20_000);
        // Below a fee of the old fixed rate, that rate still applies.
        let small = Amount::from_sat(400);
        assert_eq!(refund_feerate_cap(small, &p2wpkh), SPEND_FEE_RATE);
        // A payout with a high dust threshold: half the value would leave
        // dust, so the dust limit binds.
        let bulky = ScriptBuf::from_bytes(vec![0x51; 3_000]);
        let dust = bulky.minimal_non_dust().to_sat();
        assert!(dust > 3_000);
        let value = Amount::from_sat(dust + 1_500);
        let cap = refund_feerate_cap(value, &bulky);
        assert_eq!(cap, (1_500 / SPEND_TX_VSIZE) as f64);
        let fee = crate::utill::fee_at_rate_sats(SPEND_TX_VSIZE, cap).unwrap();
        assert!(value.to_sat() - fee >= dust);
    }

    /// A large HTLC's cap is bounded by what a node will relay, not by half
    /// its value: Core refuses a transaction above its default `maxfeerate`,
    /// so a refund priced past it would never broadcast. The smallest real
    /// refund (P2WPKH payout, shortest locktime) built at the ceiling stays
    /// under that limit, and the bump ramp reaches the ceiling but never
    /// passes it.
    #[test]
    fn refund_feerate_cap_stays_under_the_broadcast_limit() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let timelock_privkey = SecretKey::from_slice(&[0x21; 32]).unwrap();
        let timelock_pubkey = bitcoin::PublicKey::new(timelock_privkey.public_key(&secp));
        let (hashlock_pubkey, _) = generate_keypair();
        let preimage = Preimage([0x34; 32]);
        let p2wpkh = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([1; 20]));
        let value = Amount::from_btc(0.1).unwrap();
        let cap = refund_feerate_cap(value, &p2wpkh);
        assert_eq!(cap, REFUND_FEERATE_CEILING);
        assert!(cap < (value.to_sat() / REFUND_FEE_CAP_DIVISOR / SPEND_TX_VSIZE) as f64);

        for locktime in [1, MAX_SWAP_OUT_LOCKTIME] {
            let htlc = SwapHtlc::new_swap_out(
                &hashlock_pubkey,
                &timelock_pubkey,
                &preimage.payment_hash(),
                &Hash160::from_byte_array([9; 20]),
                locktime,
            );
            let outpoint = OutPoint::new(bitcoin::Txid::from_byte_array([5; 32]), 0);
            let refund = htlc
                .create_timelock_spend_at(outpoint, value, &timelock_privkey, p2wpkh.clone(), cap)
                .unwrap();
            let fee = (value - refund.output[0].value).to_sat() as f64;
            let real = fee / refund.vsize() as f64;
            assert!(
                real < BROADCAST_MAX_FEERATE,
                "a refund at the cap pays {real} sat/vB over {} vB",
                refund.vsize()
            );
        }

        // The ramp climbs to the ceiling and stops there; at it, no further
        // replacement is offered, so the refund at the ceiling is kept.
        let increment = MIN_RELAY_FEE_RATE;
        let mut rate = refund_feerate(None, 0, None, increment, cap);
        for waited in 1..=CLAIM_CONF_BUDGET + 2 {
            let next = refund_feerate(Some(rate), waited, Some(50_000.0), increment, cap);
            assert!(next <= cap, "{} passed the cap {}", next, cap);
            if next < rate + increment {
                assert_eq!(rate, cap, "the ramp stalled below the cap at {}", rate);
                continue;
            }
            rate = next;
        }
        assert_eq!(rate, cap);
    }

    /// A swap-out refund signals BIP125 replaceability, so a bump can
    /// replace it, and its real size is within the size its fee is priced
    /// on, so the feerate it names is a floor. Different feerates give
    /// different, conflicting refunds; the same feerate the same one.
    #[test]
    fn swap_out_refund_is_replaceable_and_priced_on_an_upper_bound_size() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let timelock_privkey = SecretKey::from_slice(&[0x21; 32]).unwrap();
        let timelock_pubkey = bitcoin::PublicKey::new(timelock_privkey.public_key(&secp));
        let (hashlock_pubkey, _) = generate_keypair();
        let preimage = Preimage([0x34; 32]);
        let htlc = SwapHtlc::new_swap_out(
            &hashlock_pubkey,
            &timelock_pubkey,
            &preimage.payment_hash(),
            &Hash160::from_byte_array([9; 20]),
            MAX_SWAP_OUT_LOCKTIME,
        );
        let outpoint = OutPoint::new(bitcoin::Txid::from_byte_array([5; 32]), 0);
        let value = Amount::from_sat(40_000);
        // The largest standard payout: P2TR.
        let destination =
            ScriptBuf::new_p2tr_tweaked(bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(
                timelock_pubkey.inner.x_only_public_key().0,
            ));
        let build = |rate| {
            htlc.create_timelock_spend_at(
                outpoint,
                value,
                &timelock_privkey,
                destination.clone(),
                rate,
            )
            .unwrap()
        };
        let (low, high) = (build(2.0), build(10.0));
        assert!(low.is_explicitly_rbf() && high.is_explicitly_rbf());
        assert!(low.vsize() as u64 <= SPEND_TX_VSIZE, "{} vB", low.vsize());
        assert_ne!(low.compute_txid(), high.compute_txid());
        assert_eq!(low.input[0].previous_output, high.input[0].previous_output);
        assert_eq!(build(10.0), high, "a rebuild is the same refund");
        assert_eq!(
            value - high.output[0].value,
            Amount::from_sat(10 * SPEND_TX_VSIZE)
        );
    }

    /// The bookkeeping persists beside the record; a store written before it
    /// existed still loads, with none, and an entry missing the fields added
    /// with defaults still loads too.
    #[test]
    fn refund_bookkeeping_round_trips_and_old_stores_load() {
        let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        let bump = LnRefundBroadcast {
            txid: bitcoin::Txid::from_byte_array([7; 32]),
            feerate: 4.5,
            height: 812_400,
            sent: true,
            refused: false,
            budget_start: 812_399,
            replaced: vec![bitcoin::Txid::from_byte_array([6; 32])],
        };
        swap.refund_txid = Some(bump.txid);
        swap.refund_bump = Some(bump.clone());
        let bytes = serde_cbor::to_vec(&bump).unwrap();
        let restored = LnMakerSwap::from_record(
            swap.to_record(),
            Some(serde_cbor::from_slice(&bytes).unwrap()),
        );
        assert_eq!(restored.refund_bump, Some(bump.clone()));
        assert_eq!(restored.refund_txids().len(), 2);
        // An entry without `sent`, `refused` and `replaced`.
        #[derive(serde::Serialize)]
        struct Minimal {
            txid: bitcoin::Txid,
            feerate: f64,
            height: u32,
            budget_start: u32,
        }
        let minimal = serde_cbor::to_vec(&Minimal {
            txid: bump.txid,
            feerate: bump.feerate,
            height: bump.height,
            budget_start: bump.budget_start,
        })
        .unwrap();
        let loaded: LnRefundBroadcast = serde_cbor::from_slice(&minimal).unwrap();
        assert!(!loaded.sent && !loaded.refused && loaded.replaced.is_empty());
        // Such an entry was recorded, but nothing says it was ever tried, so
        // it is sent as it is before any replacement.
        assert!(!loaded.missed_a_block(bump.height + 1), "never tried");
        // A refused entry round-trips as refused, and is due a replacement.
        let refused = LnRefundBroadcast {
            sent: false,
            refused: true,
            replaced: Vec::new(),
            ..bump.clone()
        };
        let loaded: LnRefundBroadcast =
            serde_cbor::from_slice(&serde_cbor::to_vec(&refused).unwrap()).unwrap();
        assert_eq!(loaded, refused);
        assert!(loaded.missed_a_block(bump.height + 1), "refused");
    }

    /// A refund is replaced once it has had a block to confirm in: it was in
    /// the mempool, or the node refused it, the first refund included. Only
    /// one recorded but never tried (a crash before the broadcast) has missed
    /// nothing, and is sent as it is first.
    #[test]
    fn a_sent_or_refused_refund_misses_a_block() {
        let mut bump = LnRefundBroadcast {
            txid: bitcoin::Txid::from_byte_array([7; 32]),
            feerate: 2.0,
            height: 100,
            sent: false,
            refused: false,
            budget_start: 100,
            replaced: Vec::new(),
        };
        assert!(!bump.missed_a_block(101), "recorded, never tried");
        bump.sent = true;
        assert!(!bump.missed_a_block(100), "no block yet");
        assert!(bump.missed_a_block(101));
        bump.sent = false;
        bump.refused = true;
        assert!(!bump.missed_a_block(100), "refused, no block yet");
        assert!(
            bump.missed_a_block(101),
            "a refused first refund is replaced, not retried forever"
        );
        bump.replaced.push(bitcoin::Txid::from_byte_array([6; 32]));
        assert!(bump.missed_a_block(101), "a refused bump is bumped again");
        bump.refused = false;
        assert!(
            !bump.missed_a_block(101),
            "a bump recorded but never tried is sent first"
        );
    }

    /// What a [`refund_rpc_maker`] node does, shared with its mock RPC.
    struct RefundRpc {
        /// Whether `sendrawtransaction` accepts.
        accept: bool,
        /// The tip `getblockcount` answers.
        tip: Arc<std::sync::atomic::AtomicU64>,
        /// How many `sendrawtransaction` calls arrived.
        sends: Arc<std::sync::atomic::AtomicUsize>,
    }

    /// A maker on a mock Core RPC that refuses (or, with `accept`, takes)
    /// every broadcast, has no fee estimate and answers `tip` for the tip,
    /// holding a funded swap-out with a payout script. Returns the swap id.
    fn refund_rpc_maker(
        accept: bool,
        tip: u64,
    ) -> (
        bitcoind::tempfile::TempDir,
        Arc<MakerServer>,
        RefundRpc,
        String,
    ) {
        use crate::{wallet::CoreRpcConfig, watch_tower::watcher::tests::mock_core_rpc};
        use serde_json::json;
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

        let dir = bitcoind::tempfile::tempdir().unwrap();
        let mut maker = compat_test_maker(dir.path(), vec![]);
        let rpc = RefundRpc {
            accept,
            tip: Arc::new(AtomicU64::new(tip)),
            sends: Arc::new(AtomicUsize::new(0)),
        };
        let (url, _) = mock_core_rpc({
            let (sends, tip) = (rpc.sends.clone(), rpc.tip.clone());
            move |method, _| match method {
                "sendrawtransaction" => {
                    sends.fetch_add(1, Ordering::SeqCst);
                    if accept {
                        Ok(json!("00".repeat(32)))
                    } else {
                        Err(json!({"code": -26, "message": "mempool min fee not met"}))
                    }
                }
                "getblockcount" => Ok(json!(tip.load(Ordering::SeqCst))),
                "getrawtransaction" => Err(json!({"code": -5, "message": "not indexed"})),
                "estimatesmartfee" => Ok(json!({"errors": ["Insufficient data"], "blocks": 0})),
                other => Err(json!({ "code": -32601, "message": format!("unexpected {}", other) })),
            }
        });
        let config = CoreRpcConfig {
            url,
            ..Default::default()
        };
        Arc::get_mut(&mut maker)
            .unwrap()
            .wallet
            .write()
            .unwrap()
            .blockchain =
            crate::wallet::AnyBlockchain::CoreRPC(crate::wallet::CoreRPC::new(&config).unwrap());

        let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        swap.payout_script = Some(ScriptBuf::new_p2wpkh(
            &bitcoin::WPubkeyHash::from_byte_array([1; 20]),
        ));
        let id = swap.payment_hash.to_string();
        maker.store_ln_swap(&id, swap).unwrap();
        (dir, maker, rpc, id)
    }

    /// A sent refund's block clock runs from the tip read before the send.
    /// A block mined while the send was under way that left the refund out
    /// is a block it missed: reading the tip after the send would hide it,
    /// and cost the refund a block before its replacement.
    #[test]
    fn a_sent_refund_counts_from_the_tip_before_the_send() {
        use std::sync::atomic::Ordering;
        let (_dir, maker, rpc, id) = refund_rpc_maker(true, 100);
        let swap = maker.get_ln_swap(&id).unwrap().unwrap();
        let (outpoint, value) = swap.funding.unwrap();
        assert!(rpc.accept);
        // The block arrives during the send: the node already reports it.
        rpc.tip.store(101, Ordering::SeqCst);
        send_swap_out_refund(&maker, &id, swap, outpoint, value, 100).unwrap();
        let bump = maker
            .get_ln_swap(&id)
            .unwrap()
            .unwrap()
            .refund_bump
            .unwrap();
        assert_eq!(rpc.sends.load(Ordering::SeqCst), 1);
        assert!(bump.sent);
        assert_eq!(bump.height, 100, "the clock started after the send");
        assert!(bump.missed_a_block(101), "the block mined during the send");
        maker.watch_service.shutdown();
    }

    /// The watchdog builds its refund on a snapshot taken before its chain
    /// reads. An authorization recorded in that window must survive the
    /// refund's writes, both the record before the send and the one after
    /// it; only the refund fields come from the snapshot.
    #[test]
    fn a_refund_keeps_an_authorization_recorded_meanwhile() {
        for accept in [false, true] {
            let (_dir, maker, _rpc, id) = refund_rpc_maker(accept, 100);
            let snapshot = maker.get_ln_swap(&id).unwrap().unwrap();
            let (outpoint, value) = snapshot.funding.unwrap();
            let mut authorized = snapshot.clone();
            authorized.authorized_height = Some(90);
            maker.store_ln_swap(&id, authorized).unwrap();

            send_swap_out_refund(&maker, &id, snapshot, outpoint, value, 100).unwrap();
            let stored = maker.get_ln_swap(&id).unwrap().unwrap();
            let bump = stored.refund_bump.clone().unwrap();
            assert_eq!(stored.refund_txid, Some(bump.txid));
            assert!(bump.sent == accept && bump.refused != accept, "{:?}", bump);
            assert_eq!(
                stored.authorized_height,
                Some(90),
                "the refund erased the authorization (send accepted: {})",
                accept
            );
            let wallet = maker.wallet.read().unwrap();
            let record = &wallet.store.ln_maker_swaps[&id];
            assert_eq!(record.authorized_height, Some(90));
            assert_eq!(record.refund_txid, Some(bump.txid));
            assert_eq!(wallet.store.ln_maker_refunds.get(&id), Some(&bump));
            drop(wallet);
            maker.watch_service.shutdown();
        }
    }

    /// A refund recorded above the fee cap -- by an older build that priced
    /// it without the broadcast ceiling -- is one a node at its default
    /// `maxfeerate` refuses on every pass. The next block must rebuild it at
    /// the cap rather than send the same thing again, keeping the refused
    /// txid as ours in case it reached the network after all.
    #[test]
    fn a_refund_recorded_above_the_cap_is_rebuilt_at_it() {
        use std::sync::atomic::Ordering;
        let (_dir, maker, rpc, id) = refund_rpc_maker(false, 100);
        let sends = rpc.sends.clone();
        let (outpoint, value) = maker.get_ln_swap(&id).unwrap().unwrap().funding.unwrap();
        let stored = |maker: &Arc<MakerServer>| maker.get_ln_swap(&id).unwrap().unwrap();

        // Tip 100: a first refund, which also fixes the payout script the
        // cap is measured against.
        send_swap_out_refund(&maker, &id, stored(&maker), outpoint, value, 100).unwrap();
        let first = stored(&maker).refund_bump.unwrap();
        let destination = stored(&maker)
            .payout_script
            .clone()
            .expect("the payout script is on record");
        let cap = refund_feerate_cap(value, &destination);
        assert!(first.feerate <= cap, "{:?} is already above {}", first, cap);

        // Put the record above the cap, as a build without the ceiling left
        // it, and let a block pass with it refused. Refused, not sent: a node
        // at its default `maxfeerate` never took this one, which is what
        // leaves nothing in a mempool to abandon by rebuilding lower.
        let mut above = stored(&maker);
        if let Some(bump) = above.refund_bump.as_mut() {
            bump.feerate = cap + 1_000.0;
            bump.sent = false;
        }
        maker.store_ln_swap(&id, above).unwrap();
        let before = sends.load(Ordering::SeqCst);

        // Tip 101: rebuilt, and at the cap.
        send_swap_out_refund(&maker, &id, stored(&maker), outpoint, value, 101).unwrap();
        let swap = stored(&maker);
        let rebuilt = swap.refund_bump.clone().unwrap();
        assert_eq!(
            rebuilt.feerate, cap,
            "an above-cap refund was kept at {} instead of the {} cap",
            rebuilt.feerate, cap
        );
        assert_eq!(swap.refund_txid, Some(rebuilt.txid));
        assert!(
            rebuilt.replaced.contains(&first.txid),
            "the refused txid must stay known: {:?}",
            rebuilt
        );
        assert_eq!(sends.load(Ordering::SeqCst), before + 1);
        maker.watch_service.shutdown();
    }

    /// The same record, but accepted: a refund above the cap that a node took
    /// before this build existed is in a mempool, and a rebuild at the cap
    /// pays less than it does, so it could not replace it. Keeping it is the
    /// only thing that keeps a live refund alive.
    #[test]
    fn a_refund_accepted_above_the_cap_is_kept_not_repriced() {
        use std::sync::atomic::Ordering;
        // `accept`: this node takes the refund, so the record's own `sent`
        // is the real thing and not a fixture's claim.
        let (_dir, maker, rpc, id) = refund_rpc_maker(true, 100);
        let sends = rpc.sends.clone();
        let (outpoint, value) = maker.get_ln_swap(&id).unwrap().unwrap().funding.unwrap();
        let stored = |maker: &Arc<MakerServer>| maker.get_ln_swap(&id).unwrap().unwrap();

        send_swap_out_refund(&maker, &id, stored(&maker), outpoint, value, 100).unwrap();
        let first = stored(&maker).refund_bump.unwrap();
        assert!(first.sent, "the node accepted it: {:?}", first);
        let destination = stored(&maker)
            .payout_script
            .clone()
            .expect("the payout script is on record");
        let cap = refund_feerate_cap(value, &destination);

        // Just above the cap, as a build without the ceiling left it: the
        // transaction too, not only the figure, so the record is one that
        // could really have existed. A feerate the value cannot pay could
        // not, which is why the step over the cap is a small one.
        let mut above = stored(&maker);
        let unrelayable = above
            .htlc
            .create_timelock_spend_at(outpoint, value, &above.privkey, destination, cap + 1.0)
            .expect("a feerate one step over the cap is still payable");
        above.refund_txid = Some(unrelayable.compute_txid());
        if let Some(bump) = above.refund_bump.as_mut() {
            bump.feerate = cap + 1.0;
            bump.txid = unrelayable.compute_txid();
        }
        maker.store_ln_swap(&id, above).unwrap();
        let before = sends.load(Ordering::SeqCst);

        // Tip 101: the block passed, and the refund stays as it is.
        send_swap_out_refund(&maker, &id, stored(&maker), outpoint, value, 101).unwrap();
        let swap = stored(&maker);
        let kept = swap.refund_bump.clone().unwrap();
        assert_eq!(
            kept.feerate,
            cap + 1.0,
            "an accepted refund was repriced from {} to {}",
            cap + 1.0,
            kept.feerate
        );
        assert_eq!(
            swap.refund_txid,
            Some(unrelayable.compute_txid()),
            "the accepted refund must stay the recorded one"
        );
        assert!(
            kept.replaced.is_empty(),
            "nothing replaced it, so nothing is on that list: {:?}",
            kept
        );
        assert_eq!(
            sends.load(Ordering::SeqCst),
            before + 1,
            "the refund we have is sent again"
        );
        maker.watch_service.shutdown();
    }

    /// A first refund the node refuses (its fee below the mempool floor,
    /// say) is replaced at a higher feerate once a block has passed, rather
    /// than rebuilt at the same feerate and refused again every block. A
    /// refund recorded but never tried is still sent as it is first.
    #[test]
    fn a_refused_first_refund_is_bumped_after_the_next_block() {
        use std::sync::atomic::Ordering;
        let (_dir, maker, rpc, id) = refund_rpc_maker(false, 100);
        let sends = rpc.sends.clone();
        let (outpoint, value) = maker.get_ln_swap(&id).unwrap().unwrap().funding.unwrap();
        let stored = |maker: &Arc<MakerServer>| maker.get_ln_swap(&id).unwrap().unwrap();

        // Tip 100: the first refund is recorded, tried and refused.
        send_swap_out_refund(&maker, &id, stored(&maker), outpoint, value, 100).unwrap();
        let first = stored(&maker).refund_bump.unwrap();
        assert_eq!(sends.load(Ordering::SeqCst), 1);
        assert!(!first.sent && first.refused, "{:?}", first);
        assert_eq!(first.height, 100);

        // Still tip 100: no block has passed, so the same refund is retried.
        send_swap_out_refund(&maker, &id, stored(&maker), outpoint, value, 100).unwrap();
        assert_eq!(stored(&maker).refund_bump.unwrap(), first);
        assert_eq!(sends.load(Ordering::SeqCst), 2);

        // Tip 101: a block passed with the refund refused, so it is replaced
        // at a higher feerate, and the refused one stays on record as ours.
        send_swap_out_refund(&maker, &id, stored(&maker), outpoint, value, 101).unwrap();
        let swap = stored(&maker);
        let second = swap.refund_bump.clone().unwrap();
        assert!(
            second.feerate > first.feerate,
            "a refused first refund was rebuilt at {} sat/vB after a block, not above {}",
            second.feerate,
            first.feerate
        );
        assert_ne!(second.txid, first.txid);
        assert_eq!(swap.refund_txid, Some(second.txid));
        assert_eq!(second.replaced, vec![first.txid]);
        assert!(second.refused && second.height == 101, "{:?}", second);

        // A refund recorded but never tried (a crash before the broadcast)
        // is sent as it is, even blocks later, a replacement included.
        let mut crashed = swap;
        if let Some(bump) = crashed.refund_bump.as_mut() {
            bump.refused = false;
        }
        maker.store_ln_swap(&id, crashed).unwrap();
        send_swap_out_refund(&maker, &id, stored(&maker), outpoint, value, 105).unwrap();
        let retried = stored(&maker).refund_bump.unwrap();
        assert_eq!(retried.txid, second.txid, "an untried refund was replaced");
        assert!(retried.refused && retried.height == 105, "{:?}", retried);
        maker.watch_service.shutdown();
    }

    pub(crate) fn sample_swap(direction: LnDirection, phase: LnMakerPhase) -> LnMakerSwap {
        let preimage = Preimage([0x33; 32]);
        let (branch_pubkey, branch_privkey) = generate_keypair();
        let (other_pubkey, _) = generate_keypair();
        LnMakerSwap {
            direction,
            phase,
            payment_hash: preimage.payment_hash(),
            amount: Amount::from_sat(40_000),
            fee: Amount::from_sat(501),
            locktime: 60,
            min_confirmations: 1,
            htlc: SwapHtlc::new(&branch_pubkey, &other_pubkey, &preimage.payment_hash(), 60),
            privkey: branch_privkey,
            invoice: "lnbcrt-test".to_string(),
            preimage: Some(preimage),
            refund_txid: None,
            refund_bump: None,
            sweep_feerate: None,
            accepted_height: Some(812_000),
            payout_script: None,
            funding: Some((OutPoint::default(), Amount::from_sat(40_000))),
            funding_height: Some(812_345),
            claim_deadline: None,
            auth_secret: None,
            authorized_height: None,
            updated_at: Instant::now(),
        }
    }

    /// A record written before sweeps were priced has no sweep feerate and
    /// reads as built at the fixed rate.
    #[test]
    fn record_without_a_sweep_feerate_reads_as_built_at_the_fixed_rate() {
        let mut swap = sample_swap(LnDirection::SwapIn, LnMakerPhase::InSwept);
        swap.sweep_feerate = Some(20.0);
        let serde_cbor::Value::Map(mut fields) =
            serde_cbor::value::to_value(swap.to_record()).unwrap()
        else {
            panic!("a record serializes as a map");
        };
        assert!(fields
            .remove(&serde_cbor::Value::Text("sweep_feerate".to_string()))
            .is_some());
        let restored = LnMakerSwap::from_record(
            serde_cbor::value::from_value(serde_cbor::Value::Map(fields)).unwrap(),
            None,
        );
        assert_eq!(restored.sweep_feerate, None);
    }

    /// A refund of the sample swap's HTLC at `rate`, holding `value`.
    fn refund_at(swap: &LnMakerSwap, value: Amount, rate: f64) -> bitcoin::Transaction {
        let (outpoint, _) = swap.funding.unwrap();
        let p2wpkh = ScriptBuf::from_bytes([&[0x00, 0x14][..], &[0x07; 20]].concat());
        spend_at_estimate(rate, value, value, |rate| {
            swap.htlc
                .create_timelock_spend_at(outpoint, value, &swap.privkey, p2wpkh.clone(), rate)
        })
        .unwrap()
        .0
    }

    #[test]
    fn nothing_pending_goes_out_at_the_market_rate_never_below_the_record() {
        let swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        let value = Amount::from_sat(40_000);
        let build = |rate| Ok(refund_at(&swap, value, rate));
        let free = |_: bitcoin::Txid, pending: bool| {
            assert!(!pending, "nothing is pending");
            true
        };
        match plan_spend(build, value, 10.0, 40.0, 1.0, None, free).unwrap() {
            PlannedSpend::New { tx, rate, replaces } => {
                assert_eq!(rate, 40.0);
                assert_eq!(replaces, None);
                assert_eq!(fee_paid(&tx, value), Amount::from_sat(6_000));
            }
            other => panic!("expected a new spend, got {:?}", other),
        }
        assert_eq!(
            plan_spend(build, value, 10.0, 5.0, 1.0, None, free).unwrap(),
            PlannedSpend::Resend(refund_at(&swap, value, 10.0))
        );
    }

    /// A spend evicted from the mempool can still have a swap's funding
    /// built on its output, waiting on signatures. Rebuilt at a new rate it
    /// would get a new txid and leave that funding spending nothing, so it
    /// is resent as recorded.
    #[test]
    fn an_evicted_spend_a_swap_builds_on_is_resent_as_recorded() {
        let swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        let value = Amount::from_sat(40_000);
        let build = |rate| Ok(refund_at(&swap, value, rate));
        let recorded = refund_at(&swap, value, 10.0);
        let asked = std::cell::Cell::new(None);
        assert_eq!(
            plan_spend(build, value, 10.0, 40.0, 1.0, None, |txid, pending| {
                asked.set(Some((txid, pending)));
                false
            })
            .unwrap(),
            PlannedSpend::Resend(recorded.clone())
        );
        assert_eq!(asked.get(), Some((recorded.compute_txid(), false)));
    }

    /// The taker signs its refund and can add inputs of its own, so the fee
    /// it pays comes from all of them, never from the HTLC alone.
    #[test]
    fn a_taker_refund_is_priced_from_every_input() {
        let htlc = OutPoint::new(bitcoin::Txid::from_byte_array([0x11; 32]), 0);
        let extra = OutPoint::new(bitcoin::Txid::from_byte_array([0x22; 32]), 1);
        let paying = |outputs: &[u64]| bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: [htlc, extra]
                .iter()
                .map(|spent| bitcoin::TxIn {
                    previous_output: *spent,
                    ..Default::default()
                })
                .collect(),
            output: outputs
                .iter()
                .map(|sat| bitcoin::TxOut {
                    value: Amount::from_sat(*sat),
                    script_pubkey: ScriptBuf::new(),
                })
                .collect(),
        };
        let value = Amount::from_sat(40_500);
        let funding = |sats: &[u64]| bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: sats
                .iter()
                .map(|sat| bitcoin::TxOut {
                    value: Amount::from_sat(*sat),
                    script_pubkey: ScriptBuf::new(),
                })
                .collect(),
        };
        let read = |txid: &bitcoin::Txid| (*txid == extra.txid).then(|| funding(&[7, 10_000]));
        // Against the HTLC alone it reads as paying nothing.
        let refund = paying(&[48_500]);
        assert_eq!(fee_paid(&refund, value), Amount::ZERO);
        assert_eq!(
            refund_fee(&refund, htlc, value, read),
            Some(Amount::from_sat(2_000))
        );
        // An input that cannot be read leaves the fee unknown, not zero.
        assert_eq!(refund_fee(&refund, htlc, value, |_| None), None);
        // Outputs past what the inputs hold, or past any amount.
        assert_eq!(refund_fee(&paying(&[60_000]), htlc, value, read), None);
        let overflowing = paying(&[u64::MAX, 1]);
        assert_eq!(refund_fee(&overflowing, htlc, value, read), None);
        assert_eq!(fee_paid(&overflowing, value), Amount::ZERO);
        // Inputs from more transactions than it reads leave the fee unknown,
        // and one transaction is read once however many inputs it funds.
        let mut wide = paying(&[1_000]);
        wide.input = (0..=MAX_REFUND_FUNDING_READS as u8)
            .map(|n| bitcoin::TxIn {
                previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([n; 32]), 0),
                ..Default::default()
            })
            .collect();
        let reads = std::cell::Cell::new(0);
        let any = |_: &bitcoin::Txid| {
            reads.set(reads.get() + 1);
            Some(funding(&[1_000]))
        };
        assert_eq!(refund_fee(&wide, htlc, value, any), None);
        assert_eq!(reads.get(), MAX_REFUND_FUNDING_READS);
        let mut shared = paying(&[1_000]);
        shared.input = (0..4)
            .map(|vout| bitcoin::TxIn {
                previous_output: OutPoint::new(extra.txid, vout),
                ..Default::default()
            })
            .collect();
        reads.set(0);
        assert_eq!(
            refund_fee(&shared, htlc, value, |_| {
                reads.set(reads.get() + 1);
                Some(funding(&[500; 4]))
            }),
            Some(Amount::from_sat(1_000))
        );
        assert_eq!(reads.get(), 1);
    }

    /// A pending spend's rate is found again from its fee, rounding
    /// included, so the record can follow what is in the mempool.
    #[test]
    fn a_pending_spends_rate_is_found_from_its_fee() {
        let swap = sample_swap(LnDirection::SwapIn, LnMakerPhase::InSwept);
        let value = Amount::from_sat(40_000);
        let build = |rate| Ok(sweep_at(&swap, value, rate));
        for rate in [2.0, 2.01, 7.0, 12.34, 40.0] {
            let tx = sweep_at(&swap, value, rate);
            let found = rate_rebuilding(build, &tx, value).expect("a rate rebuilds it");
            assert_eq!(
                sweep_at(&swap, value, found).compute_txid(),
                tx.compute_txid(),
                "rate {}",
                rate
            );
        }
    }

    /// A taker refund spread over more funding transactions than are read is
    /// still contested when its family's fee is known: that fee stands in
    /// for the refund's own, and the sweep still replaces the refund.
    #[test]
    fn a_refund_past_the_read_cap_is_contested_from_its_family_fee() {
        let swap = sample_swap(LnDirection::SwapIn, LnMakerPhase::InSwept);
        let value = Amount::from_sat(40_000);
        let (htlc, _) = swap.funding.unwrap();
        let build = |rate| Ok::<_, MakerError>(sweep_at(&swap, value, rate));
        let mut refund = refund_at(&swap, value, SPEND_FEE_RATE);
        refund.input.extend(
            (1..=MAX_REFUND_FUNDING_READS as u8 + 1).map(|n| bitcoin::TxIn {
                previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([n; 32]), 0),
                ..Default::default()
            }),
        );
        let funding = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let reads = std::cell::Cell::new(0);
        let own = refund_fee(&refund, htlc, value, |_| {
            reads.set(reads.get() + 1);
            Some(funding.clone())
        });
        assert_eq!(own, None, "17 funding transactions are past the cap");
        assert_eq!(reads.get(), MAX_REFUND_FUNDING_READS);
        // The backend reads the refund's family as paying 2,500.
        let family = Amount::from_sat(2_500);
        let (refund_paid, to_beat, family_known) = refund_bid(Some(family), own).unwrap();
        assert_eq!((refund_paid, to_beat, family_known), (family, family, true));
        let (sweep, _) = outbid_refund(
            build,
            value,
            SPEND_FEE_RATE,
            1.0,
            &refund,
            refund_paid,
            to_beat,
        )
        .unwrap()
        .expect("the HTLC affords the bid");
        let paid = fee_paid(&sweep, value).to_sat();
        assert!(paid >= family.to_sat() + sweep.vsize() as u64);
        assert!(
            paid as f64 / sweep.vsize() as f64 > family.to_sat() as f64 / refund.vsize() as f64
        );
        // With only its own fee it bids against the refund alone, and with
        // neither the contest waits a pass.
        let own = Amount::from_sat(300);
        assert_eq!(refund_bid(None, Some(own)), Some((own, own, false)));
        assert_eq!(
            refund_bid(Some(Amount::from_sat(1_800)), Some(own)),
            Some((own, Amount::from_sat(1_800), true))
        );
        assert_eq!(refund_bid(None, None), None);
    }

    #[test]
    fn a_pending_spend_is_bumped_past_the_step_while_its_output_is_unspent() {
        let swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        let value = Amount::from_sat(40_000);
        let build = |rate| Ok(refund_at(&swap, value, rate));
        let pending = refund_at(&swap, value, 10.0);
        match plan_spend(
            build,
            value,
            10.0,
            11.0,
            1.0,
            Some(pending.clone()),
            |_, _| true,
        )
        .unwrap()
        {
            PlannedSpend::New { rate, replaces, .. } => {
                assert_eq!(rate, 11.0);
                assert_eq!(replaces, Some(pending.compute_txid()));
            }
            other => panic!("expected a bump, got {:?}", other),
        }
        // Under the replacement step.
        assert_eq!(
            plan_spend(
                build,
                value,
                10.0,
                10.5,
                1.0,
                Some(pending.clone()),
                |_, _| { true }
            )
            .unwrap(),
            PlannedSpend::Resend(pending.clone())
        );
        // Something spends its output: a replacement would evict it.
        assert_eq!(
            plan_spend(
                build,
                value,
                10.0,
                40.0,
                1.0,
                Some(pending.clone()),
                |_, _| { false }
            )
            .unwrap(),
            PlannedSpend::Resend(pending)
        );
    }

    /// A bump recorded and never sent leaves the record ahead of the mempool.
    /// The pending refund's own fee decides, so the recorded bump is sent.
    #[test]
    fn a_pending_spend_is_read_by_its_fee_not_by_the_record() {
        let swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        let value = Amount::from_sat(40_000);
        let build = |rate| Ok(refund_at(&swap, value, rate));
        let sent = refund_at(&swap, value, 10.0);
        let recorded = refund_at(&swap, value, 40.0);
        match plan_spend(build, value, 40.0, 40.0, 1.0, Some(sent), |_, _| true).unwrap() {
            PlannedSpend::New { tx, .. } => assert_eq!(tx.compute_txid(), recorded.compute_txid()),
            other => panic!("expected the recorded bump, got {:?}", other),
        }
    }

    #[test]
    fn a_rate_the_dust_fallback_undoes_is_not_sent() {
        let swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        // At 6 sat/vB the output would fall under dust, so the build falls
        // back to the floor: no more fee than the spend already recorded.
        let value = Amount::from_sat(1_000);
        let build = |rate| Ok(refund_at(&swap, value, rate));
        let floor = refund_at(&swap, value, SPEND_FEE_RATE);
        assert_eq!(
            plan_spend(
                build,
                value,
                SPEND_FEE_RATE,
                6.0,
                1.0,
                None,
                |_, _| unreachable!()
            )
            .unwrap(),
            PlannedSpend::Resend(floor.clone())
        );
        assert_eq!(
            plan_spend(
                build,
                value,
                SPEND_FEE_RATE,
                6.0,
                1.0,
                Some(floor.clone()),
                |_, _| true
            )
            .unwrap(),
            PlannedSpend::Resend(floor)
        );
    }

    /// A bump one step up whose signature is a byte longer pays more in fees
    /// but less per vbyte than the pending sweep, so the node would reject it.
    #[test]
    fn a_bump_paying_less_per_vbyte_than_the_pending_spend_is_not_sent() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let mut swap = sample_swap(LnDirection::SwapIn, LnMakerPhase::InSwept);
        let branch = SecretKey::from_slice(&[0x21; 32]).unwrap();
        let other = SecretKey::from_slice(&[0x22; 32]).unwrap();
        swap.locktime = 144;
        swap.htlc = SwapHtlc::new(
            &bitcoin::PublicKey::new(branch.public_key(&secp)),
            &bitcoin::PublicKey::new(other.public_key(&secp)),
            &swap.payment_hash,
            144,
        );
        swap.privkey = branch;
        let value = Amount::from_sat(40_000);
        let build = |rate| Ok::<_, MakerError>(sweep_at(&swap, value, rate));
        let pending = sweep_at(&swap, value, 199.0);
        let bump = sweep_at(&swap, value, 200.0);
        let feerate =
            |tx: &bitcoin::Transaction| fee_paid(tx, value).to_sat() as f64 / tx.vsize() as f64;
        let observed = (
            fee_paid(&pending, value),
            pending.vsize(),
            fee_paid(&bump, value),
            bump.vsize(),
        );
        assert!(
            fee_paid(&bump, value).to_sat()
                >= fee_paid(&pending, value).to_sat() + bump.vsize() as u64
                && feerate(&bump) < feerate(&pending),
            "{:?}",
            observed
        );
        assert_eq!(
            plan_spend(
                build,
                value,
                199.0,
                200.0,
                1.0,
                Some(pending.clone()),
                |_, _| true
            )
            .unwrap(),
            PlannedSpend::Resend(pending)
        );
    }

    /// The node compares feerates in sat/kvB rounded down, so a bump paying
    /// a hair more per vbyte than the pending sweep, 19,163 sat for 137 vB
    /// against 19,023 sat for 136 vB, ties it at 139,875 sat/kvB and would be
    /// rejected.
    #[test]
    fn a_bump_tying_the_pending_spend_in_sat_per_kvb_is_not_sent() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let mut swap = sample_swap(LnDirection::SwapIn, LnMakerPhase::InSwept);
        let branch = SecretKey::from_slice(&[0x21; 32]).unwrap();
        let other = SecretKey::from_slice(&[0x22; 32]).unwrap();
        swap.locktime = 144;
        swap.htlc = SwapHtlc::new(
            &bitcoin::PublicKey::new(branch.public_key(&secp)),
            &bitcoin::PublicKey::new(other.public_key(&secp)),
            &swap.payment_hash,
            144,
        );
        swap.privkey = branch;
        let value = Amount::from_sat(40_000);
        let paying = |rate, fee| {
            let mut tx = sweep_at(&swap, value, rate);
            tx.output[0].value = value - Amount::from_sat(fee);
            tx
        };
        let pending = paying(199.0, 19_023);
        let bump = paying(200.0, 19_163);
        assert_eq!((pending.vsize(), bump.vsize()), (136, 137));
        assert_eq!(
            plan_spend(
                |_| Ok::<_, MakerError>(bump.clone()),
                value,
                199.0,
                200.0,
                1.0,
                Some(pending.clone()),
                |_, _| true
            )
            .unwrap(),
            PlannedSpend::Resend(pending)
        );
    }

    fn sweep_at(swap: &LnMakerSwap, value: Amount, rate: f64) -> bitcoin::Transaction {
        let p2wpkh = ScriptBuf::from_bytes([&[0x00, 0x14][..], &[0x07; 20]].concat());
        sweep_to(swap, value, p2wpkh, rate)
    }

    /// The sweep of the sample swap's HTLC to `payout` at `rate`, as the
    /// watchdog builds it.
    fn sweep_to(
        swap: &LnMakerSwap,
        value: Amount,
        payout: ScriptBuf,
        rate: f64,
    ) -> bitcoin::Transaction {
        let (outpoint, _) = swap.funding.unwrap();
        spend_at_estimate(rate, value, value, |rate| {
            swap.htlc.create_hashlock_spend_at(
                outpoint,
                value,
                &swap.privkey,
                &swap.preimage.unwrap(),
                payout.clone(),
                rate,
            )
        })
        .unwrap()
        .0
    }

    /// The node takes a replacement only if it pays the fees it evicts plus
    /// the incremental relay fee for its own size, and pays more per vbyte
    /// than the transaction it conflicts with.
    fn replaces(
        sweep: &bitcoin::Transaction,
        refund: &bitcoin::Transaction,
        value: Amount,
        to_beat: Amount,
    ) -> bool {
        let feerate = |tx: &bitcoin::Transaction| sat_per_kvb(fee_paid(tx, value), tx.vsize());
        fee_paid(sweep, value).to_sat() >= to_beat.to_sat() + sweep.vsize() as u64
            && feerate(sweep) > feerate(refund)
    }

    #[test]
    fn a_taker_refund_is_outbid_by_fee_and_by_feerate() {
        let swap = sample_swap(LnDirection::SwapIn, LnMakerPhase::InSwept);
        let value = Amount::from_sat(40_000);
        let build = |rate| Ok::<_, MakerError>(sweep_at(&swap, value, rate));
        // At the floor, at a high rate where the larger sweep would lose on
        // feerate with only the fee step, and with a child of the refund
        // paying 1500 sat.
        for (refund_rate, child_fee) in [(2.0, 0), (40.0, 0), (2.0, 1_500)] {
            let refund = refund_at(&swap, value, refund_rate);
            let to_beat = fee_paid(&refund, value) + Amount::from_sat(child_fee);
            let (sweep, rate) = outbid_refund(
                build,
                value,
                refund_rate,
                1.0,
                &refund,
                fee_paid(&refund, value),
                to_beat,
            )
            .unwrap()
            .expect("the HTLC can pay to outbid this refund");
            assert!(
                replaces(&sweep, &refund, value, to_beat),
                "{:?}",
                (refund_rate, child_fee, rate, sweep.vsize(), refund.vsize())
            );
            assert_eq!(sweep, sweep_at(&swap, value, rate));
        }
        // The sweep carries the preimage, so it is the larger spend, and at
        // 40 sat/vB the fee step alone loses on feerate.
        let floor = SPEND_FEE_RATE;
        assert!(sweep_at(&swap, value, floor).vsize() > refund_at(&swap, value, floor).vsize());
        let refund = refund_at(&swap, value, 40.0);
        let to_beat = fee_paid(&refund, value);
        assert!(!replaces(
            &sweep_at(&swap, value, 41.0),
            &refund,
            value,
            to_beat
        ));
        // The market rate is a floor of its own.
        let refund = refund_at(&swap, value, 2.0);
        let (_, rate) = outbid_refund(
            build,
            value,
            30.0,
            1.0,
            &refund,
            fee_paid(&refund, value),
            fee_paid(&refund, value),
        )
        .unwrap()
        .unwrap();
        assert_eq!(rate, 30.0);
    }

    /// A spend whose rate left dust paid the floor, and is recorded at the
    /// floor, so it is bumped once the market falls to a rate the HTLC
    /// affords instead of being resent at the floor for good.
    #[test]
    fn a_fallback_spend_records_the_floor_it_pays() {
        let swap = sample_swap(LnDirection::SwapIn, LnMakerPhase::InSwept);
        let value = Amount::from_sat(40_000);
        let build = |rate| Ok(sweep_at(&swap, value, rate));
        let fallback = sweep_at(&swap, value, 300.0);
        let recorded = rate_paid(&fallback, value, 300.0);
        assert_eq!(recorded, SPEND_FEE_RATE);
        assert_eq!(rate_paid(&sweep_at(&swap, value, 40.0), value, 40.0), 40.0);
        match plan_spend(build, value, recorded, 40.0, 1.0, Some(fallback), |_, _| {
            true
        })
        .unwrap()
        {
            PlannedSpend::New { rate, .. } => assert_eq!(rate, 40.0),
            other => panic!("the floor spend was not bumped: {:?}", other),
        }
    }

    /// A market rate the HTLC cannot afford does not stop the contest: the
    /// sweep goes out at the least rate that replaces the refund's family.
    #[test]
    fn an_unaffordable_market_rate_outbids_at_the_least_that_replaces() {
        let swap = sample_swap(LnDirection::SwapIn, LnMakerPhase::InSwept);
        let value = Amount::from_sat(40_000);
        let build = |rate| Ok::<_, MakerError>(sweep_at(&swap, value, rate));
        let refund = refund_at(&swap, value, SPEND_FEE_RATE);
        // The refund and a child pay 1800 sat; 300 sat/vB asks 45,000.
        let to_beat = Amount::from_sat(1_800);
        let (sweep, rate) = outbid_refund(
            build,
            value,
            300.0,
            1.0,
            &refund,
            fee_paid(&refund, value),
            to_beat,
        )
        .unwrap()
        .expect("13 sat/vB replaces the family");
        assert_eq!(rate, 13.0);
        assert_eq!(fee_paid(&sweep, value), Amount::from_sat(1_950));
        assert!(replaces(&sweep, &refund, value, to_beat));
    }

    #[test]
    fn a_refund_the_htlc_cannot_outbid_is_left_alone() {
        let swap = sample_swap(LnDirection::SwapIn, LnMakerPhase::InSwept);
        let value = Amount::from_sat(40_000);
        let build = |rate| Ok::<_, MakerError>(sweep_at(&swap, value, rate));
        let refund = refund_at(&swap, value, SPEND_FEE_RATE);
        // A child paying most of the HTLC: the rate that beats it would
        // leave dust, and the floor fallback pays less than the refund.
        // Beating 39,600 sat takes 39,750, more than the 39,706 that keeps
        // the output above dust.
        let to_beat = Amount::from_sat(39_600);
        assert_eq!(
            outbid_refund(
                build,
                value,
                SPEND_FEE_RATE,
                1.0,
                &refund,
                fee_paid(&refund, value),
                to_beat
            )
            .unwrap(),
            None
        );
    }

    /// A swept swap-in on a 144-block HTLC paying out to `payout`, recorded
    /// at `sweep_feerate`, and the taker's refund of it at `refund_rate`,
    /// pending on a mock Core. The family read gives `family`, or fails, and
    /// a send is taken when `accept`. The keys are fixed, so the sizes are
    /// too: a random key signs a byte shorter now and then. Gives the maker,
    /// the swap, the refund and what was sent.
    #[allow(clippy::type_complexity)]
    fn contested_sweep(
        path: &std::path::Path,
        payout: ScriptBuf,
        sweep_feerate: Option<f64>,
        refund_rate: f64,
        family: Option<Amount>,
        accept: bool,
    ) -> (
        Arc<MakerServer>,
        LnMakerSwap,
        bitcoin::Transaction,
        Arc<std::sync::Mutex<Vec<bitcoin::Transaction>>>,
    ) {
        use crate::{
            wallet::{blockchain::BackendConnector, BackendConfig, CoreRpcConfig},
            watch_tower::watcher::tests::mock_core_rpc,
        };
        use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
        use serde_json::json;

        let mut maker = compat_test_maker(path, vec![]);
        let mut swap = sample_swap(LnDirection::SwapIn, LnMakerPhase::InSwept);
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let branch = SecretKey::from_slice(&[0x21; 32]).unwrap();
        let other = SecretKey::from_slice(&[0x22; 32]).unwrap();
        swap.locktime = 144;
        swap.htlc = SwapHtlc::new(
            &bitcoin::PublicKey::new(branch.public_key(&secp)),
            &bitcoin::PublicKey::new(other.public_key(&secp)),
            &swap.payment_hash,
            144,
        );
        swap.privkey = branch;
        swap.payout_script = Some(payout);
        swap.sweep_feerate = sweep_feerate;
        let (outpoint, value) = swap.funding.unwrap();
        let refund = swap
            .htlc
            .create_timelock_spend_at(
                outpoint,
                value,
                &swap.privkey,
                swap.payout_script.clone().unwrap(),
                refund_rate,
            )
            .unwrap();
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (url, _) = mock_core_rpc({
            let (refund, sent) = (refund.clone(), sent.clone());
            let refund_id = json!(refund.compute_txid());
            move |method, params| match method {
                "gettxspendingprevout" => Ok(json!([{"txid": outpoint.txid,
                    "vout": outpoint.vout, "spendingtxid": refund.compute_txid()}])),
                "getrawtransaction"
                    if params.get(0) == Some(&refund_id) && params.get(1) != Some(&json!(true)) =>
                {
                    Ok(json!(serialize_hex(&refund)))
                }
                "getmempoolentry" => match family {
                    Some(fee) => Ok(json!({"fees": {"descendant": fee.to_btc()}})),
                    None => Err(json!({"code": -1, "message": "backend failed"})),
                },
                "sendrawtransaction" => {
                    let tx: bitcoin::Transaction =
                        deserialize_hex(params[0].as_str().unwrap()).unwrap();
                    let txid = tx.compute_txid();
                    sent.lock().unwrap().push(tx);
                    if accept {
                        Ok(json!(txid))
                    } else {
                        Err(json!({"code": -1, "message": "the reply was lost"}))
                    }
                }
                _ => {
                    Err(json!({"code": -5, "message": "No such mempool or blockchain transaction"}))
                }
            }
        });
        let inner = Arc::get_mut(&mut maker).unwrap();
        let config = CoreRpcConfig {
            url,
            ..Default::default()
        };
        inner.wallet.write().unwrap().blockchain =
            crate::wallet::AnyBlockchain::CoreRPC(crate::wallet::CoreRPC::new(&config).unwrap());
        inner.backend = BackendConnector::new(
            BackendConfig::CoreRpc(config),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        let id = swap.payment_hash.to_string();
        maker.store_ln_swap(&id, swap.clone()).unwrap();
        (maker, swap, refund, sent)
    }

    /// The sweep a swap holds the output of is kept when it replaces the
    /// taker's refund by the node's rules, though a bid would pay more: a
    /// 6,450 sat sweep of 149 vB replaces a 6,000 sat refund of 141 vB at a
    /// 1 sat/vB step, 301 sat over the fee rule and 0.7 sat/vB over the
    /// feerate rule, where the bid asks 6,533 sat.
    #[test]
    fn a_held_sweep_that_replaces_the_refund_is_kept() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let (maker, swap, refund, sent) = contested_sweep(
            dir.path(),
            ScriptBuf::from_bytes([&[0x51, 0x20][..], &[0x07; 32]].concat()),
            Some(43.0),
            40.0,
            Some(Amount::from_sat(6_000)),
            true,
        );
        let (_, value) = swap.funding.unwrap();
        let recorded = sweep_to(&swap, value, swap.payout_script.clone().unwrap(), 43.0);
        let to_beat = Amount::from_sat(6_000);
        assert_eq!(fee_paid(&refund, value), to_beat);
        assert_eq!(fee_paid(&recorded, value), Amount::from_sat(6_450));
        assert!(replaces(&recorded, &refund, value, to_beat));
        let build = |rate| {
            Ok::<_, MakerError>(sweep_to(
                &swap,
                value,
                swap.payout_script.clone().unwrap(),
                rate,
            ))
        };
        let (bid, _) = outbid_refund(build, value, 43.0, 1.0, &refund, to_beat, to_beat)
            .unwrap()
            .unwrap();
        assert_eq!(fee_paid(&bid, value), Amount::from_sat(6_533));
        let output = OutPoint::new(recorded.compute_txid(), 0);
        maker
            .wallet
            .write()
            .unwrap()
            .reserve_swap_locks("a-coinswap", &[output]);
        let ln = Arc::new(crate::lightning::MockLightningBackend::new());
        let ctx = LnContext {
            ln: ln.clone(),
            router: LnEventRouter::new(ln),
        };
        let id = swap.payment_hash.to_string();

        watchdog_finish_sweep(&maker, &ctx, &id, &swap).unwrap();
        assert_eq!(*sent.lock().unwrap(), vec![recorded]);
        assert_eq!(
            maker.get_ln_swap(&id).unwrap().unwrap().sweep_feerate,
            Some(43.0)
        );
        let wallet = maker.wallet.read().unwrap();
        assert!(!wallet.retired_outputs.contains(&output));
        assert!(wallet.is_swap_reserved(&output));
        drop(wallet);
        maker.watch_service.shutdown();
    }

    /// A held sweep that ties the refund in sat/kvB does not replace it, so
    /// the bid goes out and the held output leaves the wallet: a 3,015 sat
    /// sweep of 149 vB pays 20.2349 sat/vB against a 2,853 sat refund of
    /// 141 vB at 20.2340, and both are 20,234 sat/kvB. The bid pays the
    /// refund's rate and 1 sat/vB more, 3,186 sat.
    #[test]
    fn a_held_sweep_tying_the_refund_in_sat_per_kvb_gives_way_to_the_bid() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let p2tr = ScriptBuf::from_bytes([&[0x51, 0x20][..], &[0x07; 32]].concat());
        let (maker, swap, refund, sent) = contested_sweep(
            dir.path(),
            p2tr.clone(),
            Some(20.1),
            19.02,
            Some(Amount::from_sat(2_853)),
            true,
        );
        let (_, value) = swap.funding.unwrap();
        let recorded = sweep_to(&swap, value, p2tr.clone(), 20.1);
        let to_beat = Amount::from_sat(2_853);
        assert_eq!(fee_paid(&refund, value), to_beat);
        assert_eq!(fee_paid(&recorded, value), Amount::from_sat(3_015));
        assert_eq!((recorded.vsize(), refund.vsize()), (149, 141));
        assert!(!replaces(&recorded, &refund, value, to_beat));
        let build = |rate| Ok::<_, MakerError>(sweep_to(&swap, value, p2tr.clone(), rate));
        let (bid, rate) = outbid_refund(build, value, 20.1, 1.0, &refund, to_beat, to_beat)
            .unwrap()
            .unwrap();
        assert_eq!(fee_paid(&bid, value), Amount::from_sat(3_186));
        let output = OutPoint::new(recorded.compute_txid(), 0);
        maker
            .wallet
            .write()
            .unwrap()
            .reserve_swap_locks("a-coinswap", &[output]);
        let ln = Arc::new(crate::lightning::MockLightningBackend::new());
        let ctx = LnContext {
            ln: ln.clone(),
            router: LnEventRouter::new(ln),
        };
        let id = swap.payment_hash.to_string();

        watchdog_finish_sweep(&maker, &ctx, &id, &swap).unwrap();
        assert_eq!(*sent.lock().unwrap(), vec![bid]);
        assert_eq!(
            maker.get_ln_swap(&id).unwrap().unwrap().sweep_feerate,
            Some(rate)
        );
        let wallet = maker.wallet.read().unwrap();
        assert!(wallet.retired_outputs.contains(&output));
        assert!(wallet.is_swap_reserved(&output));
        drop(wallet);
        maker.watch_service.shutdown();
    }

    /// An older sweep pending in place of a recorded one a swap builds on is
    /// replaced by the node's rules at the real sizes, not at the 150 vB
    /// model: 149 sat more pays the 1 sat/vB step of a 149 vB sweep, and 150
    /// sat more does not help one that is larger and pays less per vbyte.
    #[test]
    fn a_held_recorded_sweep_replaces_an_older_one_by_its_real_size() {
        use crate::watch_tower::watcher::tests::mock_core_rpc;
        use serde_json::json;

        let dir = bitcoind::tempfile::tempdir().unwrap();
        let p2tr = ScriptBuf::from_bytes([&[0x51, 0x20][..], &[0x07; 32]].concat());
        let p2wpkh = ScriptBuf::from_bytes([&[0x00, 0x14][..], &[0x07; 20]].concat());
        let (mut maker, swap, _, _) =
            contested_sweep(dir.path(), p2tr.clone(), None, SPEND_FEE_RATE, None, true);
        let (url, _) = mock_core_rpc(|method, _| match method {
            "gettxout" => Ok(json!({
                "bestblock": "00".repeat(32),
                "confirmations": 0,
                "value": 0.0003,
                "scriptPubKey": { "asm": "", "hex": "", "type": "nonstandard" },
                "coinbase": false,
            })),
            _ => Err(json!({"code": -5, "message": "No such mempool or blockchain transaction"})),
        });
        let config = crate::wallet::CoreRpcConfig {
            url,
            ..Default::default()
        };
        Arc::get_mut(&mut maker)
            .unwrap()
            .wallet
            .write()
            .unwrap()
            .blockchain =
            crate::wallet::AnyBlockchain::CoreRPC(crate::wallet::CoreRPC::new(&config).unwrap());
        assert_eq!(maker.htlc_replacement_increment(), 1.0);
        let (_, value) = swap.funding.unwrap();
        // The recorded sweep, the older one, their fees, and whether the
        // node takes the first over the second.
        let cases = [
            (
                sweep_to(&swap, value, p2tr.clone(), 20.0),
                sweep_to(&swap, value, p2tr.clone(), 2_851.0 / 150.0),
                (3_000, 2_851),
                true,
            ),
            (
                sweep_to(&swap, value, p2tr, 141.0),
                sweep_to(&swap, value, p2wpkh, 140.0),
                (21_150, 21_000),
                false,
            ),
        ];
        for (recorded, older, fees, taken) in cases {
            assert_eq!(
                (
                    fee_paid(&recorded, value).to_sat(),
                    fee_paid(&older, value).to_sat()
                ),
                fees
            );
            maker
                .wallet
                .write()
                .unwrap()
                .reserve_swap_locks("a-coinswap", &[OutPoint::new(recorded.compute_txid(), 0)]);
            let mut hold = ReplacementHold::new(&maker, "a-sweep");
            assert_eq!(
                replaces_for_a_holder(&maker, &mut hold, &recorded, &older, value),
                Some(taken),
                "{:?}",
                (fees, recorded.vsize(), older.vsize())
            );
        }
        maker.watch_service.shutdown();
    }

    /// The recorded sweep goes out when no new bid fits but it still
    /// replaces the refund: a 37,500 sat sweep of about 137 vB replaces a
    /// 34,200 sat refund of about 129 vB at a 1 sat/vB step, where the bid
    /// asks about 39,918 sat of the 40,000 and would leave dust.
    #[test]
    fn a_recorded_sweep_that_replaces_the_refund_goes_out_when_no_bid_fits() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let p2wpkh = ScriptBuf::from_bytes([&[0x00, 0x14][..], &[0x07; 20]].concat());
        let (maker, swap, refund, sent) = contested_sweep(
            dir.path(),
            p2wpkh.clone(),
            Some(250.0),
            228.0,
            Some(Amount::from_sat(34_200)),
            true,
        );
        let (_, value) = swap.funding.unwrap();
        let recorded = sweep_to(&swap, value, p2wpkh, 250.0);
        let to_beat = Amount::from_sat(34_200);
        assert_eq!(value, Amount::from_sat(40_000));
        assert_eq!(fee_paid(&refund, value), to_beat);
        assert_eq!(fee_paid(&recorded, value), Amount::from_sat(37_500));
        assert!(replaces(&recorded, &refund, value, to_beat));
        let build = |rate| {
            Ok::<_, MakerError>(sweep_to(
                &swap,
                value,
                swap.payout_script.clone().unwrap(),
                rate,
            ))
        };
        assert_eq!(
            outbid_refund(build, value, 250.0, 1.0, &refund, to_beat, to_beat).unwrap(),
            None
        );
        let ln = Arc::new(crate::lightning::MockLightningBackend::new());
        let ctx = LnContext {
            ln: ln.clone(),
            router: LnEventRouter::new(ln),
        };
        let id = swap.payment_hash.to_string();

        watchdog_finish_sweep(&maker, &ctx, &id, &swap).unwrap();
        assert_eq!(*sent.lock().unwrap(), vec![recorded]);
        assert_eq!(
            maker.get_ln_swap(&id).unwrap().unwrap().sweep_feerate,
            Some(250.0)
        );
        maker.watch_service.shutdown();
    }

    /// A swap-in of the sample swap holding 100,000 sat in `phase`, recorded
    /// at `sweep_feerate`, on a mock Core whose estimate is `market` sat/vB
    /// and that holds no spend of the HTLC. Gives the maker, the swap and
    /// what was sent.
    #[allow(clippy::type_complexity)]
    fn swap_in_at_market(
        path: &std::path::Path,
        phase: LnMakerPhase,
        sweep_feerate: Option<f64>,
        market: f64,
    ) -> (
        Arc<MakerServer>,
        LnMakerSwap,
        Arc<std::sync::Mutex<Vec<bitcoin::Transaction>>>,
    ) {
        use crate::watch_tower::watcher::tests::mock_core_rpc;
        use bitcoin::consensus::encode::deserialize_hex;
        use serde_json::json;

        let mut maker = compat_test_maker(path, vec![]);
        let mut swap = sample_swap(LnDirection::SwapIn, phase);
        swap.funding = Some((OutPoint::default(), Amount::from_sat(100_000)));
        swap.payout_script = Some(ScriptBuf::from_bytes(
            [&[0x00, 0x14][..], &[0x07; 20]].concat(),
        ));
        swap.sweep_feerate = sweep_feerate;
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (url, _) = mock_core_rpc({
            let sent = sent.clone();
            move |method, params| match method {
                "estimatesmartfee" => Ok(json!({ "feerate": market / 100_000.0, "blocks": 6 })),
                "gettxspendingprevout" => {
                    Ok(json!([{ "txid": OutPoint::default().txid, "vout": 0 }]))
                }
                "sendrawtransaction" => {
                    let tx: bitcoin::Transaction =
                        deserialize_hex(params[0].as_str().unwrap()).unwrap();
                    let txid = tx.compute_txid();
                    sent.lock().unwrap().push(tx);
                    Ok(json!(txid))
                }
                _ => {
                    Err(json!({"code": -5, "message": "No such mempool or blockchain transaction"}))
                }
            }
        });
        Arc::get_mut(&mut maker)
            .unwrap()
            .wallet
            .write()
            .unwrap()
            .blockchain = crate::wallet::AnyBlockchain::CoreRPC(
            crate::wallet::CoreRPC::new(&crate::wallet::CoreRpcConfig {
                url,
                ..Default::default()
            })
            .unwrap(),
        );
        maker
            .store_ln_swap(&swap.payment_hash.to_string(), swap.clone())
            .unwrap();
        (maker, swap, sent)
    }

    /// A first sweep at an estimate whose fee would pass half the HTLC goes
    /// out at the highest rate within half, which is recorded: at 664 sat/vB
    /// a 100,000 sat HTLC would pay 99,600 sat.
    #[test]
    fn a_first_sweep_over_half_the_htlc_goes_out_within_half() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let (maker, swap, sent) = swap_in_at_market(dir.path(), LnMakerPhase::InPaid, None, 664.0);
        let id = swap.payment_hash.to_string();
        // The wallet sync after the send would retry on the mock until
        // shutdown.
        maker
            .shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);

        sweep_swap_in(&maker, &id, &swap, &swap.preimage.unwrap()).unwrap();
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            fee_paid(&sent[0], Amount::from_sat(100_000)),
            Amount::from_sat(49_995)
        );
        assert_eq!(
            maker.get_ln_swap(&id).unwrap().unwrap().sweep_feerate,
            Some(333.3)
        );
        maker.watch_service.shutdown();
    }

    /// An unconfirmed sweep is not bumped to an estimate whose fee would pass
    /// half the HTLC: the recorded 5 sat/vB sweep is replaced by one at the
    /// highest rate within half, 333.3 sat/vB, not one paying 99,600 of the
    /// 100,000 sat at 664 sat/vB.
    #[test]
    fn a_sweep_is_not_bumped_past_half_the_htlc() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let (maker, swap, sent) =
            swap_in_at_market(dir.path(), LnMakerPhase::InSwept, Some(5.0), 664.0);
        let id = swap.payment_hash.to_string();
        let ln = Arc::new(crate::lightning::MockLightningBackend::new());
        let ctx = LnContext {
            ln: ln.clone(),
            router: LnEventRouter::new(ln),
        };

        watchdog_finish_sweep(&maker, &ctx, &id, &swap).unwrap();
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            fee_paid(&sent[0], Amount::from_sat(100_000)),
            Amount::from_sat(49_995)
        );
        assert_eq!(
            maker.get_ln_swap(&id).unwrap().unwrap().sweep_feerate,
            Some(333.3)
        );
        maker.watch_service.shutdown();
    }

    /// The inline handler and the watchdog can both sweep one swap-in, and a
    /// second sweep at a newer rate could replace the first. Once the record
    /// reads swept, nothing goes out and the recorded rate stays.
    #[test]
    fn a_swept_swap_in_is_not_swept_again() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let (maker, swap, sent) =
            swap_in_at_market(dir.path(), LnMakerPhase::InSwept, Some(3.0), 40.0);
        let id = swap.payment_hash.to_string();
        let mut paid = swap.clone();
        paid.phase = LnMakerPhase::InPaid;
        // A sweep sent anyway would be followed by a wallet sync that retries
        // on the mock until shutdown.
        maker
            .shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);

        sweep_swap_in(&maker, &id, &paid, &swap.preimage.unwrap()).unwrap();
        assert!(sent.lock().unwrap().is_empty());
        let record = maker.get_ln_swap(&id).unwrap().unwrap();
        assert_eq!(record.phase, LnMakerPhase::InSwept);
        assert_eq!(record.sweep_feerate, Some(3.0));
        maker.watch_service.shutdown();
    }

    /// A bid on a family it could not read is recorded before it is sent: a
    /// send that errors can still be one the node took, and a rebuild after
    /// an eviction must give that bid.
    #[test]
    fn a_bid_on_an_unread_family_is_recorded_before_it_is_sent() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let (maker, swap, _, sent) = contested_sweep(
            dir.path(),
            ScriptBuf::from_bytes([&[0x51, 0x20][..], &[0x07; 32]].concat()),
            None,
            SPEND_FEE_RATE,
            None,
            false,
        );
        let ln = Arc::new(crate::lightning::MockLightningBackend::new());
        let ctx = LnContext {
            ln: ln.clone(),
            router: LnEventRouter::new(ln),
        };
        let id = swap.payment_hash.to_string();

        watchdog_finish_sweep(&maker, &ctx, &id, &swap).unwrap();
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 1, "one bid was sent");
        let rate = maker
            .get_ln_swap(&id)
            .unwrap()
            .unwrap()
            .sweep_feerate
            .expect("the bid's rate is on record");
        let (_, value) = swap.funding.unwrap();
        let rebuilt = sweep_to(&swap, value, swap.payout_script.clone().unwrap(), rate);
        assert_eq!(rebuilt, sent[0]);
        maker.watch_service.shutdown();
    }

    /// A restarted maker rebuilds its state from the encrypted wallet store,
    /// so the record must survive a real CBOR round-trip and still produce a
    /// byte-identical spend — that spend is the only way back to the money.
    #[test]
    fn persisted_record_survives_serialization_and_still_spends() {
        let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        swap.claim_deadline = Some(812_435);
        let bytes = serde_cbor::to_vec(&swap.to_record()).unwrap();
        let restored = LnMakerSwap::from_record(serde_cbor::from_slice(&bytes).unwrap(), None);

        assert_eq!(restored.direction, swap.direction);
        assert_eq!(restored.phase, swap.phase);
        assert_eq!(restored.payment_hash, swap.payment_hash);
        assert_eq!(restored.amount, swap.amount);
        assert_eq!(restored.fee, swap.fee);
        assert_eq!(restored.locktime, swap.locktime);
        assert_eq!(restored.min_confirmations, swap.min_confirmations);
        assert_eq!(restored.htlc, swap.htlc);
        assert_eq!(restored.privkey, swap.privkey);
        assert_eq!(restored.invoice, swap.invoice);
        assert_eq!(restored.funding, swap.funding);
        assert_eq!(restored.funding_height, swap.funding_height);
        assert_eq!(restored.claim_deadline, swap.claim_deadline);

        let mut legacy = swap.to_record();
        legacy.claim_deadline = None;
        let legacy = serde_cbor::value::to_value(legacy).unwrap();
        assert!(!matches!(&legacy, serde_cbor::Value::Map(fields)
            if fields.contains_key(&serde_cbor::Value::Text("claim_deadline".into()))));
        let legacy: LnMakerSwapRecord = serde_cbor::value::from_value(legacy).unwrap();
        assert_eq!(LnMakerSwap::from_record(legacy, None).claim_deadline, None);

        // The point of persisting at all: the refund still signs identically.
        let (outpoint, value) = swap.funding.unwrap();
        let original = swap
            .htlc
            .create_timelock_spend(outpoint, value, &swap.privkey, ScriptBuf::new())
            .unwrap();
        let after_restart = restored
            .htlc
            .create_timelock_spend(outpoint, value, &restored.privkey, ScriptBuf::new())
            .unwrap();
        assert_eq!(original, after_restart);
    }

    fn channel(outbound_sat: u64, inbound_sat: u64, is_usable: bool) -> ChannelInfo {
        let (pubkey, _) = generate_keypair();
        ChannelInfo {
            channel_id: "aa".repeat(32),
            user_channel_id: crate::lightning::ChannelId("chan".to_string()),
            counterparty: pubkey.inner,
            value: Amount::from_sat(outbound_sat + inbound_sat),
            outbound_capacity_msat: outbound_sat * 1000,
            inbound_capacity_msat: inbound_sat * 1000,
            is_outbound: true,
            confirmations: Some(6),
            state: crate::lightning::ChannelState::Ready,
            is_usable,
        }
    }

    /// The two directions are bounded by *opposite* sides of the channels.
    /// Sizing both from one number (as a single `max_size` did) advertises
    /// swap-out capacity the maker does not have.
    #[test]
    fn directions_are_bounded_by_opposite_channel_sides() {
        // Freshly opened channel: all outbound, no inbound.
        let limits = directional_limits(&[channel(500_000, 0, true)], u64::MAX, 10_000, 0, 0.0);
        assert!(limits.swap_in);
        assert_eq!(limits.max_swap_in, 500_000);
        assert!(!limits.swap_out, "no inbound capacity means no swap-outs");
        assert_eq!(limits.max_swap_out, 0);

        // Fully drained the other way: inbound only.
        let limits = directional_limits(&[channel(0, 500_000, true)], u64::MAX, 10_000, 0, 0.0);
        assert!(!limits.swap_in);
        assert_eq!(limits.max_swap_in, 0);
        assert!(limits.swap_out);
        assert_eq!(limits.max_swap_out, 500_000);
    }

    /// A swap-out is paid from the on-chain wallet, so the wallet caps it —
    /// while a swap-in, which pays over Lightning, is untouched by that.
    #[test]
    fn wallet_caps_only_the_swap_out_direction() {
        let limits = directional_limits(&[channel(500_000, 500_000, true)], 80_000, 10_000, 0, 0.0);
        assert_eq!(limits.max_swap_in, 500_000);
        assert_eq!(limits.max_swap_out, 80_000);

        // With a fee, inbound still covers 98_019 sats, so the wallet stays the bound.
        let limits = directional_limits(
            &[channel(500_000, 100_000, true)],
            80_000,
            10_000,
            1_000,
            1.0,
        );
        assert_eq!(limits.max_swap_out, 80_000);

        // An unreadable wallet is reported as no on-chain capacity, which
        // must disable swap-outs rather than advertise an unbacked one.
        let limits = directional_limits(&[channel(500_000, 500_000, true)], 0, 10_000, 0, 0.0);
        assert!(limits.swap_in);
        assert!(!limits.swap_out);
    }

    /// Capacity sums over usable channels only, and a direction switches off
    /// once it cannot cover the minimum swap.
    #[test]
    fn unusable_channels_and_dust_capacity_disable_a_direction() {
        let channels = [
            channel(300_000, 100_000, true),
            channel(999_999, 999_999, false),
            channel(200_000, 4_000, true),
        ];
        let limits = directional_limits(&channels, u64::MAX, 10_000, 0, 0.0);
        assert_eq!(
            limits.max_swap_in, 500_000,
            "unusable channels contribute nothing"
        );
        assert_eq!(limits.max_swap_out, 104_000);
        assert!(limits.swap_in && limits.swap_out);

        // Below min_size the direction is withdrawn, not advertised small.
        let limits = directional_limits(&[channel(300_000, 9_999, true)], u64::MAX, 10_000, 0, 0.0);
        assert!(limits.swap_in);
        assert!(!limits.swap_out);
    }

    /// The taker pays a swap-out's amount plus the maker fee over Lightning,
    /// so the advertised maximum must leave room for the fee in the inbound
    /// capacity, or the largest advertised swap-out could never be paid.
    #[test]
    fn swap_out_limit_leaves_inbound_room_for_the_fee() {
        let (base_fee, pct) = (1_000, 1.0);
        let limits = directional_limits(
            &[channel(0, 100_000, true)],
            u64::MAX,
            10_000,
            base_fee,
            pct,
        );
        // 98_019 + ceil(1_000 + 980.19) = 100_000, while one sat more would
        // need a 100_001 sat invoice.
        assert_eq!(limits.max_swap_out, 98_019);
        let invoice =
            |amount: u64| amount + ln_fee(base_fee, pct, Amount::from_sat(amount)).to_sat();
        assert_eq!(invoice(limits.max_swap_out), 100_000);
        assert!(invoice(limits.max_swap_out + 1) > 100_000);

        // Inbound that covers the minimum swap but not its fee serves nothing.
        let limits = directional_limits(&[channel(0, 10_500, true)], u64::MAX, 10_000, 1_000, 0.0);
        assert!(!limits.swap_out);

        // A base fee above the whole inbound capacity leaves nothing.
        let limits = directional_limits(&[channel(0, 500, true)], u64::MAX, 0, 1_000, 0.0);
        assert_eq!(limits.max_swap_out, 0);
    }

    /// Promotion moves a connection from the server's short pending deadline
    /// into a slot it can hold for IDLE_CONNECTION_TIMEOUT. A peer naming a
    /// swap we never accepted must not earn one.
    #[test]
    fn only_a_rejection_leaves_the_connection_unpromoted() {
        assert!(is_rejection(&Ok(reject("deadbeef", "unknown swap"))));

        // A real step has to promote, or the connection would be dropped
        // mid-swap while waiting on confirmations.
        let accepted = Ok(Some(MakerToTakerMessage::Lightning(Box::new(
            LightningMakerMessage::SwapInComplete(LnSwapInComplete {
                swap_id: "deadbeef".to_string(),
            }),
        ))));
        assert!(!is_rejection(&accepted));
        assert!(!is_rejection(&Err(MakerError::General("handler failed"))));
    }

    /// A swap accepted but never funded has no outpoint yet; the record must
    /// round-trip that absence rather than inventing one.
    #[test]
    fn unfunded_record_round_trips_without_funding() {
        let mut swap = sample_swap(LnDirection::SwapIn, LnMakerPhase::InAccepted);
        swap.funding = None;
        swap.funding_height = None;
        let bytes = serde_cbor::to_vec(&swap.to_record()).unwrap();
        let restored = LnMakerSwap::from_record(serde_cbor::from_slice(&bytes).unwrap(), None);
        assert!(restored.funding.is_none());
        assert!(restored.funding_height.is_none());
        assert_eq!(restored.htlc, swap.htlc);
    }
    fn refund_after_lookup(close_during_height: bool, old_core: bool) {
        use crate::{
            lightning::MockLightningBackend,
            wallet::{blockchain::BackendConnector, BackendConfig, CoreRpcConfig},
            watch_tower::{service::answering, watcher::tests::mock_core_rpc},
        };
        use serde_json::json;
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Weak,
        };
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let mut maker = compat_test_maker(dir.path(), vec![]);
        let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        swap.funding_height = None;
        swap.payout_script = Some(ScriptBuf::new());
        let id = swap.payment_hash.to_string();
        let (outpoint, _) = swap.funding.unwrap();
        let holder = Arc::new(Mutex::new(None::<Weak<MakerServer>>));
        let closed = Arc::new(AtomicBool::new(false));
        let (url, _) = mock_core_rpc({
            let holder = holder.clone();
            let closed = closed.clone();
            let id = id.clone();
            move |method, params| match method {
                "gettxspendingprevout" if old_core => {
                    Err(json!({"code": -32601, "message": "Method not found"}))
                }
                "gettxspendingprevout" => Ok(json!([])),
                "gettxout" => {
                    assert_eq!(params, &json!([outpoint.txid, outpoint.vout, true]));
                    Ok(json!({"bestblock": "00".repeat(32), "confirmations": 100,
                        "value": 0.0004, "scriptPubKey": {"asm": "", "hex": "", "type": "nonstandard"},
                        "coinbase": false}))
                }
                "getrawtransaction" => Err(json!({"code": -5, "message": "not indexed"})),
                "getblockcount" => {
                    // After the new guard, another handler can close the map
                    // record while get_current_height holds the wallet read lock.
                    // remove_ln_swap itself removes from this map first.
                    if close_during_height && !closed.swap(true, Ordering::SeqCst) {
                        let maker = holder.lock().unwrap().as_ref().unwrap().upgrade().unwrap();
                        assert!(maker.ln_swaps.lock().unwrap().remove(&id).is_some());
                    }
                    Ok(json!(100))
                }
                "sendrawtransaction" => Err(json!({"code": -26, "message": "test rejection"})),
                "estimatesmartfee" => Ok(json!({"errors": ["Insufficient data"], "blocks": 0})),
                other => panic!("unexpected RPC {}", other),
            }
        });
        let inner = Arc::get_mut(&mut maker).unwrap();
        inner.watch_service.shutdown();
        inner.watch_service = answering(WatcherEvent::UtxoSpent {
            outpoint: swap.funding.unwrap().0,
            spending_tx: None,
        });
        let config = CoreRpcConfig {
            url,
            ..Default::default()
        };
        inner.wallet.write().unwrap().blockchain =
            crate::wallet::AnyBlockchain::CoreRPC(crate::wallet::CoreRPC::new(&config).unwrap());
        inner.backend = BackendConnector::new(
            BackendConfig::CoreRpc(config),
            Arc::new(AtomicBool::new(false)),
        );
        *holder.lock().unwrap() = Some(Arc::downgrade(&maker));
        let ln = Arc::new(MockLightningBackend::new());
        let ctx = LnContext {
            ln: ln.clone(),
            router: LnEventRouter::new(ln),
        };
        maker.store_ln_swap(&id, swap.clone()).unwrap();
        let result = watchdog_resolve_swap_out(&maker, &ctx, &id, &swap);
        let resurrected = maker.get_ln_swap(&id).unwrap();
        maker.watch_service.shutdown();
        result.unwrap();
        if close_during_height {
            assert!(closed.load(Ordering::SeqCst));
            assert!(resurrected.is_none(), "closed swap was recreated");
        } else {
            assert!(
                resurrected.unwrap().refund_txid.is_some(),
                "old Core could not refund"
            );
        }
    }

    /// The reply to one swap-out authorization request on a scripted Core
    /// RPC: the funding's confirmation height answers `heights[i]` on the
    /// i-th read and the tip `tips[i]`, each repeating its last entry once
    /// the script runs out. The swap is stored with `min_confirmations` and
    /// terms otherwise loose enough that only the chain reads decide.
    /// Returns the reply and the stored `authorized_height` afterwards.
    fn scripted_authorization(
        heights: Vec<u64>,
        tips: Vec<u64>,
        min_confirmations: u32,
    ) -> (LightningMakerMessage, Option<u32>) {
        use crate::{wallet::CoreRpcConfig, watch_tower::watcher::tests::mock_core_rpc};
        use bitcoin::{
            consensus::encode::serialize_hex, hashes::Hash, BlockHash, Transaction, TxIn,
        };
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = bitcoind::tempfile::tempdir().unwrap();
        let mut maker = compat_test_maker(dir.path(), vec![]);
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: Vec::new(),
        };
        let (header_reads, tip_reads) =
            (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (url, _) = mock_core_rpc({
            let (header_reads, tip_reads) = (header_reads.clone(), tip_reads.clone());
            move |method, _| match method {
                "getrawtransaction" => Ok(json!({
                    "hex": serialize_hex(&tx),
                    "txid": tx.compute_txid(),
                    "hash": tx.compute_wtxid(),
                    "size": tx.total_size(),
                    "vsize": tx.vsize(),
                    "version": 2,
                    "locktime": 0,
                    "vin": [{ "txid": tx.input[0].previous_output.txid, "vout": 0,
                              "sequence": tx.input[0].sequence.0 }],
                    "vout": [],
                    "blockhash": BlockHash::from_byte_array([7; 32]),
                    "confirmations": 1,
                })),
                "getblockheader" => {
                    let read = header_reads
                        .fetch_add(1, Ordering::SeqCst)
                        .min(heights.len() - 1);
                    Ok(json!({
                        "hash": BlockHash::from_byte_array([7; 32]),
                        "confirmations": 1,
                        "height": heights[read],
                        "version": 0x2000_0000,
                        "merkleroot": tx.compute_txid(),
                        "time": 0,
                        "mediantime": 0,
                        "nonce": 0,
                        "bits": "207fffff",
                        "difficulty": 1.0,
                        "chainwork": "00",
                        "nTx": 1,
                    }))
                }
                "getblockcount" => {
                    let read = tip_reads.fetch_add(1, Ordering::SeqCst).min(tips.len() - 1);
                    Ok(json!(tips[read]))
                }
                other => Err(json!({ "code": -32601, "message": format!("unexpected {}", other) })),
            }
        });
        let config = CoreRpcConfig {
            url,
            ..Default::default()
        };
        Arc::get_mut(&mut maker)
            .unwrap()
            .wallet
            .write()
            .unwrap()
            .blockchain =
            crate::wallet::AnyBlockchain::CoreRPC(crate::wallet::CoreRPC::new(&config).unwrap());

        let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        swap.auth_secret = Some([0x5a; 32]);
        swap.claim_deadline = Some(1_000_000);
        swap.locktime = 144;
        swap.min_confirmations = min_confirmations;
        let id = swap.payment_hash.to_string();
        maker.store_ln_swap(&id, swap).unwrap();

        let reply = handle_swap_out_auth_request(&maker, &id).unwrap();
        let stored = maker.get_ln_swap(&id).unwrap().unwrap();
        maker.watch_service.shutdown();
        match reply {
            Some(MakerToTakerMessage::Lightning(msg)) => (*msg, stored.authorized_height),
            other => panic!("expected a Lightning reply, got {:?}", other),
        }
    }

    /// Authorization reads the funding's height, the tip, both again, then
    /// the height a last time, and judges the request only once the re-reads
    /// match the first. A
    /// reorg between the reads (the funding moving, or blocks above it
    /// disconnected while it survives) would otherwise mix two chains: a
    /// stale height or a stale, too-high tip could pass the depth and
    /// deadline checks. A chain that moves once is read again and judged on
    /// the settled view; one that keeps moving is refused with the stable
    /// retry reason, and nothing is recorded.
    #[test]
    fn swap_out_authorization_retries_when_the_chain_moves_between_reads() {
        // (funding heights per read, tips per read, authorized at tip)
        let cases: [(&[u64], &[u64], Option<u32>); 6] = [
            // Unchanged: authorized on the first snapshot.
            (&[102], &[110], Some(110)),
            // The funding moves once, then settles.
            (&[102, 103], &[110], Some(110)),
            // The tip drops once (blocks disconnected), then settles.
            (&[102], &[110, 108], Some(108)),
            // A block arrives once, then the tip settles.
            (&[102], &[110, 111], Some(111)),
            // The funding keeps moving: refused, ask again.
            (&[102, 103, 102, 103, 102, 103], &[110], None),
            // The tip keeps moving: refused, ask again.
            (&[102], &[110, 111, 112, 113, 114, 115, 116], None),
        ];
        for (heights, tips, authorized_at) in cases {
            let (reply, stored) = scripted_authorization(heights.to_vec(), tips.to_vec(), 1);
            match (authorized_at, reply) {
                (Some(at), LightningMakerMessage::SwapOutAuthorized(auth)) => {
                    assert_eq!(auth.auth_secret, [0x5a; 32]);
                    assert_eq!(stored, Some(at), "case {:?} {:?}", heights, tips);
                }
                (None, LightningMakerMessage::Reject(reject)) => {
                    assert_eq!(reject.reason, SWAP_OUT_AUTH_RETRY_REASON);
                    assert_eq!(stored, None, "a refusal recorded an authorization");
                }
                (expected, other) => panic!(
                    "case {:?} {:?} (authorized at {:?}): unexpected reply {}",
                    heights, tips, expected, other
                ),
            }
        }
    }

    /// The authorization waits for the wallet lock after the checks, and a
    /// wallet sync can hold that lock for long. Once it has the lock it
    /// reads the tip and the funding again, and a chain that moved in the
    /// meantime records nothing and is refused with the retry reason, so
    /// the taker's next request is judged on a fresh snapshot. Here a block
    /// arrives, or the funding moves, after the snapshot's last read: the
    /// third tip read, or the fourth height read, is the one under the lock.
    #[test]
    fn swap_out_authorization_rereads_the_chain_under_the_wallet_lock() {
        let cases: [(&[u64], &[u64]); 2] = [
            // A block arrives during the wait.
            (&[102], &[110, 110, 111]),
            // The funding moves during the wait, the tip height unchanged.
            (&[102, 102, 102, 101], &[110]),
        ];
        for (heights, tips) in cases {
            let (reply, stored) = scripted_authorization(heights.to_vec(), tips.to_vec(), 1);
            match reply {
                LightningMakerMessage::Reject(reject) => {
                    assert_eq!(reject.reason, SWAP_OUT_AUTH_RETRY_REASON);
                }
                other => panic!(
                    "case {:?} {:?}: a chain that moved during the wait must not be \
                     authorized, got {}",
                    heights, tips, other
                ),
            }
            assert_eq!(stored, None, "a refusal recorded an authorization");
        }
    }

    /// The funding's height is the snapshot's last read. A reorg that
    /// replaces the funding block while the tip height stays the same moves
    /// the funding after both tip reads have matched; judged on the old
    /// height, the funding would look deep enough and the refund would look
    /// further off than it is. Here the funding moves from 9 confirmations
    /// to 5, short of the 6 required, between the second tip read and the
    /// last height read: the snapshot is read again and the request refused.
    #[test]
    fn swap_out_authorization_rereads_a_funding_moved_at_the_same_tip() {
        let (reply, stored) = scripted_authorization(vec![102, 102, 106], vec![110], 6);
        match reply {
            LightningMakerMessage::Reject(reject) => {
                assert!(
                    reject.reason.contains("funding is 5 confirmation(s) deep"),
                    "{}",
                    reject.reason
                );
            }
            other => panic!(
                "a funding moved to 5 confirmations at the same tip must be refused, got {}",
                other
            ),
        }
        assert_eq!(stored, None, "a refusal recorded an authorization");
    }

    /// The secret waits for the agreed `min_confirmations` when that is
    /// deeper than [`AUTH_FUNDING_DEPTH`]: a funding between the two depths
    /// is refused, and authorized once it reaches the agreed depth.
    #[test]
    fn swap_out_authorization_waits_for_the_agreed_confirmations() {
        const TIP: u64 = 200;
        let min_confirmations = AUTH_FUNDING_DEPTH + 4;
        // Funding confirmed at `TIP + 1 - depth` is `depth` blocks deep.
        let at_depth = |depth: u32| vec![TIP + 1 - u64::from(depth)];

        let between = AUTH_FUNDING_DEPTH + 2;
        let (reply, stored) =
            scripted_authorization(at_depth(between), vec![TIP], min_confirmations);
        match reply {
            LightningMakerMessage::Reject(reject) => {
                assert!(
                    reject
                        .reason
                        .contains(&format!("authorized only at {}", min_confirmations)),
                    "{}",
                    reject.reason
                );
                assert_eq!(stored, None, "a refusal recorded an authorization");
            }
            other => panic!(
                "a funding {} deep, short of the agreed {}, must be refused, got {}",
                between, min_confirmations, other
            ),
        }

        let (reply, stored) =
            scripted_authorization(at_depth(min_confirmations), vec![TIP], min_confirmations);
        assert!(
            matches!(reply, LightningMakerMessage::SwapOutAuthorized(_)),
            "a funding at the agreed depth must be authorized, got {}",
            reply
        );
        assert_eq!(stored, Some(TIP as u32));
    }

    /// The maker releases the secret only while the refund opens more than
    /// CLAIM_REFUND_HEADROOM blocks out, the cutoff the taker's first claim
    /// uses: a secret released closer than that would go unused. The window
    /// between CLAIM_CONF_BUDGET and CLAIM_REFUND_HEADROOM is refused now.
    #[test]
    fn swap_out_authorization_stops_at_the_takers_claim_cutoff() {
        const TIP: u64 = 500;
        const LOCKTIME: u64 = 144; // the scripted swap's
                                   // Funding confirmed so that the refund opens `gap` blocks after TIP.
        let refund_in = |gap: u32| vec![TIP + u64::from(gap) - LOCKTIME];

        for gap in [CLAIM_CONF_BUDGET + 1, CLAIM_REFUND_HEADROOM] {
            let (reply, stored) = scripted_authorization(refund_in(gap), vec![TIP], 1);
            match reply {
                LightningMakerMessage::Reject(reject) => {
                    assert!(
                        reject.reason.contains("refund branch opens"),
                        "{}",
                        reject.reason
                    );
                    assert_eq!(stored, None, "a refusal recorded an authorization");
                }
                other => panic!(
                    "a refund {} blocks out is inside the taker's {}-block cutoff and must \
                     be refused, got {}",
                    gap, CLAIM_REFUND_HEADROOM, other
                ),
            }
        }

        let (reply, stored) =
            scripted_authorization(refund_in(CLAIM_REFUND_HEADROOM + 1), vec![TIP], 1);
        assert!(
            matches!(reply, LightningMakerMessage::SwapOutAuthorized(_)),
            "a refund just past the cutoff must be authorized, got {}",
            reply
        );
        assert_eq!(stored, Some(TIP as u32));
    }

    #[test]
    fn closed_swap_out_is_not_recreated_after_the_lookup_guard() {
        refund_after_lookup(true, false);
    }

    #[test]
    fn old_core_can_refund_an_unspent_swap_out() {
        refund_after_lookup(false, true);
    }

    /// On Electrum the direct spend lookup fails while the HTLC script's
    /// history lists a transaction the server cannot serve, as anyone can pay
    /// to that script. The failure says nothing about the HTLC, so the refund
    /// decision falls to the live UTXO check of the exact outpoint: refund
    /// only when it shows the outpoint unspent, no refund when it shows it
    /// spent, and no decision when it fails. The held payment is untouched.
    #[test]
    fn electrum_lookup_failure_leaves_the_refund_to_the_utxo_check() {
        use crate::{
            lightning::{InvoiceParams, MockLightningBackend},
            wallet::{
                blockchain::{mock_electrum, BackendConnector},
                AnyBlockchain, BackendConfig, Electrum, ElectrumConfig,
            },
            watch_tower::service::answering,
        };
        use bitcoin::{consensus::encode::serialize_hex, hashes::Hash, TxIn, TxOut, Txid};
        use serde_json::{json, Value};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Utxo {
            Unspent,
            Spent,
            Fails,
        }
        for utxo in [Utxo::Unspent, Utxo::Spent, Utxo::Fails] {
            let dir = bitcoind::tempfile::tempdir().unwrap();
            let mut maker = compat_test_maker(dir.path(), vec![]);
            let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
            let preimage = swap.preimage.take().unwrap();
            swap.payout_script = Some(ScriptBuf::new());
            let value = swap.funding.unwrap().1;
            let htlc_spk = swap.htlc.script_pubkey().unwrap();
            let funding = bitcoin::Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![TxIn::default()],
                output: vec![TxOut {
                    value,
                    script_pubkey: htlc_spk.clone(),
                }],
            };
            let outpoint = OutPoint::new(funding.compute_txid(), 0);
            // Past the CSV: funded at 10, locktime 60, tip 100.
            swap.funding = Some((outpoint, value));
            swap.funding_height = Some(10);
            let deposit = bitcoin::Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: htlc_spk,
                }],
            };
            let (funding_id, deposit_id) = (
                funding.compute_txid().to_string(),
                deposit.compute_txid().to_string(),
            );
            let broadcasts = Arc::new(AtomicUsize::new(0));
            let server = mock_electrum({
                let broadcasts = broadcasts.clone();
                let funding_hex = serialize_hex(&funding);
                move |method, params| match method {
                    "blockchain.scripthash.get_history" => Ok(json!([
                        { "tx_hash": funding_id, "height": 10 },
                        { "tx_hash": deposit_id, "height": 0 },
                    ])),
                    "blockchain.scripthash.listunspent" => match utxo {
                        Utxo::Unspent => Ok(json!([{
                            "tx_hash": funding_id, "tx_pos": 0, "height": 10,
                            "value": value.to_sat(),
                        }])),
                        Utxo::Spent => Ok(json!([])),
                        Utxo::Fails => Err(json!({ "code": 1, "message": "daemon error" })),
                    },
                    "blockchain.transaction.get" if params[0] == json!(funding_id) => {
                        Ok(json!(funding_hex))
                    }
                    // The deposit is listed but cannot be served.
                    "blockchain.transaction.get" => {
                        Err(json!({ "code": 1, "message": "daemon error" }))
                    }
                    "blockchain.transaction.broadcast" => {
                        broadcasts.fetch_add(1, Ordering::SeqCst);
                        Err(json!({ "code": 1, "message": "test rejection" }))
                    }
                    _ => Ok(Value::Null),
                }
            });
            server.set_tip(
                100,
                &bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header,
            );
            let config = ElectrumConfig {
                url: server.url.clone(),
                max_retries: 0,
                ..Default::default()
            };
            let inner = Arc::get_mut(&mut maker).unwrap();
            inner.watch_service.shutdown();
            inner.watch_service = answering(WatcherEvent::UtxoSpent {
                outpoint,
                spending_tx: None,
            });
            inner.wallet.write().unwrap().blockchain =
                AnyBlockchain::Electrum(Electrum::new(&config).unwrap());
            inner.backend = BackendConnector::new(
                BackendConfig::Electrum(config),
                Arc::new(AtomicBool::new(false)),
            );
            let ln = Arc::new(MockLightningBackend::new());
            ln.create_hold_invoice(swap.payment_hash, InvoiceParams::default())
                .unwrap();
            ln.simulate_htlc_arrival(swap.payment_hash, 40_000_000);
            while ln.poll_event().unwrap().is_some() {}
            let ctx = LnContext {
                ln: ln.clone(),
                router: LnEventRouter::new(ln.clone()),
            };
            let id = swap.payment_hash.to_string();
            maker.store_ln_swap(&id, swap.clone()).unwrap();

            if utxo == Utxo::Unspent {
                // The cached tip 69 gives the output its 60 confirmations,
                // but the chain is now one block shorter: not mature.
                let mut header =
                    bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
                server.set_tip(69, &header);
                maker.get_current_height().unwrap();
                assert_eq!(
                    maker.htlc_output_confirmations(&outpoint).unwrap(),
                    Some(60)
                );
                header.nonce += 1;
                server.set_tip(68, &header);
                watchdog_resolve_swap_out(&maker, &ctx, &id, &swap).unwrap();
                assert_eq!(
                    maker.get_ln_swap(&id).unwrap().unwrap().refund_txid,
                    None,
                    "a refund was recorded from a tip cached before the reorg"
                );
                header.nonce += 1;
                server.set_tip(100, &header);
            }

            let result = watchdog_resolve_swap_out(&maker, &ctx, &id, &swap);

            assert_eq!(
                result.is_err(),
                utxo == Utxo::Fails,
                "{:?}: {:?}",
                utxo,
                result
            );
            let stored = maker
                .get_ln_swap(&id)
                .unwrap()
                .expect("the swap was removed");
            assert_eq!(
                stored.refund_txid.is_some(),
                utxo == Utxo::Unspent,
                "{:?}: refund recorded",
                utxo
            );
            assert_eq!(
                broadcasts.load(Ordering::SeqCst) > 0,
                utxo == Utxo::Unspent,
                "{:?}: refund broadcast",
                utxo
            );
            assert!(
                ln.poll_event().unwrap().is_none(),
                "{:?}: Lightning changed",
                utxo
            );
            assert!(
                ln.claim_held_payment(&preimage).is_ok(),
                "{:?}: the held payment was not kept",
                utxo
            );
            maker.watch_service.shutdown();
        }
    }
    #[test]
    fn recorded_refund_recovery_survives_direct_lookup_failure() {
        use crate::{
            lightning::{InvoiceParams, MockLightningBackend},
            wallet::{blockchain::BackendConnector, BackendConfig, CoreRpcConfig},
            watch_tower::{
                service::answering,
                watcher::tests::{mock_core_rpc, Node},
            },
        };
        use bitcoin::{consensus::encode::serialize_hex, hashes::Hash, TxIn, TxOut, Txid};
        use serde_json::json;
        use std::sync::atomic::{AtomicBool, Ordering};
        // Evicted refund, final refund, rival claim, failed proof, an
        // unrelated watcher transaction, and our refund one block short of
        // final. Only our final refund closes.
        for case in 0..6 {
            let dir = bitcoind::tempfile::tempdir().unwrap();
            let mut maker = compat_test_maker(dir.path(), vec![]);
            let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
            let preimage = swap.preimage.take().unwrap();
            let value = swap.funding.unwrap().1;
            let funding = bitcoin::Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([55; 32]), 1),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value,
                    script_pubkey: swap.htlc.script_pubkey().unwrap(),
                }],
            };
            let outpoint = OutPoint::new(funding.compute_txid(), 0);
            swap.funding = Some((outpoint, value));
            let refund = swap
                .htlc
                .create_timelock_spend(outpoint, value, &swap.privkey, ScriptBuf::new())
                .unwrap();
            let refund_id = refund.compute_txid();
            swap.refund_txid = Some(refund_id);
            let mut node = Node::default();
            node.mine(vec![]);
            node.mine(vec![funding]);
            if case == 2 {
                let claim = swap
                    .htlc
                    .create_hashlock_spend(
                        outpoint,
                        value,
                        &swap.privkey,
                        &preimage,
                        ScriptBuf::new(),
                    )
                    .unwrap();
                node.mine(vec![claim]);
            } else if case != 0 {
                node.mine(vec![refund.clone()]);
            }
            if case == 1 || case == 5 {
                // Bury the refund to the depth at which the swap may close,
                // or one block short of it.
                let depth = REFUND_FINALITY_DEPTH - u32::from(case == 5);
                for _ in 1..depth {
                    node.mine(vec![]);
                }
            }
            let broadcast = Arc::new(AtomicBool::new(false));
            let (url, _) = mock_core_rpc({
                let broadcast = broadcast.clone();
                let refund_hex = serialize_hex(&refund);
                move |method, params| match method {
                    "gettxspendingprevout" => {
                        Err(json!({"code": -28, "message": "spend lookup unavailable"}))
                    }
                    "gettxout" if case == 0 && params[2] == json!(false) => Ok(json!({
                        "bestblock": "00".repeat(32), "confirmations": 1, "value": 0.0004,
                        "scriptPubKey": {"asm": "", "hex": "", "type": "nonstandard"}, "coinbase": false
                    })),
                    "getrawtransaction" if case == 3 && params[0] == json!(refund_id) => {
                        Err(json!({"code": -28, "message": "confirmation unavailable"}))
                    }
                    "sendrawtransaction" => {
                        assert_eq!(params[0], json!(refund_hex));
                        broadcast.store(true, Ordering::SeqCst);
                        Err(json!({"code": -26, "message": "test rejection"}))
                    }
                    _ => node.answer(method, params),
                }
            });
            let mut watched = refund;
            if case == 4 {
                watched.lock_time = bitcoin::absolute::LockTime::from_height(1).unwrap();
            }
            let inner = Arc::get_mut(&mut maker).unwrap();
            inner.watch_service.shutdown();
            inner.watch_service = answering(WatcherEvent::UtxoSpent {
                outpoint,
                spending_tx: Some(watched),
            });
            let config = CoreRpcConfig {
                url,
                ..Default::default()
            };
            inner.wallet.write().unwrap().blockchain = crate::wallet::AnyBlockchain::CoreRPC(
                crate::wallet::CoreRPC::new(&config).unwrap(),
            );
            inner.backend = BackendConnector::new(
                BackendConfig::CoreRpc(config),
                Arc::new(AtomicBool::new(false)),
            );
            let ln = Arc::new(MockLightningBackend::new());
            ln.create_hold_invoice(swap.payment_hash, InvoiceParams::default())
                .unwrap();
            ln.simulate_htlc_arrival(swap.payment_hash, 40_000_000);
            while ln.poll_event().unwrap().is_some() {}
            let ctx = LnContext {
                ln: ln.clone(),
                router: LnEventRouter::new(ln.clone()),
            };
            let id = swap.payment_hash.to_string();
            maker.store_ln_swap(&id, swap.clone()).unwrap();
            if case == 1 || case == 5 {
                // Closing also attempts a wallet sync; cancel those unrelated
                // retries rather than requiring a full wallet RPC fixture.
                // Case 5 must not close, but if it did it should fail, not hang.
                maker.shutdown.store(true, Ordering::SeqCst);
            }
            if case == 1 || case == 5 {
                assert_eq!(
                    maker.tx_confirmations(&refund_id).unwrap(),
                    Some(REFUND_FINALITY_DEPTH - u32::from(case == 5)),
                    "case {}",
                    case
                );
            }
            let result = watchdog_resolve_swap_out(&maker, &ctx, &id, &swap);
            assert_eq!(result.is_err(), case == 3, "case {}: {:?}", case, result);
            assert_eq!(broadcast.load(Ordering::SeqCst), case == 0, "case {}", case);
            assert_eq!(
                maker.get_ln_swap(&id).unwrap().is_none(),
                case == 1,
                "case {}",
                case
            );
            if case != 1 {
                assert!(
                    ln.poll_event().unwrap().is_none(),
                    "case {} changed Lightning state",
                    case
                );
            }
            assert_eq!(
                ln.claim_held_payment(&preimage).is_err(),
                case == 1,
                "case {}",
                case
            );
            maker.watch_service.shutdown();
        }
    }

    /// A maker on a mock node with a ready channel, half inbound and half
    /// outbound, and a wallet that may fund up to 1,000,000 sats: on capacity
    /// alone it could serve either direction.
    fn maker_with_capacity(
        path: &std::path::Path,
    ) -> (
        Arc<MakerServer>,
        Arc<crate::lightning::MockLightningBackend>,
    ) {
        let ln = Arc::new(crate::lightning::MockLightningBackend::new());
        ln.set_onchain_balance(Amount::from_btc(0.02).unwrap());
        let peer = SecretKey::from_slice(&[0x21; 32])
            .unwrap()
            .public_key(&bitcoin::secp256k1::Secp256k1::new());
        let channel = ln
            .open_channel(crate::lightning::OpenChannelRequest {
                node_pubkey: peer,
                address: "127.0.0.1:9735".to_string(),
                channel_amount: Amount::from_sat(1_000_000),
                push_to_counterparty_msat: Some(500_000_000),
                announce_channel: false,
            })
            .unwrap();
        ln.simulate_channel_ready(&channel);
        let _ = ln.poll_event().unwrap();

        let mut maker = compat_test_maker(path, vec![]);
        let server = Arc::get_mut(&mut maker).expect("a fresh maker is not shared");
        server.lightning = Some(ln.clone());
        server.ln_router = Some(LnEventRouter::new(ln.clone()));
        server.wallet.write().unwrap().store.offer_maxsize = 1_000_000;
        (maker, ln)
    }

    /// Each direction is advertised on its own capacity: what it offers is
    /// bounded by the channels and wallet behind it, nothing else.
    #[test]
    fn offer_advertises_both_directions_on_their_capacity() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let (maker, ln) = maker_with_capacity(dir.path());

        let offer = Maker::lightning_offer(maker.as_ref()).expect("an offer is advertised");
        let capacity = directional_limits(
            &ln.list_channels().unwrap(),
            1_000_000,
            offer.min_size,
            offer.base_fee,
            offer.amount_relative_fee_pct,
        );

        assert!(offer.swap_in && offer.max_swap_in > offer.min_size);
        assert_eq!(
            (offer.swap_out, offer.max_swap_out),
            (capacity.swap_out, capacity.max_swap_out),
            "swap-out must be advertised exactly as its capacity allows"
        );
        // A second read inside LN_OFFER_TTL comes from the cache and must say
        // the same thing.
        assert_eq!(Maker::lightning_offer(maker.as_ref()), Some(offer));
        maker.watch_service.shutdown();
    }

    /// The derived `Debug` would have printed the authorization secret before
    /// it is ever released, and the preimage with it.
    #[test]
    fn swap_debug_output_hides_its_secrets() {
        let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        swap.auth_secret = Some([0xab; 32]);
        let preimage = swap.preimage.expect("the sample holds a preimage");
        let printed = format!("{swap:?}");
        // Checked against what a derived `Debug` would actually print for
        // each secret, in either form, so the test fails if one leaks.
        for leaked in [
            format!("{:?}", swap.auth_secret.unwrap()),
            format!("{:?}", preimage),
            format!("{:?}", preimage.0),
            preimage.to_hex(),
        ] {
            assert!(!printed.contains(&leaked), "{} leaks {}", printed, leaked);
        }
        assert!(printed.contains("<redacted>"), "{}", printed);
    }

    /// A swap-out whose locktime leaves no room between the funding reaching
    /// AUTH_FUNDING_DEPTH and the taker's first-claim cutoff could be funded
    /// but never claimed, so admission refuses it outright. The floor keeps
    /// AUTH_REQUEST_ALLOWANCE blocks under the taker's cutoff, which is
    /// SETTLE_MARGIN blocks earlier than the maker's own: the shortest
    /// locktime it admits still lets a request that many blocks after the
    /// depth is reached be both authorized and claimed.
    #[test]
    fn swap_out_admission_refuses_a_locktime_that_cannot_be_authorized() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let (maker, _ln) = maker_with_capacity(dir.path());
        assert_eq!(CLAIM_REFUND_HEADROOM, CLAIM_CONF_BUDGET + SETTLE_MARGIN);
        let floor = CLAIM_REFUND_HEADROOM + AUTH_FUNDING_DEPTH - 1 + AUTH_REQUEST_ALLOWANCE;
        // The maker's own cutoff alone would have admitted these.
        for locktime in [
            CLAIM_CONF_BUDGET + AUTH_FUNDING_DEPTH + AUTH_REQUEST_ALLOWANCE,
            floor,
        ] {
            let refusal = validate_terms(
                &maker,
                LnDirection::SwapOut,
                Amount::from_sat(50_000),
                locktime as u16,
                1,
            )
            .expect_err("a locktime at or under the floor must be refused");
            assert!(refusal.contains("no time to authorize"), "{}", refusal);
        }
        // The shortest admitted locktime: funding confirmed at `c` reaches
        // the depth at tip `c + depth - 1`; a request AUTH_REQUEST_ALLOWANCE
        // blocks later is authorized by the maker and claimed by the taker:
        // both need the refund more than CLAIM_REFUND_HEADROOM off.
        let shortest = floor + 1;
        validate_terms(
            &maker,
            LnDirection::SwapOut,
            Amount::from_sat(50_000),
            shortest as u16,
            1,
        )
        .expect("the shortest locktime over the floor is admitted");
        let confirmed_at = 1_000;
        let late_request = confirmed_at + AUTH_FUNDING_DEPTH - 1 + AUTH_REQUEST_ALLOWANCE;
        let refund_opens = confirmed_at + shortest;
        assert!(refund_opens > late_request + CLAIM_CONF_BUDGET);
        assert!(refund_opens > late_request + CLAIM_REFUND_HEADROOM);
        // A peer's confirmation count is untrusted: an absurd one is refused
        // by the range check, never overflows the floor computed after it.
        let refusal = validate_terms(
            &maker,
            LnDirection::SwapOut,
            Amount::from_sat(50_000),
            100,
            u32::MAX,
        )
        .expect_err("an out-of-range confirmation count must be refused");
        assert!(refusal.contains("min_confirmations"), "{}", refusal);
        maker.watch_service.shutdown();
    }

    /// An invoice that can no longer be paid is refused before the swap is
    /// taken on. Whose invoice it is makes no difference: a taker's own hold
    /// invoice and the third-party invoice an `ln-pay` hands over both stop
    /// being payable, and paying is the whole of the maker's side.
    ///
    /// Refusing matters more than it looks: accepting would store the swap,
    /// wait out the funding's confirmations and only then fail at
    /// `pay_invoice`, leaving the taker to wait out a refund for a payment
    /// that was never possible.
    #[test]
    fn swap_in_request_refuses_an_invoice_that_can_no_longer_be_paid() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let (maker, _ln) = maker_with_capacity(dir.path());
        let amount = Amount::from_sat(40_000);
        // Written by somebody else's node, as a payment's invoice is: one
        // the maker minted itself would be refused a check later for being
        // on its own books, and the point here is the expiry.
        //
        // Expiring the moment it is written, so the check decides on the
        // invoice rather than on how long the test takes to run.
        let payee = crate::lightning::MockLightningBackend::new();
        let invoice = payee
            .create_invoice(crate::lightning::InvoiceParams {
                amount_msat: Some(amount.to_sat() * 1000),
                description: "already expired".to_string(),
                expiry_secs: 0,
                min_final_cltv_expiry_delta: None,
            })
            .unwrap();
        let swap_id = invoice.payment_hash.to_string();

        let mut state = ConnectionState {
            phase: SwapPhase::AwaitingOfferRequest,
            ..ConnectionState::default()
        };
        let reply = handle_lightning_message(
            &maker,
            &mut state,
            LightningTakerMessage::SwapInRequest(LnSwapInRequest {
                swap_id: swap_id.clone(),
                invoice: invoice.invoice,
                payment_hash: invoice.payment_hash,
                amount,
                locktime: 90,
                min_confirmations: 1,
                taker_timelock_pubkey: generate_keypair().0,
                features: vec!["ln-swap-in".to_string()],
            }),
        )
        .unwrap();
        match reply {
            Some(MakerToTakerMessage::Lightning(msg)) => match *msg {
                LightningMakerMessage::Reject(reject) => {
                    assert_eq!(reject.swap_id, swap_id);
                    assert!(
                        reject.reason.contains("expired"),
                        "unexpected refusal: {}",
                        reject.reason
                    );
                }
                other => panic!("expected a refusal, got {}", other),
            },
            other => panic!("expected a refusal, got {:?}", other),
        }
        assert!(
            maker.get_ln_swap(&swap_id).unwrap().is_none(),
            "a refused request must leave no swap record"
        );
        assert!(
            state.swap_id.is_none(),
            "a refused request must leave the connection unbound"
        );
        maker.watch_service.shutdown();
    }

    /// A refused swap-out request leaves nothing the maker could not take
    /// back: no hold invoice on its node, no mailbox, no swap record, and the
    /// connection stays unbound.
    ///
    /// The refusal here is a swap id that does not match its payment hash,
    /// which is checked before any of that is created.
    #[test]
    fn swap_out_request_is_refused_before_any_side_effect() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let (maker, ln) = maker_with_capacity(dir.path());
        let payment_hash = Preimage([0x55; 32]).payment_hash();
        // Deliberately not this hash's own id.
        let swap_id = Preimage([0x56; 32]).payment_hash().to_string();

        let mut state = ConnectionState {
            phase: SwapPhase::AwaitingOfferRequest,
            ..ConnectionState::default()
        };
        let reply = handle_lightning_message(
            &maker,
            &mut state,
            LightningTakerMessage::SwapOutRequest(LnSwapOutRequest {
                swap_id: swap_id.clone(),
                payment_hash,
                amount: Amount::from_sat(40_000),
                locktime: 60,
                min_confirmations: 1,
                taker_hashlock_pubkey: generate_keypair().0,
                features: vec!["ln-swap-out".to_string()],
            }),
        )
        .unwrap();
        match reply {
            Some(MakerToTakerMessage::Lightning(msg)) => match *msg {
                LightningMakerMessage::Reject(reject) => {
                    assert_eq!(reject.swap_id, swap_id);
                    assert!(
                        reject.reason.contains("swap id does not match"),
                        "unexpected refusal: {}",
                        reject.reason
                    );
                }
                other => panic!("expected a rejection, got {}", other),
            },
            other => panic!("expected a Lightning reply, got {:?}", other),
        }

        assert!(
            !ln.has_payment_record(payment_hash).unwrap(),
            "no hold invoice may be created"
        );
        assert!(maker.get_ln_swap(&swap_id).unwrap().is_none());
        assert_eq!(maker.ln_swap_count(), 0);
        assert_eq!(
            state.swap_id, None,
            "a refused peer keeps the pending deadline"
        );

        // No mailbox was opened: an event for the hash finds no subscriber.
        ln.push_event(LnEvent::PaymentClaimable {
            payment_id: crate::lightning::PaymentId(swap_id.clone()),
            payment_hash: Some(payment_hash),
            amount_msat: Some(40_000_000),
            claim_deadline: None,
        });
        let router = maker.ln_router.as_ref().unwrap();
        assert_eq!(router.pump_once(), 0);
        assert!(router.take_event(&payment_hash).is_none());
        maker.watch_service.shutdown();
    }
}
