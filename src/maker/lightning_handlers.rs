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
//! New swap-outs are refused for now (see `SWAP_OUT_ADMISSION_CLOSED`); the
//! steps after the request still run for swap-outs already on record.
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

use bitcoin::{hashes::sha256, secp256k1::SecretKey, Amount, OutPoint};

use crate::{
    lightning::{
        swap::{SwapHtlc, SPEND_FEE_RATE_FLOOR, SPEND_TX_VSIZE},
        ChannelInfo, LightningBackend, LnEvent, PaymentOutcome, Preimage,
    },
    protocol::{
        common_messages::MakerToTakerMessage,
        features::check_pins,
        lightning_messages::{
            LightningMakerMessage, LightningOffer, LightningTakerMessage, LnHtlcFunded, LnReject,
            LnSwapInAccept, LnSwapInComplete, LnSwapInRequest, LnSwapOutAccept, LnSwapOutComplete,
            LnSwapOutRequest,
        },
    },
    utill::{fee_at_rate_sats, generate_keypair},
    wallet::LnMakerSwapRecord,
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

/// Blocks past a taker's refund maturity before the maker gives up on a
/// swap-in it never learned the preimage for. Generous: dropping too early
/// would discard a sweep that could still land.
const REFUND_GRACE_BLOCKS: u32 = 12;

/// Blocks the swap-out maker keeps between the last moment the taker can
/// claim on-chain and the deadline for settling the held Lightning payment.
/// Covers spotting the preimage on-chain and getting the settlement through.
const SETTLE_MARGIN: u32 = 6;

/// Blocks allowed for the maker's own HTLC funding to confirm.
///
/// The refund branch is CSV, so it opens `locktime` blocks after the funding
/// *confirms*, not after we build it. Measuring the on-chain window from the
/// current tip would understate it by however long confirmation takes, and
/// the taker's claim stays valid for that whole time.
///
/// Like [`REFUND_MINING_BUDGET`], this is an assumed latency, not a
/// guarantee: nothing fee-bumps the funding if it confirms later.
const FUNDING_CONF_BUDGET: u32 = 24;

/// Confirmations the swap-out refund needs before the maker closes the swap.
///
/// Closing fails the held Lightning payment and deletes the record holding
/// the only copy of the refund key, and neither can be undone. A shallower
/// refund can still be reorged out, and the taker's hashlock claim, which
/// never expires, can confirm in its place; with the payment already failed
/// the maker would lose both sides. Six matches LDK's `ANTI_REORG_DELAY`.
/// Swap-out admission leaves room for this depth before the payment's claim
/// deadline, at which the node would fail the payment back itself.
const REFUND_FINALITY_DEPTH: u32 = 6;

/// Assumed blocks for the swap-out refund to be mined once its CSV opens.
///
/// The refund can be mined no earlier than `locktime` blocks after the
/// funding confirms, and a busy mempool can hold it back further. Admission
/// budgets this delay so the refund can still reach [`REFUND_FINALITY_DEPTH`]
/// before the held payment's claim deadline.
///
/// This is an assumed mining latency, not a guarantee. The refund is bumped
/// as the market rises, but a fee spike after the CSV opens can still keep
/// it unmined past this budget. If the tip then
/// reaches the claim deadline, the node fails the held payment back while
/// the taker can still claim the funding by hashlock.
const REFUND_MINING_BUDGET: u32 = 6;

/// Direction of a swap and how far it has progressed. Defined alongside the
/// wallet's persisted record so the live state and the on-disk state cannot
/// drift apart.
pub use crate::wallet::{LnMakerDirection as LnDirection, LnMakerPhase};

/// Maker-side state of one Lightning swap.
#[derive(Debug, Clone)]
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
    /// Txid of our refund, recorded before it is broadcast. Names it only:
    /// whether it was sent or confirmed is read from the chain.
    pub refund_txid: Option<bitcoin::Txid>,
    /// Feerate (sat/vB) our refund was built at, recorded with its txid so a
    /// rebuild is the same transaction. `None` with a txid means the refund
    /// predates priced spends and was built at [`SPEND_FEE_RATE_FLOOR`].
    pub refund_feerate: Option<f64>,
    /// Refunds `refund_txid` replaced at a higher fee. Any of them can be
    /// the one that confirms, so each still names our refund.
    pub earlier_refund_txids: Vec<bitcoin::Txid>,
    /// Feerate (sat/vB) our pending swap-in sweep was built at, so a rebuild
    /// at it is the same transaction; a bump records its new rate. `None` on
    /// a swept record means it was built at [`SPEND_FEE_RATE_FLOOR`].
    pub sweep_feerate: Option<f64>,
    /// Chain tip when the swap was accepted.
    pub accepted_height: Option<u32>,
    /// Where this swap pays out, fixed on first use.
    pub payout_script: Option<bitcoin::ScriptBuf>,
    /// The confirmed/broadcast HTLC funding output, once known.
    pub funding: Option<(OutPoint, Amount)>,
    /// Refund timing. Swap-in: the block that confirmed the funding, where the
    /// taker's CSV refund window starts. Swap-out: the chain tip when the
    /// maker broadcast its funding, or, if that read failed, the block that
    /// confirmed it.
    pub funding_height: Option<u32>,
    /// Backend deadline for claiming the held payment (swap-out only).
    pub claim_deadline: Option<u32>,
    /// Last phase-change time; the watchdog only touches idle states.
    pub updated_at: Instant,
}

impl LnMakerSwap {
    fn touch(&mut self) {
        self.updated_at = Instant::now();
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
            refund_feerate: self.refund_feerate,
            earlier_refund_txids: self.earlier_refund_txids.clone(),
            sweep_feerate: self.sweep_feerate,
            accepted_height: self.accepted_height,
            payout_script: self.payout_script.clone(),
            funding_outpoint,
            funding_value,
            funding_height: self.funding_height,
            claim_deadline: self.claim_deadline,
        }
    }

    /// Rebuilds a swap from its persisted record after a restart. The
    /// watchdog treats it as freshly touched, giving any reconnecting peer a
    /// grace period before it resolves the swap unilaterally.
    pub(super) fn from_record(record: LnMakerSwapRecord) -> Self {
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
            refund_feerate: record.refund_feerate,
            earlier_refund_txids: record.earlier_refund_txids,
            sweep_feerate: record.sweep_feerate,
            accepted_height: record.accepted_height,
            payout_script: record.payout_script,
            funding: record.funding_outpoint.zip(record.funding_value),
            funding_height: record.funding_height,
            claim_deadline: record.claim_deadline,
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

/// Why a new swap-out is refused (#1239).
///
/// The taker can claim a swap-out HTLC through its hashlock until the output
/// is spent. The maker's competing CSV refund becomes valid `locktime` blocks
/// after the funding confirms.
/// The maker gets paid only if the held Lightning payment is still held when
/// that claim reveals the preimage. Admission can only estimate when the
/// funding will confirm, and nothing afterwards enforces the estimate, so a
/// late confirmation can leave the claim valid after the payment has failed
/// back: the taker keeps both sides. A routed swap's second hop is a
/// swap-out, so routed swaps stop here too.
///
/// Only admission closes. Swaps already on record are funded, settled and
/// refunded as before.
const SWAP_OUT_ADMISSION_CLOSED: &str = "new swap-outs are disabled: the maker cannot yet keep \
     the held Lightning payment collectible for the whole on-chain claim window";

/// Opens swap-out admission for tests that need a swap-out on record, as a
/// maker built before #1239 would have admitted it.
#[cfg(feature = "integration-test")]
pub static ADMIT_NEW_SWAP_OUTS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Whether new swap-outs are admitted: never, outside tests. See
/// [`SWAP_OUT_ADMISSION_CLOSED`].
#[cfg(not(feature = "integration-test"))]
fn new_swap_outs_admitted() -> bool {
    false
}

/// See the non-test variant.
#[cfg(feature = "integration-test")]
fn new_swap_outs_admitted() -> bool {
    ADMIT_NEW_SWAP_OUTS.load(std::sync::atomic::Ordering::SeqCst)
}

/// The offer as advertised: without swap-out while its admission is closed,
/// and no offer at all if swap-out was all it served.
pub(super) fn advertised_offer(offer: LightningOffer) -> Option<LightningOffer> {
    if new_swap_outs_admitted() {
        return Some(offer);
    }
    let offer = LightningOffer {
        swap_out: false,
        max_swap_out: 0,
        ..offer
    };
    if offer.swap_in {
        Some(offer)
    } else {
        None
    }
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

    // The taker's hold invoice must commit to the hash and amount we swap
    // on, and the on-chain locktime must outlast the Lightning claim window
    // or the taker could claim the payment while its refund is spendable.
    let cltv_delta = match crate::lightning::invoice::verify_invoice(
        &req.invoice,
        &req.payment_hash,
        req.amount.to_sat() * 1000,
    ) {
        Ok(verified) => verified.min_final_cltv_expiry_delta,
        Err(reason) => return Ok(reject(&req.swap_id, reason)),
    };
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
            refund_feerate: None,
            earlier_refund_txids: Vec::new(),
            sweep_feerate: None,
            accepted_height: maker.get_current_height().ok(),
            payout_script: None,
            funding: None,
            funding_height: None,
            claim_deadline: None,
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
    let invoice_delta = crate::lightning::invoice::verify_invoice(
        &swap.invoice,
        &swap.payment_hash,
        swap.amount.to_sat() * 1000,
    )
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
    let feerate = maker.htlc_spend_feerate();
    let claim_tx = swap
        .htlc
        .create_hashlock_spend(
            outpoint,
            value,
            &swap.privkey,
            preimage,
            destination,
            feerate,
        )
        .map_err(|e| {
            log::warn!("lightning: claim build failed: {e}");
            MakerError::General("claim build failed")
        })?;
    swap.sweep_feerate = Some(rate_paid(&claim_tx, value, feerate));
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
    let built_at = swap.sweep_feerate.unwrap_or(SPEND_FEE_RATE_FLOOR);
    let build = |rate| {
        swap.htlc
            .create_hashlock_spend(
                outpoint,
                value,
                &swap.privkey,
                &preimage,
                destination.clone(),
                rate,
            )
            .map_err(|e| {
                log::warn!("lightning: claim rebuild failed: {e}");
                MakerError::General("claim rebuild failed")
            })
    };
    // Only the maker signs the hashlock branch, so a spend revealing the
    // preimage is our sweep.
    let pending = match maker.htlc_pending_spend(&outpoint, &spk) {
        Ok(Some(tx)) if swap.htlc.extract_preimage(&tx).is_some() => Some(tx),
        Ok(None) => None,
        Ok(Some(refund)) => {
            // The taker's refund is racing the sweep. The invoice is already
            // paid, so the sweep outbids it.
            let (family, read_own) = match maker.mempool_package_fee(&refund.compute_txid()) {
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
            let mut outbid = bid(built_at.max(maker.htlc_spend_feerate()))?;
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
                    if replaces_refund(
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
            } else if replaces_refund(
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
        maker.htlc_spend_feerate(),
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
    if !new_swap_outs_admitted() {
        return Ok(reject(&req.swap_id, SWAP_OUT_ADMISSION_CLOSED));
    }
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
        },
    ) {
        Ok(invoice) => invoice,
        Err(e) => return Ok(reject(&req.swap_id, format!("hold invoice failed: {e:?}"))),
    };

    let (timelock_pubkey, timelock_privkey) = generate_keypair();
    let htlc = SwapHtlc::new(
        &req.taker_hashlock_pubkey,
        &timelock_pubkey,
        &req.payment_hash,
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
            refund_feerate: None,
            earlier_refund_txids: Vec::new(),
            sweep_feerate: None,
            accepted_height: maker.get_current_height().ok(),
            payout_script: None,
            funding: None,
            funding_height: None,
            claim_deadline: None,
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
        return Ok(reject(swap_id, "held payment not observed"));
    };

    // The taker can claim on-chain right up to the moment our refund branch
    // opens, and only then do we learn the preimage we need to settle the
    // held payment. If that moment falls after the payment's own claim
    // deadline, the payment fails back first and the taker takes both sides.
    //
    // Refusing here is the honest answer when the node's hold window is
    // narrower than the on-chain window — which is the case for an unpatched
    // ldk-node, whose window is only a few blocks wide.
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
    store_swap(maker, swap_id, swap.clone())?;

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

fn handle_swap_out_claimed<M: Maker>(
    maker: &Arc<M>,
    ctx: &LnContext,
    swap_id: &str,
    claim_txid: bitcoin::Txid,
) -> Result<Option<MakerToTakerMessage>, MakerError> {
    #[cfg(feature = "integration-test")]
    if DROP_SWAP_OUT_CLAIMED.swap(false, std::sync::atomic::Ordering::SeqCst) {
        return Err(MakerError::General("Test: claim notice dropped"));
    }
    let swap = match maker.get_ln_swap(swap_id)? {
        Some(swap) if swap.phase == LnMakerPhase::OutFunded => swap,
        Some(_) => return Err(MakerError::General("swap-out not awaiting claim")),
        None => return Ok(reject(swap_id, "unknown swap")),
    };

    let claim_tx = maker.get_raw_transaction(&claim_txid)?;
    if settle_swap_out_from_spend(maker, ctx, swap_id, &swap, &claim_tx)? != Settlement::Settled {
        return Err(MakerError::General("swap-out not settled yet"));
    }
    Ok(Some(MakerToTakerMessage::Lightning(Box::new(
        LightningMakerMessage::SwapOutComplete(LnSwapOutComplete {
            swap_id: swap_id.to_string(),
        }),
    ))))
}

/// The turn of swap-out `swap_id`: its settlement and the sending of its
/// refund run one at a time. A refund goes out only while the swap is still
/// open, and settlement holds back while a refund of ours may win, so neither
/// order leaves the maker both the payment and the coins. Each swap has its
/// own turn, so a send stuck on the network holds up no other swap.
fn swap_out_turn(swap_id: &str) -> Arc<std::sync::Mutex<()>> {
    type Turns = Vec<(String, std::sync::Weak<std::sync::Mutex<()>>)>;
    static TURNS: std::sync::Mutex<Turns> = std::sync::Mutex::new(Vec::new());
    let mut turns = TURNS.lock().unwrap_or_else(|e| e.into_inner());
    turns.retain(|(_, turn)| turn.strong_count() > 0);
    if let Some(turn) = turns
        .iter()
        .find(|(id, _)| id == swap_id)
        .and_then(|(_, turn)| turn.upgrade())
    {
        return turn;
    }
    let turn = Arc::new(std::sync::Mutex::new(()));
    turns.push((swap_id.to_string(), Arc::downgrade(&turn)));
    turn
}

/// Sends `refund`, a refund of swap-out `swap_id`, if the swap is still
/// open, in turn with settlement. `None` when settlement closed it first.
fn send_refund_while_open<M: Maker>(
    maker: &Arc<M>,
    swap_id: &str,
    refund: &bitcoin::Transaction,
) -> Option<Result<bitcoin::Txid, MakerError>> {
    let turn = swap_out_turn(swap_id);
    #[cfg(feature = "integration-test")]
    if turn.try_lock().is_err() {
        run_test_hook(&REFUND_WAITS_FOR_TURN);
    }
    let _turn = turn.lock().unwrap_or_else(|e| e.into_inner());
    #[cfg(feature = "integration-test")]
    if SETTLE_BEFORE_REFUND_SEND.swap(false, std::sync::atomic::Ordering::SeqCst) {
        let _ = maker.remove_ln_swap(swap_id);
    }
    match maker.get_ln_swap(swap_id) {
        Ok(Some(swap)) if swap.phase == LnMakerPhase::OutFunded => {
            Some(maker.broadcast_transaction(refund))
        }
        Ok(_) => {
            log::info!("Swap-out {swap_id}: settled or closed meanwhile, refund not sent");
            None
        }
        Err(e) => Some(Err(e)),
    }
}

/// What settling a swap-out from a claim came to.
#[derive(Debug, PartialEq, Eq)]
enum Settlement {
    /// The held payment is claimed, or the swap was already closed.
    Settled,
    /// This refund of ours spends the HTLC, pending or mined, so nothing is
    /// settled.
    Refunded(bitcoin::Transaction),
    /// A claim is pending while a refund of ours is on record. Nothing is
    /// settled until a claim is mined.
    ClaimPending,
    /// No spend of the HTLC is seen while a refund of ours is on record.
    /// Nothing is settled.
    ClaimGone,
}

/// Extracts the preimage from a spend of the swap-out HTLC and settles the
/// held Lightning payment with it, in turn with refund sends.
fn settle_swap_out_from_spend<M: Maker>(
    maker: &Arc<M>,
    ctx: &LnContext,
    swap_id: &str,
    swap: &LnMakerSwap,
    spend_tx: &bitcoin::Transaction,
) -> Result<Settlement, MakerError> {
    #[cfg(feature = "integration-test")]
    if let Some(refund) = REFUND_BEFORE_SETTLE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        let _ = maker.broadcast_transaction(&refund);
    }
    let turn = swap_out_turn(swap_id);
    let _turn = turn.lock().unwrap_or_else(|e| e.into_inner());
    let preimage = swap
        .htlc
        .extract_preimage(spend_tx)
        .ok_or(MakerError::General("spend reveals no preimage"))?;
    if preimage.payment_hash() != swap.payment_hash {
        return Err(MakerError::General("revealed preimage does not match"));
    }
    // Read again under the turn: the other settler may have closed it.
    let Some(current) = maker.get_ln_swap(swap_id)?.filter(|current| {
        current.phase == LnMakerPhase::OutFunded
            && current.funding == swap.funding
            && current.payment_hash == swap.payment_hash
    }) else {
        log::info!("Swap-out {swap_id}: already closed, not settling again");
        return Ok(Settlement::Settled);
    };
    // A refund sent while this waited for the turn may have replaced the
    // claim, and settling then would leave the maker the payment and the
    // coins. Only the maker can spend the HTLC without the preimage, so a
    // spend that reveals none is our refund. With no refund of ours built,
    // none can take the coins back and the claim settles as seen. Once one
    // is, a pending claim proves nothing, as a server's mempool or a miner's
    // block can still hold the refund: only a mined spend that reveals the
    // preimage settles, each read naming the transaction it reports.
    let (outpoint, _) = swap
        .funding
        .ok_or(MakerError::General("OutFunded without funding"))?;
    let spk = swap
        .htlc
        .script_pubkey()
        .map_err(|_| MakerError::General("htlc script build failed"))?;
    if !spend_tx
        .input
        .iter()
        .any(|input| input.previous_output == outpoint)
    {
        return Err(MakerError::General("the claim does not spend the HTLC"));
    }
    let refunds = current
        .refund_txid
        .iter()
        .chain(&current.earlier_refund_txids);
    if refunds.clone().next().is_none() {
        if let Ok(Some(pending)) = maker.htlc_pending_spend(&outpoint, &spk) {
            if swap.htlc.extract_preimage(&pending).is_none() {
                log::warn!("Swap-out {swap_id}: a refund spends the HTLC, not settling");
                return Ok(Settlement::Refunded(pending));
            }
        }
    } else if !maker.mined_by_txid(&spend_tx.compute_txid()) {
        for txid in refunds {
            if maker.tx_confirmations(txid)?.is_some() {
                log::warn!("Swap-out {swap_id}: our refund {txid} is mined, not settling");
                return Ok(Settlement::Refunded(maker.get_raw_transaction(txid)?));
            }
        }
        match maker.htlc_confirmed_spend(&outpoint, &spk)? {
            // One confirmation is the boundary: once mined, the preimage is
            // public, and a reorg leaves the taker's claim valid to rebroadcast.
            Some(mined) if swap.htlc.extract_preimage(&mined).is_some() => {}
            Some(mined) => return Ok(Settlement::Refunded(mined)),
            None => match maker.htlc_pending_spend(&outpoint, &spk)? {
                Some(pending) if swap.htlc.extract_preimage(&pending).is_none() => {
                    log::warn!("Swap-out {swap_id}: our refund spends the HTLC, not settling");
                    return Ok(Settlement::Refunded(pending));
                }
                Some(_) => {
                    log::info!("Swap-out {swap_id}: claim pending against our refund");
                    return Ok(Settlement::ClaimPending);
                }
                None => {
                    log::warn!("Swap-out {swap_id}: nothing spends the HTLC, refund on record");
                    return Ok(Settlement::ClaimGone);
                }
            },
        }
    }
    #[cfg(feature = "integration-test")]
    run_test_hook(&IN_SETTLEMENT_TURN);
    ctx.ln.claim_held_payment(&preimage).map_err(|e| {
        log::warn!("lightning: claim_held_payment failed: {e:?}");
        MakerError::General("claim held payment failed")
    })?;
    log::info!(
        "[{}] Swap-out {} settled from on-chain preimage",
        maker.network_port(),
        swap_id
    );
    maker.unwatch_outpoint(outpoint, spk);
    ctx.router.unsubscribe(&swap.payment_hash);
    maker.remove_ln_swap(swap_id)?;
    Ok(Settlement::Settled)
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

/// Runs one watchdog pass over every swap, however recently it was touched.
/// Tests use this instead of waiting out `WATCHDOG_MIN_IDLE`.
#[cfg(feature = "integration-test")]
pub fn ln_watchdog_tick_now(maker: &Arc<MakerServer>) {
    ln_watchdog_pass(maker, None);
}

/// One watchdog pass over the Lightning swaps. With `min_idle`, swaps touched
/// more recently than that are skipped; with `None`, every swap is checked.
fn ln_watchdog_pass(maker: &Arc<MakerServer>, min_idle: Option<Duration>) {
    let (Some(ctx_ln), Some(router)) = (maker.lightning.clone(), maker.ln_router.clone()) else {
        return;
    };
    let ctx = LnContext { ln: ctx_ln, router };

    let swaps: Vec<(String, LnMakerSwap)> = match maker.ln_swaps.lock() {
        Ok(swaps) => swaps
            .iter()
            .filter(|(_, s)| min_idle.is_none_or(|idle| s.updated_at.elapsed() > idle))
            .map(|(id, s)| (id.clone(), s.clone()))
            .collect(),
        Err(_) => return,
    };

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
                    log::info!("Lightning swap {swap_id} expired unfunded; forgetting");
                    if swap.direction == LnDirection::SwapOut {
                        let _ = ctx.ln.fail_held_payment(swap.payment_hash);
                    }
                    ctx.router.unsubscribe(&swap.payment_hash);
                    let _ = maker.remove_ln_swap(&swap_id);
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
            Some(height) => height,
            None => return Ok(()),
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

/// Recovers the funding height of a swap stored in `phase` without one, as a
/// handler whose height lookup failed stores it. The watchdog cannot time
/// the refund window without it. Returns the height once it is stored;
/// `None` leaves the swap for a later pass, because the funding has no
/// confirmation height yet or the swap has changed since `swap` was read.
/// A failed lookup is an error, and the swap is kept.
fn recover_funding_height(
    maker: &Arc<MakerServer>,
    swap_id: &str,
    swap: &LnMakerSwap,
    phase: LnMakerPhase,
) -> Result<Option<u32>, MakerError> {
    let Some((outpoint, _)) = swap.funding else {
        return Ok(None);
    };
    let Some(height) = maker.tx_confirmation_height(&outpoint.txid)? else {
        log::warn!(
            "Swap {swap_id}: funding {outpoint} has no confirmation height; keeping the swap \
             until it does"
        );
        return Ok(None);
    };
    if !maker.fill_ln_funding_height(swap_id, phase, outpoint, height)? {
        return Ok(None);
    }
    log::info!("Swap {swap_id}: recovered funding height {height} from the chain");
    Ok(Some(height))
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
    let answer = match WATCHER_KEEPS_SPEND
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        Some(tx) => Ok(WatcherEvent::UtxoSpent {
            outpoint,
            spending_tx: Some(tx),
        }),
        None => answer,
    };
    #[cfg(feature = "integration-test")]
    let answer = if HIDE_HTLC_SPENDS.load(std::sync::atomic::Ordering::SeqCst) {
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
    let mut watch = HtlcWatch::from_answer(answer)?;
    // With no refund of ours on record, a preimage we can see settles even
    // before the spend confirms; once one is, settlement waits for a mined
    // spend that reveals it. Settling removes the record once the Lightning
    // side is settled; the on-chain side is the taker's.
    let settlement = match &watch {
        HtlcWatch::Spent(tx) if swap.htlc.extract_preimage(tx).is_some() => {
            Some(settle_swap_out_from_spend(maker, ctx, swap_id, swap, tx)?)
        }
        _ => None,
    };
    match settlement {
        None => {}
        Some(Settlement::Settled | Settlement::ClaimPending) => return Ok(()),
        // Handled below as the spend it is: resent, or closed once final.
        Some(Settlement::Refunded(refund)) => watch = HtlcWatch::Spent(refund),
        // The watcher keeps a claim that left the mempool on record. Nothing
        // spends the HTLC as far as we know, so the refund below goes out
        // again; it asks the chain first.
        Some(Settlement::ClaimGone) => watch = HtlcWatch::Unspent,
    }
    match watch {
        HtlcWatch::Spent(spending_tx) => {
            let spk = swap.htlc.script_pubkey().map_err(|e| {
                log::warn!("lightning: htlc script build failed: {e}");
                MakerError::General("htlc script build failed")
            })?;
            // No preimage in the snapshot we were handed — but that snapshot
            // can be stale. The watcher may report our mempool refund while
            // the taker's claim is what actually confirms, and
            // `is_htlc_spend_confirmed` only says the outpoint has *some*
            // confirmed spend, not whose. Treating that as our refund would
            // fail the hold invoice while the confirmed transaction carried
            // the preimage, handing the taker both sides.
            if !maker.is_htlc_spend_confirmed(&outpoint, &spk)? {
                // Our refund, unconfirmed, may have left the mempool while
                // the watcher keeps it on record. Nothing else would send it
                // again, so do that here; a duplicate is harmless.
                if is_our_refund(swap, &spending_tx) {
                    resend_refund(
                        maker,
                        ctx,
                        swap_id,
                        swap,
                        outpoint,
                        value,
                        &spk,
                        &spending_tx,
                    )?;
                }
                return Ok(());
            }
            // Any refund this swap recorded can be the one that confirmed.
            let mut refund_depth = None;
            for txid in swap.refund_txid.iter().chain(&swap.earlier_refund_txids) {
                if let Some(depth) = maker.tx_confirmations(txid)? {
                    refund_depth = refund_depth.max(Some(depth));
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
            // Unspent: refund once the CSV window has passed. An early
            // attempt fails non-BIP68-final harmlessly and is retried. A
            // swap stored without its height gets the funding's.
            let funded_at = match swap.funding_height {
                Some(height) => height,
                None => {
                    match recover_funding_height(maker, swap_id, swap, LnMakerPhase::OutFunded)? {
                        Some(height) => height,
                        None => return Ok(()),
                    }
                }
            };
            let current = maker.get_current_height()?;
            let refundable = current >= funded_at.saturating_add(swap.locktime as u32);
            let unspent_on_chain = || {
                maker
                    .htlc_unspent_and_age(&outpoint)
                    .map(|(unspent, _)| unspent)
            };
            match UnspentHtlc::decide(refundable, unspent_on_chain)? {
                UnspentHtlc::Wait => return Ok(()),
                UnspentHtlc::SpentUnseen => {
                    log::warn!(
                        "Swap-out {swap_id}: HTLC is spent on chain but the watcher has no \
                         spend on record and direct lookup has no transaction; preimage \
                         recovery is urgent before the held Lightning payment expires"
                    );
                    return Ok(());
                }
                UnspentHtlc::Refund => {}
            }
            let mut swap = swap.clone();
            // Stored below with the refund, so it must not carry the
            // snapshot's missing height over the one just recovered.
            swap.funding_height = Some(funded_at);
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
            let build = |rate| {
                swap.htlc
                    .create_timelock_spend(
                        outpoint,
                        value,
                        &swap.privkey,
                        destination.clone(),
                        rate,
                    )
                    .map_err(|e| {
                        log::warn!("lightning: refund build failed: {e}");
                        MakerError::General("refund build failed")
                    })
            };
            // Nothing spends the HTLC, so nothing is replaced: the first
            // refund takes the market rate, and a recorded one is rebuilt at
            // its rate, or at the market rate once that clears it by the
            // replacement step and pays more. A record from before refunds
            // were priced was built at [`SPEND_FEE_RATE_FLOOR`].
            let market = maker.htlc_spend_feerate();
            // A refund that was sent and evicted can have a swap's funding
            // built on its output, so it is rebuilt at a new rate only while
            // no swap holds that output.
            let mut hold = ReplacementHold::new(maker, swap_id);
            let (feerate, refund_tx, replaced) = match swap.refund_txid {
                None => {
                    let tx = build(market)?;
                    (rate_paid(&tx, value, market), tx, false)
                }
                Some(_) => {
                    let built_at = swap.refund_feerate.unwrap_or(SPEND_FEE_RATE_FLOOR);
                    match plan_spend(
                        build,
                        value,
                        built_at,
                        market,
                        maker.htlc_replacement_increment(),
                        None,
                        |txid, _| hold.take(&OutPoint::new(txid, 0)),
                    )? {
                        PlannedSpend::Resend(tx) => (built_at, tx, false),
                        PlannedSpend::New { tx, rate, .. } => (rate, tx, true),
                    }
                }
            };
            swap.refund_feerate = Some(feerate);
            // Recorded before it can reach the network, so a crash after the
            // broadcast still leaves a record that knows the spend is ours.
            // It names the refund, nothing more: whether it was sent or
            // confirmed is read from the chain. A rebuild is the same
            // transaction, so this is written once.
            let refund_txid = refund_tx.compute_txid();
            if swap.refund_txid != Some(refund_txid) {
                // The refund it supersedes can still confirm, so it is kept.
                if let Some(earlier) = swap.refund_txid {
                    if !swap.earlier_refund_txids.contains(&earlier) {
                        swap.earlier_refund_txids.push(earlier);
                    }
                }
                swap.refund_txid = Some(refund_txid);
                // A claim may have closed the swap since the snapshot.
                if !maker.store_ln_swap_if_phase(swap_id, LnMakerPhase::OutFunded, swap.clone())? {
                    return Ok(());
                }
            }
            #[cfg(feature = "integration-test")]
            if INTERRUPT_REFUND.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(MakerError::General("Test: refund interrupted"));
            }
            // Broadcast but keep the record: the refund is only ours once it
            // is final, and until then this record holds the only key that
            // can rebuild it. The confirmed-spend branch above closes the
            // swap and fails the held payment on a later tick.
            let Some(sent) = send_refund_while_open(maker, swap_id, &refund_tx) else {
                return Ok(());
            };
            let stored = match &sent {
                Ok(txid) => {
                    log::info!(
                        "Swap-out {swap_id} refund broadcast: {txid} (held until confirmed)"
                    );
                    swap.touch();
                    maker
                        .store_ln_swap_if_phase(swap_id, LnMakerPhase::OutFunded, swap)
                        .map(|_| ())
                }
                Err(e) => {
                    log::debug!("swap-out {swap_id} refund not yet broadcastable: {e:?}");
                    Ok(())
                }
            };
            // The evicted refund's output leaves the wallet, as in
            // [`resend_refund`], whatever the store above returned.
            if replaced {
                settle_replaced(maker.as_ref(), swap_id, hold, sent.is_ok());
            }
            stored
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

/// Stops the watchdog's swap-out refund between its two steps, recording it
/// and broadcasting it, as a crash there would. Set by tests.
#[cfg(feature = "integration-test")]
pub static INTERRUPT_REFUND: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Makes the watchdog read every swap-out HTLC as watched with no spend on
/// record, as the watcher answers while a Core re-check after lost
/// notifications is still pending. Set by tests.
#[cfg(feature = "integration-test")]
pub static HIDE_HTLC_SPENDS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// The watcher reports this spend of the next swap-out HTLC it is asked
/// about, as it keeps a claim on record after the claim left the mempool.
/// Set by tests, cleared once used.
#[cfg(feature = "integration-test")]
pub static WATCHER_KEEPS_SPEND: std::sync::Mutex<Option<bitcoin::Transaction>> =
    std::sync::Mutex::new(None);

/// Sends this refund just before settlement takes its turn, as a watchdog
/// refund that wins the turn would. Set by tests, cleared once used.
#[cfg(feature = "integration-test")]
pub static REFUND_BEFORE_SETTLE: std::sync::Mutex<Option<bitcoin::Transaction>> =
    std::sync::Mutex::new(None);

/// Settles the swap-out, as a claim arriving then would, just before the
/// watchdog sends its refund. Set by tests, cleared once used.
#[cfg(feature = "integration-test")]
pub static SETTLE_BEFORE_REFUND_SEND: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Fails the watchdog's lookup of what spends an HTLC, as a backend error
/// would. Set by tests.
#[cfg(feature = "integration-test")]
pub static FAIL_PENDING_SPEND_LOOKUP: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Fails the watchdog's read of what spends from the taker's refund, as a
/// backend error would. Set by tests.
#[cfg(feature = "integration-test")]
pub static FAIL_REFUND_FAMILY_LOOKUP: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// A test hook: code run once by itself, cleared once used.
#[cfg(feature = "integration-test")]
pub type TestHook = std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>;

/// Runs after settlement checks our refunds and before it reads the mined
/// spender, as the chain moving on between them would. Set by tests,
/// cleared once used.
#[cfg(feature = "integration-test")]
pub static BETWEEN_SETTLEMENT_READS: TestHook = std::sync::Mutex::new(None);

/// Runs inside settlement's turn, after its last chain read and before it
/// claims the held payment. Set by tests, cleared once used.
#[cfg(feature = "integration-test")]
pub static IN_SETTLEMENT_TURN: TestHook = std::sync::Mutex::new(None);

/// Runs when a swap-out refund finds settlement holding the swap's turn,
/// before it waits for it. Set by tests, cleared once used.
#[cfg(feature = "integration-test")]
pub static REFUND_WAITS_FOR_TURN: TestHook = std::sync::Mutex::new(None);

/// Drops the next `SwapOutClaimed`, unsettled and unanswered, as a maker
/// that stops right then would. Set by tests, cleared once used.
#[cfg(feature = "integration-test")]
pub static DROP_SWAP_OUT_CLAIMED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Runs `hook` if a test set it.
#[cfg(feature = "integration-test")]
pub(crate) fn run_test_hook(hook: &TestHook) {
    let once = hook.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(once) = once {
        once();
    }
}

/// Whether `spend` is a refund this swap built. Lacking the preimage does
/// not make a spend ours; only a persisted refund txid does, the latest or
/// one it replaced.
fn is_our_refund(swap: &LnMakerSwap, spend: &bitcoin::Transaction) -> bool {
    let txid = spend.compute_txid();
    swap.refund_txid == Some(txid) || swap.earlier_refund_txids.contains(&txid)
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
        .max(SPEND_FEE_RATE_FLOOR);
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

/// Whether `sweep` replaces the taker's `refund`, which pays `refund_paid`
/// and, with what spends from it, `to_beat`, as the node decides: it pays
/// `to_beat` plus `increment` for its own size, and more per vbyte than the
/// refund.
fn replaces_refund(
    sweep: &bitcoin::Transaction,
    value: Amount,
    increment: f64,
    refund: &bitcoin::Transaction,
    refund_paid: Amount,
    to_beat: Amount,
) -> bool {
    let fee = fee_paid(sweep, value).to_sat() as f64;
    let vsize = sweep.vsize() as f64;
    fee >= to_beat.to_sat() as f64 + increment * vsize
        && fee / vsize > refund_paid.to_sat() as f64 / refund.vsize() as f64
}

/// Whether `recorded`, our spend of an HTLC, goes out to replace `pending`,
/// an older spend of ours the node holds instead, as after a bump the node
/// took and later dropped: when a swap holds the recorded spend's output and
/// the recorded one pays more than the older by the replacement step. The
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
    let rate = |tx| fee_paid(tx, value).to_sat() as f64 / SPEND_TX_VSIZE as f64;
    if rate(recorded) < rate(pending) + maker.htlc_replacement_increment()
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
        _ => SPEND_FEE_RATE_FLOOR,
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
    if fee_paid(&tx, value) <= paid {
        return Ok(PlannedSpend::Resend(pending));
    }
    let rate = rate_paid(&tx, value, market);
    Ok(PlannedSpend::New {
        tx,
        rate,
        replaces: Some(txid),
    })
}

/// Sends our refund again as the node sees it: the pending one, a bump of
/// it, or, with nothing pending, the latest recorded refund at the market
/// rate when that is higher. A new refund is recorded before it can reach
/// the network, keeping the txid it supersedes, so whichever confirms is
/// still ours. A spend of the HTLC that is not our refund is left alone.
/// Without a working lookup or a payout script, only `seen`, the refund the
/// watcher saw spend the HTLC, goes out again as it is: a duplicate is
/// harmless, and the record can be ahead of what is pending.
#[allow(clippy::too_many_arguments)]
fn resend_refund(
    maker: &Arc<MakerServer>,
    ctx: &LnContext,
    swap_id: &str,
    swap: &LnMakerSwap,
    outpoint: OutPoint,
    value: Amount,
    spk: &bitcoin::ScriptBuf,
    seen: &bitcoin::Transaction,
) -> Result<(), MakerError> {
    let resend_seen = || match send_refund_while_open(maker, swap_id, seen) {
        Some(Ok(txid)) => log::info!("Swap-out {swap_id}: refund rebroadcast as {txid}"),
        Some(Err(e)) => log::debug!("Swap-out {swap_id}: refund rebroadcast rejected: {e:?}"),
        None => {}
    };
    let Some(destination) = swap.payout_script.clone() else {
        resend_seen();
        return Ok(());
    };
    let built_at = swap.refund_feerate.unwrap_or(SPEND_FEE_RATE_FLOOR);
    let build = |rate| {
        swap.htlc
            .create_timelock_spend(outpoint, value, &swap.privkey, destination.clone(), rate)
            .map_err(|e| {
                log::warn!("lightning: refund build failed: {e}");
                MakerError::General("refund build failed")
            })
    };
    let pending = match maker.htlc_pending_spend(&outpoint, spk) {
        Ok(Some(tx)) if is_our_refund(swap, &tx) => Some(tx),
        // The taker's claim, pending: our refund is on record, so it settles
        // once mined.
        Ok(Some(tx)) if swap.htlc.extract_preimage(&tx).is_some() => {
            return settle_swap_out_from_spend(maker, ctx, swap_id, swap, &tx).map(|_| ());
        }
        Ok(Some(tx)) => {
            log::info!(
                "Swap-out {swap_id}: {} spends the HTLC and is not our refund",
                tx.compute_txid()
            );
            return Ok(());
        }
        Ok(None) => None,
        Err(e) => {
            // As for the sweep, nothing is rebuilt until a lookup works.
            log::warn!(
                "Swap-out {swap_id}: cannot read what spends the HTLC, \
                 resending the refund the watcher saw: {e:?}"
            );
            resend_seen();
            return Ok(());
        }
    };
    // As for the sweep: while a swap builds on the recorded refund's output,
    // it replaces an older refund of ours that came back.
    let mut hold = ReplacementHold::new(maker, swap_id);
    let mut abandoned = None;
    if let Some(older) = &pending {
        let recorded = build(built_at).ok().filter(|r| {
            r.compute_txid() != older.compute_txid() && Some(r.compute_txid()) == swap.refund_txid
        });
        if let Some(recorded) = recorded {
            let Some(replaces) = replaces_for_a_holder(maker, &mut hold, &recorded, older, value)
            else {
                log::warn!("Swap-out {swap_id}: cannot read what spends the older refund, sending nothing this pass");
                return Ok(());
            };
            if replaces {
                let Some(sent) = send_refund_while_open(maker, swap_id, &recorded) else {
                    return Ok(());
                };
                match &sent {
                    Ok(txid) => log::info!("Swap-out {swap_id}: recorded refund {txid} sent again"),
                    Err(e) => log::debug!("Swap-out {swap_id}: recorded refund rejected: {e:?}"),
                }
                settle_replaced(maker.as_ref(), swap_id, hold, sent.is_ok());
                return Ok(());
            }
            abandoned = Some(OutPoint::new(recorded.compute_txid(), 0));
        }
    }
    let had_pending = pending.is_some();
    let (refund, replaced) = match plan_spend(
        build,
        value,
        built_at,
        maker.htlc_spend_feerate(),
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
        // A pending refund that is not the record's, as after a bump saved
        // but never sent: the record follows it, as for the sweep.
        PlannedSpend::Resend(tx) => {
            let txid = tx.compute_txid();
            let mut moved = false;
            if had_pending && swap.refund_txid != Some(txid) {
                if let Some(rate) = rate_rebuilding(build, &tx, value) {
                    let mut next = swap.clone();
                    if let Some(earlier) = next.refund_txid {
                        if !next.earlier_refund_txids.contains(&earlier) {
                            next.earlier_refund_txids.push(earlier);
                        }
                    }
                    next.refund_txid = Some(txid);
                    next.refund_feerate = Some(rate);
                    if !maker.store_ln_swap_if_phase(swap_id, LnMakerPhase::OutFunded, next)? {
                        return Ok(());
                    }
                    moved = true;
                }
            }
            match abandoned.filter(|_| moved) {
                Some(output) => {
                    hold.keep(&OutPoint::new(txid, 0));
                    hold.include(&output);
                    (tx, true)
                }
                None => (tx, false),
            }
        }
        PlannedSpend::New { tx, rate, .. } => {
            let mut next = swap.clone();
            let txid = tx.compute_txid();
            if next.refund_txid != Some(txid) {
                if let Some(earlier) = next.refund_txid {
                    if !next.earlier_refund_txids.contains(&earlier) {
                        next.earlier_refund_txids.push(earlier);
                    }
                }
                next.refund_txid = Some(txid);
            }
            next.refund_feerate = Some(rate);
            if !maker.store_ln_swap_if_phase(swap_id, LnMakerPhase::OutFunded, next)? {
                return Ok(());
            }
            log::info!("Swap-out {swap_id}: refund sent at {rate} sat/vB, up from {built_at}");
            if let Some(output) = abandoned {
                hold.include(&output);
            }
            // The bump can be the recorded refund itself, whose output stays.
            hold.keep(&OutPoint::new(tx.compute_txid(), 0));
            (tx, true)
        }
    };
    let Some(sent) = send_refund_while_open(maker, swap_id, &refund) else {
        return Ok(());
    };
    match &sent {
        Ok(txid) => log::info!("Swap-out {swap_id}: refund sent as {txid}"),
        Err(e) => log::debug!("Swap-out {swap_id}: refund rebroadcast rejected: {e:?}"),
    }
    if replaced {
        settle_replaced(maker.as_ref(), swap_id, hold, sent.is_ok());
    }
    Ok(())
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

/// What the watchdog may do with a swap-out HTLC the watcher reports unspent.
#[derive(Debug, PartialEq)]
enum UnspentHtlc {
    /// The CSV window has not passed yet.
    Wait,
    /// The chain has a spend the watcher has not recorded yet.
    SpentUnseen,
    /// Unspent on chain, mempool included, past the CSV window.
    Refund,
}

impl UnspentHtlc {
    /// The watcher's "no spend" is not authoritative: it also answers that
    /// while a Core re-check after lost notifications is still pending
    /// (#1176). The refund cannot be undone, so it waits for the chain to say
    /// the output is still unspent. The chain is read only once the CSV
    /// window has passed, and a failed read is an error, never "unspent".
    fn decide(
        refundable: bool,
        unspent_on_chain: impl FnOnce() -> Result<bool, MakerError>,
    ) -> Result<Self, MakerError> {
        if !refundable {
            return Ok(Self::Wait);
        }
        Ok(if unspent_on_chain()? {
            Self::Refund
        } else {
            Self::SpentUnseen
        })
    }
}

impl HtlcWatch {
    /// `UtxoSpent` names the spend whenever one is on record, so one without
    /// it is unspent as far as the watcher knows; the refund still asks the
    /// chain (`UnspentHtlc`). An answer the watcher could not give is an error.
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
mod tests {
    use super::*;
    use crate::maker::api::tests::compat_test_maker;
    use bitcoin::{hashes::Hash, ScriptBuf};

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
                .create_hashlock_spend(
                    outpoint,
                    value,
                    &swap.privkey,
                    &preimage,
                    ScriptBuf::new(),
                    SPEND_FEE_RATE_FLOOR,
                )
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

    /// A claim handed to settlement must spend the swap's own HTLC output:
    /// one spending another output paid to the same script reveals the same
    /// preimage but settles nothing.
    #[test]
    fn a_claim_of_another_output_settles_nothing() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), vec![]);
        let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        let preimage = swap.preimage.take().unwrap();
        let (outpoint, value) = swap.funding.unwrap();
        let other = OutPoint::new(outpoint.txid, outpoint.vout.wrapping_add(1));
        let claim = swap
            .htlc
            .create_hashlock_spend(
                other,
                value,
                &swap.privkey,
                &preimage,
                ScriptBuf::new(),
                SPEND_FEE_RATE_FLOOR,
            )
            .unwrap();
        let ln = Arc::new(crate::lightning::MockLightningBackend::new());
        ln.create_hold_invoice(
            swap.payment_hash,
            crate::lightning::InvoiceParams::default(),
        )
        .unwrap();
        ln.simulate_htlc_arrival(swap.payment_hash, 40_000_000);
        while ln.poll_event().unwrap().is_some() {}
        let ctx = LnContext {
            ln: ln.clone(),
            router: LnEventRouter::new(ln.clone()),
        };
        let id = swap.payment_hash.to_string();
        maker.store_ln_swap(&id, swap.clone()).unwrap();
        assert!(settle_swap_out_from_spend(&maker, &ctx, &id, &swap, &claim).is_err());
        assert!(ln.poll_event().unwrap().is_none());
        assert!(maker.get_ln_swap(&id).unwrap().is_some());
        maker.watch_service.shutdown();
    }

    /// With a refund of ours on record, settlement decides from what spends
    /// the HTLC. A read that fails decides nothing: the held payment stays
    /// held, the swap stays open, and the error goes back to the watchdog,
    /// which reads again on its next pass. Once the reads work, a claim that
    /// is only pending still settles nothing while the refund can be mined,
    /// and one Core names mined settles without the spender read.
    #[test]
    fn lookup_error_settles_nothing() {
        use crate::{
            lightning::{InvoiceParams, MockLightningBackend},
            wallet::CoreRpcConfig,
            watch_tower::watcher::tests::mock_core_rpc,
        };
        use bitcoin::consensus::encode::serialize_hex;
        use serde_json::json;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        #[derive(Clone, Copy, Debug)]
        enum Read {
            Fails,
            FindsNothing,
        }
        // The first read, then the second.
        for (mined, pending) in [
            (Read::Fails, Read::FindsNothing),
            (Read::FindsNothing, Read::Fails),
        ] {
            let dir = bitcoind::tempfile::tempdir().unwrap();
            let mut maker = compat_test_maker(dir.path(), vec![]);
            let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
            let preimage = swap.preimage.take().unwrap();
            let (outpoint, value) = swap.funding.unwrap();
            let claim = swap
                .htlc
                .create_hashlock_spend(
                    outpoint,
                    value,
                    &swap.privkey,
                    &preimage,
                    ScriptBuf::new(),
                    SPEND_FEE_RATE_FLOOR,
                )
                .unwrap();
            swap.refund_txid = Some(refund_at(&swap, value, 2.0).compute_txid());
            let reads = Arc::new(AtomicUsize::new(0));
            let own_failed = Arc::new(AtomicBool::new(false));
            let mined_read = Arc::new(AtomicBool::new(false));
            let working = Arc::new(AtomicBool::new(false));
            let mined_now = Arc::new(AtomicBool::new(false));
            let (url, _) = mock_core_rpc({
                let (reads, working, claim, own_failed, mined_read, mined_now) = (
                    reads.clone(),
                    working.clone(),
                    claim.clone(),
                    own_failed.clone(),
                    mined_read.clone(),
                    mined_now.clone(),
                );
                let claim_id = json!(claim.compute_txid().to_string());
                move |method, params| match method {
                    "gettxspendingprevout" if mined_now.load(Ordering::SeqCst) => {
                        Err(json!({"code": -1, "message": "backend failed"}))
                    }
                    "getrawtransaction"
                        if mined_now.load(Ordering::SeqCst)
                            && params.get(0) == Some(&claim_id)
                            && params.get(1) == Some(&json!(true)) =>
                    {
                        Ok(json!({"hex": serialize_hex(&claim), "txid": claim_id,
                            "hash": claim.compute_wtxid(), "size": 1, "vsize": 1, "version": 2,
                            "locktime": 0, "vin": [], "vout": [], "confirmations": 1}))
                    }
                    "gettxspendingprevout" if working.load(Ordering::SeqCst) => {
                        Ok(json!([{"txid": outpoint.txid, "vout": outpoint.vout,
                            "spendingtxid": claim.compute_txid()}]))
                    }
                    "gettxspendingprevout" => {
                        reads.fetch_add(1, Ordering::SeqCst);
                        match pending {
                            Read::Fails => Err(json!({"code": -1, "message": "backend failed"})),
                            Read::FindsNothing => Ok(json!([])),
                        }
                    }
                    // The claim's own lookup fails, which only means "not
                    // known mined"; the refund is not mined.
                    "getrawtransaction" if params.get(1) == Some(&json!(true)) => {
                        if params.get(0) == Some(&claim_id)
                            && !own_failed.swap(true, Ordering::SeqCst)
                        {
                            Err(json!({"code": -1, "message": "backend failed"}))
                        } else {
                            Err(
                                json!({"code": -5, "message": "No such mempool or blockchain transaction"}),
                            )
                        }
                    }
                    "getrawtransaction" => Ok(json!(serialize_hex(&claim))),
                    // The mined read asks first whether the HTLC is unspent.
                    "gettxout"
                        if matches!(mined, Read::Fails)
                            && !mined_read.swap(true, Ordering::SeqCst) =>
                    {
                        Err(json!({"code": -1, "message": "backend failed"}))
                    }
                    // Unspent, so nothing is mined on it.
                    "gettxout" => Ok(json!({"bestblock": "00".repeat(32), "confirmations": 100,
                        "value": 0.0004, "scriptPubKey": {"asm": "", "hex": "",
                        "type": "nonstandard"}, "coinbase": false})),
                    "getblockcount" => Ok(json!(1)),
                    other => panic!("unexpected RPC {}", other),
                }
            });
            let inner = Arc::get_mut(&mut maker).unwrap();
            let config = CoreRpcConfig {
                url,
                ..Default::default()
            };
            inner.wallet.write().unwrap().blockchain = crate::wallet::AnyBlockchain::CoreRPC(
                crate::wallet::CoreRPC::new(&config).unwrap(),
            );
            // The mined read runs on a connection of its own.
            inner.backend = crate::wallet::blockchain::BackendConnector::new(
                crate::wallet::blockchain::BackendConfig::CoreRpc(config),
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

            let result = settle_swap_out_from_spend(&maker, &ctx, &id, &swap, &claim);
            assert!(
                result.is_err(),
                "{:?} then {:?}: a failed read must come back as an error, got {:?}",
                mined,
                pending,
                result
            );
            let expected = if matches!(mined, Read::Fails) { 0 } else { 1 };
            assert_eq!(
                reads.load(Ordering::SeqCst),
                expected,
                "{:?} then {:?}: the pending reads made",
                mined,
                pending
            );
            assert!(
                ln.poll_event().unwrap().is_none(),
                "{:?} then {:?}: the held payment was settled",
                mined,
                pending
            );
            assert!(
                maker.get_ln_swap(&id).unwrap().is_some(),
                "{:?} then {:?}: the swap was closed",
                mined,
                pending
            );

            // The next pass reads the pending claim and waits for it to be
            // mined.
            working.store(true, Ordering::SeqCst);
            assert_eq!(
                settle_swap_out_from_spend(&maker, &ctx, &id, &swap, &claim).unwrap(),
                Settlement::ClaimPending
            );
            assert!(ln.poll_event().unwrap().is_none());
            assert!(maker.get_ln_swap(&id).unwrap().is_some());

            // Core names the claim mined: it settles even while the
            // spender read fails.
            mined_now.store(true, Ordering::SeqCst);
            assert_eq!(
                settle_swap_out_from_spend(&maker, &ctx, &id, &swap, &claim).unwrap(),
                Settlement::Settled
            );
            assert!(maker.get_ln_swap(&id).unwrap().is_none());
            maker.watch_service.shutdown();
        }
    }

    /// With a refund of ours on record, the watcher can still hold a claim
    /// that left the mempool while another claim was mined. Core finds the
    /// mined one from its blocks, so it settles while the mempool read fails.
    #[test]
    fn a_mined_claim_settles_while_the_mempool_read_fails() {
        use crate::{
            lightning::{InvoiceParams, MockLightningBackend},
            wallet::{blockchain::BackendConnector, BackendConfig, CoreRpcConfig},
            watch_tower::watcher::tests::{mock_core_rpc, Node},
        };
        use bitcoin::{TxIn, TxOut, Txid};
        use serde_json::json;
        use std::sync::atomic::AtomicBool;

        let dir = bitcoind::tempfile::tempdir().unwrap();
        let mut maker = compat_test_maker(dir.path(), vec![]);
        let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        let preimage = swap.preimage.take().unwrap();
        let value = swap.funding.unwrap().1;
        let funding = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([56; 32]), 1),
                ..Default::default()
            }],
            output: vec![TxOut {
                value,
                script_pubkey: swap.htlc.script_pubkey().unwrap(),
            }],
        };
        let outpoint = OutPoint::new(funding.compute_txid(), 0);
        swap.funding = Some((outpoint, value));
        let claim_at = |rate| {
            swap.htlc
                .create_hashlock_spend(
                    outpoint,
                    value,
                    &swap.privkey,
                    &preimage,
                    ScriptBuf::new(),
                    rate,
                )
                .unwrap()
        };
        let (held, mined) = (claim_at(SPEND_FEE_RATE_FLOOR), claim_at(10.0));
        swap.refund_txid = Some(refund_at(&swap, value, 2.0).compute_txid());
        let mut node = Node::default();
        node.mine(vec![]);
        node.mine(vec![funding]);
        node.mine(vec![mined]);
        let (url, _) = mock_core_rpc(move |method, params| match method {
            "gettxspendingprevout" => Err(json!({"code": -1, "message": "backend failed"})),
            _ => node.answer(method, params),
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

        assert_eq!(
            settle_swap_out_from_spend(&maker, &ctx, &id, &swap, &held).unwrap(),
            Settlement::Settled
        );
        assert!(maker.get_ln_swap(&id).unwrap().is_none());
        assert!(
            matches!(ln.poll_event().unwrap(), Some(LnEvent::PaymentSuccessful {
            preimage: Some(p), .. }) if p == preimage)
        );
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

    /// Past the CSV window, a refund goes out only if the chain still has the
    /// HTLC unspent. The watcher's "no spend" can be an unfinished re-check,
    /// and a chain that cannot answer is no answer either.
    #[test]
    fn refund_waits_for_the_chain_to_say_unspent() {
        let unread = || -> Result<bool, MakerError> { panic!("chain read before the CSV passed") };
        assert_eq!(
            UnspentHtlc::decide(false, unread).unwrap(),
            UnspentHtlc::Wait
        );
        assert_eq!(
            UnspentHtlc::decide(true, || Ok(true)).unwrap(),
            UnspentHtlc::Refund
        );
        assert_eq!(
            UnspentHtlc::decide(true, || Ok(false)).unwrap(),
            UnspentHtlc::SpentUnseen
        );
        assert!(UnspentHtlc::decide(true, || Err(MakerError::General("rpc down"))).is_err());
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

    /// A record written before spends were priced or bumped has none of the
    /// three fields. It still reads, with no rates and no earlier refunds,
    /// and is rebuilt from the floor rate it was built at.
    #[test]
    fn record_without_a_refund_feerate_reads_as_built_at_the_floor() {
        let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        swap.refund_txid = Some(bitcoin::Txid::from_byte_array([0x42; 32]));
        swap.refund_feerate = Some(10.0);
        swap.sweep_feerate = Some(20.0);
        swap.earlier_refund_txids = vec![bitcoin::Txid::from_byte_array([0x43; 32])];
        let serde_cbor::Value::Map(mut fields) =
            serde_cbor::value::to_value(swap.to_record()).unwrap()
        else {
            panic!("a record serializes as a map");
        };
        for key in ["refund_feerate", "earlier_refund_txids", "sweep_feerate"] {
            assert!(
                fields
                    .remove(&serde_cbor::Value::Text(key.to_string()))
                    .is_some(),
                "{}",
                key
            );
        }
        let restored = LnMakerSwap::from_record(
            serde_cbor::value::from_value(serde_cbor::Value::Map(fields)).unwrap(),
        );
        assert_eq!(restored.refund_feerate, None);
        assert_eq!(restored.sweep_feerate, None);
        assert!(restored.earlier_refund_txids.is_empty());
    }

    fn sample_swap(direction: LnDirection, phase: LnMakerPhase) -> LnMakerSwap {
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
            refund_feerate: None,
            earlier_refund_txids: Vec::new(),
            sweep_feerate: None,
            accepted_height: Some(812_000),
            payout_script: None,
            funding: Some((OutPoint::default(), Amount::from_sat(40_000))),
            funding_height: Some(812_345),
            claim_deadline: None,
            updated_at: Instant::now(),
        }
    }

    /// A refund of the sample swap's HTLC at `rate`, holding `value`.
    fn refund_at(swap: &LnMakerSwap, value: Amount, rate: f64) -> bitcoin::Transaction {
        let (outpoint, _) = swap.funding.unwrap();
        let p2wpkh = ScriptBuf::from_bytes([&[0x00, 0x14][..], &[0x07; 20]].concat());
        swap.htlc
            .create_timelock_spend(outpoint, value, &swap.privkey, p2wpkh, rate)
            .unwrap()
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
        let mut refund = refund_at(&swap, value, SPEND_FEE_RATE_FLOOR);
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
            SPEND_FEE_RATE_FLOOR,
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
        let floor = refund_at(&swap, value, SPEND_FEE_RATE_FLOOR);
        assert_eq!(
            plan_spend(
                build,
                value,
                SPEND_FEE_RATE_FLOOR,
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
                SPEND_FEE_RATE_FLOOR,
                6.0,
                1.0,
                Some(floor.clone()),
                |_, _| true
            )
            .unwrap(),
            PlannedSpend::Resend(floor)
        );
    }

    fn sweep_at(swap: &LnMakerSwap, value: Amount, rate: f64) -> bitcoin::Transaction {
        let (outpoint, _) = swap.funding.unwrap();
        let p2wpkh = ScriptBuf::from_bytes([&[0x00, 0x14][..], &[0x07; 20]].concat());
        swap.htlc
            .create_hashlock_spend(
                outpoint,
                value,
                &swap.privkey,
                &swap.preimage.unwrap(),
                p2wpkh,
                rate,
            )
            .unwrap()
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
        let feerate =
            |tx: &bitcoin::Transaction| fee_paid(tx, value).to_sat() as f64 / tx.vsize() as f64;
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
        let floor = SPEND_FEE_RATE_FLOOR;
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
        assert_eq!(recorded, SPEND_FEE_RATE_FLOOR);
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
        let refund = refund_at(&swap, value, SPEND_FEE_RATE_FLOOR);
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
        let refund = refund_at(&swap, value, SPEND_FEE_RATE_FLOOR);
        // A child paying most of the HTLC: the rate that beats it would
        // leave dust, and the floor fallback pays less than the refund.
        // Beating 39,600 sat takes 39,750, more than the 39,706 that keeps
        // the output above dust.
        let to_beat = Amount::from_sat(39_600);
        assert_eq!(
            outbid_refund(
                build,
                value,
                SPEND_FEE_RATE_FLOOR,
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
    /// a send is taken when `accept`. Gives the maker, the swap, the refund
    /// and what was sent.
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
        let (branch_pubkey, branch_privkey) = generate_keypair();
        let (other_pubkey, _) = generate_keypair();
        swap.locktime = 144;
        swap.htlc = SwapHtlc::new(&branch_pubkey, &other_pubkey, &swap.payment_hash, 144);
        swap.privkey = branch_privkey;
        swap.payout_script = Some(payout);
        swap.sweep_feerate = sweep_feerate;
        let (outpoint, value) = swap.funding.unwrap();
        let refund = swap
            .htlc
            .create_timelock_spend(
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
    /// 450 sat sweep of about 149 vB replaces a 300 sat refund of about
    /// 141 vB at a 1 sat/vB step, where the bid asks about 470 sat.
    #[test]
    fn a_held_sweep_that_replaces_the_refund_is_kept() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let (maker, swap, refund, sent) = contested_sweep(
            dir.path(),
            ScriptBuf::from_bytes([&[0x51, 0x20][..], &[0x07; 32]].concat()),
            Some(3.0),
            SPEND_FEE_RATE_FLOOR,
            Some(Amount::from_sat(300)),
            true,
        );
        let (outpoint, value) = swap.funding.unwrap();
        let recorded = swap
            .htlc
            .create_hashlock_spend(
                outpoint,
                value,
                &swap.privkey,
                &swap.preimage.unwrap(),
                swap.payout_script.clone().unwrap(),
                3.0,
            )
            .unwrap();
        assert_eq!(fee_paid(&refund, value), Amount::from_sat(300));
        assert_eq!(fee_paid(&recorded, value), Amount::from_sat(450));
        assert!(replaces(&recorded, &refund, value, Amount::from_sat(300)));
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
            Some(3.0)
        );
        let wallet = maker.wallet.read().unwrap();
        assert!(!wallet.retired_outputs.contains(&output));
        assert!(wallet.is_swap_reserved(&output));
        drop(wallet);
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
        let (outpoint, value) = swap.funding.unwrap();
        let recorded = swap
            .htlc
            .create_hashlock_spend(
                outpoint,
                value,
                &swap.privkey,
                &swap.preimage.unwrap(),
                p2wpkh,
                250.0,
            )
            .unwrap();
        let to_beat = Amount::from_sat(34_200);
        assert_eq!(value, Amount::from_sat(40_000));
        assert_eq!(fee_paid(&refund, value), to_beat);
        assert_eq!(fee_paid(&recorded, value), Amount::from_sat(37_500));
        assert!(replaces(&recorded, &refund, value, to_beat));
        let build = |rate| {
            swap.htlc.create_hashlock_spend(
                outpoint,
                value,
                &swap.privkey,
                &swap.preimage.unwrap(),
                swap.payout_script.clone().unwrap(),
                rate,
            )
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
            SPEND_FEE_RATE_FLOOR,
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
        let (outpoint, value) = swap.funding.unwrap();
        let rebuilt = swap
            .htlc
            .create_hashlock_spend(
                outpoint,
                value,
                &swap.privkey,
                &swap.preimage.unwrap(),
                swap.payout_script.clone().unwrap(),
                rate,
            )
            .unwrap();
        assert_eq!(rebuilt, sent[0]);
        maker.watch_service.shutdown();
    }

    #[test]
    fn a_refund_this_swap_replaced_is_still_ours() {
        let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        let (outpoint, value) = swap.funding.unwrap();
        let refund_at = |rate| {
            swap.htlc
                .create_timelock_spend(outpoint, value, &swap.privkey, ScriptBuf::new(), rate)
                .unwrap()
        };
        let (first, bumped, other) = (refund_at(10.0), refund_at(40.0), refund_at(20.0));
        swap.refund_txid = Some(bumped.compute_txid());
        swap.earlier_refund_txids = vec![first.compute_txid()];
        assert!(is_our_refund(&swap, &bumped));
        assert!(is_our_refund(&swap, &first));
        assert!(!is_our_refund(&swap, &other));
    }

    /// A restarted maker rebuilds its state from the encrypted wallet store,
    /// so the record must survive a real CBOR round-trip and still produce a
    /// byte-identical spend — that spend is the only way back to the money.
    #[test]
    fn persisted_record_survives_serialization_and_still_spends() {
        let mut swap = sample_swap(LnDirection::SwapOut, LnMakerPhase::OutFunded);
        swap.refund_feerate = Some(13.0);
        swap.sweep_feerate = Some(20.0);
        swap.earlier_refund_txids = vec![bitcoin::Txid::from_byte_array([0x43; 32])];
        swap.claim_deadline = Some(812_435);
        let bytes = serde_cbor::to_vec(&swap.to_record()).unwrap();
        let restored = LnMakerSwap::from_record(serde_cbor::from_slice(&bytes).unwrap());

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
        assert_eq!(restored.refund_feerate, Some(13.0));
        assert_eq!(restored.sweep_feerate, Some(20.0));
        assert_eq!(restored.earlier_refund_txids, swap.earlier_refund_txids);
        assert_eq!(restored.claim_deadline, swap.claim_deadline);

        let mut legacy = swap.to_record();
        legacy.claim_deadline = None;
        let legacy = serde_cbor::value::to_value(legacy).unwrap();
        assert!(!matches!(&legacy, serde_cbor::Value::Map(fields)
            if fields.contains_key(&serde_cbor::Value::Text("claim_deadline".into()))));
        let legacy: LnMakerSwapRecord = serde_cbor::value::from_value(legacy).unwrap();
        assert_eq!(LnMakerSwap::from_record(legacy).claim_deadline, None);

        // The point of persisting at all: the refund still signs identically,
        // at the rate it was first built at.
        let (outpoint, value) = swap.funding.unwrap();
        let original = swap
            .htlc
            .create_timelock_spend(
                outpoint,
                value,
                &swap.privkey,
                ScriptBuf::new(),
                swap.refund_feerate.unwrap(),
            )
            .unwrap();
        let after_restart = restored
            .htlc
            .create_timelock_spend(
                outpoint,
                value,
                &restored.privkey,
                ScriptBuf::new(),
                restored.refund_feerate.unwrap(),
            )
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
        let restored = LnMakerSwap::from_record(serde_cbor::from_slice(&bytes).unwrap());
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
        swap.funding_height = Some(1);
        swap.payout_script = Some(ScriptBuf::new());
        let id = swap.payment_hash.to_string();
        let holder = Arc::new(Mutex::new(None::<Weak<MakerServer>>));
        let closed = Arc::new(AtomicBool::new(false));
        let (url, _) = mock_core_rpc({
            let holder = holder.clone();
            let closed = closed.clone();
            let id = id.clone();
            move |method, _| match method {
                "gettxspendingprevout" if old_core => {
                    Err(json!({"code": -32601, "message": "Method not found"}))
                }
                "gettxspendingprevout" => Ok(json!([])),
                "gettxout" => Ok(json!({"bestblock": "00".repeat(32), "confirmations": 100,
                    "value": 0.0004, "scriptPubKey": {"asm": "", "hex": "", "type": "nonstandard"},
                    "coinbase": false})),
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
                .create_timelock_spend(
                    outpoint,
                    value,
                    &swap.privkey,
                    ScriptBuf::new(),
                    SPEND_FEE_RATE_FLOOR,
                )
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
                        SPEND_FEE_RATE_FLOOR,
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

    /// Swap-out admission is closed (#1239): a maker whose channels and
    /// wallet could fund a swap-out still advertises only swap-ins, and an
    /// offer with nothing but swap-out left is not advertised at all.
    #[test]
    fn offer_withholds_swap_out_while_admission_is_closed() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let (maker, ln) = maker_with_capacity(dir.path());

        let offer = Maker::lightning_offer(maker.as_ref()).expect("swap-ins are still offered");
        // Capacity is not what withholds it: the same channels and wallet
        // would serve a swap-out.
        let capacity = directional_limits(
            &ln.list_channels().unwrap(),
            1_000_000,
            offer.min_size,
            offer.base_fee,
            offer.amount_relative_fee_pct,
        );
        assert!(capacity.swap_out && capacity.max_swap_out > offer.min_size);

        assert!(offer.swap_in && offer.max_swap_in > offer.min_size);
        assert!(!offer.swap_out, "swap-out must not be advertised");
        assert_eq!(offer.max_swap_out, 0);
        // A second read within LN_OFFER_TTL comes from the cache, which holds
        // the offer as computed, swap-out included. It must be withheld there
        // too.
        assert_eq!(
            Maker::lightning_offer(maker.as_ref()),
            Some(offer),
            "a cached offer must not advertise swap-out"
        );

        let swap_out_only = LightningOffer {
            swap_in: false,
            swap_out: true,
            max_swap_in: 0,
            max_swap_out: 500_000,
            ..offer
        };
        assert_eq!(advertised_offer(swap_out_only), None);
        maker.watch_service.shutdown();
    }

    /// A new swap-out request is refused before anything the maker could
    /// not take back: no hold invoice on its node, no mailbox, no swap
    /// record, and the connection stays unbound.
    #[test]
    fn swap_out_request_is_refused_before_any_side_effect() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let (maker, ln) = maker_with_capacity(dir.path());
        let payment_hash = Preimage([0x55; 32]).payment_hash();
        let swap_id = payment_hash.to_string();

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
                    assert_eq!(reject.reason, SWAP_OUT_ADMISSION_CLOSED);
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
