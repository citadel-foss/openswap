//! Download, process and store Maker offers from the directory-server.
//!
//! It defines structures like [`OfferAndAddress`] and [`MakerAddress`] for representing maker offers and addresses.
//! The [`OfferBook`] struct keeps track of good and bad makers, and it provides methods for managing offers.
//! The module handles the syncing of the offer book with addresses obtained from directory servers and local configurations.
//! It uses asynchronous channels for concurrent processing of maker offers.

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    convert::TryFrom,
    fmt,
    io::ErrorKind,
    net::{Shutdown, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc, Arc, Mutex, RwLock,
    },
    thread::{sleep, Builder, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use bitcoin::{Network, OutPoint};
use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    atomic_file::{read_json, write_json_atomically},
    lock_debug,
    protocol::{
        common_messages::{
            FidelityProof, GetOffer as RouterGetOffer,
            MakerToTakerMessage as RouterMakerToTakerMessage, Offer,
            TakerToMakerMessage as RouterTakerToMakerMessage,
        },
        contract::calculate_swap_fee,
        error::ProtocolError,
        features::BIP324,
    },
    wallet::{
        blockchain::{network_for_chain_name, BackendConnector},
        verify_fidelity_checks, AnyBlockchain, BackendConfig, Blockchain, FidelityBond,
        FidelityError, WalletError,
    },
    watch_tower::{registry_storage::FileRegistry, utils::is_valid_maker_address},
};

#[cfg(not(feature = "integration-test"))]
use crate::utill::socks5_handshake;
#[cfg(feature = "integration-test")]
use std::net::Ipv4Addr;

/// Maximum number of attempts to connect to a maker.
const FIRST_CONNECT_ATTEMPTS: u32 = 2;
/// Tor's default `SocksTimeout`. Cutting the onion setup off sooner marks
/// healthy makers unresponsive; this way Tor decides when it is unreachable.
const TOR_CONNECT_TIMEOUT_SEC: u64 = 120;
/// Timeout in seconds for each read and write once connected.
const FIRST_CONNECT_ATTEMPT_TIMEOUT_SEC: u64 = 30;
/// Sleep delay in milliseconds between connection retry attempts.
const FIRST_CONNECT_SLEEP_DELAY_SEC: u64 = 1000;

use super::{
    api::{Transport, Transports},
    error::TakerError,
};

/// Where a manual poll sends its result; `None` means the maker was removed.
type PollReply = mpsc::Sender<Result<Option<MakerOfferCandidate>, TakerError>>;

/// A maker due in a sync cycle, with its generation when it was found due.
type DuePoll = (MakerAddress, u64);

/// An admitted manual poll. Dropping it, run or not, frees its queue slot and,
/// if it `shields` its maker from pruning, ends that.
struct ManualPoll {
    address: MakerAddress,
    /// The insertion this was admitted for; a later entry for the same
    /// address is not polled.
    inserted: u64,
    done: PollReply,
    /// False once the send to the poll thread failed: it was never counted in
    /// the offerbook, so it must not end another poll's shield.
    shields: bool,
    offerbook: OfferBookHandle,
    waiting_polls: Arc<AtomicUsize>,
}

impl Drop for ManualPoll {
    fn drop(&mut self) {
        self.waiting_polls.fetch_sub(1, Ordering::Relaxed);
        if !self.shields {
            return;
        }
        if let Ok(mut book) = lock_debug!(self.offerbook.inner.write()) {
            book.finish_manual_poll(&self.address, self.inserted);
        }
    }
}

/// What a poll takes from the offerbook as it starts.
struct PollStart {
    generation: u64,
    expected_bonds: Option<Vec<OutPoint>>,
    identity: Option<bitcoin::PublicKey>,
}

/// What must still hold about an entry for a requested poll of it to start.
#[derive(Clone, Copy)]
enum PollTicket {
    /// It is the same insertion, however often it was polled since.
    Inserted(u64),
    /// Nothing polled or replaced it since this generation.
    Generation(u64),
}

enum SyncCommand {
    SyncNow(mpsc::Sender<()>),
    PollMaker {
        address: MakerAddress,
        done: PollReply,
    },
    RemoveMaker {
        address: MakerAddress,
        done: mpsc::Sender<Result<bool, TakerError>>,
    },
    /// Test only: end the sync threads alone, without touching the shutdown
    /// flag it shares with the rest of the taker. Acked once no sync runs.
    #[cfg(feature = "integration-test")]
    Stop(mpsc::Sender<()>),
}

#[cfg(not(feature = "integration-test"))]
const OFFER_SYNC_INTERVAL: Duration = Duration::from_secs(10 * 60);

#[cfg(feature = "integration-test")]
const OFFER_SYNC_INTERVAL: Duration = Duration::from_secs(10);

#[cfg(not(feature = "integration-test"))]
const OFFER_MAX_AGE_BEFORE_REFRESH: Duration = Duration::from_secs(30 * 60);

#[cfg(feature = "integration-test")]
const OFFER_MAX_AGE_BEFORE_REFRESH: Duration = Duration::from_secs(10);

#[cfg(not(feature = "integration-test"))]
const UNRESPONSIVE_MAKER_BACKOFF_STEP: Duration = Duration::from_secs(30 * 60);

#[cfg(feature = "integration-test")]
const UNRESPONSIVE_MAKER_BACKOFF_STEP: Duration = Duration::from_secs(10);

#[cfg(not(feature = "integration-test"))]
const DISCOVERY_WAIT_MAX: Duration = Duration::from_secs(150);

#[cfg(feature = "integration-test")]
const DISCOVERY_WAIT_MAX: Duration = Duration::from_secs(10);

const OFFER_SYNC_WAIT_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// How long after its start a sync cycle may start new polls, and how long a
/// caller waits for a manual poll.
const OFFER_POLL_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Manual polls that may be admitted behind the running one, or behind the next
/// to run if none is running yet, before more are refused.
const MANUAL_POLL_QUEUE: usize = 16;

/// How often the idle sync threads check the shutdown flag.
const SHUTDOWN_CHECK_INTERVAL: Duration = Duration::from_millis(100);

/// Makers without a successful offer download for this long are removed from
/// the visible offerbook. Their compact suppression record prevents an
/// unchanged fidelity announcement from immediately adding them back.
const STALE_MAKER_AGE: Duration = Duration::from_secs(2 * 24 * 60 * 60);

/// Represents an offer along with the corresponding maker address.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OfferAndAddress {
    /// Details for Maker Offer
    pub offer: Offer,
    /// Maker address (hostname)
    pub address: MakerAddress,
    /// Current state of maker
    pub state: MakerState,
    /// Supporting protocol (Legacy or Taproot)
    pub protocol: MakerProtocol,
    /// Feature names from the maker's Hello that this build recognizes.
    #[serde(default)]
    pub(crate) features: Vec<String>,
}

impl OfferAndAddress {
    /// Feature names from the maker's Hello that this build recognizes.
    pub fn features(&self) -> &[String] {
        &self.features
    }
}

/// Rank eligible makers by their estimated fee at a common amount and locktime.
/// Equal fees (rounded up to satoshis) are ordered by maker address.
pub(super) fn sort_makers_by_fee(makers: &mut [OfferAndAddress], amount: u64, locktime: u16) {
    makers.sort_by_cached_key(|maker| {
        let offer = &maker.offer;
        let fee = calculate_swap_fee(
            amount,
            locktime,
            offer.base_fee,
            offer.amount_relative_fee_pct,
            offer.time_relative_fee_pct,
        );
        (fee, maker.address.clone())
    });
}

/// Canonical maker record.
/// A maker may or may not currently have an offer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MakerOfferCandidate {
    /// Maker address (hostname)
    pub address: MakerAddress,

    /// Fidelity bond outpoint (txid from registry, vout is always 0).
    pub fidelity_outpoint: Option<OutPoint>,

    /// Fidelity expiry height, when known from discovery or the downloaded offer.
    #[serde(default)]
    pub fidelity_expiry_height: Option<u32>,

    /// Latest offer, if successfully fetched
    pub offer: Option<Offer>,

    /// Current state of maker
    #[serde(deserialize_with = "deserialize_state")]
    pub state: MakerState,

    /// The old sticky violation flag. Read once at load so an existing
    /// violation migrates into a ban, and never written back.
    #[serde(default, rename = "proven_violation", skip_serializing)]
    legacy_proven_violation: bool,

    /// The unchecked bond a recovery probe was admitted by. `fidelity_outpoint`
    /// is a live stand-in for it, or the same bond once the stand-in is gone.
    /// Cleared by a proven offer, or once this bond is spent. A ban keeps it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_bond: Option<RecoveryBond>,

    /// Supporting protocol (Legacy or Taproot), if known. Still written so
    /// v0.2.3 can read this book.
    pub protocol: Option<MakerProtocol>,

    /// Feature names from the maker's last Hello that this build recognizes,
    /// so the list stays bounded by the registry.
    #[serde(default)]
    pub(crate) features: Vec<String>,

    /// Timestamp(secs) of last successful offer download, used to avoid re-downloading offers too frequently.
    pub last_offer_update_ts: Option<u64>,

    /// Timestamp (secs) when this candidate first entered the offerbook. This
    /// bounds the lifetime of makers that have never returned a valid offer.
    #[serde(default)]
    pub first_seen_ts: Option<u64>,

    /// Whether a poll is still owed after a local backend failure or a sync that
    /// ran out of time. Prevents pruning until a result is in.
    #[serde(default)]
    pub backend_retry_pending: bool,

    /// Timestamp (secs) after which we will attempt the next offer download, used to back off to makers that are repeatedly unresponsive.
    pub next_offer_check_ts: Option<u64>,
}

impl MakerOfferCandidate {
    /// Feature names from the maker's last Hello that this build recognizes.
    pub fn features(&self) -> &[String] {
        &self.features
    }

    fn mark_success(
        &mut self,
        offer: Offer,
        protocol: MakerProtocol,
        features: Vec<String>,
        now_ts: u64,
    ) {
        if let MakerState::Banned(ban) = &self.state {
            log::warn!(
                "Ignoring offer from banned maker {}, banned at {}",
                self.address,
                ban.recorded_at_ts
            );
            return;
        }

        #[cfg(debug_assertions)]
        if self.state != MakerState::Good {
            log::debug!(
                "[MAKER_STATE] Source: taker::offers::MakerOfferCandidate::mark_success | Address: {} | State: {:?} -> Good",
                self.address,
                self.state
            );
        }
        self.offer = Some(offer);
        self.protocol = Some(protocol);
        self.features = features;
        self.last_offer_update_ts = Some(now_ts);
        self.next_offer_check_ts = None;
        self.backend_retry_pending = false;
        self.recovery_bond = None;
        self.state = MakerState::Good;
    }

    fn mark_failure(&mut self, reason: UnavailableReason, now_ts: u64) {
        if matches!(self.state, MakerState::Banned(_)) {
            return;
        }

        self.backend_retry_pending = false;
        let step_secs = UNRESPONSIVE_MAKER_BACKOFF_STEP.as_secs();
        let base = self.next_offer_check_ts.unwrap_or(now_ts).max(now_ts);
        self.next_offer_check_ts = Some(base.saturating_add(step_secs));

        let previous_state = self.state.clone();
        self.state = MakerState::Unavailable(match &previous_state {
            // An unbroken run of failures keeps its original start, so a changed
            // reason does not hide how long the maker has been failing.
            MakerState::Unavailable(previous) => UnavailableState {
                reason,
                since_ts: previous.since_ts,
                last_attempt_ts: Some(now_ts),
                attempts: previous.attempts.saturating_add(1),
            },
            _ => UnavailableState {
                reason,
                since_ts: Some(now_ts),
                last_attempt_ts: Some(now_ts),
                attempts: 1,
            },
        });
        #[cfg(debug_assertions)]
        if previous_state != self.state {
            log::debug!(
                "[MAKER_STATE] Source: taker::offers::MakerOfferCandidate::mark_failure | Address: {} | State: {:?} -> {:?} | NextCheck: {:?}",
                self.address,
                previous_state,
                self.state,
                self.next_offer_check_ts
            );
        }
    }

    fn as_offer_and_address(&self) -> Option<OfferAndAddress> {
        match (&self.offer, &self.protocol) {
            (Some(offer), Some(protocol)) => Some(OfferAndAddress {
                offer: offer.clone(),
                address: self.address.clone(),
                state: self.state.clone(),
                protocol: protocol.clone(),
                features: self.features.clone(),
            }),
            _ => None,
        }
    }
}

/// Represents the Maker connection state
///
/// Frozen: never add a variant, not even a unit one. v0.2.3 shares this book
/// and starts empty on a name it can't read, forgiving every ban. New detail
/// goes in defaulted fields of [`BanRecord`] or [`UnavailableState`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum MakerState {
    /// Maker returned a valid offer and a verified fidelity proof.
    Good,
    /// Maker failed in a way it can come back from.
    Unavailable(UnavailableState),
    /// Maker is barred from every route until the user removes it.
    Banned(BanRecord),
}

/// Why a maker is out of selection, and how long it has been out.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnavailableState {
    /// The most recent failure.
    pub reason: UnavailableReason,
    /// Start of the unbroken run of failures. `None` on a record migrated from
    /// the old state ladder, which kept no failure times.
    pub since_ts: Option<u64>,
    /// When this maker was last tried.
    pub last_attempt_ts: Option<u64>,
    /// Failures in the current run.
    pub attempts: u32,
}

/// The recoverable ways a maker can fail. None of these is the maker's fault
/// in a way we can prove, so every one of them can be undone by a good offer.
///
/// Frozen like [`MakerState`]: never add a variant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum UnavailableReason {
    /// Discovered, but no offer downloaded yet.
    AwaitingOffer,
    /// The offer poll went unanswered. This says nothing about whose fault it
    /// is: an unreachable maker and an unreachable taker look the same here.
    NoOfferResponse,
    /// The bond's funding transaction is not confirmed.
    BondUnconfirmed,
    /// The bond's locktime has passed, so it no longer backs anything.
    BondExpired,
    /// The bond output vanished from a chain that still calls it locked.
    BondReorged,
    /// The bond check failed without proving anything against the maker.
    BondUnverified,
    /// The offer cannot price any amount. A maker whose liquidity has fallen
    /// below its own minimum publishes exactly this, and recovers by funding.
    UnpriceableOffer,
    /// Migrated from the old state ladder, which recorded no reason.
    LegacyStatus,
}

/// A ban, kept for as long as the maker stays in the offerbook.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BanRecord {
    /// What the maker was proven to have done.
    pub reason: BanReason,
    /// When it was recorded. Only the first ban of a maker is kept.
    pub recorded_at_ts: u64,
}

/// What earns a maker a ban. Every variant is something we proved, never
/// something we suspected.
///
/// Frozen like [`MakerState`]: never add a variant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum BanReason {
    /// A violation proven by arithmetic or by a failed signature check.
    ProvenViolation,
    /// The fidelity proof does not bind to this maker's bond.
    InvalidFidelityProof,
    /// Funding the maker committed to never reached the network, and the
    /// backend confirmed the absence of every one of its transactions.
    FundingWithheld,
    /// Carried over from the old sticky violation flag when the record migrated.
    LegacyProvenViolation,
}

/// The old on-disk state ladder, kept only so an offerbook written before typed
/// states still loads.
#[derive(Deserialize)]
enum LegacyMakerState {
    Unresponsive { retries: u8 },
    Bad,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredMakerState {
    Current(MakerState),
    Legacy(LegacyMakerState),
}

/// Reads either the current state or the old ladder. The old retry count is
/// real evidence, so it carries over; the old ladder kept no failure times.
fn deserialize_state<'de, D: Deserializer<'de>>(deserializer: D) -> Result<MakerState, D::Error> {
    let attempts = match StoredMakerState::deserialize(deserializer)? {
        StoredMakerState::Current(state) => return Ok(state),
        StoredMakerState::Legacy(LegacyMakerState::Unresponsive { retries }) => retries.into(),
        StoredMakerState::Legacy(LegacyMakerState::Bad) => 0,
    };

    Ok(MakerState::Unavailable(UnavailableState {
        reason: UnavailableReason::LegacyStatus,
        since_ts: None,
        last_attempt_ts: None,
        attempts,
    }))
}

/// Protocol which maker follows
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum MakerProtocol {
    /// Legacy
    Legacy,
    /// Taproot
    Taproot,
    /// Unified - supports both Legacy and Taproot
    Unified,
}

impl MakerProtocol {
    /// Check if this protocol supports the requested protocol.
    /// Makers support both Legacy and Taproot.
    pub fn supports(&self, requested: &MakerProtocol) -> bool {
        match self {
            MakerProtocol::Unified => true, // Unified supports both
            MakerProtocol::Legacy => *requested == MakerProtocol::Legacy,
            MakerProtocol::Taproot => *requested == MakerProtocol::Taproot,
        }
    }
}

impl fmt::Display for MakerProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MakerProtocol::Legacy => f.write_str("Legacy"),
            MakerProtocol::Taproot => f.write_str("Taproot"),
            MakerProtocol::Unified => f.write_str("Unified"),
        }
    }
}

/// Maker address: just the hostname (e.g. `"xyz.onion"`).
/// In integration tests (clearnet), this is `"ip:port"`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Hash)]
pub struct MakerAddress(String);

impl fmt::Display for MakerAddress {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(feature = "integration-test")]
impl TryFrom<&mut TcpStream> for MakerAddress {
    type Error = std::io::Error;
    fn try_from(value: &mut TcpStream) -> Result<Self, Self::Error> {
        let socket_addr = value.peer_addr()?;
        Ok(MakerAddress(format!(
            "{}:{}",
            socket_addr.ip(),
            socket_addr.port()
        )))
    }
}

/// OfferBookHandle, api interface to interact with
/// offerbook
#[derive(Clone)]
pub struct OfferBookHandle {
    pub(crate) inner: Arc<RwLock<OfferBook>>,
    path: PathBuf,
    /// Sync cycles running now; services sharing the offerbook can overlap.
    is_syncing: Arc<AtomicUsize>,
    last_sync_ts: Arc<AtomicU64>,
    bip324_required: Arc<AtomicBool>,
}

impl OfferBookHandle {
    /// Returns true if the offerbook sync is currently running.
    pub fn is_syncing(&self) -> bool {
        self.is_syncing.load(Ordering::Relaxed) > 0
    }

    /// Returns the timestamp (unix secs) of the last completed sync, or 0 if never synced.
    pub fn last_sync_ts(&self) -> u64 {
        self.last_sync_ts.load(Ordering::Relaxed)
    }

    /// Gets a snapshot of the offerbook containing only valid maker records.
    pub fn snapshot(&self) -> Result<OfferBook, TakerError> {
        let mut snapshot = lock_debug!(self.inner.read())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?
            .clone();
        snapshot.retain_valid_addresses();
        Ok(snapshot)
    }

    /// Record a proven protocol violation. The ban is permanent: polling,
    /// discovery, and stale pruning cannot lift it, only explicit removal can.
    /// Only for arithmetically or cryptographically proven misbehavior, never
    /// timeouts or backend failures.
    pub(crate) fn record_proven_violation(
        &self,
        address: &MakerAddress,
        reason: BanReason,
    ) -> Result<(), TakerError> {
        log::warn!("Violation recorded against maker {address}: {reason:?}");
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        let mut book = lock_debug!(self.inner.write())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
        // The ban lives on the visible record, so a suppression record for the
        // same address would only linger where nothing can reach it again.
        book.suppressed_makers.remove(address);
        // A preferred maker may have no entry yet; the violation still counts.
        if !book.makers.iter().any(|m| m.address == *address) {
            book.insert_candidate(address.clone(), None, None, now_ts, None);
        }
        book.ban(address, reason, now_ts);
        book.write_to_disk(&self.path)
    }

    /// All current good makers
    pub fn active_makers(
        &self,
        protocol: &MakerProtocol,
    ) -> Result<Vec<OfferAndAddress>, TakerError> {
        Ok(lock_debug!(self.inner.read())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?
            .active_makers(protocol))
    }

    /// Fetch all good makers
    pub fn good_makers(&self) -> Result<Vec<OfferAndAddress>, TakerError> {
        Ok(lock_debug!(self.inner.read())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?
            .good_makers())
    }

    /// All banned makers
    pub fn get_bad_makers(
        &self,
        protocol: &MakerProtocol,
    ) -> Result<Vec<OfferAndAddress>, TakerError> {
        Ok(lock_debug!(self.inner.read())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?
            .get_bad_makers(protocol))
    }

    /// Whether a ban is on record for this address, whether the maker is
    /// visible or parked in suppression. An address never seen is not banned.
    pub fn is_banned(&self, address: &MakerAddress) -> Result<bool, TakerError> {
        let book = lock_debug!(self.inner.read())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
        let visible = book
            .makers
            .iter()
            .any(|m| &m.address == address && matches!(m.state, MakerState::Banned(_)));
        let suppressed = book
            .suppressed_makers
            .get(address)
            .is_some_and(|s| matches!(s.state, Some(MakerState::Banned(_))));
        Ok(visible || suppressed)
    }

    /// Fetch all makers, whatever state they are in
    pub fn all_makers(&self) -> Result<Vec<MakerOfferCandidate>, TakerError> {
        Ok(lock_debug!(self.inner.read())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?
            .all_makers())
    }

    /// The tweakable key of `address`'s stored offer, whatever state the
    /// maker is in. `None` when it has no stored offer.
    pub(crate) fn identity(&self, address: &str) -> Result<Option<bitcoin::PublicKey>, TakerError> {
        Ok(lock_debug!(self.inner.read())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?
            .identity(&MakerAddress(address.to_string())))
    }

    /// Persist offerbook on disk
    pub fn persist(&self) -> Result<(), TakerError> {
        lock_debug!(self.inner.read())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?
            .write_to_disk(&self.path)
    }

    /// Makes every connection through this offerbook use BIP324, as the
    /// taker's `require_features` asks, offer sync included.
    pub(crate) fn require_bip324(&self, required: bool) {
        self.bip324_required.store(required, Ordering::Relaxed);
    }

    /// How to reach `address`: BIP324 when it is required, else see
    /// [`OfferBook::transport`].
    pub(crate) fn transport(&self, address: &str) -> Result<Transport, TakerError> {
        if self.bip324_required.load(Ordering::Relaxed) {
            return Ok(Transport::Bip324);
        }
        Ok(lock_debug!(self.inner.read())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?
            .transport(&MakerAddress(address.to_string())))
    }

    /// Records BIP324 for `address` when `features`, from a Hello it sent over
    /// BIP324, list it, and persists it at once. Fails while it is unsaved.
    pub(crate) fn learn_transport(
        &self,
        address: &str,
        features: &[String],
    ) -> Result<(), TakerError> {
        let mut book = lock_debug!(self.inner.write())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
        if book.learn_transport(&MakerAddress(address.to_string()), features) {
            book.save(&self.path)?;
        }
        Ok(())
    }

    /// Test hook: overwrite the tweakable point of `address`'s stored offer.
    /// Returns `false` when the address has no stored offer.
    #[cfg(feature = "integration-test")]
    pub(crate) fn set_tweakable_point(
        &self,
        address: &str,
        point: bitcoin::PublicKey,
    ) -> Result<bool, TakerError> {
        let mut book = lock_debug!(self.inner.write())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
        let offer = book
            .makers
            .iter_mut()
            .find(|m| m.address.to_string() == address)
            .and_then(|m| m.offer.as_mut());
        Ok(offer.map(|offer| offer.tweakable_point = point).is_some())
    }

    /// Remove a maker from the offerbook by address.
    /// Returns `true` if an entry was removed, `false` if no matching address was found.
    pub fn remove(&self, address: &MakerAddress) -> Result<bool, TakerError> {
        let mut book = lock_debug!(self.inner.write())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
        let before = book.makers.len();
        book.makers.retain(|m| &m.address != address);
        // Both collections, or a suppressed record would recreate the maker -
        // and its ban - on the next discovery cycle.
        let removed =
            book.suppressed_makers.remove(address).is_some() || book.makers.len() < before;
        if removed {
            book.polls.remove(address);
            book.write_to_disk(&self.path)?;
        }
        Ok(removed)
    }

    /// Create or load offerbook on disk
    pub fn load_or_create(data_dir: &Path) -> Result<Self, TakerError> {
        let path = data_dir.join("offerbook.json");

        let mut offerbook = if path.exists() {
            match OfferBook::read_from_disk(&path) {
                Ok(book) => {
                    log::info!("Successfully loaded offerbook at {path:?}");
                    book
                }
                // Starting empty would forgive every recorded ban, so stop and
                // leave the file for the user.
                Err(e) => {
                    return Err(TakerError::General(format!(
                        "cannot read the offerbook at {path:?}: {e:?}. Fix the file, or \
                         remove it to start empty, which forgives every recorded ban"
                    )))
                }
            }
        } else {
            log::info!("Offerbook not found. Creating new at {path:?}");
            let empty_book = OfferBook::default();
            empty_book.write_to_disk(&path)?;
            empty_book
        };

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        let backfilled = offerbook.backfill_first_seen_timestamps(now);
        let migrated = offerbook.migrate_legacy_states(now);
        if backfilled || migrated {
            // Persist the migration immediately so repeated unclean shutdowns
            // cannot keep resetting the two-day age of legacy candidates.
            offerbook.write_to_disk(&path)?;
        }

        Ok(Self {
            inner: Arc::new(RwLock::new(offerbook)),
            path,
            is_syncing: Arc::new(AtomicUsize::new(0)),
            last_sync_ts: Arc::new(AtomicU64::new(0)),
            bip324_required: Arc::new(AtomicBool::new(false)),
        })
    }
}

/// RAII guard that takes one cycle off a count when dropped.
/// Used to ensure `OfferBookHandle::is_syncing` is reliably lowered on every
/// exit path of `OfferSyncService::run_once`, including early returns and panics.
struct SyncGuard<'a> {
    running: &'a AtomicUsize,
}

impl Drop for SyncGuard<'_> {
    fn drop(&mut self) {
        self.running.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A connection whose callers take turns. Electrum reconnects outside its own
/// lock, so two callers at once could each replace the same dead socket.
type SharedBackend = Arc<Mutex<Arc<AnyBlockchain>>>;

/// Service run on taker to check if the offerbook makers are active or not.
pub struct OfferSyncService {
    offerbook: OfferBookHandle,
    registry: FileRegistry,
    socks_port: u16,
    /// Opens a connection for each worker, and for each sync and manual poll when
    /// there is no `session`. None stays open in between, as a server may limit
    /// how many one client has.
    backend: BackendConnector,
    /// The connection given to [`Self::new`], which syncs and manual polls then
    /// use instead of opening one. Workers always open their own.
    session: Option<SharedBackend>,
    /// Set to `true` by Nostr discovery after the first EOSE is received.
    initial_sync_complete: Arc<AtomicBool>,
    /// The taker's own flag, shared with the handle.
    shutdown: Arc<AtomicBool>,
    /// Ends this service without shutting down the taker. Set once commands are
    /// no longer served, or when a fetch worker cannot be started.
    cancel: Arc<AtomicBool>,
    /// Manual polls admitted and not finished yet, the running one included.
    waiting_polls: Arc<AtomicUsize>,
}

/// OfferSync handle, use for shutting down OfferSyncService
pub struct OfferSyncHandle {
    shutdown: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    cmd_tx: mpsc::Sender<SyncCommand>,
    offerbook: OfferBookHandle,
}

/// Lightweight clone-able client for triggering offer sync operations from
/// other threads without owning the join handle / shutdown flag.
#[derive(Clone)]
pub struct OfferSyncClient {
    cmd_tx: mpsc::Sender<SyncCommand>,
}

impl OfferSyncClient {
    /// Trigger an offerbook sync and wait up to ten minutes for completion.
    pub fn sync_and_wait(&self) -> Result<(), TakerError> {
        sync_and_wait(&self.cmd_tx, OFFER_SYNC_WAIT_TIMEOUT)
    }

    /// Run a single-maker offer fetch + fidelity verification cycle for `address`
    /// and wait up to five minutes for it. If the address is not already in the
    /// offerbook it is inserted. Returns the maker's final state after the poll, or
    /// an error if the wait timed out, if the poll could not run, for example
    /// because the backend cannot name its network, or if a concurrent
    /// `remove_maker` evicted the entry before its state could be captured.
    pub fn poll_maker(&self, address: MakerAddress) -> Result<MakerOfferCandidate, TakerError> {
        poll_and_wait(&self.cmd_tx, address, OFFER_POLL_TIMEOUT)
    }
}

impl OfferSyncHandle {
    /// A handle with no sync thread behind it; see [`Taker::for_test`].
    ///
    /// [`Taker::for_test`]: super::api::Taker::for_test
    #[cfg(all(test, feature = "lightning"))]
    pub(crate) fn idle(offerbook: OfferBookHandle) -> Self {
        Self {
            shutdown: Arc::new(AtomicBool::new(false)),
            join: None,
            cmd_tx: mpsc::channel().0,
            offerbook,
        }
    }

    /// Test hook: stop offer synchronization only, leaving the taker's shared
    /// shutdown flag (and so the watcher and backends) running. Returns once
    /// no sync is in progress or will start.
    #[cfg(feature = "integration-test")]
    pub(crate) fn stop_sync_for_test(&self) -> Result<(), TakerError> {
        let (done_tx, done_rx) = mpsc::channel();
        self.cmd_tx.send(SyncCommand::Stop(done_tx))?;
        done_rx.recv()?;
        Ok(())
    }

    /// Shutdown handler
    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);

        if let Some(join) = self.join.take() {
            let thread = join.thread().clone();
            crate::utill::log_shutdown_join_start("offer_sync", &thread);
            let result = join.join();
            crate::utill::log_shutdown_join_done(
                "offer_sync",
                &thread,
                if result.is_ok() { "ok" } else { "panic" },
            );
        }
    }

    /// Return a clone-able client that can trigger sync operations without
    /// requiring access to the owning `OfferSyncHandle`.
    pub fn client(&self) -> OfferSyncClient {
        OfferSyncClient {
            cmd_tx: self.cmd_tx.clone(),
        }
    }

    /// Trigger an offerbook sync and wait up to ten minutes for completion.
    pub fn sync_and_wait(&self) -> Result<(), TakerError> {
        sync_and_wait(&self.cmd_tx, OFFER_SYNC_WAIT_TIMEOUT)
    }

    /// Run a single-maker offer fetch + fidelity verification cycle for `address`
    /// and wait up to five minutes for it. If the address is not already in the
    /// offerbook it is inserted. Returns the maker's final state after the poll, or
    /// an error if the wait timed out, if the poll could not run, for example
    /// because the backend cannot name its network, or if a concurrent
    /// `remove_maker` evicted the entry before its state could be captured.
    pub fn poll_maker(&self, address: MakerAddress) -> Result<MakerOfferCandidate, TakerError> {
        poll_and_wait(&self.cmd_tx, address, OFFER_POLL_TIMEOUT)
    }

    /// Remove a maker, falling back to local removal if the service does not answer.
    pub fn remove_maker(&self, address: MakerAddress) -> Result<bool, TakerError> {
        let was_present = {
            let book = lock_debug!(self.offerbook.inner.read())
                .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
            book.makers.iter().any(|maker| maker.address == address)
                || book.suppressed_makers.contains_key(&address)
        };
        let (done_tx, done_rx) = mpsc::channel();
        if self
            .cmd_tx
            .send(SyncCommand::RemoveMaker {
                address: address.clone(),
                done: done_tx,
            })
            .is_ok()
        {
            if let Ok(result) = done_rx.recv_timeout(Duration::from_secs(1)) {
                return result.map(|removed| removed || was_present);
            }
        }
        // A queued removal still runs later, cleaning up any entry a sync
        // rediscovered after this immediate local removal.
        self.offerbook
            .remove(&address)
            .map(|removed| removed || was_present)
    }
}

fn sync_and_wait(cmd_tx: &mpsc::Sender<SyncCommand>, timeout: Duration) -> Result<(), TakerError> {
    let (done_tx, done_rx) = mpsc::channel();
    cmd_tx.send(SyncCommand::SyncNow(done_tx))?;
    match done_rx.recv_timeout(timeout) {
        Ok(()) => Ok(()),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            log::warn!("Offer sync exceeded {timeout:?}; using the current offerbook");
            Ok(())
        }
        Err(e @ mpsc::RecvTimeoutError::Disconnected) => Err(e.into()),
    }
}

/// Asks the service to poll `address` and waits up to `timeout` for the result.
/// A poll that outlives the wait still records its result in the offerbook.
fn poll_and_wait(
    cmd_tx: &mpsc::Sender<SyncCommand>,
    address: MakerAddress,
    timeout: Duration,
) -> Result<MakerOfferCandidate, TakerError> {
    let (done, done_rx) = mpsc::channel();
    let name = address.to_string();
    cmd_tx.send(SyncCommand::PollMaker { address, done })?;
    let polled = done_rx.recv_timeout(timeout).map_err(|e| match e {
        mpsc::RecvTimeoutError::Timeout => {
            TakerError::General(format!("Polling maker {name} timed out after {timeout:?}"))
        }
        mpsc::RecvTimeoutError::Disconnected => e.into(),
    })??;
    polled.ok_or_else(|| {
        TakerError::General(format!(
            "Maker {name} was removed before the poll could record a result"
        ))
    })
}

/// The bond a recovery probe was admitted by, with its announced expiry.
type RecoveryBond = (OutPoint, Option<u32>);

/// Ties a record whose bond is gone back to its recovery bond, so the failures
/// and cooldown it carries are kept. The recovery bond stays recorded, as its
/// check may still fail. Returns false if there is none.
fn restore_recovery_bond(
    bond: &mut Option<OutPoint>,
    expiry_height: &mut Option<u32>,
    recovery: Option<RecoveryBond>,
) -> bool {
    let Some((outpoint, expiry)) = recovery else {
        return false;
    };
    *bond = Some(outpoint);
    *expiry_height = expiry;
    true
}

/// Every live bond discovered for a maker address, with its announced expiry.
type LiveBonds = BTreeMap<OutPoint, Option<u32>>;

/// Groups live discovered bonds by the maker address they claim.
fn group_live_fidelity_candidates(
    candidates: impl IntoIterator<Item = (MakerAddress, OutPoint, Option<u32>)>,
) -> HashMap<MakerAddress, LiveBonds> {
    let mut grouped: HashMap<MakerAddress, LiveBonds> = HashMap::new();
    for (address, outpoint, expiry) in candidates {
        grouped.entry(address).or_default().insert(outpoint, expiry);
    }
    grouped
}

impl OfferSyncService {
    /// Constructor method. Syncs and manual polls use `blockchain`; only the
    /// workers of a sync open further connections to its backend.
    pub fn new(
        offerbook: OfferBookHandle,
        registry: FileRegistry,
        socks_port: u16,
        blockchain: Arc<AnyBlockchain>,
        initial_sync_complete: Arc<AtomicBool>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        let mut service = Self::from_config(
            offerbook,
            registry,
            socks_port,
            blockchain.config(),
            initial_sync_complete,
            shutdown,
        );
        service.session = Some(Arc::new(Mutex::new(blockchain)));
        service
    }

    /// [`Self::new`] for a caller with no connection open. Each sync and manual
    /// poll opens its own.
    pub(crate) fn from_config(
        offerbook: OfferBookHandle,
        registry: FileRegistry,
        socks_port: u16,
        backend: BackendConfig,
        initial_sync_complete: Arc<AtomicBool>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        Self {
            offerbook,
            registry,
            socks_port,
            backend: BackendConnector::new(backend, cancel.clone()),
            session: None,
            initial_sync_complete,
            shutdown,
            cancel,
            waiting_polls: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// The network of the backend, for the BIP324 magic.
    fn network(blockchain: &AnyBlockchain) -> Result<Network, TakerError> {
        let chain = blockchain.chain_name()?;
        network_for_chain_name(&chain).ok_or_else(|| {
            log::error!(
                "the backend reports chain {chain:?}, which this build does not support; \
                 offers are not fetched until the backend configuration is fixed"
            );
            TakerError::General(format!("unsupported chain {chain:?} from the backend"))
        })
    }

    /// The connection for one sync or manual poll: the one given to
    /// [`Self::new`], or else a fresh one. The outer error means the service is
    /// stopping or could not start a thread.
    fn open_backend(&self) -> Result<Result<SharedBackend, WalletError>, TakerError> {
        if let Some(session) = &self.session {
            return Ok(Ok(session.clone()));
        }
        let connected = Self::backend_call(&self.backend, &self.cancel, BackendConnector::connect)?;
        Ok(connected.map(|backend| Arc::new(Mutex::new(Arc::new(backend)))))
    }

    /// [`Self::backend_call`] once no other call, its reconnects included, is
    /// using the connection. Never runs if `cancel` is set by then.
    fn query<T: Send + 'static>(
        backend: &SharedBackend,
        cancel: &Arc<AtomicBool>,
        call: impl FnOnce(&AnyBlockchain) -> T + Send + 'static,
    ) -> Result<T, TakerError> {
        let cancelled = cancel.clone();
        Self::backend_call(backend, cancel, move |backend| {
            // The lock only orders calls, so one that panicked must not end the rest.
            let backend = lock_debug!(backend.lock()).unwrap_or_else(|e| e.into_inner());
            (!cancelled.load(Ordering::Relaxed)).then(|| call(&backend))
        })?
        .ok_or_else(|| TakerError::General("offer sync is stopping".into()))
    }

    /// Runs `call` on a thread of its own and waits for it until `cancel` is set,
    /// so a stalled backend cannot hold up the stop. The call itself is not
    /// interrupted: it may still use its connection after the stop.
    fn backend_call<B: Clone + Send + 'static, T: Send + 'static>(
        backend: &B,
        cancel: &AtomicBool,
        call: impl FnOnce(&B) -> T + Send + 'static,
    ) -> Result<T, TakerError> {
        let backend = backend.clone();
        let (reply, replied) = mpsc::channel();
        Self::spawn_service_thread("offer-sync-backend", move || {
            let result = call(&backend);
            // Lets the caller close the connection as soon as it has the result.
            drop(backend);
            let _ = reply.send(result);
        })?;
        while !cancel.load(Ordering::Relaxed) {
            match replied.recv_timeout(SHUTDOWN_CHECK_INTERVAL) {
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                replied => return Ok(replied?),
            }
        }
        Err(TakerError::General("offer sync is stopping".into()))
    }

    /// Runs one sync cycle. Its budget, measured on `clock`, starts here, so a
    /// slow preflight leaves less of it for polls.
    fn run_once(
        &self,
        clock: impl Fn() -> Instant + Clone + Send + 'static,
    ) -> Result<(), TakerError> {
        let deadline = clock() + OFFER_POLL_TIMEOUT;
        self.offerbook.is_syncing.fetch_add(1, Ordering::Relaxed);
        let _guard = SyncGuard {
            running: &self.offerbook.is_syncing,
        };

        let (backend, network) = match self.open_backend()? {
            Ok(backend) => {
                let network = Self::query(&backend, &self.cancel, Self::network)?;
                (Some(backend), network)
            }
            Err(e) => (None, Err(e.into())),
        };

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();

        let height = match &backend {
            Some(backend) => match Self::query(backend, &self.cancel, |b| b.get_block_count())? {
                Ok(h) => h as u32,
                Err(e) => {
                    log::warn!("get_block_count failed; skipping fidelity prune this cycle: {e:?}");
                    0
                }
            },
            None => 0,
        };
        let fidelities = self.registry.list_fidelity(height)?;
        let mut registry_candidates = HashSet::new();
        let mut spent_outpoints = Vec::new();
        let mut live_outpoints = Vec::new();
        let mut unchecked = Vec::new();
        for fidelity in fidelities {
            let outpoint = OutPoint::new(fidelity.txid, 0);
            let address = match MakerAddress::try_from(fidelity.onion_address) {
                Ok(address) => address,
                Err(e) => {
                    log::warn!("Skipping invalid maker address from registry: {e}");
                    continue;
                }
            };
            registry_candidates.insert((address.clone(), outpoint));
            // Without a backend no bond is known to be spent or live.
            let Some(backend) = &backend else {
                unchecked.push((address, outpoint));
                continue;
            };
            match Self::query(backend, &self.cancel, move |backend| {
                backend.get_tx_out(&outpoint.txid, outpoint.vout, Some(true))
            })? {
                Ok(Some(_)) => {
                    live_outpoints.push((address, outpoint, Some(fidelity.expire_height)));
                }
                Ok(None) => spent_outpoints.push(outpoint),
                Err(e) => {
                    unchecked.push((address, outpoint));
                    log::warn!(
                        "Failed to check fidelity output {outpoint}; leaving offerbook unchanged: {e:?}"
                    );
                }
            }
        }
        drop(backend);
        let live_candidates = group_live_fidelity_candidates(live_outpoints);

        {
            let mut book = lock_debug!(self.offerbook.inner.write())
                .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
            let pruned = book.prune_stale_makers(now);
            let expired_suppressions = book.prune_expired_suppressions(height);
            let mut changed = pruned > 0 || expired_suppressions > 0;
            // The registry is memory-only and starts empty. Until Nostr's initial
            // snapshot completes, absence from it does not invalidate a saved offer.
            if self.initial_sync_complete.load(Ordering::SeqCst) {
                // Only a manual delete lifts a ban, so an expired or spent bond
                // must not take the ban with it.
                book.makers.retain_mut(|maker| {
                    let listed = |maker: &MakerOfferCandidate| {
                        maker.fidelity_outpoint.is_none_or(|outpoint| {
                            registry_candidates.contains(&(maker.address.clone(), outpoint))
                        })
                    };
                    if matches!(maker.state, MakerState::Banned(_)) || listed(maker) {
                        return true;
                    }
                    changed = true;
                    restore_recovery_bond(
                        &mut maker.fidelity_outpoint,
                        &mut maker.fidelity_expiry_height,
                        maker.recovery_bond,
                    ) && listed(maker)
                });
            }
            for outpoint in spent_outpoints {
                changed |= book.remove_fidelity_outpoint(outpoint);
            }
            book.forget_evicted_polls();
            changed |= book.apply_live_candidates(&live_candidates, &unchecked, now);
            if pruned > 0 {
                log::info!("Pruned {pruned} makers not synced for at least two days");
            }
            if changed {
                book.write_to_disk(&self.offerbook.path)?;
            }
        }

        // A dispute with no live bond has a bond whose check failed. Its poll
        // needs that same check, so it waits for the backend.
        let (unchecked_only, to_poll): (Vec<DuePoll>, Vec<DuePoll>) = {
            let book = lock_debug!(self.offerbook.inner.read())
                .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
            book.makers_to_poll(now, &live_candidates)
                .into_iter()
                .map(|address| {
                    let generation = book.entry_polls(&address).latest;
                    (address, generation)
                })
                .partition(|(address, _)| {
                    book.contested.contains_key(address) && !live_candidates.contains_key(address)
                })
        };
        if !unchecked_only.is_empty() {
            let cause = TakerError::General("its disputed bonds could not be checked".into());
            self.defer_polls(&unchecked_only, cause, now)?;
        }

        match network {
            _ if to_poll.is_empty() => {}
            Ok(network) => {
                let workers = std::thread::available_parallelism().map_or(4, |n| n.get());
                let expired = move || clock() >= deadline;
                self.poll_within_budget(to_poll, network, workers, expired)?
            }
            Err(e) => self.defer_polls(&to_poll, e, now)?,
        }

        let finished_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        self.offerbook
            .last_sync_ts
            .store(finished_at, Ordering::Relaxed);

        Ok(())
    }

    /// Polls `makers` on up to `workers` threads, starting none once the cycle's
    /// budget has `expired`; those left over stay due, go first next time and
    /// are not pruned before then.
    fn poll_within_budget(
        &self,
        makers: Vec<DuePoll>,
        network: Network,
        workers: usize,
        expired: impl Fn() -> bool + Clone + Send + 'static,
    ) -> Result<(), TakerError> {
        let queue = Arc::new(Mutex::new(makers.into_iter()));
        // Workers connect to the backend first, which can retry for minutes.
        if !expired() {
            let handles = self.spawn_offer_workers(&queue, network, workers, expired.clone())?;
            Self::join_offer_workers(handles);
        }

        let mut unpolled: HashMap<_, _> = lock_debug!(queue.lock())
            .map_err(|_| TakerError::General("offer poll queue lock poisoned".into()))?
            .by_ref()
            .collect();
        // Within the budget, only a failed backend connection or a shutdown
        // leaves makers here, and those simply stay due.
        if unpolled.is_empty() || !expired() {
            return Ok(());
        }
        log::warn!(
            "The sync spent its {OFFER_POLL_TIMEOUT:?} budget; {} makers are left to the next one",
            unpolled.len()
        );
        let mut book = lock_debug!(self.offerbook.inner.write())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
        // A maker polled or replaced since it was found due is not owed this poll.
        unpolled.retain(|address, generation| book.entry_polls(address).latest == *generation);
        for maker in &mut book.makers {
            if unpolled.contains_key(&maker.address)
                && !matches!(maker.state, MakerState::Banned(_))
            {
                maker.backend_retry_pending = true;
            }
        }
        if let Err(e) = book.write_to_disk(&self.offerbook.path) {
            log::warn!("failed to persist makers left unpolled: {e:?}");
        }
        Ok(())
    }

    /// Schedules a non-penalizing retry for makers a sync left unpolled,
    /// so a maker due for a recovery probe is not pruned for missing it. One
    /// polled or replaced since it was found due is left alone. A failed save
    /// is logged: the retries already hold in memory.
    fn defer_polls(
        &self,
        makers: &[DuePoll],
        cause: TakerError,
        now: u64,
    ) -> Result<(), TakerError> {
        let down = OfferCheckError::BackendDown(cause);
        let mut book = lock_debug!(self.offerbook.inner.write())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
        for (address, generation) in makers {
            if book.entry_polls(address).latest == *generation {
                book.record_offer_failure(address, &down, now);
            }
        }
        if let Err(e) = book.write_to_disk(&self.offerbook.path) {
            log::warn!("failed to persist deferred offer polls: {e:?}");
        }
        Ok(())
    }

    /// Downloads and verifies one maker's offer with no lock held, then takes the
    /// write guard once to record the result and persist. Shared by the periodic
    /// worker pool and the manual `poll_one` path, which pass what
    /// [`OfferBook::begin_poll`] returned. Returns the recorded maker, or `None`
    /// if nothing was recorded: the service is stopping, or a removal, a newer
    /// poll or a change in the bonds discovery found for it made this result stale.
    #[allow(clippy::too_many_arguments)]
    fn fetch_and_record_one(
        addr: MakerAddress,
        start: PollStart,
        socks_port: u16,
        network: Network,
        blockchain: &SharedBackend,
        offerbook: &OfferBookHandle,
        now: u64,
        shutdown: &Arc<AtomicBool>,
    ) -> Option<MakerOfferCandidate> {
        let PollStart {
            generation,
            expected_bonds,
            identity,
        } = start;
        let transports = Transports::from_offerbook(offerbook.clone());
        let downloaded = addr.clone().download_offer_with_retries(
            socks_port,
            network,
            &transports,
            identity.as_ref(),
            shutdown,
        );
        // Verify before taking the guard. The backend calls in here can block on a
        // slow server, which would serialize every worker in the pool behind it.
        let outcome = downloaded.and_then(|mut oa| {
            let verdict = oa
                .offer
                .validate_shape()
                .map_err(|e| {
                    OfferCheckError::Lifecycle(
                        UnavailableReason::UnpriceableOffer,
                        TakerError::General(e),
                    )
                })
                .and_then(|()| {
                    let (offer, address) = (oa.offer.clone(), oa.address.to_string());
                    let expected_bonds = expected_bonds.clone();
                    Self::query(blockchain, shutdown, move |backend| {
                        verify_fidelity_with_backend(
                            backend,
                            &offer.fidelity,
                            &address,
                            expected_bonds.as_deref(),
                            &offer.tweakable_point,
                            &offer.tweak_chain_code,
                        )
                    })
                    .unwrap_or_else(|e| Err(OfferCheckError::BackendDown(e)))
                });
            // The height our backend saw is the one we price the bond at, so a
            // maker that reorged, or lied, cannot age its own bond.
            if let Ok(height) = verdict.as_ref() {
                oa.offer.fidelity.bond.conf_height = Some(*height);
            }
            verdict.map(|_| oa)
        });
        // A poll cut short says nothing about the maker.
        if shutdown.load(Ordering::Relaxed) {
            return None;
        }
        // Poison means a worker panicked mid-update; skip this maker instead
        // of panicking the whole worker pool.
        let mut book = match lock_debug!(offerbook.inner.write()) {
            Ok(book) => book,
            Err(_) => {
                log::error!("offerbook lock poisoned; skipping maker {addr}");
                return None;
            }
        };
        if book.entry_polls(&addr).latest != generation
            || book.expected_bonds(&addr) != expected_bonds
        {
            log::debug!("Discarding a stale poll result for maker {addr}");
            return None;
        }
        // A sync that found the maker due during this poll must not poll it again.
        book.advance_generation(&addr);
        match outcome {
            Ok(oa) => {
                book.adopt_proven_bond(&oa.address, oa.offer.fidelity.bond.outpoint);
                book.mark_success(&oa.address, oa.offer, oa.protocol, oa.features, now)
            }
            // Already logged, quietly: makers are often offline.
            Err(OfferCheckError::Lifecycle(reason @ UnavailableReason::NoOfferResponse, _)) => {
                book.mark_failure(&addr, reason, now)
            }
            Err(e) => book.record_offer_failure(&addr, &e, now),
        }
        // Capture the maker's final state while we still hold the write lock so
        // a concurrent `remove` can't yank it out from under the caller.
        let captured = book.makers.iter().find(|m| m.address == addr).cloned();
        if let Err(e) = book.save(&offerbook.path) {
            log::warn!("Failed to persist offerbook: {:?}", e);
        }
        captured
    }

    /// Adds the maker to the offerbook and queues its manual poll, or changes
    /// nothing when the queue is full or the poll thread is dead. Adding it here
    /// rather than when the poll runs keeps command order: a removal sent after
    /// the poll also cancels it while it is still queued.
    fn admit_poll(&self, address: MakerAddress, done: PollReply, polls: &mpsc::Sender<ManualPoll>) {
        // One is running or next to run. Only this thread admits polls, so a
        // free slot seen here stays free.
        if self.waiting_polls.load(Ordering::Relaxed) > MANUAL_POLL_QUEUE {
            let _ = done.send(Err(TakerError::General(format!(
                "Too many manual polls are waiting; maker {address} was not polled"
            ))));
            return;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        let Ok(mut book) = lock_debug!(self.offerbook.inner.write()) else {
            let error = TakerError::General("offerbook lock poisoned".into());
            let _ = done.send(Err(error));
            return;
        };
        // The insertion id the entry has, or is about to get below.
        let inserted = if book.makers.iter().any(|m| m.address == address) {
            book.entry_polls(&address).inserted
        } else {
            book.last_generation + 1
        };
        self.waiting_polls.fetch_add(1, Ordering::Relaxed);
        // The poll thread needs the offerbook lock to start this, so it cannot
        // miss the entry added after the send.
        let sent = polls.send(ManualPoll {
            address: address.clone(),
            inserted,
            done,
            shields: true,
            offerbook: self.offerbook.clone(),
            waiting_polls: self.waiting_polls.clone(),
        });
        if let Err(mpsc::SendError(mut poll)) = sent {
            // The poll thread is dead. Dropping the poll fails the caller's wait.
            poll.shields = false;
            return;
        }
        // An explicit poll overrides automatic stale-maker suppression.
        book.upsert_for_poll(address.clone(), now);
        let added = book.add_manual_poll(&address);
        debug_assert_eq!(added, inserted);
    }

    /// Runs admitted manual polls one by one until the queue closes. Once the
    /// service is stopping, the polls still queued fail without running.
    fn run_manual_polls(&self, polls: mpsc::Receiver<ManualPoll>) {
        for poll in polls {
            let result = self.poll_one(&poll.address, poll.inserted);
            let done = poll.done.clone();
            // Free its slot first: the caller may poll again once answered.
            drop(poll);
            let _ = done.send(result);
        }
    }

    /// Performs a single offer fetch + fidelity verification cycle for the entry
    /// of `address` with the insertion id `inserted`, updating it with the
    /// result. Returns the maker's final state after the poll, or `None` if that
    /// entry was removed meanwhile. Fails if the poll cannot run: a poisoned
    /// offerbook lock, a stopping service, or a backend that cannot name its
    /// network.
    fn poll_one(
        &self,
        address: &MakerAddress,
        inserted: u64,
    ) -> Result<Option<MakerOfferCandidate>, TakerError> {
        // A sync that polls the same maker or changes its bonds meanwhile makes
        // this result stale. Poll again then, so the caller still gets a
        // recorded state.
        while !self.cancel.load(Ordering::Relaxed) {
            let maker = {
                let book = lock_debug!(self.offerbook.inner.read())
                    .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
                if book.entry_polls(address).inserted != inserted {
                    return Ok(None);
                }
                book.makers.iter().find(|m| &m.address == address).cloned()
            };
            let Some(maker) = maker else { return Ok(None) };

            // Contacting a banned maker could only produce an offer we must ignore.
            if matches!(maker.state, MakerState::Banned(_)) {
                log::warn!("Refusing to poll banned maker {address}");
                return Ok(Some(maker));
            }

            let backend = self.open_backend()??;
            let network = Self::query(&backend, &self.cancel, Self::network)??;
            let start = {
                let mut book = lock_debug!(self.offerbook.inner.write())
                    .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
                // Banned during the backend calls: go back and refuse it above.
                if book
                    .makers
                    .iter()
                    .any(|m| &m.address == address && matches!(m.state, MakerState::Banned(_)))
                {
                    continue;
                }
                book.begin_poll(address, PollTicket::Inserted(inserted))
            };
            let Some(start) = start else { return Ok(None) };
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or(Duration::ZERO)
                .as_secs();
            let recorded = Self::fetch_and_record_one(
                address.clone(),
                start,
                self.socks_port,
                network,
                &backend,
                &self.offerbook,
                now,
                &self.cancel,
            );
            if recorded.is_some() {
                return Ok(recorded);
            }
        }
        Err(TakerError::General("offer sync is stopping".into()))
    }

    /// Spawns worker threads that fetch offers from makers and update the offerbook
    /// as each result arrives. Workers leave `queue` alone once the budget has
    /// `expired`. Returns join handles.
    fn spawn_offer_workers(
        &self,
        queue: &Arc<Mutex<std::vec::IntoIter<DuePoll>>>,
        network: Network,
        workers: usize,
        expired: impl Fn() -> bool + Clone + Send + 'static,
    ) -> Result<Vec<JoinHandle<()>>, TakerError> {
        let queued = lock_debug!(queue.lock())
            .map_err(|_| TakerError::General("offer poll queue lock poisoned".into()))?
            .len();
        let workers = workers.min(queued);

        let offerbook = self.offerbook.clone();
        let socks_port = self.socks_port;
        let connector = self.backend.clone();
        let shutdown = self.cancel.clone();

        let mut handles = Vec::with_capacity(workers);

        for i in 0..workers {
            let queue = Arc::clone(queue);
            let offerbook = offerbook.clone();
            let connector = connector.clone();
            let shutdown = shutdown.clone();
            let expired = expired.clone();

            let handle = match Builder::new()
                .name(format!("offer-fetch-worker-{i}"))
                .spawn(move || {
                    // Connecting to the backend can retry for minutes.
                    if expired() {
                        return;
                    }
                    // Electrum's client is fully synchronous: two workers calling
                    // it at once can wedge it and hang taker shutdown forever.
                    // Each worker gets its own connection.
                    let connected =
                        Self::backend_call(&connector, &shutdown, BackendConnector::connect);
                    let backend = match connected.and_then(|backend| Ok(backend?)) {
                        Ok(b) => Arc::new(Mutex::new(Arc::new(b))),
                        Err(e) => {
                            log::warn!(
                                "offer-fetch-worker-{i}: backend connect failed: {e:?}; skipping this cycle"
                            );
                            return;
                        }
                    };
                    loop {
                        if shutdown.load(Ordering::Relaxed) {
                            break;
                        }
                        let (addr, start) = {
                            let Ok(mut guard) = lock_debug!(queue.lock()) else {
                                break;
                            };
                            let Ok(mut book) = lock_debug!(offerbook.inner.write()) else {
                                log::error!("offerbook lock poisoned; ending the offer polls");
                                break;
                            };
                            // Waiting for the locks may have used up the budget. The
                            // makers still queued are then deferred.
                            if expired() {
                                break;
                            }
                            let Some((addr, generation)) = guard.next() else {
                                break;
                            };
                            let ticket = PollTicket::Generation(generation);
                            // `None`: removed, replaced or polled while it waited.
                            let Some(start) = book.begin_poll(&addr, ticket) else {
                                continue;
                            };
                            (addr, start)
                        };

                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or(Duration::ZERO)
                            .as_secs();

                        let _ = Self::fetch_and_record_one(
                            addr,
                            start,
                            socks_port,
                            network,
                            &backend,
                            &offerbook,
                            now,
                            &shutdown,
                        );
                    }
                }) {
                Ok(handle) => handle,
                Err(e) => {
                    self.cancel.store(true, Ordering::Relaxed);
                    Self::join_offer_workers(handles);
                    return Err(TakerError::General(format!(
                        "failed to spawn offer-fetch-worker: {e}"
                    )));
                }
            };

            handles.push(handle);
        }

        Ok(handles)
    }

    /// Joins every fetch worker so partial startup and normal polling share cleanup.
    fn join_offer_workers(handles: Vec<JoinHandle<()>>) {
        for handle in handles {
            let thread = handle.thread().clone();
            crate::utill::log_shutdown_join_start("offer_sync", &thread);
            let result = handle.join();
            crate::utill::log_shutdown_join_done(
                "offer_sync",
                &thread,
                if result.is_ok() { "ok" } else { "panic" },
            );
        }
    }

    /// Starts the offerbook service: one thread answers commands, one runs the
    /// sync cycles and one runs manual polls, so a slow backend or maker never
    /// holds up a command.
    pub fn start(self) -> Result<OfferSyncHandle, TakerError> {
        let shutdown = self.shutdown.clone();
        let offerbook = self.offerbook.clone();
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (sync_tx, sync_rx) = mpsc::channel();
        let (poll_tx, poll_rx) = mpsc::channel();
        let (started_tx, started) = mpsc::channel();

        // If a later spawn fails, its dropped sender ends the earlier threads.
        let service = Arc::new(self);
        let poller = service.clone();
        let polls = Self::spawn_service_thread("offer-sync-poll", move || {
            poller.run_manual_polls(poll_rx)
        })?;
        let syncer = service.clone();
        let cycles = Self::spawn_service_thread("offer-sync-cycle", move || {
            // The first sync must not run if `start` is about to fail.
            if started.recv().is_ok() {
                syncer.run_cycles(sync_rx);
            }
        })?;
        let join = Self::spawn_service_thread("offer-sync-service", move || {
            log::info!("Offer sync service started");
            let stop = service.serve_commands(cmd_rx, sync_tx, poll_tx);
            // Both threads drop what is queued, stop waiting for the backend and
            // cut off their maker downloads.
            Self::join_offer_workers(vec![cycles, polls]);
            if let Some(stop) = stop {
                log::info!("Offer sync stopped for a test");
                let _ = stop.send(());
            }
            log::debug!("Offer sync service stopped");
        })?;
        let _ = started_tx.send(());

        Ok(OfferSyncHandle {
            shutdown,
            join: Some(join),
            cmd_tx,
            offerbook,
        })
    }

    fn spawn_service_thread(
        name: &str,
        run: impl FnOnce() + Send + 'static,
    ) -> Result<JoinHandle<()>, TakerError> {
        Builder::new()
            .name(name.to_string())
            .spawn(run)
            .map_err(|e| TakerError::General(format!("failed to spawn {name}: {e}")))
    }

    /// Answers commands until shutdown, `cancel` or a test `Stop`, which is returned
    /// unacked so the caller can first join the other threads, cancelled here.
    /// Returning drops all three channels: nothing behind the `Stop` runs, and
    /// its callers fail at once.
    fn serve_commands(
        &self,
        commands: mpsc::Receiver<SyncCommand>,
        syncs: mpsc::Sender<mpsc::Sender<()>>,
        polls: mpsc::Sender<ManualPoll>,
    ) -> Option<mpsc::Sender<()>> {
        let stop = loop {
            if self.shutdown.load(Ordering::Relaxed) || self.cancel.load(Ordering::Relaxed) {
                break None;
            }
            match commands.recv_timeout(SHUTDOWN_CHECK_INTERVAL) {
                Ok(SyncCommand::SyncNow(done)) => {
                    log::info!("Manual offerbook sync requested");
                    let _ = syncs.send(done);
                }
                Ok(SyncCommand::PollMaker { address, done }) => {
                    log::info!("Manual maker poll requested: {address}");
                    self.admit_poll(address, done, &polls);
                }
                Ok(SyncCommand::RemoveMaker { address, done }) => {
                    log::info!("Manual maker removal requested: {address}");
                    let _ = done.send(self.offerbook.remove(&address));
                }
                #[cfg(feature = "integration-test")]
                Ok(SyncCommand::Stop(done)) => break Some(done),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break None,
            }
        };
        self.cancel.store(true, Ordering::Relaxed);
        stop
    }

    /// Runs a sync every `OFFER_SYNC_INTERVAL`, or as soon as one is requested,
    /// until the service stops or `requests` is closed and empty.
    fn run_cycles(&self, requests: mpsc::Receiver<mpsc::Sender<()>>) {
        let mut requested: Option<mpsc::Sender<()>> = None;
        while !self.cancel.load(Ordering::Relaxed) {
            log::info!("Running offerbook sync");
            if let Err(e) = self.run_once(Instant::now) {
                log::warn!("Offer sync iteration failed: {e:?}");
            }
            log::debug!("Running offerbook sync completed");
            if let Some(done) = requested.take() {
                // Requests that arrived during a requested sync share its result.
                for done in std::iter::once(done).chain(requests.try_iter()) {
                    let _ = done.send(());
                }
            }

            let next_sync = Instant::now() + OFFER_SYNC_INTERVAL;
            while !self.cancel.load(Ordering::Relaxed) && Instant::now() < next_sync {
                match requests.recv_timeout(SHUTDOWN_CHECK_INTERVAL) {
                    Ok(done) => {
                        self.wait_for_discovery(&self.cancel);
                        requested = Some(done);
                        break;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                }
            }
        }
        // Stopping trumps a requested sync, but its caller must not fail for it.
        for done in requested.into_iter().chain(requests.try_iter()) {
            let _ = done.send(());
        }
    }

    /// Waits up to DISCOVERY_WAIT_MAX for initial Nostr EOSE before running a manual sync.
    fn wait_for_discovery(&self, shutdown_flag: &AtomicBool) {
        if self.initial_sync_complete.load(Ordering::SeqCst) {
            return;
        }

        let wait_start = std::time::Instant::now();
        while !self.initial_sync_complete.load(Ordering::SeqCst)
            && !shutdown_flag.load(Ordering::Relaxed)
        {
            if wait_start.elapsed() >= DISCOVERY_WAIT_MAX {
                log::warn!(
                    "Initial Nostr discovery did not complete in {:?}; proceeding with manual sync",
                    DISCOVERY_WAIT_MAX
                );
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// Why an offer poll failed. Only `Proven` warrants a ban; `BackendDown` is ours
/// and is retried without penalty.
#[derive(Debug)]
enum OfferCheckError {
    /// The backend did not answer, or this process could not run the download,
    /// so the maker is not judged at all.
    BackendDown(TakerError),
    /// Something the maker can recover from.
    Lifecycle(UnavailableReason, TakerError),
    /// Something the maker is proven to have done.
    Proven(BanReason, TakerError),
}

/// Splits a failed bond check into what a maker recovers from and what it is
/// proven to have forged. An error we did not anticipate proves nothing.
fn classify_bond_failure(error: WalletError) -> OfferCheckError {
    use FidelityError::*;

    if matches!(
        &error,
        WalletError::Fidelity(
            WrongScriptType
                | BondDoesNotExist
                | InvalidCertHash
                | InvalidCertSignature
                | BondPubkeyMismatch
                | BondAmountMismatch { .. }
        )
    ) {
        return OfferCheckError::Proven(BanReason::InvalidFidelityProof, TakerError::Wallet(error));
    }

    let reason = match &error {
        WalletError::Fidelity(BondLocktimeExpired) => UnavailableReason::BondExpired,
        WalletError::Fidelity(BondUncomfirmed) => UnavailableReason::BondUnconfirmed,
        _ => UnavailableReason::BondUnverified,
    };
    OfferCheckError::Lifecycle(reason, TakerError::Wallet(error))
}

/// Checks the bond a maker proves against the bonds discovery found for it.
/// `None` means discovery knows no bond for this maker, as for a manual entry.
fn ensure_announced_outpoint_matches(
    expected_bonds: Option<&[OutPoint]>,
    offered_outpoint: OutPoint,
) -> Result<(), OfferCheckError> {
    if let Some(expected) = expected_bonds {
        if !expected.contains(&offered_outpoint) {
            return Err(OfferCheckError::Lifecycle(
                UnavailableReason::BondUnverified,
                TakerError::General(format!(
                    "Maker offered fidelity bond {offered_outpoint}, but discovery announced {expected:?}"
                )),
            ));
        }
    }
    Ok(())
}

/// Verifies a fidelity proof against the blockchain, returning the height our
/// own backend confirmed the bond at.
fn verify_fidelity_with_backend(
    blockchain: &AnyBlockchain,
    proof: &FidelityProof,
    onion_addr: &str,
    expected_bonds: Option<&[OutPoint]>,
    tweakable_point: &bitcoin::PublicKey,
    tweak_chain_code: &bitcoin::bip32::ChainCode,
) -> Result<u32, OfferCheckError> {
    let backend_down = |e: WalletError| OfferCheckError::BackendDown(TakerError::Wallet(e));
    ensure_announced_outpoint_matches(expected_bonds, proof.bond.outpoint)?;

    let txid = proof.bond.outpoint.txid;
    let vout = proof.bond.outpoint.vout;
    // A bond the backend has definitely never seen is not an outage: treating it
    // as one would retry a fake bond forever and shield it from pruning.
    let transaction = blockchain
        .get_raw_transaction(&txid, None)
        .map_err(|e| match blockchain.is_tx_unknown(&txid) {
            Ok(true) => {
                OfferCheckError::Lifecycle(UnavailableReason::BondUnverified, TakerError::Wallet(e))
            }
            _ => backend_down(e),
        })?;
    let current_height = blockchain.get_block_count().map_err(backend_down)?;
    let confirmation_height = blockchain
        .tx_block_height(&txid)
        .map_err(backend_down)?
        .ok_or_else(|| {
            OfferCheckError::Lifecycle(
                UnavailableReason::BondUnconfirmed,
                TakerError::General(format!(
                    "Fidelity bond transaction {txid} is not yet confirmed"
                )),
            )
        })? as u32;

    verify_fidelity_checks(
        proof,
        onion_addr,
        transaction,
        current_height,
        confirmation_height,
        tweakable_point,
        tweak_chain_code,
    )
    .map_err(classify_bond_failure)?;

    // The bond is genuine and its locktime has not passed, so consensus forbids
    // spending it. A missing output here means the chain moved under us.
    if blockchain
        .get_tx_out(&txid, vout, Some(true))
        .map_err(backend_down)?
        .is_none()
    {
        return Err(OfferCheckError::Lifecycle(
            UnavailableReason::BondReorged,
            TakerError::General(format!("Fidelity bond output {txid}:{vout} is gone")),
        ));
    }

    Ok(confirmation_height)
}

/// Minimal record retained after a stale maker is removed from the visible book.
/// It prevents the unchanged registry record from recreating the maker on every
/// sync cycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SuppressedMaker {
    fidelity_outpoint: Option<OutPoint>,
    fidelity_expiry_height: Option<u32>,
    /// The state the maker had when it was hidden, restored on rediscovery so
    /// suppression cannot launder a ban or reset a run of failures. Pruning
    /// skips banned makers, so only a migrated record holds a ban here.
    #[serde(default)]
    state: Option<MakerState>,
    /// The old sticky violation flag, read once at load and never written back.
    #[serde(default, rename = "proven_violation", skip_serializing)]
    legacy_proven_violation: bool,
    /// See [`MakerOfferCandidate::recovery_bond`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_bond: Option<RecoveryBond>,
    retry_after_ts: u64,
}

/// Poll bookkeeping of one visible maker.
#[derive(Debug, Default, Clone, Copy)]
struct EntryPolls {
    /// The generation at which the entry was inserted. It tells a maker that
    /// was removed and added back from the entry it replaced.
    inserted: u64,
    /// The generation of the last poll start or recorded result, or of the
    /// insertion. A poll records its result only if its own generation is still
    /// the latest.
    latest: u64,
    /// Manual polls queued or running. The entry is not pruned under them.
    manual: usize,
}

/// Persisted offerbook containing visible maker candidates and compact stale-maker
/// suppression records.
#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct OfferBook {
    pub(super) makers: Vec<MakerOfferCandidate>,

    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    suppressed_makers: HashMap<MakerAddress, SuppressedMaker>,

    /// Makers that answered a Hello listing BIP324 over BIP324. Nothing
    /// removes an address: not a later Hello without the name, pruning,
    /// rediscovery or removal. Such a maker is never reached in plaintext
    /// again, and one that stops serving BIP324 stays unreachable.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    bip324_makers: BTreeSet<MakerAddress>,

    /// Whether `bip324_makers` gained an address no write has saved yet.
    #[serde(skip)]
    bip324_unsaved: bool,

    /// Addresses whose live discovered bonds disagree with each other or with
    /// the cached bond. Rebuilt on every sync, which keeps a disputed bond
    /// whose check failed. Never persisted.
    #[serde(skip)]
    contested: HashMap<MakerAddress, LiveBonds>,

    /// Poll bookkeeping per visible maker, forgotten when it is evicted. A maker
    /// loaded from disk has none until its first poll.
    #[serde(skip)]
    polls: HashMap<MakerAddress, EntryPolls>,

    /// The newest generation given to any address. One counter for all makes
    /// generations comparable: the lowest belongs to whoever waited longest.
    #[serde(skip)]
    last_generation: u64,
}

impl OfferBook {
    /// The poll bookkeeping of `address`; all zero if nothing is recorded.
    fn entry_polls(&self, address: &MakerAddress) -> EntryPolls {
        self.polls.get(address).copied().unwrap_or_default()
    }

    /// Gives `address` a new generation, making any poll in flight or due for
    /// it stale.
    fn advance_generation(&mut self, address: &MakerAddress) -> u64 {
        self.last_generation += 1;
        self.polls.entry(address.clone()).or_default().latest = self.last_generation;
        self.last_generation
    }

    /// Starts a poll of `address`, making any other in flight for it stale.
    /// `None` if its entry is gone or no longer matches `ticket`.
    fn begin_poll(&mut self, address: &MakerAddress, ticket: PollTicket) -> Option<PollStart> {
        let polls = self.entry_polls(address);
        let current = match ticket {
            PollTicket::Inserted(inserted) => polls.inserted == inserted,
            PollTicket::Generation(generation) => polls.latest == generation,
        };
        if !current || !self.makers.iter().any(|m| &m.address == address) {
            return None;
        }
        Some(PollStart {
            generation: self.advance_generation(address),
            expected_bonds: self.expected_bonds(address),
            identity: self.identity(address),
        })
    }

    /// Counts a manual poll of `address`, which shields it from pruning until
    /// [`Self::finish_manual_poll`]. Returns the insertion id of its entry.
    fn add_manual_poll(&mut self, address: &MakerAddress) -> u64 {
        let polls = self.polls.entry(address.clone()).or_default();
        polls.manual += 1;
        polls.inserted
    }

    /// Ends a manual poll, unless its entry was removed or replaced meanwhile.
    fn finish_manual_poll(&mut self, address: &MakerAddress, inserted: u64) {
        if let Some(polls) = self.polls.get_mut(address) {
            if polls.inserted == inserted {
                polls.manual = polls.manual.saturating_sub(1);
            }
        }
    }

    /// Drops the poll bookkeeping of makers no longer in the visible book.
    fn forget_evicted_polls(&mut self) {
        let visible: HashSet<_> = self.makers.iter().map(|m| &m.address).collect();
        self.polls.retain(|address, _| visible.contains(address));
    }

    /// Admits makers from the live discovered bonds.
    ///
    /// Discovery cannot tell which of several claims on one address is the
    /// maker's own: anyone can confirm a transaction naming any onion. So a
    /// disputed address is never removed on discovery alone. Its maker is
    /// polled, and the bond its own signed proof names becomes the cached one.
    ///
    /// `unchecked` are the bonds whose output check failed. One that was already
    /// disputed, or is a recovery bond, can still be proven, but admits no maker
    /// without a live bond.
    fn apply_live_candidates(
        &mut self,
        live: &HashMap<MakerAddress, LiveBonds>,
        unchecked: &[(MakerAddress, OutPoint)],
        now_ts: u64,
    ) -> bool {
        // A failed check does not show a disputed bond is gone. Forgetting it
        // would refuse the maker that proves it. After a restart only a saved
        // recovery bond still shows the dispute.
        let disputed = std::mem::take(&mut self.contested);
        let mut claims = live.clone();
        for (address, outpoint) in unchecked {
            let known = disputed.get(address).and_then(|bonds| bonds.get(outpoint));
            let recovery = match self.makers.iter().find(|m| &m.address == address) {
                Some(maker) => maker.recovery_bond,
                None => self
                    .suppressed_makers
                    .get(address)
                    .and_then(|suppressed| suppressed.recovery_bond),
            }
            .filter(|(bond, _)| bond == outpoint);
            if let Some(expiry) = known.copied().or(recovery.map(|(_, expiry)| expiry)) {
                let bonds = claims.entry(address.clone()).or_default();
                bonds.insert(*outpoint, expiry);
            }
        }
        let mut changed = false;
        for (address, bonds) in &claims {
            let Some(live_bonds) = live.get(address) else {
                self.contested.insert(address.clone(), bonds.clone());
                continue;
            };
            let cached = self
                .makers
                .iter()
                .find(|m| &m.address == address)
                .and_then(|m| m.fidelity_outpoint);
            let undisputed = match bonds.first_key_value() {
                Some((&outpoint, &expiry))
                    if bonds.len() == 1 && cached.is_none_or(|c| c == outpoint) =>
                {
                    Some((outpoint, expiry))
                }
                _ => None,
            };
            if let Some((outpoint, expiry)) = undisputed {
                changed |= self.upsert_discovered(address.clone(), Some(outpoint), expiry, now_ts);
                continue;
            }

            log::warn!(
                "Maker {address} has disputed fidelity claims {:?}; its own proof decides",
                bonds.keys().collect::<Vec<_>>()
            );
            self.contested.insert(address.clone(), bonds.clone());
            // A new entry needs some discovered bond to tie it to the registry
            // until a proof replaces it. Admit it by the one it was suppressed
            // with, so the dispute cannot skip that cooldown.
            let seed = self
                .suppressed_makers
                .get(address)
                .and_then(|suppressed| {
                    let recovery = suppressed.recovery_bond.map(|(outpoint, _)| outpoint);
                    let bond = suppressed.fidelity_outpoint.into_iter();
                    bond.chain(recovery)
                        .find(|outpoint| bonds.contains_key(outpoint))
                })
                .or_else(|| live_bonds.keys().next().copied());
            if let Some(outpoint) = seed {
                let expiry = bonds.get(&outpoint).copied().flatten();
                let upserted =
                    self.upsert_discovered(address.clone(), Some(outpoint), expiry, now_ts);
                changed |= upserted;
                // An unchecked bond may turn out spent, which would drop the entry
                // and its failures. Tie it to a live one instead, which may not be
                // the maker's own, and keep the original beside it.
                if upserted && !live_bonds.contains_key(&outpoint) {
                    let maker = self.makers.iter_mut().find(|m| &m.address == address);
                    if let (Some(maker), Some((&live, &live_expiry))) =
                        (maker, live_bonds.first_key_value())
                    {
                        maker.recovery_bond.get_or_insert((outpoint, expiry));
                        maker.fidelity_outpoint = Some(live);
                        maker.fidelity_expiry_height = live_expiry;
                    }
                }
            }
        }
        changed
    }

    /// The bonds a maker may prove, sorted: its cached bond, its recovery bond
    /// and any of its disputed claims. `None` accepts any bond, as for a manual
    /// entry.
    fn expected_bonds(&self, address: &MakerAddress) -> Option<Vec<OutPoint>> {
        let maker = self.makers.iter().find(|m| &m.address == address);
        let cached = maker.and_then(|m| m.fidelity_outpoint);
        let recovery = maker.and_then(|m| m.recovery_bond);
        let mut expected: Vec<OutPoint> = match self.contested.get(address) {
            Some(bonds) => bonds.keys().copied().collect(),
            None => vec![cached?],
        };
        // A saved bond can be missing from one sync, when its output check
        // failed or its announcement has not arrived yet. A lone forged claim
        // must not make the maker's proof of it fail meanwhile.
        expected.extend(cached.into_iter().chain(recovery.map(|(bond, _)| bond)));
        // A poll is stale if this list changed, so its order must not vary.
        expected.sort_unstable();
        expected.dedup();
        Some(expected)
    }

    /// Caches the disputed or recovery bond a maker proved as its own.
    fn adopt_proven_bond(&mut self, address: &MakerAddress, outpoint: OutPoint) {
        let claimed = self
            .contested
            .get(address)
            .and_then(|bonds| bonds.get(&outpoint))
            .copied();
        if let Some(maker) = self
            .makers
            .iter_mut()
            .find(|m| &m.address == address && !matches!(m.state, MakerState::Banned(_)))
        {
            let recovery = maker.recovery_bond.filter(|(bond, _)| *bond == outpoint);
            let Some(expiry) = claimed.or(recovery.map(|(_, expiry)| expiry)) else {
                return;
            };
            maker.fidelity_outpoint = Some(outpoint);
            if expiry.is_some() {
                maker.fidelity_expiry_height = expiry;
            }
        }
    }

    fn retain_valid_addresses(&mut self) -> usize {
        let before = self.makers.len() + self.suppressed_makers.len();
        self.makers
            .retain(|maker| is_valid_maker_address(&maker.address.0));
        self.suppressed_makers
            .retain(|address, _| is_valid_maker_address(&address.0));
        before - (self.makers.len() + self.suppressed_makers.len())
    }

    /// Adds a maker learned through discovery. An active candidate rejects a new
    /// bond until its old outpoint is removed. A suppressed maker is admitted
    /// immediately for a new bond, or retried after cooldown for the same bond.
    fn upsert_discovered(
        &mut self,
        address: MakerAddress,
        fidelity_outpoint: Option<OutPoint>,
        fidelity_expiry_height: Option<u32>,
        now_ts: u64,
    ) -> bool {
        if let Some(existing) = self.makers.iter_mut().find(|m| m.address == address) {
            let mut changed = false;
            if let Some(outpoint) = fidelity_outpoint {
                if existing
                    .fidelity_outpoint
                    .is_some_and(|current| current != outpoint)
                {
                    return false;
                }
                if existing.fidelity_outpoint.is_none() {
                    existing.fidelity_outpoint = Some(outpoint);
                    changed = true;
                }
            }
            if let Some(expiry_height) = fidelity_expiry_height {
                if existing.fidelity_expiry_height != Some(expiry_height) {
                    existing.fidelity_expiry_height = Some(expiry_height);
                    changed = true;
                }
            }
            return changed;
        }

        let recovery_probe = match self.suppressed_makers.get(&address) {
            Some(suppressed) => {
                let bond_changed = matches!(
                    (suppressed.fidelity_outpoint, fidelity_outpoint),
                    (Some(previous), Some(current)) if previous != current
                        && suppressed.recovery_bond.is_none_or(|(bond, _)| bond != current)
                );
                if !bond_changed && now_ts < suppressed.retry_after_ts {
                    return false;
                }
                !bond_changed
            }
            None => false,
        };

        let suppressed = self.suppressed_makers.remove(&address);
        let recovery_bond = suppressed
            .as_ref()
            .and_then(|suppressed| suppressed.recovery_bond)
            .filter(|(bond, _)| recovery_probe && fidelity_outpoint != Some(*bond));
        let restored = suppressed.and_then(|suppressed| suppressed.state);
        let first_seen_ts = if recovery_probe {
            // A recovery attempt gets one probe. If it fails, this deliberately
            // old timestamp returns it to suppression on the following cycle.
            now_ts.saturating_sub(STALE_MAKER_AGE.as_secs())
        } else {
            now_ts
        };
        self.insert_candidate(
            address,
            fidelity_outpoint,
            fidelity_expiry_height,
            first_seen_ts,
            restored,
        );
        if let Some(maker) = self.makers.last_mut() {
            maker.recovery_bond = recovery_bond;
        }
        true
    }

    /// Adds a maker for an explicit user-requested poll, bypassing suppression
    /// without discarding the evidence needed if the recovery attempt fails.
    fn upsert_for_poll(&mut self, address: MakerAddress, now_ts: u64) -> bool {
        let suppressed = self.suppressed_makers.remove(&address);
        if self.makers.iter().any(|m| m.address == address) {
            return suppressed.is_some();
        }

        let (outpoint, expiry_height, restored, recovery_bond) = suppressed
            .map(|maker| {
                (
                    maker.fidelity_outpoint,
                    maker.fidelity_expiry_height,
                    maker.state,
                    maker.recovery_bond,
                )
            })
            .unwrap_or_default();
        self.insert_candidate(address, outpoint, expiry_height, now_ts, restored);
        if let Some(maker) = self.makers.last_mut() {
            maker.recovery_bond = recovery_bond;
        }
        true
    }

    fn insert_candidate(
        &mut self,
        address: MakerAddress,
        fidelity_outpoint: Option<OutPoint>,
        fidelity_expiry_height: Option<u32>,
        first_seen_ts: u64,
        restored: Option<MakerState>,
    ) {
        // This record carries no offer, so a restored `Good` would claim
        // something it cannot show. Only a ban or a failure run survives.
        let state = match restored {
            Some(MakerState::Banned(ban)) => MakerState::Banned(ban),
            Some(MakerState::Unavailable(unavailable)) => MakerState::Unavailable(unavailable),
            _ => MakerState::Unavailable(UnavailableState {
                reason: UnavailableReason::AwaitingOffer,
                since_ts: Some(first_seen_ts),
                last_attempt_ts: None,
                attempts: 0,
            }),
        };
        // A sync may have dropped the old entry for a spent bond. A poll of that
        // entry must not be recorded on this one.
        self.last_generation += 1;
        self.polls.insert(
            address.clone(),
            EntryPolls {
                inserted: self.last_generation,
                latest: self.last_generation,
                manual: 0,
            },
        );
        self.makers.push(MakerOfferCandidate {
            address,
            fidelity_outpoint,
            fidelity_expiry_height,
            offer: None,
            state,
            legacy_proven_violation: false,
            recovery_bond: None,
            protocol: None,
            features: Vec::new(),
            last_offer_update_ts: None,
            first_seen_ts: Some(first_seen_ts),
            backend_retry_pending: false,
            next_offer_check_ts: None,
        });
    }

    /// Removes makers whose last successful offer is at least two days old.
    /// Never-successful makers use their first-seen timestamp as the age anchor.
    fn prune_stale_makers(&mut self, now_ts: u64) -> usize {
        let before = self.makers.len();
        let suppressed_makers = &mut self.suppressed_makers;
        let polls = &self.polls;

        self.makers.retain(|maker| {
            // Hiding a ban would drop the one record that keeps a proven cheat
            // out of every route.
            if matches!(maker.state, MakerState::Banned(_)) {
                return true;
            }

            let age_anchor = maker.last_offer_update_ts.or(maker.first_seen_ts);
            let manual_poll = polls.get(&maker.address).is_some_and(|p| p.manual > 0);
            let stale = !maker.backend_retry_pending
                && !manual_poll
                && age_anchor.is_some_and(|timestamp| {
                    now_ts.saturating_sub(timestamp) >= STALE_MAKER_AGE.as_secs()
                });

            if stale {
                suppressed_makers.insert(
                    maker.address.clone(),
                    SuppressedMaker {
                        fidelity_outpoint: maker.fidelity_outpoint,
                        fidelity_expiry_height: maker.fidelity_expiry_height,
                        state: Some(maker.state.clone()),
                        legacy_proven_violation: false,
                        recovery_bond: maker.recovery_bond,
                        retry_after_ts: now_ts.saturating_add(STALE_MAKER_AGE.as_secs()),
                    },
                );
            }

            !stale
        });

        before - self.makers.len()
    }

    /// Drops suppression records once their fidelity bond can no longer be a
    /// discovery source, or ties them back to their recovery bond. Bans and
    /// records without known expiry remain. Returns how many records changed.
    fn prune_expired_suppressions(&mut self, current_height: u32) -> usize {
        if current_height == 0 {
            return 0;
        }

        let mut changed = 0;
        let unexpired = |expiry: Option<u32>| expiry.is_none_or(|expiry| expiry > current_height);
        self.suppressed_makers.retain(|_, suppressed| {
            if matches!(suppressed.state, Some(MakerState::Banned(_)))
                || unexpired(suppressed.fidelity_expiry_height)
            {
                return true;
            }
            changed += 1;
            restore_recovery_bond(
                &mut suppressed.fidelity_outpoint,
                &mut suppressed.fidelity_expiry_height,
                suppressed.recovery_bond,
            ) && unexpired(suppressed.fidelity_expiry_height)
        });
        changed
    }

    /// Backfills the first-seen timestamp added with stale-maker pruning. For
    /// old never-successful records, the scheduled retry gives a conservative
    /// approximation of when the previous attempt occurred.
    fn backfill_first_seen_timestamps(&mut self, now_ts: u64) -> bool {
        let mut changed = false;
        for maker in &mut self.makers {
            if maker.first_seen_ts.is_some() {
                continue;
            }

            let inferred = maker
                .last_offer_update_ts
                .or_else(|| {
                    maker.next_offer_check_ts.map(|next_check| {
                        next_check
                            .saturating_sub(UNRESPONSIVE_MAKER_BACKOFF_STEP.as_secs())
                            .min(now_ts)
                    })
                })
                .unwrap_or(now_ts);
            maker.first_seen_ts = Some(inferred);
            changed = true;
        }
        changed
    }

    /// Drops a spent bond, and every record with no other bond to fall back to,
    /// bans excepted. Returns whether anything changed.
    fn remove_fidelity_outpoint(&mut self, outpoint: OutPoint) -> bool {
        let mut changed = false;
        // Returns whether the record stays.
        let mut drop_bond = |bond: &mut Option<OutPoint>,
                             expiry_height: &mut Option<u32>,
                             recovery: &mut Option<RecoveryBond>| {
            if recovery.is_some_and(|(spent, _)| spent == outpoint) {
                *recovery = None;
                changed = true;
            }
            if *bond != Some(outpoint) {
                return true;
            }
            changed = true;
            restore_recovery_bond(bond, expiry_height, *recovery)
        };
        self.makers.retain_mut(|maker| {
            matches!(maker.state, MakerState::Banned(_))
                || drop_bond(
                    &mut maker.fidelity_outpoint,
                    &mut maker.fidelity_expiry_height,
                    &mut maker.recovery_bond,
                )
        });
        self.suppressed_makers.retain(|_, maker| {
            matches!(maker.state, Some(MakerState::Banned(_)))
                || drop_bond(
                    &mut maker.fidelity_outpoint,
                    &mut maker.fidelity_expiry_height,
                    &mut maker.recovery_bond,
                )
        });
        changed
    }

    /// Converts records written before makers had a ban state. The old flag
    /// kept no time of its own, so the ban is stamped at migration.
    fn migrate_legacy_states(&mut self, now_ts: u64) -> bool {
        let ban = BanRecord {
            reason: BanReason::LegacyProvenViolation,
            recorded_at_ts: now_ts,
        };

        let mut changed = false;
        for maker in &mut self.makers {
            if maker.legacy_proven_violation {
                maker.legacy_proven_violation = false;
                maker.state = MakerState::Banned(ban.clone());
                changed = true;
            }
        }
        for suppressed in self.suppressed_makers.values_mut() {
            if suppressed.legacy_proven_violation {
                suppressed.legacy_proven_violation = false;
                suppressed.state = Some(MakerState::Banned(ban.clone()));
                changed = true;
            }
        }
        changed
    }

    pub(crate) fn mark_success(
        &mut self,
        address: &MakerAddress,
        offer: Offer,
        protocol: MakerProtocol,
        features: Vec<String>,
        now_ts: u64,
    ) {
        self.learn_transport(address, &features);
        if let Some(m) = self.makers.iter_mut().find(|m| &m.address == address) {
            m.mark_success(offer, protocol, features, now_ts);
        }
    }

    fn mark_failure(&mut self, address: &MakerAddress, reason: UnavailableReason, now_ts: u64) {
        if let Some(m) = self.makers.iter_mut().find(|m| &m.address == address) {
            m.mark_failure(reason, now_ts);
        }
    }

    /// Scores a failed offer poll unless the failure was on our side. A local
    /// outage schedules a non-penalizing retry and protects a stale recovery
    /// candidate from pruning until that retry is attempted.
    fn record_offer_failure(&mut self, address: &MakerAddress, err: &OfferCheckError, now_ts: u64) {
        match err {
            OfferCheckError::Proven(reason, e) => {
                log::warn!("Banning {address} for {reason:?}: {e:?}");
                self.ban(address, reason.clone(), now_ts);
            }
            OfferCheckError::Lifecycle(reason, e) => {
                log::warn!("Offer check failed for {address} with {reason:?}: {e:?}");
                self.mark_failure(address, reason.clone(), now_ts);
            }
            OfferCheckError::BackendDown(e) => {
                let retry_at = now_ts.saturating_add(OFFER_SYNC_INTERVAL.as_secs());
                if let Some(maker) = self
                    .makers
                    .iter_mut()
                    .find(|m| &m.address == address && !matches!(m.state, MakerState::Banned(_)))
                {
                    maker.backend_retry_pending = true;
                    maker.next_offer_check_ts = Some(retry_at);
                }
                log::warn!("Maker {address} was not checked; retrying at {retry_at}: {e:?}");
            }
        }
    }

    /// Makers due for a poll, the longest waiting first, so a cycle that runs out
    /// of time does not skip the same makers every time.
    fn makers_to_poll(
        &self,
        now_ts: u64,
        live_candidates: &HashMap<MakerAddress, LiveBonds>,
    ) -> Vec<MakerAddress> {
        let mut due: Vec<_> = self
            .makers
            .iter()
            .filter(|m| !matches!(m.state, MakerState::Banned(_)))
            .filter(|m| match m.fidelity_outpoint {
                None => true,
                // A disputed maker stays due when no bond could be checked, so an
                // outage defers its poll instead of letting it be pruned.
                Some(outpoint) => {
                    self.contested.contains_key(&m.address)
                        || live_candidates
                            .get(&m.address)
                            .is_some_and(|bonds| bonds.contains_key(&outpoint))
                }
            })
            .filter(|m| match m.next_offer_check_ts {
                Some(next_ts) => now_ts >= next_ts,
                None => true,
            })
            .filter(|m| match m.last_offer_update_ts {
                Some(last_ts) => {
                    now_ts.saturating_sub(last_ts) >= OFFER_MAX_AGE_BEFORE_REFRESH.as_secs()
                }
                None => true,
            })
            .map(|m| m.address.clone())
            .collect();
        due.sort_by_key(|address| self.entry_polls(address).latest);
        due
    }

    /// Bans a maker. The first ban wins, so a later violation cannot overwrite
    /// the reason we originally proved.
    fn ban(&mut self, address: &MakerAddress, reason: BanReason, now_ts: u64) {
        let Some(maker) = self.makers.iter_mut().find(|m| &m.address == address) else {
            return;
        };
        if matches!(maker.state, MakerState::Banned(_)) {
            return;
        }

        #[cfg(debug_assertions)]
        log::debug!(
            "[MAKER_STATE] Source: taker::offers::OfferBook::ban | Address: {} | State: {:?} -> Banned({reason:?})",
            maker.address,
            maker.state
        );
        maker.state = MakerState::Banned(BanRecord {
            reason,
            recorded_at_ts: now_ts,
        });
        maker.backend_retry_pending = false;
    }

    /// Gets all active (good) offers for a given protocol.
    /// Makers are included for both Legacy and Taproot requests.
    fn active_makers(&self, protocol: &MakerProtocol) -> Vec<OfferAndAddress> {
        let mut result: Vec<_> = self
            .makers
            .iter()
            .filter(|m| m.state == MakerState::Good)
            .filter(|m| {
                m.protocol
                    .as_ref()
                    .map(|p| p.supports(protocol))
                    .unwrap_or(false)
            })
            .filter_map(|m| m.as_offer_and_address())
            .collect();
        result.sort_by(|a, b| a.address.cmp(&b.address));
        result
    }

    fn good_makers(&self) -> Vec<OfferAndAddress> {
        self.makers
            .iter()
            .filter(|m| !matches!(m.state, MakerState::Banned(_)))
            .filter_map(|m| m.as_offer_and_address())
            .collect()
    }

    /// Gets all offers.
    pub fn all_makers(&self) -> Vec<MakerOfferCandidate> {
        self.makers.to_vec()
    }

    /// The tweakable key of the offer last stored for `address`, if any.
    fn identity(&self, address: &MakerAddress) -> Option<bitcoin::PublicKey> {
        self.makers
            .iter()
            .find(|m| &m.address == address)
            .and_then(|m| m.offer.as_ref())
            .map(|offer| offer.tweakable_point)
    }

    /// How to reach `address`: BIP324 once it has answered over BIP324 with a
    /// Hello listing it, else a probe.
    pub(crate) fn transport(&self, address: &MakerAddress) -> Transport {
        if self.bip324_makers.contains(address) {
            Transport::Bip324
        } else {
            Transport::Probe
        }
    }

    /// Records BIP324 for `address` when `features`, from a Hello it sent over
    /// BIP324, list it. Returns whether a write is owed: the record is new, or
    /// an earlier one has not been saved.
    fn learn_transport(&mut self, address: &MakerAddress, features: &[String]) -> bool {
        if !features.iter().any(|f| f == BIP324) {
            return false;
        }
        if self.bip324_makers.insert(address.clone()) {
            self.bip324_unsaved = true;
        }
        self.bip324_unsaved
    }

    /// [`write_to_disk`](Self::write_to_disk), then marks every BIP324 record
    /// saved. A failed write leaves them owed, so the next one retries.
    fn save(&mut self, path: &Path) -> Result<(), TakerError> {
        self.write_to_disk(path)?;
        self.bip324_unsaved = false;
        Ok(())
    }

    /// Gets the list of banned makers.
    /// Makers are included for both Legacy and Taproot requests.
    fn get_bad_makers(&self, protocol: &MakerProtocol) -> Vec<OfferAndAddress> {
        let mut result: Vec<_> = self
            .makers
            .iter()
            .filter(|m| matches!(m.state, MakerState::Banned(_)))
            .filter(|m| {
                m.protocol
                    .as_ref()
                    .map(|p| p.supports(protocol))
                    .unwrap_or(false)
            })
            .filter_map(|m| m.as_offer_and_address())
            .collect();
        result.sort_by(|a, b| a.address.cmp(&b.address));
        result
    }

    /// Writes through a temporary file and a rename. A failed write leaves the
    /// previous offerbook, and every ban it holds, intact on disk.
    fn write_to_disk(&self, path: &Path) -> Result<(), TakerError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        Ok(write_json_atomically(path, self)?)
    }

    /// Reads from a path, dropping invalid addresses and rewriting the cleaned
    /// book. A missing file yields an empty offerbook.
    fn read_from_disk(path: &Path) -> Result<Self, TakerError> {
        let mut book: Self = read_json(path)?;
        let removed = book.retain_valid_addresses();
        if removed > 0 {
            log::warn!("Removed {removed} invalid offerbook record(s) from {path:?}");
            if let Err(error) = book.write_to_disk(path) {
                log::error!("Could not rewrite cleaned offerbook at {path:?}: {error:?}");
            }
        }
        Ok(book)
    }
}

impl TryFrom<String> for MakerAddress {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if !is_valid_maker_address(&value) {
            return Err("Invalid maker address");
        }
        Ok(MakerAddress(value))
    }
}

impl MakerAddress {
    fn download_offer_with_retries(
        self,
        socks_port: u16,
        network: Network,
        transports: &Transports,
        identity: Option<&bitcoin::PublicKey>,
        shutdown: &AtomicBool,
    ) -> Result<OfferAndAddress, OfferCheckError> {
        let stopping =
            || OfferCheckError::BackendDown(TakerError::General("offer sync is stopping".into()));
        let mut attempt = 1;
        loop {
            if shutdown.load(Ordering::Relaxed) {
                return Err(stopping());
            }
            match self
                .clone()
                .download_offer_auto(socks_port, network, transports, identity, shutdown)
            {
                Ok(offer) => return Ok(offer),
                // Ours, so it must not use up the maker's attempts.
                Err(e @ OfferCheckError::BackendDown(_)) => return Err(e),
                Err(e) if attempt < FIRST_CONNECT_ATTEMPTS => {
                    log::debug!(
                        "Failed to fetch offer from {} (attempt {}/{}): {:?}",
                        self,
                        attempt,
                        FIRST_CONNECT_ATTEMPTS,
                        e
                    );
                    attempt += 1;
                    let delay = Duration::from_millis(FIRST_CONNECT_SLEEP_DELAY_SEC);
                    let mut remaining = delay;
                    while !remaining.is_zero() {
                        if shutdown.load(Ordering::Relaxed) {
                            return Err(stopping());
                        }
                        let slice = remaining.min(Duration::from_millis(100));
                        sleep(slice);
                        remaining -= slice;
                    }
                }
                Err(e) => {
                    log::debug!("Exhausted retries fetching offer from {}: {:?}", self, e);
                    return Err(e);
                }
            }
        }
    }

    /// Runs one download, closing its connection once `shutdown` is set so a
    /// silent maker or a pending Tor dial cannot hold up the stop. A failure to
    /// set that up is reported as ours, any other as an unanswered poll.
    fn download_offer_auto(
        self,
        socks_port: u16,
        network: Network,
        transports: &Transports,
        identity: Option<&bitcoin::PublicKey>,
        shutdown: &AtomicBool,
    ) -> Result<OfferAndAddress, OfferCheckError> {
        let current = &Mutex::new(None::<TcpStream>);
        let failed_locally = Cell::new(false);
        let local = |e: TakerError| {
            failed_locally.set(true);
            e
        };
        let dial = |to: SocketAddr| {
            let deadline = Instant::now() + Duration::from_secs(TOR_CONNECT_TIMEOUT_SEC);
            let socket = loop {
                // A connection closed by the stop must not lead to a plaintext retry.
                if shutdown.load(Ordering::Relaxed) {
                    return Err(local(TakerError::General("offer sync is stopping".into())));
                }
                // A pending connect cannot be cancelled, so make short ones. The
                // proxy is on this machine and answers at once if it can.
                match TcpStream::connect_timeout(&to, SHUTDOWN_CHECK_INTERVAL) {
                    Err(e) if e.kind() == ErrorKind::TimedOut && Instant::now() < deadline => {}
                    connected => break connected?,
                }
            };
            let tracked = socket.try_clone().map_err(|e| local(e.into()))?;
            *lock_debug!(current.lock())
                .map_err(|_| local(TakerError::General("socket lock poisoned".into())))? =
                Some(tracked);
            Ok(socket)
        };
        let (done, ended) = mpsc::channel::<()>();
        let fetched = std::thread::scope(|scope| {
            Builder::new()
                .name("offer-fetch-cancel".into())
                .spawn_scoped(scope, move || {
                    while ended.recv_timeout(SHUTDOWN_CHECK_INTERVAL)
                        == Err(mpsc::RecvTimeoutError::Timeout)
                    {
                        if !shutdown.load(Ordering::Relaxed) {
                            continue;
                        }
                        if let Ok(current) = lock_debug!(current.lock()) {
                            if let Some(socket) = current.as_ref() {
                                let _ = socket.shutdown(Shutdown::Both);
                            }
                        }
                    }
                })
                .map_err(|e| local(e.into()))?;
            let fetched = self.fetch_offer(socks_port, network, transports, identity, &dial);
            drop(done);
            fetched
        });
        let (offer, protocol, features) = fetched.map_err(|e| match failed_locally.get() {
            true => OfferCheckError::BackendDown(e),
            false => OfferCheckError::Lifecycle(UnavailableReason::NoOfferResponse, e),
        })?;
        Ok(OfferAndAddress {
            offer,
            address: self,
            state: MakerState::Good,
            protocol,
            features,
        })
    }

    /// Download a single offer from a maker, with the features its Hello lists.
    /// `identity` is the key of the offer last stored for it, if any; see
    /// [`Transports::open`]. `dial` opens each TCP connection, to the maker or to
    /// the local Tor proxy.
    fn fetch_offer(
        &self,
        socks_port: u16,
        network: Network,
        transports: &Transports,
        identity: Option<&bitcoin::PublicKey>,
        dial: &dyn Fn(SocketAddr) -> Result<TcpStream, TakerError>,
    ) -> Result<(Offer, MakerProtocol, Vec<String>), TakerError> {
        if !is_valid_maker_address(&self.0) {
            return Err(TakerError::General("invalid maker address".into()));
        }
        log::debug!("Downloading offer from maker: {}", self);

        let connect = || -> Result<std::net::TcpStream, TakerError> {
            #[cfg(feature = "integration-test")]
            let socket = {
                let _ = socks_port;
                // Integration test: self.0 is "ip:port"
                // Parsed apart: the address check allows ports like "+6102",
                // which `SocketAddr` rejects.
                let maker = self.0.split_once(':').and_then(|(ip, port)| {
                    Some((ip.parse::<Ipv4Addr>().ok()?, port.parse::<u16>().ok()?))
                });
                let maker = maker
                    .ok_or_else(|| TakerError::General(format!("invalid maker address {self}")))?;
                dial(maker.into())?
            };
            #[cfg(not(feature = "integration-test"))]
            let socket = {
                use crate::protocol::common_messages::OPENSWAP_PORT;

                // Production: self.0 is a .onion hostname, connect via the Tor proxy
                let deadline = Instant::now() + Duration::from_secs(TOR_CONNECT_TIMEOUT_SEC);
                let proxy = dial(SocketAddr::from(([127, 0, 0, 1], socks_port)))?;
                socks5_handshake(proxy, &self.0, OPENSWAP_PORT, None, deadline)?
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(FIRST_CONNECT_ATTEMPT_TIMEOUT_SEC)))?;
            socket
                .set_write_timeout(Some(Duration::from_secs(FIRST_CONNECT_ATTEMPT_TIMEOUT_SEC)))?;
            Ok(socket)
        };
        let (mut socket, features) = transports.open(
            connect,
            network,
            &self.0,
            identity,
            &[],
            Duration::from_secs(FIRST_CONNECT_ATTEMPT_TIMEOUT_SEC),
            None,
        )?;

        // Send GetOffer
        let get_offer = RouterTakerToMakerMessage::GetOffer(RouterGetOffer);
        socket.send_message(&get_offer)?;

        // Read Offer
        let offer_bytes = socket.read_frame(None)?;
        let offer_msg: RouterMakerToTakerMessage = serde_cbor::from_slice(&offer_bytes)?;

        let router_offer = match offer_msg {
            RouterMakerToTakerMessage::Offer(offer) => *offer,
            msg => {
                return Err(ProtocolError::WrongMessage {
                    expected: "Offer".to_string(),
                    received: format!("{msg:?}"),
                }
                .into());
            }
        };
        // Whoever answered must hold the key the offer advertises, and a
        // refresh must come from the key on record: a bond check alone cannot
        // tell the maker from whoever owns another bond claimed for it.
        if identity.is_some_and(|known| known != &router_offer.tweakable_point) {
            return Err(TakerError::General(
                "maker's offer key differs from the one on record".into(),
            ));
        }
        socket.authenticate(&router_offer.tweakable_point)?;

        // Convert router offer to legacy Offer format for storage
        let offer = Offer {
            base_fee: router_offer.base_fee,
            amount_relative_fee_pct: router_offer.amount_relative_fee_pct,
            time_relative_fee_pct: router_offer.time_relative_fee_pct,
            required_confirms: router_offer.required_confirms,
            minimum_locktime: router_offer.minimum_locktime,
            max_size: router_offer.max_size,
            min_size: router_offer.min_size,
            tweakable_point: router_offer.tweakable_point,
            fidelity: FidelityProof {
                // A peer's proof never needs the raw bond transaction:
                // verification fetches it from the backend. Drop it so a
                // peer cannot stuff payload into memory and the offerbook.
                bond: FidelityBond {
                    tx: None,
                    extra: Default::default(),
                    ..router_offer.fidelity.bond
                },
                cert_hash: router_offer.fidelity.cert_hash,
                cert_sig: router_offer.fidelity.cert_sig,
            },
            tweak_chain_code: router_offer.tweak_chain_code,
            name: router_offer.name,
            lightning: router_offer.lightning,
        };

        log::info!(
            "Successfully downloaded offer from maker: {} (protocol: Unified)",
            self
        );

        Ok((offer, MakerProtocol::Unified, features))
    }
}

/// Format state
pub fn format_state(state: &MakerState, now_ts: u64) -> String {
    match state {
        MakerState::Good => "Good".into(),
        MakerState::Unavailable(unavailable) => {
            let mut line = format!("Unavailable: {}", unavailable.reason);
            if unavailable.attempts > 0 {
                line.push_str(&format!(" ({} tries", unavailable.attempts));
                match unavailable.since_ts {
                    Some(since) => {
                        line.push_str(&format!(" over {})", elapsed_since(since, now_ts)))
                    }
                    None => line.push(')'),
                }
            }
            line
        }
        MakerState::Banned(ban) => format!(
            "Banned: {} ({} ago)",
            ban.reason,
            elapsed_since(ban.recorded_at_ts, now_ts)
        ),
    }
}

/// Plain-words age for the maker listing, so a reader never meets a raw
/// timestamp.
fn elapsed_since(then_ts: u64, now_ts: u64) -> String {
    let seconds = now_ts.saturating_sub(then_ts);
    let (count, unit) = match seconds {
        s if s < 60 => (s, "second"),
        s if s < 3_600 => (s / 60, "minute"),
        s if s < 86_400 => (s / 3_600, "hour"),
        s => (s / 86_400, "day"),
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

impl fmt::Display for UnavailableReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnavailableReason::AwaitingOffer => f.write_str("waiting for its first offer"),
            UnavailableReason::NoOfferResponse => f.write_str("no answer to an offer poll"),
            UnavailableReason::BondUnconfirmed => f.write_str("fidelity bond not confirmed"),
            UnavailableReason::BondExpired => f.write_str("fidelity bond expired"),
            UnavailableReason::BondReorged => f.write_str("fidelity bond gone from the chain"),
            UnavailableReason::BondUnverified => f.write_str("fidelity bond could not be checked"),
            UnavailableReason::UnpriceableOffer => f.write_str("an offer nobody can price"),
            UnavailableReason::LegacyStatus => f.write_str("failing before this version"),
        }
    }
}

impl fmt::Display for BanReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BanReason::ProvenViolation => f.write_str("a proven protocol violation"),
            BanReason::InvalidFidelityProof => f.write_str("an invalid fidelity proof"),
            BanReason::FundingWithheld => f.write_str("funding it never broadcast"),
            BanReason::LegacyProvenViolation => {
                f.write_str("a violation proven before this version")
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        wallet::{
            blockchain::{blockchain_info, mock_core_config, mock_electrum, ElectrumConfig},
            CoreRPC, CoreRpcConfig,
        },
        watch_tower::utils::FidelityAnnouncement,
    };
    use bitcoin::{
        absolute::LockTime,
        consensus::encode::serialize_hex,
        hashes::Hash,
        secp256k1::{Message, Secp256k1, SecretKey},
        transaction::Version,
        Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid,
    };
    use bitcoind::tempfile::tempdir;
    #[cfg(not(feature = "integration-test"))]
    use sha3::{Digest, Sha3_256};

    // Frozen from v0.2.3: new names or changed field types must break this reader.
    #[derive(Debug, Serialize, Deserialize)]
    struct CompatV023Book {
        makers: Vec<CompatV023Candidate>,
        #[serde(default, skip_serializing_if = "HashMap::is_empty")]
        suppressed_makers: HashMap<MakerAddress, CompatV023Suppressed>,
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct CompatV023Candidate {
        address: MakerAddress,
        fidelity_outpoint: Option<OutPoint>,
        #[serde(default)]
        fidelity_expiry_height: Option<u32>,
        offer: Option<Offer>,
        state: CompatV023State,
        #[serde(default, rename = "proven_violation", skip_serializing)]
        legacy_proven_violation: bool,
        protocol: Option<CompatV023Protocol>,
        last_offer_update_ts: Option<u64>,
        #[serde(default)]
        first_seen_ts: Option<u64>,
        #[serde(default)]
        backend_retry_pending: bool,
        next_offer_check_ts: Option<u64>,
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct CompatV023Suppressed {
        fidelity_outpoint: Option<OutPoint>,
        fidelity_expiry_height: Option<u32>,
        #[serde(default)]
        state: Option<CompatV023State>,
        #[serde(default, rename = "proven_violation", skip_serializing)]
        legacy_proven_violation: bool,
        retry_after_ts: u64,
    }

    #[derive(Debug, Serialize, Deserialize)]
    enum CompatV023Protocol {
        Legacy,
        Taproot,
        Unified,
    }

    #[derive(Debug, Serialize, Deserialize)]
    enum CompatV023State {
        Good,
        Unavailable {
            reason: CompatV023Unavailable,
            since_ts: Option<u64>,
            last_attempt_ts: Option<u64>,
            attempts: u32,
        },
        Banned {
            reason: CompatV023Ban,
            recorded_at_ts: u64,
        },
    }

    #[derive(Debug, Serialize, Deserialize)]
    enum CompatV023Unavailable {
        AwaitingOffer,
        NoOfferResponse,
        BondUnconfirmed,
        BondExpired,
        BondReorged,
        BondUnverified,
        UnpriceableOffer,
        LegacyStatus,
    }

    #[derive(Debug, Serialize, Deserialize)]
    enum CompatV023Ban {
        ProvenViolation,
        InvalidFidelityProof,
        FundingWithheld,
        LegacyProvenViolation,
    }

    pub(crate) fn compat_v023_round_trip(bytes: &[u8]) -> Vec<u8> {
        let old: CompatV023Book = serde_cbor::from_slice(bytes).unwrap();
        serde_cbor::to_vec(&old).unwrap()
    }

    pub(crate) fn compat_assert_empty_book_extras(book: &OfferBook) {
        for maker in &book.makers {
            if let Some(offer) = &maker.offer {
                assert!(offer.fidelity.bond.extra.is_empty());
                assert_eq!(
                    offer.fidelity.cert_hash,
                    offer
                        .fidelity
                        .bond
                        .generate_cert_hash(&maker.address.to_string(), &offer.tweakable_point,)
                );
                let message =
                    Message::from_digest_slice(offer.fidelity.cert_hash.as_byte_array()).unwrap();
                Secp256k1::verification_only()
                    .verify_ecdsa(
                        &message,
                        &offer.fidelity.cert_sig,
                        &offer.fidelity.bond.pubkey.inner,
                    )
                    .unwrap();
            }
        }
    }

    pub(crate) fn compat_sample_offerbook() -> OfferBook {
        let mut book = OfferBook::default();
        let mut states = vec![MakerState::Good];
        states.extend(
            [
                UnavailableReason::AwaitingOffer,
                UnavailableReason::NoOfferResponse,
                UnavailableReason::BondUnconfirmed,
                UnavailableReason::BondExpired,
                UnavailableReason::BondReorged,
                UnavailableReason::BondUnverified,
                UnavailableReason::UnpriceableOffer,
                UnavailableReason::LegacyStatus,
            ]
            .iter()
            .cloned()
            .map(|reason| {
                MakerState::Unavailable(UnavailableState {
                    reason,
                    since_ts: Some(10),
                    last_attempt_ts: Some(20),
                    attempts: 3,
                })
            }),
        );
        states.extend(
            [
                BanReason::ProvenViolation,
                BanReason::InvalidFidelityProof,
                BanReason::FundingWithheld,
                BanReason::LegacyProvenViolation,
            ]
            .iter()
            .cloned()
            .map(|reason| {
                MakerState::Banned(BanRecord {
                    reason,
                    recorded_at_ts: 30,
                })
            }),
        );
        for (i, state) in states.into_iter().enumerate() {
            let address = addr(&(6102 + i).to_string());
            let mut maker = candidate(address.clone());
            maker.fidelity_outpoint = Some(OutPoint {
                txid: Txid::from_slice(&[i as u8; 32]).unwrap(),
                vout: 0,
            });
            maker.fidelity_expiry_height = Some(800_100);
            maker.first_seen_ts = Some(1);
            maker.mark_success(
                dummy_offer(&address.to_string()),
                MakerProtocol::Unified,
                vec!["legacy".into(), "taproot".into()],
                40,
            );
            maker.state = state.clone();
            book.suppressed_makers.insert(
                address,
                SuppressedMaker {
                    fidelity_outpoint: maker.fidelity_outpoint,
                    fidelity_expiry_height: maker.fidelity_expiry_height,
                    state: Some(state),
                    legacy_proven_violation: false,
                    recovery_bond: None,
                    retry_after_ts: 50,
                },
            );
            book.makers.push(maker);
        }
        book
    }

    #[test]
    fn compat_offerbook_round_trips_all_states_through_v023() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offerbook.json");
        let book = compat_sample_offerbook();
        book.write_to_disk(&path).unwrap();
        let old: CompatV023Book = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(old.makers.len(), 13);
        assert!(old
            .makers
            .iter()
            .all(|m| matches!(m.protocol, Some(CompatV023Protocol::Unified))));
        assert!(old.makers.iter().all(|m| !m.legacy_proven_violation));
        assert!(old
            .suppressed_makers
            .values()
            .all(|m| !m.legacy_proven_violation));
        let mut expected = serde_json::to_value(&book).unwrap();
        for maker in expected["makers"].as_array_mut().unwrap() {
            maker.as_object_mut().unwrap().remove("features");
        }
        assert_eq!(serde_json::to_value(&old).unwrap(), expected);
        std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        let restored = OfferBook::read_from_disk(&path).unwrap();
        for (new, before) in restored.makers.iter().zip(&book.makers) {
            let mut expected = before.clone();
            expected.features.clear();
            assert_eq!(new, &expected);
        }
        assert_eq!(
            serde_json::to_value(restored.suppressed_makers).unwrap(),
            serde_json::to_value(book.suppressed_makers).unwrap()
        );
    }

    #[test]
    fn compat_offerbook_ignores_future_fields_but_refuses_unknown_states() {
        let maker = candidate(addr("6102"));
        let mut value = serde_json::to_value(&maker).unwrap();
        value["future_field"] = serde_json::json!({"nested": [1, 2, 3]});
        assert_eq!(
            serde_json::from_value::<MakerOfferCandidate>(value.clone()).unwrap(),
            maker
        );
        value["state"] = serde_json::json!({"FutureState": {"proof": "keep"}});
        assert!(serde_json::from_value::<MakerOfferCandidate>(value.clone()).is_err());
        assert!(serde_json::from_value::<CompatV023Candidate>(value).is_err());
    }

    /// Derives a distinct v3 onion address from the id. The checksum is real
    /// because `is_valid_maker_address` verifies it, and a single shared
    /// address would collapse every test maker into the same one.
    #[cfg(not(feature = "integration-test"))]
    fn onion_addr(id: &str) -> MakerAddress {
        const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
        const VERSION: u8 = 3;

        let pubkey: [u8; 32] = Sha3_256::digest(id.as_bytes()).into();
        let mut hasher = Sha3_256::new();
        hasher.update(b".onion checksum");
        hasher.update(pubkey);
        hasher.update([VERSION]);
        let checksum = hasher.finalize();

        let mut raw = [0u8; 35];
        raw[..32].copy_from_slice(&pubkey);
        raw[32..34].copy_from_slice(&checksum[..2]);
        raw[34] = VERSION;

        let mut label = String::with_capacity(56);
        let mut buffer = 0u16;
        let mut bits = 0;
        for byte in raw {
            buffer = (buffer << 8) | u16::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                label.push(BASE32[usize::from(buffer >> bits) & 31] as char);
                buffer &= (1u16 << bits) - 1;
            }
        }
        MakerAddress(format!("{label}.onion"))
    }

    pub(crate) fn addr(_id: &str) -> MakerAddress {
        #[cfg(not(feature = "integration-test"))]
        return onion_addr(_id);
        #[cfg(feature = "integration-test")]
        return MakerAddress(format!("127.0.0.1:{_id}"));
    }

    fn candidate(address: MakerAddress) -> MakerOfferCandidate {
        MakerOfferCandidate {
            address,
            fidelity_outpoint: None,
            fidelity_expiry_height: None,
            offer: None,
            state: MakerState::Unavailable(UnavailableState {
                reason: UnavailableReason::NoOfferResponse,
                since_ts: None,
                last_attempt_ts: None,
                attempts: 0,
            }),
            legacy_proven_violation: false,
            recovery_bond: None,
            protocol: None,
            features: Vec::new(),
            last_offer_update_ts: None,
            first_seen_ts: None,
            backend_retry_pending: false,
            next_offer_check_ts: None,
        }
    }

    #[test]
    fn maker_fee_ranking_includes_all_components_and_breaks_ties_by_address() {
        let mut makers: Vec<_> = [
            // At 100,000 sats and 20 blocks, these cost 1,000, 200, 200, 200 sats.
            ("a", 0, 1.0, 0.0),
            ("d", 0, 0.0, 0.01),
            ("c", 0, 0.2, 0.0),
            ("b", 200, 0.0, 0.0),
        ]
        .iter()
        .copied()
        .map(|(name, base, amount_pct, time_pct)| {
            let address = MakerAddress(name.to_string());
            let mut offer = dummy_offer(name);
            offer.base_fee = base;
            offer.amount_relative_fee_pct = amount_pct;
            offer.time_relative_fee_pct = time_pct;
            OfferAndAddress {
                offer,
                address,
                state: MakerState::Good,
                protocol: MakerProtocol::Unified,
                features: Vec::new(),
            }
        })
        .collect();

        sort_makers_by_fee(&mut makers, 100_000, 20);
        let addresses: Vec<_> = makers
            .iter()
            .map(|maker| maker.address.to_string())
            .collect();
        assert_eq!(addresses, ["b", "c", "d", "a"]);
        // Two makers are needed: the lexicographically first two of the three
        // tied cheapest offers win. The expensive 'a' is not selected.
        assert_eq!(&addresses[..2], &["b", "c"]);

        // Ranking responds to the swap amount rather than just the base fee.
        sort_makers_by_fee(&mut makers, 1_000, 20);
        let addresses: Vec<_> = makers
            .iter()
            .map(|maker| maker.address.to_string())
            .collect();
        assert_eq!(addresses, ["c", "d", "a", "b"]);
    }

    pub(crate) fn dummy_offer(maker_addr: &str) -> Offer {
        let secp = Secp256k1::new();
        let secret_key = SecretKey::from_slice(&[1; 32]).expect("valid secret key");
        let secp_pubkey = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &secret_key);
        let pubkey = bitcoin::PublicKey::new(secp_pubkey);

        let bond = crate::wallet::FidelityBond {
            outpoint: OutPoint {
                txid: Txid::from_slice(&[2; 32]).expect("valid txid"),
                vout: 0,
            },
            amount: Amount::from_sat(1000),
            lock_time: LockTime::from_height(1000).expect("valid height locktime"),
            pubkey,
            conf_height: Some(1000),
            is_spent: false,
            bond_index: 0,
            tx: None,
            extra: Default::default(),
        };

        let cert_hash = bond.generate_cert_hash(maker_addr, &pubkey);
        let msg = Message::from_digest_slice(cert_hash.as_byte_array()).expect("32-byte digest");
        let cert_sig = secp.sign_ecdsa(&msg, &secret_key);

        Offer {
            base_fee: 0,
            amount_relative_fee_pct: 0.0,
            time_relative_fee_pct: 0.0,
            required_confirms: 1,
            minimum_locktime: 1,
            max_size: 1,
            min_size: 1,
            tweakable_point: pubkey,
            fidelity: FidelityProof {
                bond,
                cert_hash,
                cert_sig,
            },
            tweak_chain_code: bitcoin::bip32::ChainCode::from([0u8; 32]),
            name: "maker".to_string(),
            lightning: None,
        }
    }

    /// Fetches an offer, with `identity` on record, from a maker on loopback
    /// that holds the key of [`dummy_offer`] and serves that offer over BIP324.
    #[cfg(feature = "integration-test")]
    fn fetch_from_dummy_maker(
        identity: Option<&bitcoin::PublicKey>,
    ) -> Result<(Offer, MakerProtocol, Vec<String>), TakerError> {
        use crate::{
            bip324_stream::{sign_session_id, Bip324Stream},
            protocol::common_messages::Hello,
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = MakerAddress(listener.local_addr().unwrap().to_string());
        let offer = dummy_offer(&address.to_string());
        let maker_key = SecretKey::from_slice(&[1; 32]).unwrap();
        let maker = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut stream =
                Bip324Stream::new(socket, Network::Regtest, bip324::Role::Responder, None).unwrap();
            let _: RouterTakerToMakerMessage = stream.read_message().unwrap();
            let hello = Hello {
                features: vec![BIP324.to_string()],
                session_id_sig: Some(sign_session_id(stream.session_id(), &maker_key)),
            };
            stream
                .send_message(&RouterMakerToTakerMessage::Hello(hello))
                .unwrap();
            if let Ok(RouterTakerToMakerMessage::GetOffer(_)) = stream.read_message() {
                let _ = stream.send_message(&RouterMakerToTakerMessage::Offer(Box::new(offer)));
            }
        });
        let dir = tempdir().unwrap();
        let transports =
            Transports::from_offerbook(OfferBookHandle::load_or_create(dir.path()).unwrap());
        let fetched = address.fetch_offer(0, Network::Regtest, &transports, identity, &|to| {
            Ok(TcpStream::connect(to)?)
        });
        maker.join().unwrap();
        fetched
    }

    /// An offer refresh is accepted only from the key on record: an answer
    /// that proves another key, its own offer's, does not replace it.
    #[cfg(feature = "integration-test")]
    #[test]
    fn an_offer_refresh_must_come_from_the_key_on_record() {
        let secp = Secp256k1::new();
        let own = dummy_offer("unused").tweakable_point;
        let other =
            bitcoin::PublicKey::new(SecretKey::from_slice(&[9; 32]).unwrap().public_key(&secp));

        let error = fetch_from_dummy_maker(Some(&other)).unwrap_err();
        assert!(
            format!("{error:?}").contains("differs from the one on record"),
            "{:?}",
            error
        );
        assert_eq!(
            fetch_from_dummy_maker(Some(&own))
                .unwrap()
                .0
                .tweakable_point,
            own
        );
        assert_eq!(fetch_from_dummy_maker(None).unwrap().0.tweakable_point, own);
    }

    #[test]
    fn maker_address_try_from_uses_strict_validation() {
        assert!(MakerAddress::try_from(addr("6102").to_string()).is_ok());

        #[cfg(not(feature = "integration-test"))]
        for invalid in [
            "abc.onion",
            "<script>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1.onion",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:6102",
        ] {
            assert!(MakerAddress::try_from(invalid.to_string()).is_err());
        }

        #[cfg(feature = "integration-test")]
        for invalid in ["localhost:6102", "127.0.0.1:0", "127.0.0.1:65536"] {
            assert!(MakerAddress::try_from(invalid.to_string()).is_err());
        }
    }

    #[test]
    fn offered_fidelity_outpoint_must_match_discovery() {
        let announced = OutPoint::new(Txid::from_slice(&[1; 32]).unwrap(), 0);
        let offered = OutPoint::new(Txid::from_slice(&[2; 32]).unwrap(), 0);

        assert!(ensure_announced_outpoint_matches(None, offered).is_ok());
        assert!(ensure_announced_outpoint_matches(Some(&[offered]), offered).is_ok());
        assert!(ensure_announced_outpoint_matches(Some(&[announced, offered]), offered).is_ok());
        assert!(matches!(
            ensure_announced_outpoint_matches(Some(&[announced]), offered),
            Err(OfferCheckError::Lifecycle(
                UnavailableReason::BondUnverified,
                _
            ))
        ));
    }

    #[test]
    fn spent_fidelity_removal_persists_and_can_be_restored_after_reorg() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offerbook.json");
        let address = addr("6107");
        let txid = Txid::from_slice(&[3; 32]).unwrap();
        let outpoint = OutPoint::new(txid, 0);
        let mut book = OfferBook::default();

        assert!(book.upsert_discovered(address.clone(), Some(outpoint), Some(500), 1));
        book.write_to_disk(&path).unwrap();

        assert!(book.remove_fidelity_outpoint(outpoint));
        assert!(book.makers.is_empty());
        book.write_to_disk(&path).unwrap();

        let mut reloaded = OfferBook::read_from_disk(&path).unwrap();
        assert!(reloaded.makers.is_empty());

        assert!(reloaded.upsert_discovered(address.clone(), Some(outpoint), Some(500), 2));
        assert_eq!(reloaded.makers.len(), 1);
        assert_eq!(reloaded.makers[0].address, address);
        assert_eq!(reloaded.makers[0].fidelity_outpoint, Some(outpoint));
    }

    #[test]
    fn groups_every_live_bond_claiming_an_address() {
        let address = addr("6108");
        let first = OutPoint::new(Txid::from_slice(&[4; 32]).unwrap(), 0);
        let second = OutPoint::new(Txid::from_slice(&[5; 32]).unwrap(), 0);

        let repeated = group_live_fidelity_candidates([
            (address.clone(), first, Some(500)),
            (address.clone(), first, Some(500)),
        ]);
        assert_eq!(
            repeated.get(&address),
            Some(&BTreeMap::from([(first, Some(500))]))
        );

        let disputed = group_live_fidelity_candidates([
            (address.clone(), first, Some(500)),
            (address.clone(), second, Some(600)),
        ]);
        assert_eq!(
            disputed.get(&address),
            Some(&BTreeMap::from([(first, Some(500)), (second, Some(600))]))
        );
    }

    fn good_maker(address: MakerAddress, outpoint: OutPoint, now: u64) -> MakerOfferCandidate {
        MakerOfferCandidate {
            address: address.clone(),
            fidelity_outpoint: Some(outpoint),
            fidelity_expiry_height: Some(500),
            offer: Some(dummy_offer(&address.to_string())),
            state: MakerState::Good,
            legacy_proven_violation: false,
            recovery_bond: None,
            protocol: Some(MakerProtocol::Taproot),
            features: Vec::new(),
            last_offer_update_ts: Some(now),
            first_seen_ts: Some(now),
            backend_retry_pending: false,
            next_offer_check_ts: None,
        }
    }

    #[test]
    fn a_forged_bond_claim_cannot_remove_an_authenticated_maker() {
        let now = 170_000;
        let address = addr("6114");
        let real = OutPoint::new(Txid::from_slice(&[20; 32]).unwrap(), 0);
        let forged = OutPoint::new(Txid::from_slice(&[21; 32]).unwrap(), 0);
        let mut book = OfferBook {
            makers: vec![good_maker(address.clone(), real, now)],
            ..Default::default()
        };

        // Anyone can confirm a bond-shaped transaction naming this onion.
        let live = HashMap::from([(
            address.clone(),
            BTreeMap::from([(real, Some(500)), (forged, Some(600))]),
        )]);
        book.apply_live_candidates(&live, &[], now);

        assert_eq!(book.makers.len(), 1);
        assert_eq!(book.makers[0].state, MakerState::Good);
        assert_eq!(book.makers[0].fidelity_outpoint, Some(real));
        assert_eq!(book.good_makers().len(), 1);

        // The maker stays polled, and its own proof of the real bond is accepted.
        let due = now + OFFER_MAX_AGE_BEFORE_REFRESH.as_secs();
        assert_eq!(book.makers_to_poll(due, &live), vec![address.clone()]);
        let expected = book.expected_bonds(&address).unwrap();
        assert!(ensure_announced_outpoint_matches(Some(&expected), real).is_ok());
        book.adopt_proven_bond(&address, real);
        assert_eq!(book.makers[0].fidelity_outpoint, Some(real));
        assert_eq!(book.makers[0].fidelity_expiry_height, Some(500));
    }

    #[test]
    fn a_disputed_maker_is_tied_to_the_bond_it_proves() {
        let now = 170_000;
        let address = addr("6115");
        let forged = OutPoint::new(Txid::from_slice(&[22; 32]).unwrap(), 0);
        let real = OutPoint::new(Txid::from_slice(&[23; 32]).unwrap(), 0);
        let unrelated = OutPoint::new(Txid::from_slice(&[24; 32]).unwrap(), 0);
        let mut book = OfferBook::default();

        let live = HashMap::from([(
            address.clone(),
            BTreeMap::from([(forged, Some(600)), (real, Some(700))]),
        )]);
        assert!(book.apply_live_candidates(&live, &[], now));
        assert_eq!(book.makers.len(), 1);
        assert_eq!(book.makers_to_poll(now, &live), vec![address.clone()]);

        // Only a bond discovery found for this address can be proven.
        let expected = book.expected_bonds(&address).unwrap();
        assert!(ensure_announced_outpoint_matches(Some(&expected), unrelated).is_err());
        assert!(ensure_announced_outpoint_matches(Some(&expected), real).is_ok());

        book.adopt_proven_bond(&address, real);
        assert_eq!(book.makers[0].fidelity_outpoint, Some(real));
        assert_eq!(book.makers[0].fidelity_expiry_height, Some(700));

        // A bond outside the dispute is never adopted.
        book.adopt_proven_bond(&address, unrelated);
        assert_eq!(book.makers[0].fidelity_outpoint, Some(real));

        // Once the forged claim is gone, the maker is undisputed again.
        let settled = HashMap::from([(address.clone(), BTreeMap::from([(real, Some(700))]))]);
        book.apply_live_candidates(&settled, &[], now);
        assert!(book.contested.is_empty());
        assert_eq!(book.expected_bonds(&address), Some(vec![real]));
    }

    #[test]
    fn a_lone_claim_against_the_cached_bond_is_proven_not_trusted() {
        let now = 170_000;
        let address = addr("6116");
        let cached = OutPoint::new(Txid::from_slice(&[25; 32]).unwrap(), 0);
        let claimed = OutPoint::new(Txid::from_slice(&[26; 32]).unwrap(), 0);
        let mut book = OfferBook {
            makers: vec![good_maker(address.clone(), cached, now)],
            ..Default::default()
        };

        // Before the cached bond's own announcement reaches the registry, a
        // single other claim must not evict the maker either.
        let live = HashMap::from([(address.clone(), BTreeMap::from([(claimed, Some(600))]))]);
        book.apply_live_candidates(&live, &[], now);
        assert_eq!(book.makers.len(), 1);
        assert_eq!(book.makers[0].state, MakerState::Good);
        assert_eq!(book.makers[0].fidelity_outpoint, Some(cached));

        let due = now + OFFER_MAX_AGE_BEFORE_REFRESH.as_secs();
        assert_eq!(book.makers_to_poll(due, &live), vec![address.clone()]);
        let expected = book.expected_bonds(&address).unwrap();
        assert_eq!(expected, vec![cached, claimed]);
        assert!(ensure_announced_outpoint_matches(Some(&expected), cached).is_ok());

        // Proving the cached bond keeps it; it is not one of the claims.
        book.adopt_proven_bond(&address, cached);
        assert_eq!(book.makers[0].fidelity_outpoint, Some(cached));

        // A banned maker is never re-tied to a bond.
        book.ban(&address, BanReason::ProvenViolation, now);
        book.adopt_proven_bond(&address, claimed);
        assert_eq!(book.makers[0].fidelity_outpoint, Some(cached));
    }

    #[test]
    fn fidelity_candidate_transitions_enforce_one_live_bond() {
        let address = addr("6108");
        let old = Txid::from_slice(&[4; 32]).unwrap();
        let new = Txid::from_slice(&[5; 32]).unwrap();
        let old_outpoint = OutPoint::new(old, 0);
        let new_outpoint = OutPoint::new(new, 0);
        let mut book = OfferBook::default();

        assert!(book.upsert_discovered(address.clone(), Some(old_outpoint), Some(500), 1));
        assert!(!book.upsert_discovered(address.clone(), Some(old_outpoint), Some(500), 2));
        assert_eq!(book.makers.len(), 1);

        assert!(book.remove_fidelity_outpoint(old_outpoint));
        assert!(book.upsert_discovered(address.clone(), Some(new_outpoint), Some(600), 3));
        assert_eq!(book.makers[0].fidelity_outpoint, Some(new_outpoint));

        assert!(!book.upsert_discovered(address, Some(old_outpoint), Some(500), 4));
        assert_eq!(book.makers.len(), 1);
        assert_eq!(book.makers[0].fidelity_outpoint, Some(new_outpoint));
    }

    #[test]
    fn a_corrupt_offerbook_stops_the_taker_and_is_never_overwritten() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offerbook.json");

        std::fs::write(&path, "not json").unwrap();
        assert!(OfferBookHandle::load_or_create(dir.path()).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
    }

    #[test]
    fn offerbook_load_removes_invalid_persisted_addresses() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offerbook.json");
        let invalid_address = MakerAddress("<script>alert(1)</script>.onion".into());
        let valid_suppression = addr("6103");
        let suppression = SuppressedMaker {
            fidelity_outpoint: None,
            fidelity_expiry_height: None,
            state: None,
            legacy_proven_violation: false,
            recovery_bond: None,
            retry_after_ts: 1,
        };
        let book = OfferBook {
            makers: vec![candidate(addr("6102")), candidate(invalid_address.clone())],
            suppressed_makers: HashMap::from([
                (valid_suppression.clone(), suppression.clone()),
                (invalid_address, suppression),
            ]),
            ..Default::default()
        };
        let mut sanitized = book.clone();
        assert_eq!(sanitized.retain_valid_addresses(), 2);
        book.write_to_disk(&path).unwrap();

        let cleaned = OfferBook::read_from_disk(&path).unwrap();
        assert_eq!(cleaned.makers.len(), 1);
        assert_eq!(cleaned.makers[0].address, addr("6102"));
        assert_eq!(cleaned.suppressed_makers.len(), 1);
        assert!(cleaned.suppressed_makers.contains_key(&valid_suppression));
        assert!(!std::fs::read_to_string(path).unwrap().contains("<script>"));
    }

    #[test]
    fn failed_offerbook_write_preserves_existing_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offerbook.json");
        let mut book = OfferBook::default();
        book.write_to_disk(&path).unwrap();

        std::fs::create_dir(path.with_extension("partial")).unwrap();
        book.makers.push(candidate(addr("6104")));
        assert!(book.write_to_disk(&path).is_err());
        assert!(OfferBook::read_from_disk(&path).unwrap().makers.is_empty());
    }

    #[test]
    fn sync_removes_cached_fidelity_without_exact_registry_match() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offerbook.json");
        let address = addr("6109");
        let offer = dummy_offer(&address.to_string());
        let outpoint = offer.fidelity.bond.outpoint;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let mut book = OfferBook {
            makers: vec![MakerOfferCandidate {
                address,
                fidelity_outpoint: Some(outpoint),
                fidelity_expiry_height: Some(1_000),
                offer: Some(offer),
                state: MakerState::Good,
                legacy_proven_violation: false,
                recovery_bond: None,
                protocol: Some(MakerProtocol::Taproot),
                features: Vec::new(),
                last_offer_update_ts: Some(now),
                first_seen_ts: Some(now),
                backend_retry_pending: false,
                next_offer_check_ts: None,
            }],
            ..Default::default()
        };
        // A ban whose bond has left the registry must outlive the cleanup.
        let banned = addr("6113");
        let banned_outpoint = OutPoint::new(Txid::from_slice(&[15; 32]).unwrap(), 0);
        book.insert_candidate(
            banned.clone(),
            Some(banned_outpoint),
            Some(1_000),
            now,
            None,
        );
        book.ban(&banned, BanReason::ProvenViolation, now);
        book.write_to_disk(&path).unwrap();

        let handle = OfferBookHandle {
            inner: Arc::new(RwLock::new(book)),
            path: path.clone(),
            is_syncing: Arc::new(AtomicUsize::new(0)),
            last_sync_ts: Arc::new(AtomicU64::new(0)),
            bip324_required: Arc::new(AtomicBool::new(false)),
        };
        let config = CoreRpcConfig {
            url: "127.0.0.1:0".to_string(),
            ..CoreRpcConfig::default()
        };
        let registry = FileRegistry::new();
        let initial_sync_complete = Arc::new(AtomicBool::new(false));
        let service = OfferSyncService::from_config(
            handle.clone(),
            registry.clone(),
            0,
            BackendConfig::CoreRpc(config),
            initial_sync_complete.clone(),
            Arc::new(AtomicBool::new(false)),
        );

        service.run_once(Instant::now).unwrap();
        assert_eq!(handle.snapshot().unwrap().makers.len(), 2);
        assert_eq!(OfferBook::read_from_disk(&path).unwrap().makers.len(), 2);

        #[cfg(not(feature = "integration-test"))]
        let registry_address = MakerAddress::try_from(
            "aibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibejsqd.onion".to_string(),
        )
        .unwrap();
        #[cfg(feature = "integration-test")]
        let registry_address = addr("6112");
        assert!(registry
            .insert_fidelity(
                outpoint.txid,
                FidelityAnnouncement {
                    onion: registry_address.to_string(),
                    expires_at_height: 1_000,
                },
            )
            .unwrap());

        initial_sync_complete.store(true, Ordering::SeqCst);
        service.run_once(Instant::now).unwrap();
        for book in [
            handle.snapshot().unwrap(),
            OfferBook::read_from_disk(&path).unwrap(),
        ] {
            assert_eq!(book.makers.len(), 1);
            assert_eq!(book.makers[0].address, banned);
            assert!(matches!(book.makers[0].state, MakerState::Banned(_)));
        }
    }

    #[test]
    fn manual_offer_does_not_gain_a_registry_outpoint() {
        let address = addr("6110");
        let mut book = OfferBook::default();
        book.insert_candidate(address.clone(), None, None, 1, None);

        book.mark_success(
            &address,
            dummy_offer(&address.to_string()),
            MakerProtocol::Taproot,
            Vec::new(),
            2,
        );

        assert_eq!(book.makers[0].fidelity_outpoint, None);
    }

    #[test]
    fn mark_failure_keeps_one_unbroken_run() {
        let now_ts = 170000;
        let mut candidate = MakerOfferCandidate {
            address: addr("6104"),
            fidelity_outpoint: Some(OutPoint::new(Txid::from_slice(&[1; 32]).unwrap(), 0)),
            fidelity_expiry_height: None,
            offer: None,
            state: MakerState::Good,
            legacy_proven_violation: false,
            recovery_bond: None,
            protocol: None,
            features: Vec::new(),
            last_offer_update_ts: None,
            first_seen_ts: Some(now_ts),
            backend_retry_pending: false,
            next_offer_check_ts: None,
        };

        let mut prev_backoff_from_now = 0u64;
        let step = UNRESPONSIVE_MAKER_BACKOFF_STEP.as_secs();

        for i in 1..=11u32 {
            candidate.mark_failure(UnavailableReason::NoOfferResponse, now_ts);

            // Repeated failure counts attempts. It can never reach a ban, and
            // the run keeps the start of its first failure.
            let MakerState::Unavailable(state) = &candidate.state else {
                panic!("a silent maker must not be banned");
            };
            assert_eq!(state.attempts, i);
            assert_eq!(state.since_ts, Some(now_ts));
            assert_eq!(state.last_attempt_ts, Some(now_ts));

            let next_ts = candidate
                .next_offer_check_ts
                .expect("next_offer_check_ts should be set after failure");
            assert!(next_ts >= now_ts);

            // Backoff interval measured from 'now' grows each time.
            let backoff_from_now = next_ts.saturating_sub(now_ts);
            assert!(backoff_from_now > prev_backoff_from_now);
            prev_backoff_from_now = backoff_from_now;

            assert_eq!(backoff_from_now, step.saturating_mul(i.into()));
        }
    }

    #[test]
    fn mark_success_clears_an_unavailable_state() {
        let now_ts = 170000;
        let mut candidate = MakerOfferCandidate {
            address: addr("6105"),
            fidelity_outpoint: Some(OutPoint::new(Txid::from_slice(&[1; 32]).unwrap(), 0)),
            fidelity_expiry_height: None,
            offer: None,
            state: MakerState::Unavailable(UnavailableState {
                reason: UnavailableReason::BondUnverified,
                since_ts: Some(now_ts),
                last_attempt_ts: Some(now_ts),
                attempts: 4,
            }),
            legacy_proven_violation: false,
            recovery_bond: None,
            protocol: None,
            features: Vec::new(),
            last_offer_update_ts: None,
            first_seen_ts: Some(now_ts),
            backend_retry_pending: false,
            next_offer_check_ts: Some(now_ts + 123),
        };

        candidate.mark_success(
            dummy_offer(&candidate.address.to_string()),
            MakerProtocol::Taproot,
            Vec::new(),
            now_ts,
        );
        assert_eq!(candidate.state, MakerState::Good);
        assert_eq!(candidate.next_offer_check_ts, None);
        assert_eq!(candidate.last_offer_update_ts, Some(now_ts));
    }

    #[test]
    fn makers_to_poll_requires_current_fidelity_and_respects_backoff() {
        let now_ts = 170000;
        let mut book = OfferBook::default();
        book.makers.push(MakerOfferCandidate {
            address: addr("6103"),
            fidelity_outpoint: Some(OutPoint::new(Txid::from_slice(&[1; 32]).unwrap(), 0)),
            fidelity_expiry_height: None,
            offer: None,
            state: MakerState::Unavailable(UnavailableState {
                reason: UnavailableReason::AwaitingOffer,
                since_ts: Some(now_ts),
                last_attempt_ts: None,
                attempts: 3,
            }),
            legacy_proven_violation: false,
            recovery_bond: None,
            protocol: None,
            features: Vec::new(),
            last_offer_update_ts: None,
            first_seen_ts: Some(now_ts),
            backend_retry_pending: false,
            next_offer_check_ts: Some(now_ts + 10),
        });

        let address = book.makers[0].address.clone();
        let outpoint = book.makers[0].fidelity_outpoint.unwrap();
        let live_candidates =
            HashMap::from([(address.clone(), BTreeMap::from([(outpoint, None)]))]);

        let to_poll = book.makers_to_poll(now_ts, &live_candidates);
        assert!(to_poll.is_empty());

        let to_poll_after = book.makers_to_poll(now_ts + 11, &live_candidates);
        assert_eq!(to_poll_after, vec![addr("6103")]);

        assert!(book.makers_to_poll(now_ts + 11, &HashMap::new()).is_empty());
        book.makers[0].fidelity_outpoint = None;
        assert_eq!(
            book.makers_to_poll(now_ts + 11, &HashMap::new()),
            vec![addr("6103")]
        );
    }

    #[test]
    fn backend_outage_does_not_consume_recovery_probe() {
        let ttl = STALE_MAKER_AGE.as_secs();
        let prune_ts = ttl * 2;
        let recovery_ts = prune_ts + ttl;
        let retry_at = recovery_ts + OFFER_SYNC_INTERVAL.as_secs();
        let address = addr("backend-retry");
        let bond = OutPoint::new(Txid::from_slice(&[1; 32]).unwrap(), 0);
        let outpoint = Some(bond);
        let mut book = OfferBook::default();

        book.insert_candidate(address.clone(), outpoint, Some(500), prune_ts - ttl, None);
        assert_eq!(book.prune_stale_makers(prune_ts), 1);
        assert!(book.upsert_discovered(address.clone(), outpoint, Some(500), recovery_ts));

        let down = OfferCheckError::BackendDown(TakerError::General("electrum down".into()));
        book.record_offer_failure(&address, &down, recovery_ts);

        assert!(matches!(
            book.makers[0].state,
            MakerState::Unavailable(UnavailableState {
                reason: UnavailableReason::AwaitingOffer,
                ..
            })
        ));
        assert!(book.makers[0].backend_retry_pending);
        assert_eq!(book.makers[0].next_offer_check_ts, Some(retry_at));
        assert_eq!(book.prune_stale_makers(recovery_ts + 1), 0);
        let live_candidates = HashMap::from([(address.clone(), BTreeMap::from([(bond, None)]))]);
        assert!(book
            .makers_to_poll(retry_at - 1, &live_candidates)
            .is_empty());
        assert_eq!(
            book.makers_to_poll(retry_at, &live_candidates),
            vec![address.clone()]
        );

        let bad = OfferCheckError::Lifecycle(
            UnavailableReason::BondExpired,
            TakerError::General("bond locktime passed".into()),
        );
        book.record_offer_failure(&address, &bad, retry_at);

        assert!(!book.makers[0].backend_retry_pending);
        assert!(matches!(
            book.makers[0].state,
            MakerState::Unavailable(UnavailableState {
                reason: UnavailableReason::BondExpired,
                attempts: 1,
                ..
            })
        ));
        assert_eq!(book.prune_stale_makers(retry_at), 1);
    }

    #[test]
    fn a_ban_is_never_pruned_or_polled() {
        let ttl = STALE_MAKER_AGE.as_secs();
        let prune_ts = ttl * 2;
        let now_ts = prune_ts + ttl;
        let address = addr("violator");
        let bond = OutPoint::new(Txid::from_slice(&[2; 32]).unwrap(), 0);
        let outpoint = Some(bond);
        let mut book = OfferBook::default();

        book.insert_candidate(address.clone(), outpoint, Some(500), 0, None);
        book.ban(&address, BanReason::ProvenViolation, 1);

        // Nothing about a ban ages out, so pruning leaves it in plain sight.
        assert_eq!(book.prune_stale_makers(prune_ts), 0);
        assert!(book.suppressed_makers.is_empty());
        assert_eq!(
            book.makers[0].state,
            MakerState::Banned(BanRecord {
                reason: BanReason::ProvenViolation,
                recorded_at_ts: 1,
            })
        );

        // Discovery meets it again, and an offer cannot launder it back in.
        assert!(!book.upsert_discovered(address.clone(), outpoint, Some(500), now_ts));
        book.mark_success(
            &address,
            dummy_offer(&address.to_string()),
            MakerProtocol::Taproot,
            Vec::new(),
            now_ts,
        );
        assert!(matches!(book.makers[0].state, MakerState::Banned(_)));
        assert!(book.active_makers(&MakerProtocol::Taproot).is_empty());
        let live_candidates = HashMap::from([(address, BTreeMap::from([(bond, None)]))]);
        assert!(book.makers_to_poll(now_ts, &live_candidates).is_empty());
    }

    #[test]
    fn maker_states_read_as_plain_words() {
        let now_ts = 1_000_000;
        assert_eq!(format_state(&MakerState::Good, now_ts), "Good");

        let waiting = MakerState::Unavailable(UnavailableState {
            reason: UnavailableReason::AwaitingOffer,
            since_ts: Some(now_ts),
            last_attempt_ts: None,
            attempts: 0,
        });
        assert_eq!(
            format_state(&waiting, now_ts),
            "Unavailable: waiting for its first offer"
        );

        let silent = MakerState::Unavailable(UnavailableState {
            reason: UnavailableReason::NoOfferResponse,
            since_ts: Some(now_ts - 172_800),
            last_attempt_ts: Some(now_ts),
            attempts: 7,
        });
        assert_eq!(
            format_state(&silent, now_ts),
            "Unavailable: no answer to an offer poll (7 tries over 2 days)"
        );

        let banned = MakerState::Banned(BanRecord {
            reason: BanReason::InvalidFidelityProof,
            recorded_at_ts: now_ts - 3_600,
        });
        assert_eq!(
            format_state(&banned, now_ts),
            "Banned: an invalid fidelity proof (1 hour ago)"
        );
    }

    #[test]
    fn bond_failures_split_into_recoverable_and_proven() {
        let now_ts = 170_000;
        let address = addr("bond-check");
        let mut book = OfferBook::default();
        book.insert_candidate(address.clone(), None, None, now_ts, None);

        // An expired bond is the bond's own lifecycle, not a lie about it.
        let expired = classify_bond_failure(FidelityError::BondLocktimeExpired.into());
        book.record_offer_failure(&address, &expired, now_ts);
        assert!(matches!(
            book.makers[0].state,
            MakerState::Unavailable(UnavailableState {
                reason: UnavailableReason::BondExpired,
                ..
            })
        ));

        // Our own confirmation height sets the locktime range, so an honest
        // bond that confirmed late falls outside it: no proof, no ban.
        let out_of_range = classify_bond_failure(FidelityError::InvalidBondLocktime.into());
        assert!(matches!(
            out_of_range,
            OfferCheckError::Lifecycle(UnavailableReason::BondUnverified, _)
        ));

        // An error nobody anticipated proves nothing either.
        let surprise = classify_bond_failure(WalletError::General("something else".into()));
        book.record_offer_failure(&address, &surprise, now_ts);
        assert!(matches!(
            book.makers[0].state,
            MakerState::Unavailable(UnavailableState {
                reason: UnavailableReason::BondUnverified,
                ..
            })
        ));

        // A certificate signed over the wrong thing is proof, and proof is final.
        let unsigned = classify_bond_failure(FidelityError::InvalidCertSignature.into());
        assert!(matches!(
            unsigned,
            OfferCheckError::Proven(BanReason::InvalidFidelityProof, _)
        ));
        let forged = classify_bond_failure(FidelityError::InvalidCertHash.into());
        book.record_offer_failure(&address, &forged, now_ts);
        assert!(matches!(
            book.makers[0].state,
            MakerState::Banned(BanRecord {
                reason: BanReason::InvalidFidelityProof,
                ..
            })
        ));
    }

    #[test]
    fn an_unpriceable_offer_does_not_ban_its_maker() {
        let now_ts = 170_000;
        let address = addr("malformed");
        let mut book = OfferBook::default();
        book.insert_candidate(address.clone(), None, None, now_ts, None);

        let offer = dummy_offer(&address.to_string());
        offer.validate_shape().expect("the test offer must be sane");

        for broken in [
            Offer {
                amount_relative_fee_pct: f64::NAN,
                ..offer.clone()
            },
            Offer {
                time_relative_fee_pct: 100.0,
                ..offer.clone()
            },
            Offer {
                min_size: offer.max_size + 1,
                ..offer.clone()
            },
            Offer {
                name: "x".repeat(33),
                ..offer.clone()
            },
            Offer {
                name: String::new(),
                ..offer.clone()
            },
            Offer {
                name: "\x1b[2J".to_string(),
                ..offer.clone()
            },
        ] {
            let error = broken
                .validate_shape()
                .map_err(|e| {
                    OfferCheckError::Lifecycle(
                        UnavailableReason::UnpriceableOffer,
                        TakerError::General(e),
                    )
                })
                .expect_err("an offer nobody can price must be refused");
            book.record_offer_failure(&address, &error, now_ts);
        }

        // A maker low on liquidity publishes exactly this, so it must recover.
        assert!(matches!(
            book.makers[0].state,
            MakerState::Unavailable(UnavailableState {
                reason: UnavailableReason::UnpriceableOffer,
                ..
            })
        ));
    }

    #[test]
    fn suppression_carries_the_failure_run_back() {
        let ttl = STALE_MAKER_AGE.as_secs();
        let prune_ts = ttl * 2;
        let address = addr("returning-run");
        let outpoint = Some(OutPoint::new(Txid::from_slice(&[13; 32]).unwrap(), 0));
        let mut book = OfferBook::default();

        book.insert_candidate(address.clone(), outpoint, Some(500), prune_ts - ttl, None);
        book.mark_failure(&address, UnavailableReason::BondUnverified, prune_ts - ttl);
        book.mark_failure(&address, UnavailableReason::BondUnverified, prune_ts - 1);
        let before = book.makers[0].state.clone();

        // Hiding and rediscovering a maker is not evidence that it recovered.
        assert_eq!(book.prune_stale_makers(prune_ts), 1);
        assert!(book.upsert_discovered(address.clone(), outpoint, Some(500), prune_ts + ttl));
        assert_eq!(book.makers[0].state, before);
    }

    #[test]
    fn a_ban_is_visible_by_address_wherever_it_sits() {
        let dir = std::env::temp_dir().join(format!(
            "offerbook-isbanned-{}",
            bip39::rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let handle = OfferBookHandle::load_or_create(&dir).unwrap();
        let banned = addr("banned-addr");
        let honest = addr("honest-addr");

        handle
            .record_proven_violation(&banned, BanReason::ProvenViolation)
            .unwrap();
        lock_debug!(handle.inner.write()).unwrap().insert_candidate(
            honest.clone(),
            None,
            None,
            0,
            None,
        );

        assert!(handle.is_banned(&banned).unwrap());
        assert!(!handle.is_banned(&honest).unwrap());
        // An address the book has never met carries no ban.
        assert!(!handle.is_banned(&addr("never-seen")).unwrap());

        // A ban parked in an older suppression record still counts.
        let parked = addr("parked");
        lock_debug!(handle.inner.write())
            .unwrap()
            .suppressed_makers
            .insert(
                parked.clone(),
                SuppressedMaker {
                    fidelity_outpoint: None,
                    fidelity_expiry_height: None,
                    state: Some(MakerState::Banned(BanRecord {
                        reason: BanReason::InvalidFidelityProof,
                        recorded_at_ts: 1,
                    })),
                    legacy_proven_violation: false,
                    recovery_bond: None,
                    retry_after_ts: 0,
                },
            );
        assert!(handle.is_banned(&parked).unwrap());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_a_manual_delete_lifts_a_ban() {
        let dir = tempdir().unwrap();
        let handle = OfferBookHandle::load_or_create(dir.path()).unwrap();
        let address = addr("rebonded");
        let old_outpoint = OutPoint::new(Txid::from_slice(&[13; 32]).unwrap(), 0);
        let new_outpoint = Some(OutPoint::new(Txid::from_slice(&[14; 32]).unwrap(), 0));

        {
            let mut book = lock_debug!(handle.inner.write()).unwrap();
            book.insert_candidate(address.clone(), Some(old_outpoint), Some(500), 0, None);
            book.ban(&address, BanReason::ProvenViolation, 1);

            // The bond is spent and a new one posted: the ban holds.
            assert!(!book.remove_fidelity_outpoint(old_outpoint));
            assert!(!book.upsert_discovered(address.clone(), new_outpoint, Some(600), 2));
        }
        assert!(handle.is_banned(&address).unwrap());

        assert!(handle.remove(&address).unwrap());
        let mut book = lock_debug!(handle.inner.write()).unwrap();
        assert!(book.upsert_discovered(address, new_outpoint, Some(600), 3));
        assert!(matches!(
            book.makers[0].state,
            MakerState::Unavailable(UnavailableState {
                reason: UnavailableReason::AwaitingOffer,
                ..
            })
        ));
    }

    #[test]
    fn removal_clears_the_suppression_record_too() {
        let dir = std::env::temp_dir().join(format!(
            "offerbook-removal-{}",
            bip39::rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let handle = OfferBookHandle::load_or_create(&dir).unwrap();
        let address = addr("forgotten");

        {
            let mut book = lock_debug!(handle.inner.write()).unwrap();
            book.insert_candidate(address.clone(), None, None, 0, None);
            assert_eq!(book.prune_stale_makers(STALE_MAKER_AGE.as_secs()), 1);
            assert!(book.suppressed_makers.contains_key(&address));
        }

        assert!(handle.remove(&address).unwrap());
        let snapshot = handle.snapshot().unwrap();
        assert!(snapshot.makers.is_empty());
        assert!(snapshot.suppressed_makers.is_empty());
        assert!(!handle.remove(&address).unwrap());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn backend_down_leaves_maker_state_unchanged() {
        let now_ts = 170000;
        let address = addr("6106");
        let mut book = OfferBook::default();
        book.makers.push(MakerOfferCandidate {
            address: address.clone(),
            fidelity_outpoint: Some(OutPoint::new(Txid::from_slice(&[1; 32]).unwrap(), 0)),
            fidelity_expiry_height: None,
            offer: None,
            state: MakerState::Good,
            legacy_proven_violation: false,
            recovery_bond: None,
            protocol: None,
            features: Vec::new(),
            last_offer_update_ts: None,
            first_seen_ts: Some(now_ts),
            backend_retry_pending: false,
            next_offer_check_ts: None,
        });

        // The state machine only steps on an answered check; #1017 schedules a
        // non-penalizing retry for a silent backend instead.
        let down = OfferCheckError::BackendDown(TakerError::General("electrum down".into()));
        book.record_offer_failure(&address, &down, now_ts);
        assert_eq!(book.makers[0].state, MakerState::Good);
        assert!(book.makers[0].backend_retry_pending);
    }

    #[test]
    fn stale_pruning_is_inclusive_and_uses_the_right_age_anchor() {
        let ttl = STALE_MAKER_AGE.as_secs();
        let now_ts = ttl * 2;
        let outpoint = Some(OutPoint::new(Txid::from_slice(&[3; 32]).unwrap(), 0));
        let mut book = OfferBook::default();

        book.insert_candidate(addr("fresh"), outpoint, Some(500), 0, None);
        book.makers[0].last_offer_update_ts = Some(now_ts - ttl + 1);

        book.insert_candidate(addr("boundary"), outpoint, Some(500), now_ts, None);
        book.makers[1].last_offer_update_ts = Some(now_ts - ttl);

        book.insert_candidate(addr("never"), outpoint, Some(500), now_ts - ttl, None);

        book.insert_candidate(addr("future"), outpoint, Some(500), now_ts, None);
        book.makers[3].last_offer_update_ts = Some(now_ts + 1);

        assert_eq!(book.prune_stale_makers(now_ts), 2);

        let remaining: Vec<_> = book
            .makers
            .iter()
            .map(|maker| maker.address.clone())
            .collect();
        assert_eq!(remaining, vec![addr("fresh"), addr("future")]);
        assert!(book.suppressed_makers.contains_key(&addr("boundary")));
        assert!(book.suppressed_makers.contains_key(&addr("never")));
    }

    #[test]
    fn same_bond_discovery_cannot_bypass_cooldown() {
        let ttl = STALE_MAKER_AGE.as_secs();
        let prune_ts = ttl * 2;
        let address = addr("cached");
        let outpoint = Some(OutPoint::new(Txid::from_slice(&[4; 32]).unwrap(), 0));
        let mut book = OfferBook::default();

        book.insert_candidate(address.clone(), outpoint, Some(500), prune_ts - ttl, None);
        assert_eq!(book.prune_stale_makers(prune_ts), 1);

        assert!(!book.upsert_discovered(address.clone(), outpoint, Some(500), prune_ts + ttl - 1));
        assert!(book.makers.is_empty());

        let retry_ts = prune_ts + ttl;
        assert!(book.upsert_discovered(address.clone(), outpoint, Some(500), retry_ts));
        book.mark_failure(&address, UnavailableReason::BondUnverified, retry_ts);
        assert_eq!(book.prune_stale_makers(retry_ts), 1);

        // Nor can a dispute while the bond's own check fails. The probe after the
        // cooldown is then tied to the live bond.
        let suppressed = OutPoint::new(Txid::from_slice(&[4; 32]).unwrap(), 0);
        let other = OutPoint::new(Txid::from_slice(&[5; 32]).unwrap(), 0);
        let both = LiveBonds::from([(suppressed, Some(500)), (other, Some(600))]);
        let live = HashMap::from([(address.clone(), LiveBonds::from([(other, Some(600))]))]);
        let unchecked = [(address.clone(), suppressed)];
        book.contested.insert(address.clone(), both);
        assert!(!book.apply_live_candidates(&live, &unchecked, retry_ts + ttl - 1));
        assert!(book.makers.is_empty());

        let retry_ts = retry_ts + ttl;
        assert!(book.apply_live_candidates(&live, &unchecked, retry_ts));
        assert_eq!(book.makers[0].fidelity_outpoint, Some(other));
        assert_eq!(book.makers[0].fidelity_expiry_height, Some(600));
        let expected = book.expected_bonds(&address);
        assert_eq!(expected, Some(vec![suppressed, other]));
        // Both stay provable if the taker restarts before the probe ends.
        let saved = serde_json::to_string(&book).unwrap();
        let mut restarted: OfferBook = serde_json::from_str(&saved).unwrap();
        restarted.apply_live_candidates(&live, &unchecked, retry_ts);
        assert_eq!(restarted.expected_bonds(&address), expected);
        // The original needs no new announcement for that, whether no sync has
        // run yet or one found only the live bond.
        let mut restarted: OfferBook = serde_json::from_str(&saved).unwrap();
        assert_eq!(restarted.expected_bonds(&address), expected);
        restarted.apply_live_candidates(&live, &[], retry_ts);
        assert_eq!(restarted.expected_bonds(&address), expected);
        restarted.adopt_proven_bond(&address, suppressed);
        assert_eq!(restarted.makers[0].fidelity_outpoint, Some(suppressed));
        assert_eq!(restarted.makers[0].fidelity_expiry_height, Some(500));
        // Either bond may turn out spent; the probe then goes on with the other.
        for (spent, left) in [(suppressed, other), (other, suppressed)] {
            let mut book = book.clone();
            assert!(book.remove_fidelity_outpoint(spent));
            assert_eq!(book.makers[0].fidelity_outpoint, Some(left));
            assert!(book.remove_fidelity_outpoint(left));
            assert!(book.makers.is_empty());
        }
        // A proof of the live bond settles it: the original is forgotten.
        let mut proven = book.clone();
        proven.adopt_proven_bond(&address, other);
        let mut offer = dummy_offer(&address.to_string());
        offer.fidelity.bond.outpoint = other;
        proven.mark_success(&address, offer, MakerProtocol::Taproot, vec![], retry_ts);
        assert_eq!(proven.makers[0].fidelity_outpoint, Some(other));
        assert_eq!(proven.makers[0].recovery_bond, None);
        // It is still a single probe.
        assert_eq!(book.prune_stale_makers(retry_ts), 1);

        // Its cooldown holds for the original bond too, across a restart, and
        // whether the live one is spent, expired or just no longer announced.
        let record = book.suppressed_makers.get_mut(&address).unwrap();
        assert_eq!(record.recovery_bond, Some((suppressed, Some(500))));
        // Outlives the live bond, for the expired case.
        record.recovery_bond = Some((suppressed, Some(700)));
        let saved = serde_json::to_string(&book).unwrap();
        // The next probe after a restart can prove either bond too.
        let mut restarted: OfferBook = serde_json::from_str(&saved).unwrap();
        assert!(restarted.apply_live_candidates(&live, &unchecked, retry_ts + ttl));
        assert_eq!(restarted.expected_bonds(&address), expected);
        let original = LiveBonds::from([(suppressed, Some(700))]);
        let live = HashMap::from([(address.clone(), original)]);
        let third = OutPoint::new(Txid::from_slice(&[6; 32]).unwrap(), 0);
        let third = HashMap::from([(address.clone(), LiveBonds::from([(third, Some(800))]))]);
        for case in ["spent", "expired", "unannounced"] {
            let mut book: OfferBook = serde_json::from_str(&saved).unwrap();
            match case {
                "spent" => assert!(book.remove_fidelity_outpoint(other)),
                "expired" => assert_eq!(book.prune_expired_suppressions(600), 1),
                _ => {}
            }
            // Nor does a third claim end it while the original's check fails,
            // even if the taker restarted since.
            let restored = serde_json::to_string(&book).unwrap();
            let mut restarted: OfferBook = serde_json::from_str(&restored).unwrap();
            assert!(!restarted.apply_live_candidates(&third, &unchecked, retry_ts + ttl - 1));
            assert!(restarted.makers.is_empty());
            assert!(!book.apply_live_candidates(&live, &[], retry_ts + ttl - 1));
            assert!(book.makers.is_empty());
            assert!(book.apply_live_candidates(&live, &[], retry_ts + ttl));
            assert_eq!(book.makers[0].fidelity_outpoint, Some(suppressed));
        }
    }

    #[test]
    fn discovery_replaces_spent_bond_metadata() {
        let address = addr("rotated");
        let old_outpoint = OutPoint::new(Txid::from_slice(&[10; 32]).unwrap(), 0);
        let new_outpoint = Some(OutPoint::new(Txid::from_slice(&[11; 32]).unwrap(), 0));
        let mut book = OfferBook::default();

        book.insert_candidate(address.clone(), Some(old_outpoint), Some(500), 1_000, None);
        assert!(!book.upsert_discovered(address.clone(), new_outpoint, Some(600), 1_001));
        assert!(book.remove_fidelity_outpoint(old_outpoint));
        assert!(book.upsert_discovered(address, new_outpoint, Some(600), 1_001));

        assert_eq!(book.makers[0].fidelity_outpoint, new_outpoint);
        assert_eq!(book.makers[0].fidelity_expiry_height, Some(600));
    }

    #[test]
    fn changed_bond_or_manual_poll_bypasses_suppression() {
        let ttl = STALE_MAKER_AGE.as_secs();
        let prune_ts = ttl * 2;
        let address = addr("returning");
        let old_outpoint = Some(OutPoint::new(Txid::from_slice(&[6; 32]).unwrap(), 0));
        let new_outpoint = Some(OutPoint::new(Txid::from_slice(&[7; 32]).unwrap(), 0));
        let mut book = OfferBook::default();

        book.insert_candidate(
            address.clone(),
            old_outpoint,
            Some(500),
            prune_ts - ttl,
            None,
        );
        assert_eq!(book.prune_stale_makers(prune_ts), 1);
        assert!(book.upsert_discovered(address.clone(), new_outpoint, Some(600), prune_ts + 1));
        assert_eq!(book.makers[0].first_seen_ts, Some(prune_ts + 1));

        book.makers[0].first_seen_ts = Some(prune_ts - ttl);
        assert_eq!(book.prune_stale_makers(prune_ts), 1);
        assert!(book.upsert_for_poll(address.clone(), prune_ts + 2));
        assert_eq!(book.makers[0].fidelity_outpoint, new_outpoint);
        assert_eq!(book.makers[0].fidelity_expiry_height, Some(600));
        assert!(!book.suppressed_makers.contains_key(&address));
    }

    #[test]
    fn manual_poll_preserves_suppression_evidence() {
        let ttl = STALE_MAKER_AGE.as_secs();
        let prune_ts = ttl * 2;
        let poll_ts = prune_ts + 1;
        let address = addr("manual");
        let outpoint = Some(OutPoint::new(Txid::from_slice(&[12; 32]).unwrap(), 0));
        let mut book = OfferBook::default();

        book.insert_candidate(address.clone(), outpoint, Some(500), prune_ts - ttl, None);
        assert_eq!(book.prune_stale_makers(prune_ts), 1);
        assert!(book.upsert_for_poll(address.clone(), poll_ts));

        assert_eq!(book.makers[0].fidelity_outpoint, outpoint);
        assert_eq!(book.makers[0].fidelity_expiry_height, Some(500));

        book.mark_failure(&address, UnavailableReason::BondUnverified, poll_ts);
        let second_prune_ts = poll_ts + ttl;
        assert_eq!(book.prune_stale_makers(second_prune_ts), 1);

        let suppressed = &book.suppressed_makers[&address];
        assert_eq!(suppressed.fidelity_outpoint, outpoint);
        assert_eq!(suppressed.fidelity_expiry_height, Some(500));
        assert!(!book.upsert_discovered(address, outpoint, Some(500), second_prune_ts + 1));
    }

    /// A sync can prune while a manual poll is queued or running.
    #[test]
    fn a_manual_poll_shields_a_stale_maker_until_its_result() {
        let now_ts = STALE_MAKER_AGE.as_secs() * 2;
        let address = addr("probed");
        let mut book = OfferBook::default();
        book.insert_candidate(address.clone(), None, None, 0, None);

        assert!(!book.upsert_for_poll(address.clone(), now_ts));
        let inserted = book.add_manual_poll(&address);
        assert_eq!(book.prune_stale_makers(now_ts), 0);

        // A sync's result for the same maker does not end the manual poll.
        book.mark_failure(&address, UnavailableReason::NoOfferResponse, now_ts);
        assert_eq!(book.prune_stale_makers(now_ts), 0);

        book.finish_manual_poll(&address, inserted);
        assert_eq!(book.prune_stale_makers(now_ts), 1);
        book.forget_evicted_polls();
        assert!(book.polls.is_empty());
    }

    #[test]
    fn expired_bond_removes_its_suppression_record() {
        let ttl = STALE_MAKER_AGE.as_secs();
        let now_ts = ttl * 2;
        let address = addr("expired");
        let outpoint = Some(OutPoint::new(Txid::from_slice(&[8; 32]).unwrap(), 0));
        let mut book = OfferBook::default();

        book.insert_candidate(address.clone(), outpoint, Some(500), now_ts - ttl, None);
        assert_eq!(book.prune_stale_makers(now_ts), 1);
        assert_eq!(book.prune_expired_suppressions(499), 0);
        assert_eq!(book.prune_expired_suppressions(500), 1);
        assert!(!book.suppressed_makers.contains_key(&address));

        // A migrated ban sits here too, and only a manual delete lifts it.
        book.insert_candidate(address.clone(), outpoint, Some(500), now_ts - ttl, None);
        assert_eq!(book.prune_stale_makers(now_ts), 1);
        book.suppressed_makers.get_mut(&address).unwrap().state =
            Some(MakerState::Banned(BanRecord {
                reason: BanReason::LegacyProvenViolation,
                recorded_at_ts: 1,
            }));
        assert_eq!(book.prune_expired_suppressions(500), 0);
        assert!(book.suppressed_makers.contains_key(&address));
    }

    #[test]
    fn suppression_state_round_trips_and_missing_map_defaults() {
        let ttl = STALE_MAKER_AGE.as_secs();
        let now_ts = ttl * 2;
        let address = addr("persisted");
        let mut book = OfferBook::default();

        book.insert_candidate(address.clone(), None, None, now_ts - ttl, None);
        assert_eq!(book.prune_stale_makers(now_ts), 1);

        let encoded = serde_json::to_string(&book).unwrap();
        let decoded: OfferBook = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.suppressed_makers, book.suppressed_makers);

        let mut legacy: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        legacy.as_object_mut().unwrap().remove("suppressed_makers");
        let decoded_legacy: OfferBook = serde_json::from_value(legacy).unwrap();
        assert!(decoded_legacy.suppressed_makers.is_empty());
    }

    /// A BIP324 record whose save fails stays owed: the next encrypted Hello
    /// from that maker saves it, so a restart still finds it.
    #[test]
    fn a_bip324_record_that_failed_to_save_is_saved_by_the_next_hello() {
        let dir = tempdir().unwrap();
        let handle = OfferBookHandle::load_or_create(dir.path()).unwrap();
        let address = addr("6203").to_string();
        let features = [BIP324.to_string()];
        std::fs::remove_file(&handle.path).ok();
        std::fs::create_dir_all(handle.path.join("blocker")).unwrap();

        assert!(handle.learn_transport(&address, &features).is_err());
        assert!(handle.learn_transport(&address, &features).is_err());
        std::fs::remove_dir_all(&handle.path).unwrap();
        handle.learn_transport(&address, &features).unwrap();

        let restarted = OfferBookHandle::load_or_create(dir.path()).unwrap();
        assert_eq!(restarted.transport(&address).unwrap(), Transport::Bip324);
    }

    /// Offer sync records BIP324 from the maker's encrypted Hello, before the
    /// offer exchange that can still fail.
    #[cfg(feature = "integration-test")]
    #[test]
    fn offer_sync_records_bip324_before_the_offer_arrives() {
        use crate::{
            bip324_stream::Bip324Stream,
            protocol::common_messages::{Hello, MakerToTakerMessage, TakerToMakerMessage},
        };
        let dir = tempdir().unwrap();
        let transports =
            Transports::from_offerbook(OfferBookHandle::load_or_create(dir.path()).unwrap());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = MakerAddress(listener.local_addr().unwrap().to_string());
        let maker = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut server =
                Bip324Stream::new(socket, Network::Regtest, bip324::Role::Responder, None).unwrap();
            let _: TakerToMakerMessage = server.read_message().unwrap();
            let reply = MakerToTakerMessage::Hello(Hello {
                features: vec!["taproot".to_string(), BIP324.to_string()],
                ..Default::default()
            });
            server.send_message(&reply).unwrap();
        });

        assert!(address
            .fetch_offer(0, Network::Regtest, &transports, None, &|to| Ok(
                TcpStream::connect(to)?
            ))
            .is_err());
        maker.join().unwrap();
        assert_eq!(
            transports.of(&address.to_string()).unwrap(),
            Transport::Bip324
        );
    }

    /// A taker whose `require_features` asks for BIP324 syncs offers over
    /// BIP324 only: a maker that serves only plaintext closes the handshake
    /// and gets no plaintext retry, so it is never sent a `GetOffer`.
    #[cfg(feature = "integration-test")]
    #[test]
    fn offer_sync_requiring_bip324_never_retries_in_plaintext() {
        use std::{io::Read, sync::atomic::AtomicUsize};
        let dir = tempdir().unwrap();
        let offerbook = OfferBookHandle::load_or_create(dir.path()).unwrap();
        offerbook.require_bip324(true);
        let transports = Transports::from_offerbook(offerbook);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = MakerAddress(listener.local_addr().unwrap().to_string());
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(mut socket) = socket else { return };
                count.fetch_add(1, Ordering::SeqCst);
                let _ = socket.read(&mut [0; 64]);
            }
        });

        assert!(address
            .fetch_offer(0, Network::Regtest, &transports, None, &|to| Ok(
                TcpStream::connect(to)?
            ))
            .is_err());
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    /// A maker met over BIP324 keeps BIP324 through a later Hello without
    /// it, stale pruning, rediscovery, a manual poll, removal and a restart.
    /// An offerbook from before this record loads with no maker pinned.
    #[test]
    fn a_maker_met_over_bip324_keeps_it_for_good() {
        let ttl = STALE_MAKER_AGE.as_secs();
        let prune_ts = ttl * 2;
        let pinned = addr("6201");
        let unknown = addr("6202");
        let outpoint = Some(OutPoint::new(Txid::from_slice(&[8; 32]).unwrap(), 0));
        let dir =
            std::env::temp_dir().join(format!("offerbook-bip324-{}", bip39::rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let handle = OfferBookHandle::load_or_create(&dir).unwrap();
        let address = pinned.to_string();
        let transport = |handle: &OfferBookHandle, address: &MakerAddress| {
            handle.transport(&address.to_string()).unwrap()
        };

        {
            let mut book = lock_debug!(handle.inner.write()).unwrap();
            book.insert_candidate(pinned.clone(), outpoint, Some(500), prune_ts - ttl, None);
            book.insert_candidate(unknown.clone(), outpoint, Some(500), prune_ts - ttl, None);
            book.mark_success(
                &pinned,
                dummy_offer(&address),
                MakerProtocol::Unified,
                vec!["taproot".to_string(), BIP324.to_string()],
                prune_ts - ttl,
            );
        }
        assert_eq!(transport(&handle, &pinned), Transport::Bip324);
        assert_eq!(transport(&handle, &unknown), Transport::Probe);

        {
            let mut book = lock_debug!(handle.inner.write()).unwrap();
            book.mark_success(
                &pinned,
                dummy_offer(&address),
                MakerProtocol::Unified,
                vec!["taproot".to_string()],
                prune_ts - ttl,
            );
            assert!(book.makers[0].features.iter().all(|f| f != BIP324));
            assert_eq!(book.prune_stale_makers(prune_ts), 2);
            assert!(book.makers.is_empty());
        }
        assert_eq!(transport(&handle, &pinned), Transport::Bip324);

        {
            let mut book = lock_debug!(handle.inner.write()).unwrap();
            assert!(book.upsert_discovered(pinned.clone(), outpoint, Some(500), prune_ts + ttl));
            assert!(book.upsert_for_poll(unknown.clone(), prune_ts + ttl));
            assert!(book.makers.iter().all(|m| m.features.is_empty()));
        }
        assert_eq!(transport(&handle, &pinned), Transport::Bip324);
        assert_eq!(transport(&handle, &unknown), Transport::Probe);

        assert!(handle.remove(&pinned).unwrap());
        {
            let mut book = lock_debug!(handle.inner.write()).unwrap();
            assert!(book.upsert_for_poll(pinned.clone(), prune_ts + ttl));
        }
        assert_eq!(transport(&handle, &pinned), Transport::Bip324);

        handle
            .learn_transport(&unknown.to_string(), &["taproot".to_string()])
            .unwrap();
        handle.persist().unwrap();
        let reloaded = OfferBookHandle::load_or_create(&dir).unwrap();
        assert_eq!(transport(&reloaded, &pinned), Transport::Bip324);
        assert_eq!(transport(&reloaded, &unknown), Transport::Probe);

        let mut before: serde_json::Value =
            serde_json::to_value(&*lock_debug!(reloaded.inner.read()).unwrap()).unwrap();
        assert!(before
            .as_object_mut()
            .unwrap()
            .remove("bip324_makers")
            .is_some());
        let decoded: OfferBook = serde_json::from_value(before).unwrap();
        assert_eq!(decoded.transport(&pinned), Transport::Probe);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn legacy_candidate_fields_deserialize_and_backfill() {
        let now_ts = STALE_MAKER_AGE.as_secs();
        let mut book = OfferBook::default();
        book.insert_candidate(addr("legacy"), None, None, now_ts, None);

        let mut encoded = serde_json::to_value(&book).unwrap();
        let candidate = encoded
            .get_mut("makers")
            .and_then(serde_json::Value::as_array_mut)
            .and_then(|makers| makers.first_mut())
            .and_then(serde_json::Value::as_object_mut)
            .unwrap();
        candidate.remove("fidelity_expiry_height");
        candidate.remove("first_seen_ts");
        candidate.remove("backend_retry_pending");
        candidate.insert("last_announcement_ts".to_string(), serde_json::json!(100));

        let mut decoded: OfferBook = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.makers[0].fidelity_expiry_height, None);
        assert_eq!(decoded.makers[0].first_seen_ts, None);
        assert!(!decoded.makers[0].backend_retry_pending);

        assert!(decoded.backfill_first_seen_timestamps(now_ts));
        assert_eq!(decoded.makers[0].first_seen_ts, Some(now_ts));
        assert!(!decoded.backfill_first_seen_timestamps(now_ts + 1));
    }

    #[test]
    fn legacy_states_migrate_without_inventing_evidence() {
        let now_ts = 170_000;
        let mut book = OfferBook::default();
        book.insert_candidate(addr("silent"), None, None, 1, None);
        book.insert_candidate(addr("violator"), None, None, 1, None);

        let mut encoded = serde_json::to_value(&book).unwrap();
        let makers = encoded
            .get_mut("makers")
            .and_then(serde_json::Value::as_array_mut)
            .unwrap();
        makers[0]["state"] = serde_json::json!({ "Unresponsive": { "retries": 3 } });
        makers[1]["state"] = serde_json::json!("Bad");
        makers[1]["proven_violation"] = serde_json::json!(true);
        let mut decoded: OfferBook = serde_json::from_value(encoded).unwrap();

        // The old ladder kept no failure times, so none are invented. Its retry
        // count is real evidence, so it carries over.
        assert_eq!(
            decoded.makers[0].state,
            MakerState::Unavailable(UnavailableState {
                reason: UnavailableReason::LegacyStatus,
                since_ts: None,
                last_attempt_ts: None,
                attempts: 3,
            })
        );

        let migrated_ban = BanRecord {
            reason: BanReason::LegacyProvenViolation,
            recorded_at_ts: now_ts,
        };
        assert!(decoded.migrate_legacy_states(now_ts));
        assert_eq!(
            decoded.makers[1].state,
            MakerState::Banned(migrated_ban.clone())
        );
        assert!(!decoded.migrate_legacy_states(now_ts + 1));

        // The old flag is never written back, so the migration runs once.
        let rewritten = serde_json::to_value(&decoded).unwrap();
        assert!(rewritten["makers"][1].get("proven_violation").is_none());

        // A violation parked in a suppression record migrates the same way.
        let legacy_suppressed: SuppressedMaker = serde_json::from_value(serde_json::json!({
            "fidelity_outpoint": null,
            "fidelity_expiry_height": null,
            "proven_violation": true,
            "retry_after_ts": 0,
        }))
        .unwrap();
        decoded
            .suppressed_makers
            .insert(addr("pruned"), legacy_suppressed);
        assert!(decoded.migrate_legacy_states(now_ts));
        assert_eq!(
            decoded.suppressed_makers[&addr("pruned")].state,
            Some(MakerState::Banned(migrated_ban))
        );
    }

    #[test]
    fn a_violation_clears_the_suppression_record() {
        let dir = std::env::temp_dir().join(format!(
            "offerbook-suppressed-violation-{}",
            bip39::rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let handle = OfferBookHandle::load_or_create(&dir).unwrap();
        let address = addr("6109");
        let ttl = STALE_MAKER_AGE.as_secs();
        let prune_ts = ttl * 2;

        // Park the maker in suppression, then prove it cheated while it sits there.
        {
            let mut book = lock_debug!(handle.inner.write()).unwrap();
            book.insert_candidate(
                address.clone(),
                Some(OutPoint::new(Txid::from_slice(&[9; 32]).unwrap(), 0)),
                Some(500),
                prune_ts - ttl,
                None,
            );
            assert_eq!(book.prune_stale_makers(prune_ts), 1);
            assert!(book.suppressed_makers.contains_key(&address));
        }

        handle
            .record_proven_violation(&address, BanReason::ProvenViolation)
            .unwrap();

        let snapshot = handle.snapshot().unwrap();
        assert_eq!(snapshot.makers.len(), 1);
        assert!(matches!(snapshot.makers[0].state, MakerState::Banned(_)));
        assert!(
            snapshot.suppressed_makers.is_empty(),
            "the suppression record must not outlive the ban that replaced it"
        );
        assert!(handle.is_banned(&address).unwrap());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_ban_is_terminal_and_persists() {
        let dir = std::env::temp_dir().join(format!(
            "offerbook-violation-{}",
            bip39::rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let handle = OfferBookHandle::load_or_create(&dir).unwrap();
        let address = addr("6107");

        // A maker with no entry is inserted, and the violation bans it outright.
        handle
            .record_proven_violation(&address, BanReason::ProvenViolation)
            .unwrap();
        let snapshot = handle.snapshot().unwrap();
        let MakerState::Banned(ban) = &snapshot.makers[0].state else {
            panic!("a proven violation must ban");
        };
        assert_eq!(ban.reason, BanReason::ProvenViolation);
        let first_ban = ban.clone();

        // A later offer cannot lift the ban.
        lock_debug!(handle.inner.write()).unwrap().mark_success(
            &address,
            dummy_offer(&address.to_string()),
            MakerProtocol::Taproot,
            Vec::new(),
            170000,
        );
        let snapshot = handle.snapshot().unwrap();
        assert_eq!(
            snapshot.makers[0].state,
            MakerState::Banned(first_ban.clone())
        );
        assert!(handle
            .active_makers(&MakerProtocol::Taproot)
            .unwrap()
            .is_empty());

        // An unavailable maker still recovers on poll success.
        let honest = addr("6108");
        {
            let mut book = lock_debug!(handle.inner.write()).unwrap();
            book.insert_candidate(honest.clone(), None, None, 170000, None);
            book.mark_failure(&honest, UnavailableReason::NoOfferResponse, 170000);
            book.mark_success(
                &honest,
                dummy_offer(&honest.to_string()),
                MakerProtocol::Taproot,
                Vec::new(),
                170000,
            );
        }
        let actives = handle.active_makers(&MakerProtocol::Taproot).unwrap();
        assert_eq!(actives.len(), 1);
        assert_eq!(actives[0].address, honest);

        // A second violation keeps the reason and time we first proved.
        handle
            .record_proven_violation(&address, BanReason::ProvenViolation)
            .unwrap();
        let state = handle.snapshot().unwrap().makers[0].state.clone();
        assert_eq!(state, MakerState::Banned(first_ban.clone()));

        let persisted = OfferBook::read_from_disk(&dir.join("offerbook.json")).unwrap();
        assert_eq!(persisted.makers[0].state, MakerState::Banned(first_ban));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A poll that cannot run because the backend cannot name its network
    /// fails with that cause, not as if the maker had been removed, and the
    /// maker stays in the offerbook.
    #[test]
    fn a_poll_the_backend_cannot_serve_fails_with_its_cause() {
        let dir = tempdir().unwrap();
        let offerbook = OfferBookHandle::load_or_create(dir.path()).unwrap();
        let address = addr("6108");
        let config = CoreRpcConfig {
            url: "127.0.0.1:0".into(),
            ..CoreRpcConfig::default()
        };
        let blockchain = CoreRPC::new(&config).unwrap();
        let backend_error = format!(
            "{:?}",
            TakerError::from(blockchain.chain_name().unwrap_err())
        );
        let service = OfferSyncService::from_config(
            offerbook.clone(),
            FileRegistry::new(),
            0,
            BackendConfig::CoreRpc(config),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
        );

        let mut handle = service.start().unwrap();
        let error = handle.poll_maker(address.clone()).unwrap_err();
        handle.shutdown();
        assert_eq!(format!("{error:?}"), backend_error);
        assert!(offerbook
            .all_makers()
            .unwrap()
            .iter()
            .any(|maker| maker.address == address));
    }

    /// A banned maker still has a known key: whoever answers at its address
    /// must present it, as for any other maker in the offerbook.
    #[test]
    fn a_banned_maker_keeps_its_identity() {
        let dir = tempdir().unwrap();
        let address = addr("6121");
        let offer = dummy_offer(&address.to_string());
        let point = offer.tweakable_point;
        let mut maker = candidate(address.clone());
        maker.offer = Some(offer);
        let mut book = OfferBook {
            makers: vec![maker],
            ..OfferBook::default()
        };
        book.ban(&address, BanReason::ProvenViolation, 0);
        let handle = OfferBookHandle {
            inner: Arc::new(RwLock::new(book)),
            path: dir.path().join("offerbook.json"),
            is_syncing: Arc::new(AtomicUsize::new(0)),
            last_sync_ts: Arc::new(AtomicU64::new(0)),
            bip324_required: Arc::new(AtomicBool::new(false)),
        };

        assert!(handle.good_makers().unwrap().is_empty());
        assert_eq!(handle.identity(&address.to_string()).unwrap(), Some(point));
        assert_eq!(handle.identity(&addr("6122").to_string()).unwrap(), None);
    }

    /// An offer sync, with a backend that cannot name its network, over an
    /// offerbook at `path` holding one maker a minute short of the stale age.
    fn sync_of_a_nearly_stale_maker(path: &Path) -> (OfferSyncService, MakerAddress, u64) {
        let address = addr("6120");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut maker = candidate(address.clone());
        maker.first_seen_ts = Some(now - STALE_MAKER_AGE.as_secs() + 60);
        let book = OfferBook {
            makers: vec![maker],
            ..OfferBook::default()
        };
        book.write_to_disk(path).unwrap();
        let handle = OfferBookHandle {
            inner: Arc::new(RwLock::new(book)),
            path: path.to_path_buf(),
            is_syncing: Arc::new(AtomicUsize::new(0)),
            last_sync_ts: Arc::new(AtomicU64::new(0)),
            bip324_required: Arc::new(AtomicBool::new(false)),
        };
        let config = CoreRpcConfig {
            url: "127.0.0.1:0".to_string(),
            ..CoreRpcConfig::default()
        };
        let service = OfferSyncService::from_config(
            handle,
            FileRegistry::new(),
            0,
            BackendConfig::CoreRpc(config),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        (service, address, now)
    }

    /// A sync whose backend cannot name its network schedules a
    /// non-penalizing retry for each maker it could not poll, so a maker near
    /// the stale age is not pruned for a probe that never ran.
    #[test]
    fn a_sync_the_backend_cannot_serve_keeps_its_polls_due() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offerbook.json");
        let (service, address, now) = sync_of_a_nearly_stale_maker(&path);

        service.run_once(Instant::now).unwrap();

        for mut book in [
            service.offerbook.snapshot().unwrap(),
            OfferBook::read_from_disk(&path).unwrap(),
        ] {
            assert!(book.makers[0].backend_retry_pending);
            assert!(book.makers[0]
                .next_offer_check_ts
                .is_some_and(|ts| ts > now));
            assert_eq!(book.prune_stale_makers(now + 3_600), 0);
            assert_eq!(book.makers[0].address, address);
        }
    }

    /// A sync that cannot check any bond keeps the disputed ones, so a poll
    /// still accepts a maker proving one of them, and defers that maker's poll.
    #[test]
    fn a_sync_without_a_backend_keeps_disputed_bonds() {
        // Core connects on its first call, Electrum when it is opened.
        let core = BackendConfig::CoreRpc(CoreRpcConfig {
            url: "127.0.0.1:0".into(),
            ..CoreRpcConfig::default()
        });
        let electrum = BackendConfig::Electrum(ElectrumConfig {
            url: "tcp://127.0.0.1:0".into(),
            max_retries: 1,
            ..ElectrumConfig::default()
        });
        // This one is lost once the sync knows the network.
        let (lost, _server) = mock_core_config(vec![
            ("getblockchaininfo", blockchain_info("regtest")),
            ("getnetworkinfo", serde_json::json!({ "version": 280100 })),
        ]);
        for config in [core, electrum, BackendConfig::CoreRpc(lost)] {
            let dir = tempdir().unwrap();
            let mut service = sync_service(dir.path(), 0, 0);
            service.backend = BackendConnector::new(config, service.cancel.clone());
            let address = addr("6123");
            let bonds = [31, 32].map(|id| OutPoint::new(Txid::from_slice(&[id; 32]).unwrap(), 0));
            for bond in bonds {
                let announcement = FidelityAnnouncement {
                    onion: address.to_string(),
                    expires_at_height: 700,
                };
                assert!(service
                    .registry
                    .insert_fidelity(bond.txid, announcement)
                    .unwrap());
            }
            let live = HashMap::from([(address.clone(), bonds.map(|b| (b, Some(700))).into())]);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let expected = {
                let mut book = lock_debug!(service.offerbook.inner.write()).unwrap();
                book.apply_live_candidates(&live, &[], now);
                book.expected_bonds(&address).unwrap()
            };
            assert_eq!(expected, bonds);

            service.run_once(Instant::now).unwrap();

            let book = service.offerbook.snapshot().unwrap();
            assert_eq!(book.contested, live);
            assert!(book.makers[0].backend_retry_pending);
        }
    }

    /// A failed check keeps only its own disputed bond, whether the other one
    /// was found live or spent. It does not bring back the maker of a spent one.
    #[test]
    fn a_failed_check_keeps_only_its_own_disputed_bond() {
        for live in [true, false] {
            let tx = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn::default()],
                output: vec![TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: ScriptBuf::new(),
                }],
            };
            let checked = OutPoint::new(tx.compute_txid(), 0);
            let failing = OutPoint::new(Txid::from_slice(&[33; 32]).unwrap(), 0);
            let server = mock_electrum(move |method, params| match method {
                "blockchain.transaction.get" if params[0] == checked.txid.to_string() => {
                    Ok(serialize_hex(&tx).into())
                }
                "blockchain.scripthash.listunspent" if live => Ok(serde_json::json!([
                    { "tx_hash": checked.txid, "tx_pos": 0, "height": 1, "value": 1_000 }
                ])),
                "blockchain.scripthash.listunspent" => Ok(serde_json::json!([])),
                _ => Err(serde_json::json!({ "code": 1, "message": "daemon error" })),
            });
            let config = BackendConfig::Electrum(ElectrumConfig {
                url: server.url,
                max_retries: 0,
                ..ElectrumConfig::default()
            });
            let dir = tempdir().unwrap();
            let mut service = sync_service(dir.path(), 0, 0);
            service.backend = BackendConnector::new(config, service.cancel.clone());
            let address = addr("6124");
            let bonds = LiveBonds::from([(checked, Some(700)), (failing, Some(700))]);
            for bond in bonds.keys() {
                let announcement = FidelityAnnouncement {
                    onion: address.to_string(),
                    expires_at_height: 700,
                };
                assert!(service
                    .registry
                    .insert_fidelity(bond.txid, announcement)
                    .unwrap());
            }
            let disputed = HashMap::from([(address.clone(), bonds)]);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            {
                let mut book = lock_debug!(service.offerbook.inner.write()).unwrap();
                book.apply_live_candidates(&disputed, &[], now);
                book.adopt_proven_bond(&address, checked);
            }

            service.run_once(Instant::now).unwrap();

            let book = service.offerbook.snapshot().unwrap();
            if live {
                assert_eq!(book.contested, disputed);
                assert_eq!(book.makers.len(), 1);
            } else {
                assert!(book.makers.is_empty());
                assert_eq!(book.expected_bonds(&address), Some(vec![failing]));
            }
        }
    }

    /// The constructor released in v0.2.3 takes an open connection. Syncs and
    /// manual polls use it, one call at a time, as the server may not allow the
    /// caller another.
    #[test]
    fn compat_offer_sync_accepts_an_open_backend() {
        let dir = tempdir().unwrap();
        let server = mock_electrum(|_, _| Ok(serde_json::Value::Null));
        let config = BackendConfig::Electrum(ElectrumConfig {
            url: server.url.clone(),
            max_retries: 0,
            ..ElectrumConfig::default()
        });
        let service = OfferSyncService::new(
            OfferBookHandle::load_or_create(dir.path()).unwrap(),
            FileRegistry::new(),
            0,
            Arc::new(AnyBlockchain::from_config(&config).unwrap()),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
        );

        service.run_once(Instant::now).unwrap();
        let address = maker_at(1, 1);
        let inserted = add_maker(&service, &address);
        let polled = service.poll_one(&address, inserted).unwrap().unwrap();
        assert_eq!(failed_attempts(&polled), 1);

        // Asked once per connection.
        let calls = server.calls.lock().unwrap().clone();
        let opened = calls.iter().filter(|c| *c == "server.features").count();
        assert_eq!(opened, 1);

        // A call waits for the one before it, and is skipped if the service stops
        // meanwhile.
        let backend = service.open_backend().unwrap().unwrap();
        let cancel = &service.cancel;
        let (entered_tx, entered) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let (ran_tx, ran) = mpsc::channel();
        std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                OfferSyncService::query(&backend, cancel, move |_| {
                    entered_tx.send(()).unwrap();
                    let _ = released.recv();
                })
            });
            entered.recv_timeout(SOON).unwrap();
            assert!(backend.try_lock().is_err(), "the call must hold the lock");
            let holders = Arc::strong_count(&backend);
            let second = scope.spawn(|| {
                OfferSyncService::query(&backend, cancel, move |_| ran_tx.send(()).unwrap())
            });
            // The second call takes its own handle just before its thread starts.
            let started = Instant::now();
            while Arc::strong_count(&backend) == holders {
                assert!(started.elapsed() < SOON, "the second call did not start");
                sleep(Duration::from_millis(1));
            }
            // The first call is still running, so without the lock this one runs.
            assert_eq!(
                ran.recv_timeout(Duration::from_millis(500)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            cancel.store(true, Ordering::Relaxed);
            assert!(first.join().unwrap().is_err());
            assert!(second.join().unwrap().is_err());
            drop(release);
            assert_eq!(
                ran.recv_timeout(SOON),
                Err(mpsc::RecvTimeoutError::Disconnected)
            );
        });
    }

    /// Failing to save those retries does not fail the sync: it still
    /// finishes, and the retries hold in memory.
    #[test]
    fn a_sync_that_cannot_save_its_deferred_polls_still_finishes() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offerbook.json");
        let (service, _, now) = sync_of_a_nearly_stale_maker(&path);
        std::fs::create_dir(path.with_extension("partial")).unwrap();

        service.run_once(Instant::now).unwrap();

        assert!(service.offerbook.last_sync_ts.load(Ordering::Relaxed) >= now);
        assert!(service.offerbook.snapshot().unwrap().makers[0].backend_retry_pending);
        assert!(!OfferBook::read_from_disk(&path).unwrap().makers[0].backend_retry_pending);
    }

    /// How long a test waits for something that should happen at once.
    const SOON: Duration = Duration::from_secs(5);

    /// A peer that accepts connections and never answers. It reports each one on
    /// the receiver. Dropping the sender closes them all and refuses new ones.
    fn silent_peer() -> (u16, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (accepted_tx, accepted) = mpsc::channel();
        let (release, released) = mpsc::channel();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            while released.recv_timeout(Duration::from_millis(5))
                == Err(mpsc::RecvTimeoutError::Timeout)
            {
                while let Ok((socket, _)) = listener.accept() {
                    held.push(socket);
                    let _ = accepted_tx.send(());
                }
            }
        });
        (port, accepted, release)
    }

    /// A distinct maker per `id`, reached through the peer listening on `_port`.
    fn maker_at(id: usize, _port: u16) -> MakerAddress {
        #[cfg(not(feature = "integration-test"))]
        return onion_addr(&id.to_string());
        #[cfg(feature = "integration-test")]
        return MakerAddress(format!("127.0.0.{id}:{_port}"));
    }

    /// A service over an empty offerbook in `dir`. Port 0 refuses connections.
    fn sync_service(dir: &Path, rpc_port: u16, socks_port: u16) -> OfferSyncService {
        let config = CoreRpcConfig {
            url: format!("127.0.0.1:{rpc_port}"),
            ..CoreRpcConfig::default()
        };
        OfferSyncService::from_config(
            OfferBookHandle::load_or_create(dir).unwrap(),
            FileRegistry::new(),
            socks_port,
            BackendConfig::CoreRpc(config),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
        )
    }

    /// Polls `address` as a sync worker does right after finding it due.
    fn sync_poll(
        service: &OfferSyncService,
        address: &MakerAddress,
    ) -> Option<MakerOfferCandidate> {
        let start = {
            let mut book = lock_debug!(service.offerbook.inner.write()).unwrap();
            let generation = book.entry_polls(address).latest;
            book.begin_poll(address, PollTicket::Generation(generation))?
        };
        OfferSyncService::fetch_and_record_one(
            address.clone(),
            start,
            service.socks_port,
            Network::Regtest,
            &service.open_backend().unwrap().unwrap(),
            &service.offerbook,
            170_000,
            &service.cancel,
        )
    }

    /// Adds `address` and returns its insertion id.
    fn add_maker(service: &OfferSyncService, address: &MakerAddress) -> u64 {
        let mut book = lock_debug!(service.offerbook.inner.write()).unwrap();
        book.upsert_for_poll(address.clone(), 1);
        book.entry_polls(address).inserted
    }

    fn failed_attempts(maker: &MakerOfferCandidate) -> u32 {
        let MakerState::Unavailable(state) = &maker.state else {
            panic!("expected an unavailable maker, got {:?}", maker.state);
        };
        state.attempts
    }

    #[test]
    fn commands_are_answered_while_a_sync_waits_on_the_backend() {
        let dir = tempdir().unwrap();
        let (rpc_port, accepted, release) = silent_peer();
        let service = sync_service(dir.path(), rpc_port, 0);
        let offerbook = service.offerbook.clone();
        let address = addr("6107");
        // A banned maker can be polled without the backend.
        offerbook
            .record_proven_violation(&address, BanReason::ProvenViolation)
            .unwrap();
        let mut handle = service.start().unwrap();
        accepted.recv_timeout(SOON).unwrap();

        let polled = poll_and_wait(&handle.cmd_tx, address.clone(), SOON).unwrap();
        assert!(matches!(polled.state, MakerState::Banned(_)));
        let (done, removed) = mpsc::channel();
        handle
            .cmd_tx
            .send(SyncCommand::RemoveMaker { address, done })
            .unwrap();
        assert!(removed.recv_timeout(SOON).unwrap().unwrap());
        // Another service's sync of the same offerbook does not hide this one.
        let mut other = sync_service(dir.path(), 0, 0);
        other.offerbook = offerbook.clone();
        other.run_once(Instant::now).unwrap();
        assert!(offerbook.is_syncing());

        drop(release);
        handle.shutdown();
    }

    /// A hanging manual poll delays only other manual polls. Those queue up to
    /// a limit, and a removal cancels the ones still queued.
    #[test]
    fn commands_are_answered_while_a_manual_poll_hangs() {
        let dir = tempdir().unwrap();
        let (rpc_port, accepted, release) = silent_peer();
        let service = sync_service(dir.path(), rpc_port, 0);
        let offerbook = service.offerbook.clone();
        let mut handle = service.start().unwrap();
        let cmd_tx = handle.cmd_tx.clone();
        let poll = |address: MakerAddress| {
            let (done, polled) = mpsc::channel();
            cmd_tx
                .send(SyncCommand::PollMaker { address, done })
                .unwrap();
            polled
        };

        let hanging = poll(addr("6101"));
        // One connection is the startup sync's, the other this poll's.
        accepted.recv_timeout(SOON).unwrap();
        accepted.recv_timeout(SOON).unwrap();
        let address = addr("6102");
        let queued: Vec<_> = (0..MANUAL_POLL_QUEUE)
            .map(|_| poll(address.clone()))
            .collect();
        let refused = poll(addr("6103")).recv_timeout(SOON).unwrap();
        assert!(format!("{:?}", refused.unwrap_err()).contains("Too many manual polls"));
        // A refused poll does not add its maker.
        assert_eq!(offerbook.all_makers().unwrap().len(), 2);

        let (done, removed) = mpsc::channel();
        cmd_tx
            .send(SyncCommand::RemoveMaker {
                address: address.clone(),
                done,
            })
            .unwrap();
        assert!(removed.recv_timeout(SOON).unwrap().unwrap());
        assert!(hanging.try_recv().is_err());

        drop(release);
        assert!(hanging.recv_timeout(SOON).unwrap().is_err());
        for polled in queued {
            assert!(polled.recv_timeout(SOON).unwrap().unwrap().is_none());
        }
        assert!(offerbook
            .all_makers()
            .unwrap()
            .iter()
            .all(|maker| maker.address != address));
        handle.shutdown();
    }

    #[test]
    fn a_requested_sync_completes_while_a_manual_poll_hangs() {
        let dir = tempdir().unwrap();
        // A backend that hangs up at once, except on a connection it holds.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc_port = listener.local_addr().unwrap().port();
        let hold = Arc::new(AtomicBool::new(false));
        let holding = hold.clone();
        let (held_tx, held) = mpsc::channel();
        let server = std::thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                if holding.load(Ordering::SeqCst) && held_tx.send(socket).is_err() {
                    break;
                }
            }
        });
        let service = sync_service(dir.path(), rpc_port, 0);
        let offerbook = service.offerbook.clone();
        let mut handle = service.start().unwrap();
        let started = Instant::now();
        while offerbook.last_sync_ts() == 0 {
            assert!(started.elapsed() < SOON, "the startup sync did not finish");
            sleep(Duration::from_millis(10));
        }

        hold.store(true, Ordering::SeqCst);
        let (done, polled) = mpsc::channel();
        let address = addr("6101");
        handle
            .cmd_tx
            .send(SyncCommand::PollMaker { address, done })
            .unwrap();
        let socket = held.recv_timeout(SOON).unwrap();
        hold.store(false, Ordering::SeqCst);

        let (done, synced) = mpsc::channel();
        handle.cmd_tx.send(SyncCommand::SyncNow(done)).unwrap();
        synced.recv_timeout(SOON).unwrap();
        assert!(polled.try_recv().is_err());

        drop(socket);
        assert!(polled.recv_timeout(SOON).unwrap().is_err());
        handle.shutdown();

        // With nobody to hand a held connection to, the backend exits.
        drop(held);
        hold.store(true, Ordering::SeqCst);
        std::net::TcpStream::connect(("127.0.0.1", rpc_port)).unwrap();
        server.join().unwrap();
    }

    /// Polls sent to a dead poll thread fail without using up the queue or
    /// adding their maker.
    #[test]
    fn manual_polls_dropped_unrun_release_their_queue_slots() {
        let dir = tempdir().unwrap();
        let service = sync_service(dir.path(), 0, 0);
        let address = addr("6101");
        let (polls, dead) = mpsc::channel();
        drop(dead);

        for _ in 0..MANUAL_POLL_QUEUE + 2 {
            let (done, polled) = mpsc::channel();
            service.admit_poll(address.clone(), done, &polls);
            assert!(matches!(
                polled.try_recv(),
                Err(mpsc::TryRecvError::Disconnected)
            ));
        }
        let book = service.offerbook.snapshot().unwrap();
        assert!(book.makers.is_empty() && book.polls.is_empty());

        // Nor do they end the shield of a poll admitted before them.
        add_maker(&service, &address);
        lock_debug!(service.offerbook.inner.write())
            .unwrap()
            .add_manual_poll(&address);
        service.admit_poll(address.clone(), mpsc::channel().0, &polls);
        let book = service.offerbook.snapshot().unwrap();
        assert_eq!(book.entry_polls(&address).manual, 1);
    }

    /// A maker, or a Tor dial, that never answers does not hold up a stop.
    #[test]
    fn stopping_cuts_off_a_poll_of_a_silent_maker() {
        let dir = tempdir().unwrap();
        let (port, accepted, _release) = silent_peer();
        let service = sync_service(dir.path(), 0, port);
        let address = maker_at(1, port);
        add_maker(&service, &address);

        std::thread::scope(|scope| {
            let poll = scope.spawn(|| sync_poll(&service, &address));
            accepted.recv_timeout(SOON).unwrap();
            let stopped = Instant::now();
            service.cancel.store(true, Ordering::Relaxed);
            assert!(poll.join().unwrap().is_none());
            assert!(stopped.elapsed() < SOON);
        });
        // The maker is not blamed for it.
        let makers = service.offerbook.all_makers().unwrap();
        assert_eq!(failed_attempts(&makers[0]), 0);
    }

    /// Nor does a maker, or a Tor proxy, whose TCP connect never completes.
    /// Checked on Linux only, as it reads `/proc/net/tcp`.
    #[test]
    fn stopping_cuts_off_a_poll_still_connecting() {
        if !cfg!(target_os = "linux") {
            return;
        }
        let dir = tempdir().unwrap();
        // With the accept queue full, a further connect gets no answer.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let mut queued = Vec::new();
        let full = loop {
            match TcpStream::connect_timeout(&peer, Duration::from_millis(500)) {
                Ok(socket) => queued.push(socket),
                Err(e) => break e,
            }
        };
        assert_eq!(full.kind(), std::io::ErrorKind::TimedOut);
        let service = sync_service(dir.path(), 0, peer.port());
        let address = maker_at(1, peer.port());
        add_maker(&service, &address);
        // Whether a connect to the peer is pending: state 02 is SYN_SENT.
        let port = format!(":{:04X}", peer.port());
        let connecting = || {
            let sockets = std::fs::read_to_string("/proc/net/tcp").unwrap();
            sockets.lines().any(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                fields[2].ends_with(&port) && fields[3] == "02"
            })
        };
        assert!(!connecting());

        std::thread::scope(|scope| {
            let poll = scope.spawn(|| sync_poll(&service, &address));
            let started = Instant::now();
            while !connecting() {
                assert!(started.elapsed() < SOON, "the poll did not connect");
                sleep(Duration::from_millis(1));
            }
            let stopped = Instant::now();
            service.cancel.store(true, Ordering::Relaxed);
            assert!(poll.join().unwrap().is_none());
            assert!(stopped.elapsed() < SOON);
        });
        // The stop leaves no connect behind.
        assert!(!connecting());
        let makers = service.offerbook.all_makers().unwrap();
        assert_eq!(failed_attempts(&makers[0]), 0);
    }

    /// Requests waiting together are all answered by one sync.
    #[test]
    fn batched_sync_requests_share_one_sync() {
        let dir = tempdir().unwrap();
        let sync_calls = || {
            vec![
                ("getblockchaininfo", blockchain_info("regtest")),
                ("getnetworkinfo", serde_json::json!({ "version": 280100 })),
                ("getblockcount", serde_json::json!(1)),
            ]
        };
        // Replies for the startup sync, the requested one and the check below.
        let mut replies: Vec<_> = sync_calls().into_iter().chain(sync_calls()).collect();
        replies.push(("getblockcount", serde_json::json!(1)));
        let (core, server) = mock_core_config(replies);
        let mut service = sync_service(dir.path(), 0, 0);
        service.backend =
            BackendConnector::new(BackendConfig::CoreRpc(core), service.cancel.clone());

        let (requests, queue) = mpsc::channel();
        let waiting: Vec<_> = (0..3)
            .map(|_| {
                let (done, waiting) = mpsc::channel();
                requests.send(done).unwrap();
                waiting
            })
            .collect();
        drop(requests);
        service.run_cycles(queue);

        for done in waiting {
            done.try_recv().unwrap();
        }
        // A third sync would have used up this reply.
        let core = service.backend.connect().unwrap();
        assert_eq!(core.get_block_count().unwrap(), 1);
        server.join().unwrap();
    }

    /// `Stop` is acked once the running sync and poll have ended, which a silent
    /// backend does not hold up. What is queued before it is answered without
    /// running; nothing behind it runs.
    #[cfg(feature = "integration-test")]
    #[test]
    fn stop_waits_for_the_running_sync_and_runs_nothing_behind_it() {
        let dir = tempdir().unwrap();
        let (rpc_port, accepted, _release) = silent_peer();
        let service = sync_service(dir.path(), rpc_port, 0);
        let offerbook = service.offerbook.clone();
        let address = addr("6107");
        offerbook
            .record_proven_violation(&address, BanReason::ProvenViolation)
            .unwrap();
        let mut handle = service.start().unwrap();
        accepted.recv_timeout(SOON).unwrap();
        let (hanging_tx, hanging) = mpsc::channel();
        handle
            .cmd_tx
            .send(SyncCommand::PollMaker {
                address: addr("6101"),
                done: hanging_tx,
            })
            .unwrap();
        accepted.recv_timeout(SOON).unwrap();

        let (queued_tx, queued) = mpsc::channel();
        let (before_tx, before) = mpsc::channel();
        let (stop_tx, stopped) = mpsc::channel();
        let (after_tx, after) = mpsc::channel();
        let (done, removed) = mpsc::channel();
        for command in [
            SyncCommand::PollMaker {
                address: addr("6102"),
                done: queued_tx,
            },
            SyncCommand::SyncNow(before_tx),
            SyncCommand::Stop(stop_tx),
            SyncCommand::SyncNow(after_tx),
            SyncCommand::RemoveMaker { address, done },
        ] {
            // The service may already have stopped listening.
            let _ = handle.cmd_tx.send(command);
        }
        // Dropped unanswered.
        assert_eq!(
            after.recv_timeout(SOON),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
        assert!(removed.recv_timeout(SOON).is_err());
        stopped.recv_timeout(SOON).unwrap();
        before.try_recv().unwrap();
        assert!(hanging.try_recv().unwrap().is_err());
        let discarded = queued.try_recv().unwrap().unwrap_err();
        assert!(format!("{discarded:?}").contains("stopping"));
        assert!(!offerbook.is_syncing());
        // The banned maker and the two polled ones; the removal never ran.
        assert_eq!(offerbook.all_makers().unwrap().len(), 3);
        assert!(!handle.shutdown.load(Ordering::Relaxed));
        handle.shutdown();
    }

    /// Makers a sync had no time for stay due without penalty and go first in
    /// the next one, so those at the front cannot starve the rest.
    #[test]
    fn a_sync_out_of_time_defers_the_rest_and_polls_them_first_next_time() {
        let dir = tempdir().unwrap();
        let (port, accepted, release) = silent_peer();
        let service = sync_service(dir.path(), 0, port);
        let workers = 2;
        let makers: Vec<_> = (1..=workers + 2).map(|id| maker_at(id, port)).collect();
        let due = makers
            .iter()
            .map(|address| (address.clone(), add_maker(&service, address)))
            .collect();
        let budget_spent = Arc::new(AtomicBool::new(false));
        let spent = budget_spent.clone();
        let expired = move || spent.load(Ordering::SeqCst);

        std::thread::scope(|scope| {
            let sync =
                scope.spawn(|| service.poll_within_budget(due, Network::Regtest, workers, expired));
            // Each worker holds one maker until the budget is spent.
            for _ in 0..workers {
                accepted.recv_timeout(SOON).unwrap();
            }
            budget_spent.store(true, Ordering::SeqCst);
            drop(release);
            sync.join().unwrap().unwrap();
        });

        let book = service.offerbook.snapshot().unwrap();
        for (i, maker) in book.makers.iter().enumerate() {
            assert_eq!(maker.backend_retry_pending, i >= workers);
            assert_eq!(failed_attempts(maker), u32::from(i < workers));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(book.makers_to_poll(now, &HashMap::new()), makers[workers..]);
        let due = book.makers_to_poll(u64::MAX, &HashMap::new());
        assert_eq!(due.len(), makers.len());
        assert_eq!(due[..2], makers[workers..]);
    }

    /// The budget covers the preflight: a sync that spends it all there polls
    /// nobody, starts no workers and defers every maker.
    #[test]
    fn a_sync_whose_preflight_spends_the_budget_polls_nobody() {
        let dir = tempdir().unwrap();
        let (port, accepted, _release) = silent_peer();
        let mut service = sync_service(dir.path(), 0, port);
        let (core, server) = mock_core_config(vec![
            ("getblockchaininfo", blockchain_info("regtest")),
            ("getnetworkinfo", serde_json::json!({ "version": 280100 })),
            ("getblockcount", serde_json::json!(1)),
        ]);
        service.backend =
            BackendConnector::new(BackendConfig::CoreRpc(core), service.cancel.clone());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let start = Instant::now();
        let late = Arc::new(AtomicBool::new(false));
        let is_late = late.clone();
        let (read_tx, clock_reads) = mpsc::channel();
        let clock = move || {
            let _ = read_tx.send(std::thread::current().id());
            match is_late.load(Ordering::SeqCst) {
                true => start + OFFER_POLL_TIMEOUT,
                false => start,
            }
        };

        std::thread::scope(|scope| {
            // The preflight needs this lock after its backend calls.
            let mut book = lock_debug!(service.offerbook.inner.write()).unwrap();
            book.upsert_for_poll(maker_at(1, port), now);
            let sync = scope.spawn(|| service.run_once(clock));
            assert_eq!(server.join().unwrap().len(), 3);
            late.store(true, Ordering::SeqCst);
            drop(book);
            let sync_thread = sync.thread().id();
            sync.join().unwrap().unwrap();
            // A worker reads the clock before anything else.
            assert!(clock_reads.iter().all(|reader| reader == sync_thread));
        });

        assert!(accepted.try_recv().is_err());
        let makers = service.offerbook.all_makers().unwrap();
        assert!(makers[0].backend_retry_pending);
        assert_eq!(failed_attempts(&makers[0]), 0);
    }

    /// A worker can wait for the offerbook until the budget is spent.
    #[test]
    fn a_maker_whose_poll_waited_out_the_budget_is_deferred() {
        let dir = tempdir().unwrap();
        let (port, accepted, _release) = silent_peer();
        let service = sync_service(dir.path(), 0, port);
        let address = maker_at(1, port);
        let due = vec![(address.clone(), add_maker(&service, &address))];
        let queue = Arc::new(Mutex::new(due.into_iter()));
        // The budget runs out as the worker gets the offerbook, so only a check
        // made with that lock held can see it.
        let book = service.offerbook.inner.clone();
        let expired = move || book.try_write().is_err();

        let workers = service
            .spawn_offer_workers(&queue, Network::Regtest, 1, expired)
            .unwrap();
        OfferSyncService::join_offer_workers(workers);
        let left = lock_debug!(queue.lock()).unwrap().by_ref().collect();
        service
            .poll_within_budget(left, Network::Regtest, 1, || true)
            .unwrap();

        assert!(accepted.try_recv().is_err());
        let makers = service.offerbook.all_makers().unwrap();
        assert!(makers[0].backend_retry_pending);
        assert_eq!(failed_attempts(&makers[0]), 0);
    }

    /// A manual poll still asking the backend for its network when its maker is
    /// removed and added back does not poll the new entry.
    #[test]
    fn a_manual_poll_in_preflight_leaves_a_replacement_alone() {
        let dir = tempdir().unwrap();
        let mut service = sync_service(dir.path(), 0, 0);
        let (core, server) = mock_core_config(vec![
            ("getblockcount", serde_json::json!(1)),
            ("getblockchaininfo", blockchain_info("regtest")),
            ("getnetworkinfo", serde_json::json!({ "version": 280100 })),
        ]);
        // The mock serves one connection at a time, so this one blocks the poll's.
        let blocking = CoreRPC::new(&core).unwrap();
        blocking.get_block_count().unwrap();
        service.backend =
            BackendConnector::new(BackendConfig::CoreRpc(core), service.cancel.clone());
        let address = addr("6101");
        let inserted = add_maker(&service, &address);
        let idle = Arc::strong_count(&service.cancel);

        std::thread::scope(|scope| {
            let poll = scope.spawn(|| service.poll_one(&address, inserted));
            // The connector the poll clones shares the flag.
            let started = Instant::now();
            while Arc::strong_count(&service.cancel) == idle {
                assert!(started.elapsed() < SOON, "the poll did not start");
                sleep(Duration::from_millis(1));
            }
            assert!(service.offerbook.remove(&address).unwrap());
            add_maker(&service, &address);
            drop(blocking);
            assert!(poll.join().unwrap().unwrap().is_none());
        });
        assert_eq!(server.join().unwrap().len(), 3);

        let makers = service.offerbook.all_makers().unwrap();
        assert_eq!(makers.len(), 1);
        assert_eq!(failed_attempts(&makers[0]), 0);
    }

    /// A maker banned while its manual poll still asks the backend for its
    /// network is refused, not contacted.
    #[test]
    fn a_manual_poll_in_preflight_refuses_a_maker_banned_meanwhile() {
        let dir = tempdir().unwrap();
        let mut service = sync_service(dir.path(), 0, 0);
        let (core, server) = mock_core_config(vec![
            ("getblockcount", serde_json::json!(1)),
            ("getblockchaininfo", blockchain_info("regtest")),
            ("getnetworkinfo", serde_json::json!({ "version": 280100 })),
        ]);
        // The mock serves one connection at a time, so this one blocks the poll's.
        let blocking = CoreRPC::new(&core).unwrap();
        blocking.get_block_count().unwrap();
        service.backend =
            BackendConnector::new(BackendConfig::CoreRpc(core), service.cancel.clone());
        let address = addr("6101");
        let inserted = add_maker(&service, &address);
        let latest = || {
            let book = service.offerbook.snapshot().unwrap();
            book.entry_polls(&address).latest
        };
        let before = latest();
        let idle = Arc::strong_count(&service.cancel);

        std::thread::scope(|scope| {
            let poll = scope.spawn(|| service.poll_one(&address, inserted));
            // The connector the poll clones shares the flag.
            let started = Instant::now();
            while Arc::strong_count(&service.cancel) == idle {
                assert!(started.elapsed() < SOON, "the poll did not start");
                sleep(Duration::from_millis(1));
            }
            service
                .offerbook
                .record_proven_violation(&address, BanReason::ProvenViolation)
                .unwrap();
            drop(blocking);
            let maker = poll.join().unwrap().unwrap().unwrap();
            assert!(matches!(maker.state, MakerState::Banned(_)));
        });
        assert_eq!(server.join().unwrap().len(), 3);
        // Starting a poll would have given the maker a new generation.
        assert_eq!(latest(), before);
    }

    #[test]
    fn a_poll_result_from_before_a_removal_is_discarded() {
        let dir = tempdir().unwrap();
        let (port, accepted, release) = silent_peer();
        let service = sync_service(dir.path(), 0, port);
        let address = maker_at(1, port);
        let removed = add_maker(&service, &address);

        std::thread::scope(|scope| {
            let poll = scope.spawn(|| sync_poll(&service, &address));
            accepted.recv_timeout(SOON).unwrap();
            assert!(service.offerbook.remove(&address).unwrap());
            add_maker(&service, &address);
            drop(release);
            assert!(poll.join().unwrap().is_none());
        });
        // Nor does a request still queued for the removed entry poll the new one.
        assert!(service.poll_one(&address, removed).unwrap().is_none());

        // The failed poll belongs to the removed entry, not to the new one.
        let makers = service.offerbook.all_makers().unwrap();
        assert_eq!(makers.len(), 1);
        assert_eq!(failed_attempts(&makers[0]), 0);
    }

    /// Discovery can change a maker's bonds while its offer is checked against
    /// the old ones.
    #[test]
    fn a_poll_result_for_an_outdated_bond_set_is_discarded() {
        let dir = tempdir().unwrap();
        let (port, accepted, release) = silent_peer();
        let service = sync_service(dir.path(), 0, port);
        let address = maker_at(1, port);
        add_maker(&service, &address);
        let bond = OutPoint::new(Txid::from_slice(&[1; 32]).unwrap(), 0);

        std::thread::scope(|scope| {
            let poll = scope.spawn(|| sync_poll(&service, &address));
            accepted.recv_timeout(SOON).unwrap();
            lock_debug!(service.offerbook.inner.write())
                .unwrap()
                .upsert_discovered(address.clone(), Some(bond), None, 2);
            drop(release);
            assert!(poll.join().unwrap().is_none());
        });
        let makers = service.offerbook.all_makers().unwrap();
        assert_eq!(failed_attempts(&makers[0]), 0);
    }

    /// A maker whose manual poll, already running when the sync found it due,
    /// has since recorded a result is neither polled again nor deferred.
    #[test]
    fn a_sync_leaves_a_maker_polled_since_it_was_found_due() {
        let dir = tempdir().unwrap();
        let (port, accepted, release) = silent_peer();
        let service = sync_service(dir.path(), 0, port);
        let address = maker_at(1, port);
        add_maker(&service, &address);
        let due = std::thread::scope(|scope| {
            let poll = scope.spawn(|| sync_poll(&service, &address));
            accepted.recv_timeout(SOON).unwrap();
            let book = service.offerbook.snapshot().unwrap();
            drop(release);
            assert!(poll.join().unwrap().is_some());
            vec![(address.clone(), book.entry_polls(&address).latest)]
        });
        let polled = service.offerbook.all_makers().unwrap();

        for spent in [false, true] {
            service
                .poll_within_budget(due.clone(), Network::Regtest, 1, move || spent)
                .unwrap();
        }
        let down = TakerError::General("backend down".into());
        service.defer_polls(&due, down, 1).unwrap();
        assert_eq!(service.offerbook.all_makers().unwrap(), polled);
    }

    #[test]
    fn of_two_overlapping_polls_only_the_newer_is_recorded() {
        let dir = tempdir().unwrap();
        let (port, accepted, release) = silent_peer();
        let service = sync_service(dir.path(), 0, port);
        let address = maker_at(1, port);
        add_maker(&service, &address);

        std::thread::scope(|scope| {
            let older = scope.spawn(|| sync_poll(&service, &address));
            accepted.recv_timeout(SOON).unwrap();
            let newer = scope.spawn(|| sync_poll(&service, &address));
            accepted.recv_timeout(SOON).unwrap();
            drop(release);
            assert!(older.join().unwrap().is_none());
            assert_eq!(failed_attempts(&newer.join().unwrap().unwrap()), 1);
        });
    }

    /// A manual poll overtaken by a sync's poll of the same maker polls again,
    /// rather than telling its caller the maker was removed.
    #[test]
    fn a_manual_poll_overtaken_by_a_sync_polls_again() {
        let dir = tempdir().unwrap();
        let (port, accepted, release) = silent_peer();
        let mut service = sync_service(dir.path(), 0, port);
        let network_calls = || {
            vec![
                ("getblockchaininfo", blockchain_info("regtest")),
                ("getnetworkinfo", serde_json::json!({ "version": 280100 })),
            ]
        };
        let (core, server) =
            mock_core_config(network_calls().into_iter().chain(network_calls()).collect());
        service.backend =
            BackendConnector::new(BackendConfig::CoreRpc(core), service.cancel.clone());
        let address = maker_at(1, port);
        let inserted = add_maker(&service, &address);

        std::thread::scope(|scope| {
            let poll = scope.spawn(|| service.poll_one(&address, inserted));
            accepted.recv_timeout(SOON).unwrap();
            // What a sync's poll of the same maker does first.
            lock_debug!(service.offerbook.inner.write())
                .unwrap()
                .begin_poll(&address, PollTicket::Inserted(inserted))
                .unwrap();
            drop(release);
            let maker = poll.join().unwrap().unwrap().unwrap();
            assert_eq!(failed_attempts(&maker), 1);
        });
        assert_eq!(server.join().unwrap().len(), 4);
    }

    #[test]
    fn a_manual_poll_without_an_answer_times_out() {
        let (cmd_tx, cmd_rx) = mpsc::channel();

        let error = poll_and_wait(&cmd_tx, addr("6107"), Duration::ZERO).unwrap_err();
        assert!(format!("{error:?}").contains("timed out"), "{:?}", error);
        assert!(matches!(
            cmd_rx.try_recv().unwrap(),
            SyncCommand::PollMaker { .. }
        ));
    }

    #[test]
    fn removal_falls_back_when_sync_is_busy_or_stopped() {
        for stopped in [false, true] {
            let dir = tempdir().unwrap();
            let offerbook = OfferBookHandle::load_or_create(dir.path()).unwrap();
            let address = addr("6107");
            offerbook
                .record_proven_violation(&address, BanReason::ProvenViolation)
                .unwrap();
            let (cmd_tx, cmd_rx) = mpsc::channel();
            let receiver = if stopped {
                drop(cmd_rx);
                None
            } else {
                Some(cmd_rx)
            };
            let handle = OfferSyncHandle {
                shutdown: Arc::new(AtomicBool::new(false)),
                join: None,
                cmd_tx,
                offerbook: offerbook.clone(),
            };

            assert!(handle.remove_maker(address).unwrap());
            assert!(offerbook.all_makers().unwrap().is_empty());
            assert!(OfferBook::read_from_disk(&offerbook.path)
                .unwrap()
                .makers
                .is_empty());
            if let Some(receiver) = receiver {
                // The busy service still has a removal queued for after sync.
                assert!(matches!(
                    receiver.try_recv().unwrap(),
                    SyncCommand::RemoveMaker { .. }
                ));
            }
        }
    }

    #[test]
    fn removal_reports_an_entry_removed_during_the_request() {
        let dir = tempdir().unwrap();
        let offerbook = OfferBookHandle::load_or_create(dir.path()).unwrap();
        let address = addr("6107");
        offerbook
            .record_proven_violation(&address, BanReason::ProvenViolation)
            .unwrap();
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let worker_book = offerbook.clone();
        let worker = std::thread::spawn(move || {
            let SyncCommand::RemoveMaker { address, done } = cmd_rx.recv().unwrap() else {
                panic!("expected a removal request");
            };
            worker_book.remove(&address).unwrap();
            // Models a second queued removal after a timeout fallback.
            let _ = done.send(Ok(worker_book.remove(&address).unwrap()));
        });
        let handle = OfferSyncHandle {
            shutdown: Arc::new(AtomicBool::new(false)),
            join: None,
            cmd_tx,
            offerbook: offerbook.clone(),
        };

        assert!(handle.remove_maker(address).unwrap());
        worker.join().unwrap();
        assert!(offerbook.all_makers().unwrap().is_empty());
    }

    #[test]
    fn timed_sync_uses_current_book_when_ack_is_missing() {
        let (cmd_tx, cmd_rx) = mpsc::channel();

        sync_and_wait(&cmd_tx, Duration::ZERO).unwrap();
        assert!(matches!(cmd_rx.recv().unwrap(), SyncCommand::SyncNow(_)));
    }
}
