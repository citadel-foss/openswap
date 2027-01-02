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
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Mutex, RwLock,
    },
    thread::{sleep, Builder, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(feature = "integration-test")]
use std::net::TcpStream;

use bitcoin::{Network, OutPoint, PublicKey, ScriptBuf};
use bitcoind::bitcoincore_rpc::{jsonrpc, Error as CoreRpcError};
use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    atomic_file::{read_json, write_json_atomically},
    lock_debug,
    protocol::{
        common_messages::{
            FidelityProof, GetOffer as RouterGetOffer, Offer, PeerOfferReply,
            TakerToMakerMessage as RouterTakerToMakerMessage,
        },
        contract::calculate_swap_fee,
        error::ProtocolError,
        features::BIP324,
    },
    wallet::{
        blockchain::network_for_chain_name, verify_fidelity_checks, AnyBlockchain, Blockchain,
        FidelityError, WalletError, MAX_FIDELITY_TIMELOCK,
    },
    watch_tower::{
        registry_storage::FileRegistry,
        utils::{clearnet_identity, is_valid_maker_address, process_fidelity},
    },
};

/// Maximum number of attempts to connect to a maker.
const FIRST_CONNECT_ATTEMPTS: u32 = 2;
/// Tor's default `SocksTimeout`. Cutting the onion setup off sooner marks
/// healthy makers unresponsive; this way Tor decides when it is unreachable.
/// It also bounds the wait for a relay to take a session's subscription.
#[cfg(not(feature = "integration-test"))]
const TOR_CONNECT_TIMEOUT_SEC: u64 = 120;
/// Integration tests reach loopback and a local relay, which answer at once.
#[cfg(feature = "integration-test")]
const TOR_CONNECT_TIMEOUT_SEC: u64 = 10;
/// Timeout in seconds for each read and write once connected.
const FIRST_CONNECT_ATTEMPT_TIMEOUT_SEC: u64 = 30;
/// Sleep delay in milliseconds between connection retry attempts.
const FIRST_CONNECT_SLEEP_DELAY_SEC: u64 = 1000;

use super::{
    api::{capped, dial_maker_within, ConnectionType, Transport, Transports},
    background_services::{can_reach, PeerDial},
    error::TakerError,
};
use crate::nostr_tunnel::RelayDialer;

enum SyncCommand {
    SyncNow(mpsc::Sender<()>),
    PollMaker {
        address: MakerAddress,
        done: mpsc::Sender<Result<Option<MakerOfferCandidate>, TakerError>>,
    },
    RemoveMaker {
        address: MakerAddress,
        done: mpsc::Sender<Result<bool, TakerError>>,
    },
    /// Test only: end the sync thread alone, without touching the shutdown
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

/// Makers that never proved a bond are removed from the visible offerbook after
/// this long. Their compact suppression record prevents an unchanged fidelity
/// announcement from immediately adding them back.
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

    /// Supporting protocol (Legacy or Taproot), if known. Still written so
    /// v0.2.3 can read this book.
    pub protocol: Option<MakerProtocol>,

    /// Feature names from the maker's last Hello that this build recognizes,
    /// so the list stays bounded by the registry.
    #[serde(default)]
    pub(crate) features: Vec<String>,

    /// Timestamp(secs) of last successful offer download, used to avoid re-downloading offers too frequently.
    /// Cleared on a maker whose proven bond is dead, until it proves another.
    pub last_offer_update_ts: Option<u64>,

    /// Timestamp (secs) when this candidate first entered the offerbook. This
    /// bounds the lifetime of makers that have never returned a valid offer.
    #[serde(default)]
    pub first_seen_ts: Option<u64>,

    /// Whether a poll the taker could not make for a reason of its own, a
    /// backend failure or the maker being out of its reach, is awaiting a
    /// non-penalizing retry. Such a maker does not go stale meanwhile.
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

    /// The bond in the maker's last verified offer, or the one discovery
    /// announced while it has proven none. An announcement can be forged.
    fn bond_outpoint(&self) -> Option<OutPoint> {
        self.offer
            .as_ref()
            .map(|offer| offer.fidelity.bond.outpoint)
            .or(self.fidelity_outpoint)
    }

    /// Whether the proven bond's locktime has passed at `height` (0 if the tip
    /// is unknown). False for a maker that has proven none.
    fn proven_bond_has_expired(&self, height: u32) -> bool {
        self.offer
            .as_ref()
            .is_some_and(|offer| offer.fidelity.bond.lock_time.to_consensus_u32() < height)
    }

    /// Whether the proven bond is dead and the maker is kept only in case it
    /// proves another. Any verified offer sets the timestamp again.
    fn awaits_replacement_bond(&self) -> bool {
        self.offer.is_some() && self.last_offer_update_ts.is_none()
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
    /// The bond output is gone, and its locktime is not known to have passed.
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
    is_syncing: Arc<AtomicBool>,
    last_sync_ts: Arc<AtomicU64>,
    bip324_required: Arc<AtomicBool>,
    reach: Arc<RwLock<Reach>>,
}

/// Which makers a taker can reach, as [`can_reach`] decides. Makers out of
/// reach stay in the offerbook with their offers and keys, so a taker that
/// returns to a route reaching them still checks them against what it knew,
/// but no listing, route or poll uses them meanwhile.
#[derive(Debug, Clone, Copy)]
struct Reach {
    connection_type: ConnectionType,
    relays: bool,
}

impl Default for Reach {
    fn default() -> Self {
        Self {
            connection_type: ConnectionType::Tor,
            relays: false,
        }
    }
}

impl Reach {
    fn admits(&self, address: &MakerAddress) -> bool {
        can_reach(self.connection_type, self.relays, &address.0)
    }

    /// Whether `maker` shows in listings: reachable, or banned, as a ban is
    /// shown wherever its maker is.
    fn shows(&self, address: &MakerAddress, state: &MakerState) -> bool {
        matches!(state, MakerState::Banned(_)) || self.admits(address)
    }
}

impl OfferBookHandle {
    fn reach(&self) -> Reach {
        self.reach.read().map(|reach| *reach).unwrap_or_default()
    }

    fn set_reach(&self, connection_type: ConnectionType, relays: bool) {
        if let Ok(mut reach) = self.reach.write() {
            *reach = Reach {
                connection_type,
                relays,
            };
        }
    }

    /// Returns true if the offerbook sync is currently running.
    pub fn is_syncing(&self) -> bool {
        self.is_syncing.load(Ordering::Relaxed)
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
        let reach = self.reach();
        snapshot
            .makers
            .retain(|maker| reach.shows(&maker.address, &maker.state));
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
        let reach = self.reach();
        let book = lock_debug!(self.inner.read())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
        let mut makers = book.active_makers(protocol);
        makers.retain(|maker| reach.admits(&maker.address));
        Ok(makers)
    }

    /// Fetch all good makers
    pub fn good_makers(&self) -> Result<Vec<OfferAndAddress>, TakerError> {
        let reach = self.reach();
        let book = lock_debug!(self.inner.read())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
        let mut makers = book.good_makers();
        makers.retain(|maker| reach.admits(&maker.address));
        Ok(makers)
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
        let reach = self.reach();
        let mut makers = lock_debug!(self.inner.read())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?
            .all_makers();
        makers.retain(|maker| reach.shows(&maker.address, &maker.state));
        Ok(makers)
    }

    /// The tweakable key of the offer last stored for `address`, whatever state
    /// the maker is in. It outlives a maker removed for a dead bond.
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
        // All collections, or a suppressed record would recreate the maker -
        // and its ban - on the next discovery cycle.
        let suppressed = book.suppressed_makers.remove(address).is_some();
        let retired = book.retired_identities.remove(address).is_some();
        book.unbacked_makers.remove(address);
        let removed = suppressed || retired || book.makers.len() < before;
        if removed {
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
            is_syncing: Arc::new(AtomicBool::new(false)),
            last_sync_ts: Arc::new(AtomicU64::new(0)),
            bip324_required: Arc::new(AtomicBool::new(false)),
            reach: Arc::new(RwLock::new(Reach::default())),
        })
    }
}

/// RAII guard that resets an `AtomicBool` to `false` when dropped.
/// Used to ensure `OfferBookHandle::is_syncing` is reliably cleared on every
/// exit path of `OfferSyncService::run_once`, including early returns and panics.
struct SyncGuard<'a> {
    flag: &'a AtomicBool,
}

impl Drop for SyncGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Relaxed);
    }
}

/// What one offer-fetch thread runs.
type OfferWorker = Box<dyn FnOnce() + Send>;

/// Service run on taker to check if the offerbook makers are active or not.
pub struct OfferSyncService {
    offerbook: OfferBookHandle,
    registry: FileRegistry,
    socks_port: u16,
    /// Shared so per-maker offer-fetch workers can each hold a handle.
    blockchain: Arc<AnyBlockchain>,
    /// Set to `true` by Nostr discovery after the first EOSE is received.
    initial_sync_complete: Arc<AtomicBool>,
    /// Shared with the handle and the fetch workers so shutdown stops new
    /// fetches; in-flight ones abort via the backend's own flag.
    shutdown: Arc<AtomicBool>,
    /// Tor or clearnet, from the taker's config.
    connection_type: ConnectionType,
    /// Reaches makers known by their `npub`; without it none is polled.
    relays: Option<Arc<RelayDialer>>,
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
    /// and block until it completes. If the address is not already in the offerbook
    /// it is inserted. Returns the maker's final state after the poll, or an error
    /// if the poll could not run, for example because the backend cannot name
    /// its network, or if a concurrent `remove_maker` evicted the entry before
    /// its state could be captured.
    pub fn poll_maker(&self, address: MakerAddress) -> Result<MakerOfferCandidate, TakerError> {
        let (done_tx, done_rx) = mpsc::channel();
        let address_str = address.to_string();
        self.cmd_tx.send(SyncCommand::PollMaker {
            address,
            done: done_tx,
        })?;
        done_rx.recv()??.ok_or_else(|| {
            TakerError::General(format!(
                "Maker {address_str} was removed before the poll could record a result"
            ))
        })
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
    /// and block until it completes. If the address is not already in the offerbook
    /// it is inserted. Returns the maker's final state after the poll, or an error
    /// if the poll could not run, for example because the backend cannot name
    /// its network, or if a concurrent `remove_maker` evicted the entry before
    /// its state could be captured.
    pub fn poll_maker(&self, address: MakerAddress) -> Result<MakerOfferCandidate, TakerError> {
        let (done_tx, done_rx) = mpsc::channel();
        let address_str = address.to_string();
        self.cmd_tx.send(SyncCommand::PollMaker {
            address,
            done: done_tx,
        })?;
        done_rx.recv()??.ok_or_else(|| {
            TakerError::General(format!(
                "Maker {address_str} was removed before the poll could record a result"
            ))
        })
    }

    /// Remove after sync, falling back to local removal if the service is busy or stopped.
    pub fn remove_maker(&self, address: MakerAddress) -> Result<bool, TakerError> {
        let was_present = {
            let book = lock_debug!(self.offerbook.inner.read())
                .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
            book.makers.iter().any(|maker| maker.address == address)
                || book.suppressed_makers.contains_key(&address)
                || book.retired_identities.contains_key(&address)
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
        // A queued removal still runs after the in-flight sync, cleaning up
        // any entry it rediscovered after this immediate local removal.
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
    /// Constructor method
    pub fn new(
        offerbook: OfferBookHandle,
        registry: FileRegistry,
        socks_port: u16,
        blockchain: Arc<AnyBlockchain>,
        initial_sync_complete: Arc<AtomicBool>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        Self {
            offerbook,
            registry,
            socks_port,
            blockchain,
            initial_sync_complete,
            shutdown,
            connection_type: ConnectionType::Tor,
            relays: None,
        }
    }

    /// Reach makers as a taker with `connection_type` does: makers known by
    /// their `npub` over `relays`, onions only through Tor.
    pub(crate) fn reach_with(
        mut self,
        connection_type: ConnectionType,
        relays: Arc<RelayDialer>,
    ) -> Self {
        self.connection_type = connection_type;
        self.relays = Some(relays);
        self.offerbook.set_reach(connection_type, true);
        self
    }

    /// Whether this taker can reach `address` at all.
    fn can_reach(&self, address: &MakerAddress) -> bool {
        self.offerbook.reach().admits(address)
    }

    /// How a fetch on `network` reaches makers.
    fn dial(&self, network: Network) -> PeerDial {
        PeerDial {
            connection_type: self.connection_type,
            socks_port: self.socks_port,
            network,
            relays: self.relays.clone(),
        }
    }

    /// The network of the backend, for the BIP324 magic.
    fn network(&self) -> Result<Network, TakerError> {
        let chain = self.blockchain.chain_name()?;
        network_for_chain_name(&chain).ok_or_else(|| {
            log::error!(
                "the backend reports chain {chain:?}, which this build does not support; \
                 offers are not fetched until the backend configuration is fixed"
            );
            TakerError::General(format!("unsupported chain {chain:?} from the backend"))
        })
    }

    fn run_once(&self) -> Result<(), TakerError> {
        self.offerbook.is_syncing.store(true, Ordering::Relaxed);
        let _guard = SyncGuard {
            flag: &self.offerbook.is_syncing,
        };

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();

        // Once Electrum has used up its retries, or Core has not answered, every
        // further check would wait as long. The rest of this sync's checks stay
        // unknown instead.
        let unreachable = Cell::new(false);
        let note_outage = |e: &WalletError| {
            if matches!(
                e,
                WalletError::ElectrumUnreachable { .. }
                    | WalletError::Rpc(CoreRpcError::JsonRpc(jsonrpc::Error::Transport(_)))
            ) {
                unreachable.set(true);
            }
        };
        let height = match self.blockchain.get_block_count() {
            Ok(h) => h as u32,
            Err(e) => {
                note_outage(&e);
                log::warn!("get_block_count failed; skipping fidelity prune this cycle: {e:?}");
                0
            }
        };
        // Read before the registry, so a snapshot completing in between does not
        // make an older listing count as complete.
        let discovered = self.initial_sync_complete.load(Ordering::SeqCst);
        let fidelities = self.registry.list_fidelity(height)?;
        // Discovery and the cached proofs often name the same bond: ask once.
        // `None` is a failed check, which says nothing about the output. An
        // answer is the output's confirmations, if the backend has it at all.
        let mut checked: HashMap<OutPoint, Option<Option<u32>>> = HashMap::new();
        let mut is_unspent = |outpoint: OutPoint| {
            *checked.entry(outpoint).or_insert_with(|| {
                if unreachable.get() {
                    return None;
                }
                self.blockchain
                    .get_tx_out(&outpoint.txid, outpoint.vout, Some(true))
                    .map(|output| output.map(|output| output.confirmations))
                    .inspect_err(|e| {
                        note_outage(e);
                        log::warn!(
                            "Failed to check fidelity output {outpoint}; leaving offerbook unchanged: {e:?}"
                        )
                    })
                    .ok()
            })
        };
        let (proven_bonds, expired_bonds) = {
            let book = lock_debug!(self.offerbook.inner.read())
                .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
            (book.proven_bonds(), book.expired_bonds_at(height))
        };
        // While the tip is unknown, every recorded bond counts as expired.
        let is_expired = |outpoint: &OutPoint| {
            expired_bonds
                .get(outpoint)
                .is_some_and(|locktime| height == 0 || *locktime < height)
        };
        let mut registry_candidates = HashSet::new();
        let mut absent_outpoints = Vec::new();
        let mut live_outpoints = Vec::new();
        for fidelity in fidelities {
            let outpoint = OutPoint::new(fidelity.txid, 0);
            let address = match MakerAddress::try_from(fidelity.onion_address) {
                Ok(address) => address,
                Err(e) => {
                    log::warn!("Skipping invalid maker address from registry: {e}");
                    continue;
                }
            };
            // An announcement can claim a later expiry than the signed locktime.
            // It would bring the maker back once its expired proof is gone.
            // While the tip is unknown it only keeps a maker already listed.
            let expired = is_expired(&outpoint);
            if !expired || height == 0 {
                registry_candidates.insert((address.clone(), outpoint));
            }
            if expired || !self.can_reach(&address) {
                continue;
            }
            match is_unspent(outpoint) {
                Some(Some(_)) => {
                    live_outpoints.push((address, outpoint, Some(fidelity.expire_height)))
                }
                Some(None) => absent_outpoints.push(outpoint),
                None => {}
            }
        }
        let live_candidates = group_live_fidelity_candidates(live_outpoints);

        // A missing output may only be unknown to the backend, so a proven bond
        // counts as spent only once its spend is confirmed.
        let mut live_bonds = HashSet::new();
        let mut spent_bonds = HashSet::new();
        let mut bond_backing = Vec::new();
        for (outpoint, script) in proven_bonds {
            let answer = is_unspent(outpoint);
            if let Some(confirmations) = answer {
                bond_backing.push((outpoint, confirmations.is_some_and(|n| n > 0)));
            }
            match answer {
                Some(Some(_)) => {
                    if !is_expired(&outpoint) {
                        live_bonds.insert(outpoint);
                    }
                    continue;
                }
                Some(None) if !unreachable.get() => {}
                _ => continue,
            }
            // Core needs two queries to show a spend. A reorg between them could
            // pass off a vanished bond as spent, so both must see the same tip.
            let spent = match &*self.blockchain {
                AnyBlockchain::CoreRPC(core) => core.is_spend_buried(&outpoint, &script, 1),
                AnyBlockchain::Electrum(electrum) => {
                    electrum.is_confirmed_spend(&outpoint, &script)
                }
            };
            match spent {
                Ok(true) => {
                    spent_bonds.insert(outpoint);
                }
                Ok(false) => log::warn!("Fidelity output {outpoint} is missing but not spent"),
                Err(e) => {
                    note_outage(&e);
                    log::warn!("Failed to look up the spend of {outpoint}: {e:?}")
                }
            }
        }

        {
            let mut book = lock_debug!(self.offerbook.inner.write())
                .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
            let deferred = book.defer_unreachable(|address| self.can_reach(address));
            let pruned = book.prune_stale_makers(now);
            let expired_suppressions = book.prune_expired_suppressions(height);
            let mut changed = deferred || pruned > 0 || expired_suppressions > 0;
            changed |= book.expired_bonds != expired_bonds;
            book.expired_bonds = expired_bonds;
            for (outpoint, backed) in bond_backing {
                changed |= book.record_bond_backing(outpoint, backed);
            }
            changed |= book.retire_dead_bonds(
                height,
                &spent_bonds,
                discovered.then_some(&registry_candidates),
                now,
            );
            // The registry is memory-only and starts empty. Until Nostr's initial
            // snapshot completes, absence from it does not invalidate a saved offer.
            if discovered {
                let before = book.makers.len();
                // Only a manual delete lifts a ban, so an expired or spent bond
                // must not take the ban with it.
                book.makers.retain(|maker| {
                    matches!(maker.state, MakerState::Banned(_))
                        || !self.can_reach(&maker.address)
                        || maker.offer.is_some()
                        || maker.fidelity_outpoint.is_none_or(|outpoint| {
                            registry_candidates.contains(&(maker.address.clone(), outpoint))
                        })
                });
                changed |= book.makers.len() != before;
            }
            for outpoint in absent_outpoints {
                changed |= book.remove_fidelity_outpoint(outpoint);
            }
            changed |= book.apply_live_candidates(&live_candidates, now);
            if pruned > 0 {
                log::info!("Pruned {pruned} makers that proved no bond for at least two days");
            }
            if changed {
                book.sync_unsaved = true;
            }
            if book.sync_unsaved {
                if let Err(e) = book.save(&self.offerbook.path) {
                    log::warn!("failed to persist offerbook sync, retrying next sync: {e:?}");
                }
            }
        }

        let to_poll = {
            let book = lock_debug!(self.offerbook.inner.read())
                .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
            let mut to_poll = book.makers_to_poll(now, &live_candidates);
            // Without a bond known to be live, a poll would blame the maker for
            // what our backend cannot see. It stays due for the next sync.
            to_poll.retain(|address| {
                book.contested.contains_key(address)
                    || !book.makers.iter().any(|maker| {
                        maker.address == *address
                            && maker.offer.is_some()
                            && maker
                                .bond_outpoint()
                                .is_none_or(|bond| !live_bonds.contains(&bond))
                    })
            });
            to_poll.retain(|address| self.can_reach(address));
            to_poll
        };

        if !to_poll.is_empty() {
            // The network lookup and each worker would wait out the same outage.
            let network = if unreachable.get() {
                Err(TakerError::General("the backend stopped answering".into()))
            } else {
                self.network()
            };
            match network {
                Ok(network) => {
                    let handles = self.spawn_offer_workers(to_poll, network)?;
                    Self::join_offer_workers(handles);
                }
                Err(e) => self.defer_polls(&to_poll, e, now)?,
            }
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

    /// Schedules a non-penalizing retry for makers the backend left unpolled,
    /// so a maker due for a recovery probe is not pruned for missing it. A
    /// failed save is logged: the retries already hold in memory.
    fn defer_polls(
        &self,
        makers: &[MakerAddress],
        cause: TakerError,
        now: u64,
    ) -> Result<(), TakerError> {
        let down = OfferCheckError::BackendDown(cause);
        let mut book = lock_debug!(self.offerbook.inner.write())
            .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
        for address in makers {
            book.record_offer_failure(address, &down, now);
        }
        if let Err(e) = book.write_to_disk(&self.offerbook.path) {
            log::warn!("failed to persist deferred offer polls: {e:?}");
        }
        Ok(())
    }

    /// Downloads and verifies one maker's offer with no lock held, then takes the
    /// write guard once to record the result and persist. Shared by the periodic
    /// worker pool and the manual `poll_one` path. Returns the recorded maker, or
    /// `None` if no entry exists for `addr` after the update (e.g. a concurrent
    /// `remove` raced the poll).
    fn fetch_and_record_one(
        addr: MakerAddress,
        dial: &PeerDial,
        blockchain: &AnyBlockchain,
        offerbook: &OfferBookHandle,
        now: u64,
        shutdown: &AtomicBool,
    ) -> Option<MakerOfferCandidate> {
        if shutdown.load(Ordering::Relaxed) {
            return None;
        }
        let (expected_bonds, identity, proven_bond) = match lock_debug!(offerbook.inner.read()) {
            Ok(book) => (
                book.expected_bonds(&addr),
                book.identity(&addr),
                book.undecided_proven_bond(&addr),
            ),
            Err(_) => {
                log::error!("offerbook lock poisoned; skipping maker {addr}");
                return None;
            }
        };
        let transports = Transports::from_offerbook(offerbook.clone());
        let downloaded = addr.clone().download_offer_with_retries(
            dial,
            &transports,
            identity.as_ref(),
            shutdown,
        );
        // Verify before taking the guard. The backend calls in here can block on a
        // slow server, which would serialize every worker in the pool behind it.
        let outcome = downloaded.map(|mut oa| {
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
                    verify_offered_bond(blockchain, &oa, expected_bonds.as_deref(), proven_bond)
                });
            // The height our backend saw is the one we price the bond at, so a
            // maker that reorged, or lied, cannot age its own bond.
            if let Ok(height) = verdict.as_ref() {
                oa.offer.fidelity.bond.conf_height = Some(*height);
            }
            (oa, verdict)
        });
        // Poison means a worker panicked mid-update; skip this maker instead
        // of panicking the whole worker pool.
        let mut book = match lock_debug!(offerbook.inner.write()) {
            Ok(book) => book,
            Err(_) => {
                log::error!("offerbook lock poisoned; skipping maker {addr}");
                return None;
            }
        };
        match outcome {
            Some((oa, Ok(_))) => {
                book.adopt_proven_bond(&oa.address, oa.offer.fidelity.bond.outpoint);
                book.mark_success(&oa.address, oa.offer, oa.protocol, oa.features, now)
            }
            Some((oa, Err(e))) => book.record_offer_failure(&oa.address, &e, now),
            None => book.mark_failure(&addr, UnavailableReason::NoOfferResponse, now),
        }
        // Capture the maker's final state while we still hold the write lock so
        // a concurrent `remove` can't yank it out from under the caller.
        let captured = book.makers.iter().find(|m| m.address == addr).cloned();
        if let Err(e) = book.save(&offerbook.path) {
            log::warn!("Failed to persist offerbook: {:?}", e);
        }
        captured
    }

    /// Performs a single offer fetch + fidelity verification cycle for one maker,
    /// updating the offerbook with the result. The maker is inserted if absent.
    /// Returns the maker's final state after the poll, or `None` if a
    /// concurrent `remove` evicted the entry before the recorded state could
    /// be captured. Fails if the poll cannot run: a poisoned offerbook lock,
    /// or a backend that cannot name its network, which first schedules the
    /// same non-penalizing retry a periodic sync would.
    fn poll_one(&self, address: MakerAddress) -> Result<Option<MakerOfferCandidate>, TakerError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();

        // An explicit poll overrides automatic stale-maker suppression.
        let banned = {
            let mut book = lock_debug!(self.offerbook.inner.write())
                .map_err(|_| TakerError::General("offerbook lock poisoned".into()))?;
            book.upsert_for_poll(address.clone(), now);
            book.makers
                .iter()
                .find(|m| m.address == address)
                .filter(|m| matches!(m.state, MakerState::Banned(_)))
                .cloned()
        };

        // Contacting a banned maker could only produce an offer we must ignore.
        if let Some(banned) = banned {
            log::warn!("Refusing to poll banned maker {address}");
            return Ok(Some(banned));
        }

        let network = match self.network() {
            Ok(network) => network,
            Err(e) => {
                let cause = TakerError::General(format!("backend cannot name its network: {e:?}"));
                self.defer_polls(std::slice::from_ref(&address), cause, now)?;
                return Err(e);
            }
        };
        let dial = self.dial(network);
        if !dial.can_reach(&address.0) {
            return Err(TakerError::General(format!(
                "maker {address} is reachable only over Tor, and this taker runs without it"
            )));
        }
        Ok(Self::fetch_and_record_one(
            address,
            &dial,
            &self.blockchain,
            &self.offerbook,
            now,
            &self.shutdown,
        ))
    }

    /// Spawns worker threads that fetch offers from makers and update the offerbook
    /// as each result arrives. Returns join handles.
    fn spawn_offer_workers(
        &self,
        makers: Vec<MakerAddress>,
        network: Network,
    ) -> Result<Vec<JoinHandle<()>>, TakerError> {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        self.spawn_offer_workers_with(makers, network, workers, |builder, worker| {
            builder.spawn(worker)
        })
    }

    /// [`spawn_offer_workers`](Self::spawn_offer_workers) with the thread spawn
    /// passed in, so a test can make it fail.
    ///
    /// The workers share one queue, so those that started still poll every maker
    /// when a later spawn fails. Only a pool with no worker at all is an error.
    /// Neither case may set `self.shutdown`: the watcher and the backends stop
    /// on that flag too, and a funded swap needs both.
    fn spawn_offer_workers_with(
        &self,
        makers: Vec<MakerAddress>,
        network: Network,
        worker_count: usize,
        mut spawn: impl FnMut(Builder, OfferWorker) -> std::io::Result<JoinHandle<()>>,
    ) -> Result<Vec<JoinHandle<()>>, TakerError> {
        let workers = worker_count.min(makers.len());

        let queue = Arc::new(Mutex::new(makers.into_iter()));
        let offerbook = self.offerbook.clone();
        let dial = self.dial(network);
        let blockchain = self.blockchain.clone();
        let shutdown = self.shutdown.clone();

        let mut handles = Vec::with_capacity(workers);

        for i in 0..workers {
            let queue = Arc::clone(&queue);
            let offerbook = offerbook.clone();
            let dial = dial.clone();
            let blockchain = blockchain.clone();
            let shutdown = shutdown.clone();

            let handle = match spawn(
                Builder::new().name(format!("offer-fetch-worker-{i}")),
                Box::new(move || {
                    // Electrum's client is fully synchronous: two workers calling
                    // it at once can wedge it and hang taker shutdown forever.
                    // Each worker gets its own connection.
                    let backend = match blockchain.new_connection_with_shutdown(shutdown.clone()) {
                        Ok(b) => b,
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
                        let addr = {
                            let Ok(mut guard) = lock_debug!(queue.lock()) else {
                                break;
                            };
                            guard.next()
                        };
                        let Some(addr) = addr else { break };

                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or(Duration::ZERO)
                            .as_secs();

                        let _ = Self::fetch_and_record_one(
                            addr, &dial, &backend, &offerbook, now, &shutdown,
                        );
                    }
                }),
            ) {
                Ok(handle) => handle,
                Err(e) if handles.is_empty() => {
                    return Err(TakerError::General(format!(
                        "failed to spawn offer-fetch-worker: {e}"
                    )));
                }
                Err(e) => {
                    log::warn!(
                        "failed to spawn offer-fetch-worker-{i}: {e}; {} of {workers} workers poll this cycle",
                        handles.len()
                    );
                    break;
                }
            };

            handles.push(handle);
        }

        Ok(handles)
    }

    /// Joins every fetch worker.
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

    /// Starts the offerbook service
    pub fn start(self) -> Result<OfferSyncHandle, TakerError> {
        let shutdown = self.shutdown.clone();
        let shutdown_flag = shutdown.clone();
        let offerbook = self.offerbook.clone();
        let (cmd_tx, cmd_rx) = mpsc::channel::<SyncCommand>();

        let join = std::thread::Builder::new()
            .name("offer-sync-service".to_string())
            .spawn(move || {
                log::info!("Offer sync service started");

                while !shutdown_flag.load(Ordering::Relaxed) {
                    log::info!("Running offerbook sync");
                    if let Err(e) = self.run_once() {
                        log::warn!("Offer sync iteration failed: {e:?}");
                    }
                    log::debug!("Running offerbook sync completed");
                    let mut slept = Duration::ZERO;
                    while slept < OFFER_SYNC_INTERVAL && !shutdown_flag.load(Ordering::Relaxed) {
                        match cmd_rx.try_recv() {
                            Ok(SyncCommand::SyncNow(done_tx)) => {
                                log::info!("Manual offerbook sync requested");
                                // Shutdown trumps a queued sync; still ack so a
                                // waiting caller is not left blocking on recv.
                                if shutdown_flag.load(Ordering::Relaxed) {
                                    let _ = done_tx.send(());
                                    break;
                                }
                                self.wait_for_discovery(&shutdown_flag);
                                if let Err(e) = self.run_once() {
                                    log::warn!("Manual offer sync failed: {e:?}");
                                }
                                let _ = done_tx.send(());
                                // A Stop queued behind this sync ends the
                                // thread here, before any further sync runs.
                                if let Some(stop) = self.drain_and_ack(&cmd_rx) {
                                    log::info!("Offer sync stopped for a test");
                                    let _ = stop.send(());
                                    return;
                                }
                                break;
                            }
                            Ok(SyncCommand::PollMaker { address, done }) => {
                                log::info!("Manual maker poll requested: {}", address);
                                let result = self.poll_one(address);
                                let _ = done.send(result);
                            }
                            Ok(SyncCommand::RemoveMaker { address, done }) => {
                                log::info!("Manual maker removal requested: {}", address);
                                let result = self.offerbook.remove(&address);
                                let _ = done.send(result);
                            }
                            #[cfg(feature = "integration-test")]
                            Ok(SyncCommand::Stop(done)) => {
                                log::info!("Offer sync stopped for a test");
                                let _ = done.send(());
                                return;
                            }
                            Err(mpsc::TryRecvError::Empty) => {}
                            Err(mpsc::TryRecvError::Disconnected) => return,
                        }
                        std::thread::sleep(Duration::from_secs(1));
                        slept += Duration::from_secs(1);
                    }
                }

                log::debug!("Offer sync service stopped");
            })
            .map_err(|e| TakerError::General(format!("failed to spawn offer sync service: {e}")))?;

        Ok(OfferSyncHandle {
            shutdown,
            join: Some(join),
            cmd_tx,
            offerbook,
        })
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

    /// Coalesce queued sync requests, but execute polls and removals in order.
    /// A test `Stop` ends the drain unacked and is returned, so the caller can
    /// end the service before acking it; commands behind it are not run.
    fn drain_and_ack(&self, rx: &mpsc::Receiver<SyncCommand>) -> Option<mpsc::Sender<()>> {
        while let Ok(command) = rx.try_recv() {
            match command {
                SyncCommand::SyncNow(done) => {
                    let _ = done.send(());
                }
                SyncCommand::PollMaker { address, done } => {
                    let _ = done.send(self.poll_one(address));
                }
                SyncCommand::RemoveMaker { address, done } => {
                    let _ = done.send(self.offerbook.remove(&address));
                }
                #[cfg(feature = "integration-test")]
                SyncCommand::Stop(done) => return Some(done),
            }
        }
        None
    }
}

/// Why a fidelity check failed. Only `BadBond` is the maker's doing; a backend
/// outage is ours and must not count against them.
#[derive(Debug)]
enum OfferCheckError {
    /// The backend did not answer, so the maker is not judged at all.
    BackendDown(TakerError),
    /// The backend cannot see a bond the maker already proved. Not judged either.
    UnseenBond(TakerError),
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

/// Turns a failure to find an already proven bond on chain into a retry. Our
/// backend may be behind or reorging, which is not the maker's doing. A failed
/// check of the proof itself still counts.
fn defer_unseen_bond(error: OfferCheckError) -> OfferCheckError {
    match error {
        OfferCheckError::Lifecycle(
            UnavailableReason::BondReorged
            | UnavailableReason::BondUnconfirmed
            | UnavailableReason::BondUnverified,
            cause,
        ) if !matches!(cause, TakerError::Wallet(WalletError::Fidelity(_))) => {
            OfferCheckError::UnseenBond(cause)
        }
        error => error,
    }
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

/// Checks that the bond of a maker known by its `npub` announces that `npub`.
/// Discovery finds such a maker only through that announcement, but a maker
/// polled by hand has none to match, and its certificate alone binds the bond
/// to whatever identity it names. Onion makers keep the base rule, as older
/// onion bonds may carry no announcement.
fn ensure_bond_announces_npub(
    transaction: &bitcoin::Transaction,
    confirmation_height: u32,
    address: &str,
) -> Result<(), OfferCheckError> {
    if clearnet_identity(address).is_none() {
        return Ok(());
    }
    let announced =
        process_fidelity(transaction, confirmation_height.into()).map(|found| found.onion);
    if announced.as_deref() == Some(address) {
        return Ok(());
    }
    Err(OfferCheckError::Lifecycle(
        UnavailableReason::BondUnverified,
        TakerError::General(format!(
            "Fidelity bond {} announces {announced:?}, not the npub {address} it was offered for",
            transaction.compute_txid()
        )),
    ))
}

/// Verifies the bond behind a downloaded offer. Failing to see `proven_bond`,
/// which this maker proved before, is retried rather than held against it.
fn verify_offered_bond(
    blockchain: &AnyBlockchain,
    oa: &OfferAndAddress,
    expected_bonds: Option<&[OutPoint]>,
    proven_bond: Option<OutPoint>,
) -> Result<u32, OfferCheckError> {
    verify_fidelity_with_backend(
        blockchain,
        &oa.offer.fidelity,
        &oa.address.to_string(),
        expected_bonds,
        &oa.offer.tweakable_point,
        &oa.offer.tweak_chain_code,
    )
    .map_err(|e| {
        if proven_bond == Some(oa.offer.fidelity.bond.outpoint) {
            defer_unseen_bond(e)
        } else {
            e
        }
    })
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
    ensure_bond_announces_npub(&transaction, confirmation_height, onion_addr)?;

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
    retry_after_ts: u64,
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

    /// Proven bonds past their signed locktime, with that locktime. While the
    /// tip is past it, an announcement claiming a later expiry must not bring
    /// back a maker whose proof is gone. A rollback keeps the entry, since the
    /// tip can pass the locktime again.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    expired_bonds: HashMap<OutPoint, u32>,

    /// Keys of makers removed because their proven bond died. A relay may still
    /// deliver such a maker's next bond, and whoever proves it must hold this
    /// key. Only a manual delete forgets it.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    retired_identities: HashMap<MakerAddress, PublicKey>,

    /// Addresses whose live discovered bonds disagree with each other or with
    /// the cached bond. Rebuilt on every sync, never persisted.
    #[serde(skip)]
    contested: HashMap<MakerAddress, LiveBonds>,

    /// Makers whose proven bond the chain last showed as missing or
    /// unconfirmed. They are kept without blame but cannot be picked, and a
    /// restart must not forget that.
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    unbacked_makers: HashSet<MakerAddress>,

    /// Whether an in-memory sync mutation has not yet been written to disk.
    /// Kept set after a failed save so the next sync retries persisting it.
    #[serde(skip)]
    sync_unsaved: bool,
}

impl OfferBook {
    /// Admits makers from the live discovered bonds.
    ///
    /// Discovery cannot tell which of several claims on one address is the
    /// maker's own: anyone can confirm a transaction naming any onion. So a
    /// disputed address is never removed on discovery alone. Its maker is
    /// polled, and the bond its own signed proof names becomes the cached one.
    fn apply_live_candidates(
        &mut self,
        live: &HashMap<MakerAddress, LiveBonds>,
        now_ts: u64,
    ) -> bool {
        self.contested.clear();
        let mut changed = false;
        for (address, bonds) in live {
            let cached = self
                .makers
                .iter()
                .find(|m| &m.address == address)
                .and_then(|m| m.bond_outpoint());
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
            // until a proof replaces it. Prefer the one it was suppressed with,
            // so the dispute cannot skip that cooldown.
            let seed = self
                .suppressed_makers
                .get(address)
                .and_then(|suppressed| suppressed.fidelity_outpoint)
                .filter(|outpoint| bonds.contains_key(outpoint))
                .or_else(|| bonds.keys().next().copied());
            if let Some(outpoint) = seed {
                let expiry = bonds.get(&outpoint).copied().flatten();
                changed |= self.upsert_discovered(address.clone(), Some(outpoint), expiry, now_ts);
            }
        }
        changed
    }

    /// The bonds a maker may prove: its cached bond and any of its disputed
    /// claims. `None` accepts any bond, as for a manual entry.
    fn expected_bonds(&self, address: &MakerAddress) -> Option<Vec<OutPoint>> {
        let maker = self.makers.iter().find(|m| &m.address == address);
        let cached = maker.and_then(|m| m.bond_outpoint());
        let Some(bonds) = self.contested.get(address) else {
            // A dead bond must not pin a maker that has yet to prove its next one.
            return maker
                .filter(|m| !m.awaits_replacement_bond())
                .and_then(|m| m.fidelity_outpoint)
                .and(cached)
                .map(|outpoint| vec![outpoint]);
        };
        let mut expected: Vec<OutPoint> = bonds.keys().copied().collect();
        // A cached bond can be missing from one sync, when its output check
        // failed or its announcement has not arrived yet. A lone forged claim
        // must not make the maker's proof of it fail meanwhile.
        if let Some(outpoint) = cached.filter(|outpoint| !bonds.contains_key(outpoint)) {
            expected.push(outpoint);
        }
        Some(expected)
    }

    /// Caches the bond a disputed maker proved as its own. An undisputed maker
    /// that proved a new bond only forgets its retired one.
    fn adopt_proven_bond(&mut self, address: &MakerAddress, outpoint: OutPoint) {
        let Some(maker) = self
            .makers
            .iter_mut()
            .find(|m| &m.address == address && !matches!(m.state, MakerState::Banned(_)))
        else {
            return;
        };
        let Some(bonds) = self.contested.get(address) else {
            // v0.2.3 drops a maker whose outpoint its registry has not seen yet,
            // so the new one is left for discovery to fill in.
            if maker.fidelity_outpoint.is_some_and(|old| old != outpoint) {
                maker.fidelity_outpoint = None;
                maker.fidelity_expiry_height = None;
            }
            return;
        };
        if let Some(&expiry) = bonds.get(&outpoint) {
            maker.fidelity_outpoint = Some(outpoint);
            if expiry.is_some() {
                maker.fidelity_expiry_height = expiry;
            }
        }
    }

    /// Records the chain's answer about `bond` for every maker that proved it.
    /// Returns whether any maker's answer changed, so the caller can save it.
    fn record_bond_backing(&mut self, bond: OutPoint, backed: bool) -> bool {
        let mut changed = false;
        for maker in &self.makers {
            if maker
                .offer
                .as_ref()
                .is_some_and(|offer| offer.fidelity.bond.outpoint == bond)
            {
                changed |= if backed {
                    self.unbacked_makers.remove(&maker.address)
                } else {
                    self.unbacked_makers.insert(maker.address.clone())
                };
            }
        }
        changed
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
                    .bond_outpoint()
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
                );
                if !bond_changed && now_ts < suppressed.retry_after_ts {
                    return false;
                }
                !bond_changed
            }
            None => false,
        };

        let restored = self
            .suppressed_makers
            .remove(&address)
            .and_then(|suppressed| suppressed.state);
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
        true
    }

    /// Adds a maker for an explicit user-requested poll, bypassing suppression
    /// without discarding the evidence needed if the recovery attempt fails.
    fn upsert_for_poll(&mut self, address: MakerAddress, now_ts: u64) -> bool {
        let suppressed = self.suppressed_makers.remove(&address);
        if self.makers.iter().any(|m| m.address == address) {
            return suppressed.is_some();
        }

        let (outpoint, expiry_height, restored) = suppressed
            .map(|maker| {
                (
                    maker.fidelity_outpoint,
                    maker.fidelity_expiry_height,
                    maker.state,
                )
            })
            .unwrap_or_default();
        self.insert_candidate(address, outpoint, expiry_height, now_ts, restored);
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
        self.makers.push(MakerOfferCandidate {
            address,
            fidelity_outpoint,
            fidelity_expiry_height,
            offer: None,
            state,
            legacy_proven_violation: false,
            protocol: None,
            features: Vec::new(),
            last_offer_update_ts: None,
            first_seen_ts: Some(first_seen_ts),
            backend_retry_pending: false,
            next_offer_check_ts: None,
        });
    }

    /// Marks every maker `reachable` rejects as owed a non-penalizing poll, so
    /// staleness takes neither its offer nor its key while it is out of
    /// reach, nor when it comes back before a poll has reached it.
    fn defer_unreachable(&mut self, reachable: impl Fn(&MakerAddress) -> bool) -> bool {
        let mut changed = false;
        for maker in &mut self.makers {
            if !maker.backend_retry_pending
                && !matches!(maker.state, MakerState::Banned(_))
                && !reachable(&maker.address)
            {
                maker.backend_retry_pending = true;
                changed = true;
            }
        }
        changed
    }

    /// The bond output and script of every maker that has proven one. Bans are
    /// left out: no bond state lifts them.
    fn proven_bonds(&self) -> HashMap<OutPoint, ScriptBuf> {
        self.makers
            .iter()
            .filter(|maker| !matches!(maker.state, MakerState::Banned(_)))
            .filter_map(|maker| maker.offer.as_ref())
            .map(|offer| &offer.fidelity.bond)
            .map(|bond| (bond.outpoint, bond.script_pub_key()))
            .collect()
    }

    /// [`expired_bonds`](Self::expired_bonds) as of `height` (0 if the tip is
    /// unknown), with every proven bond that has expired added. Only a bond that
    /// no valid announcement can outlive is dropped.
    fn expired_bonds_at(&self, height: u32) -> HashMap<OutPoint, u32> {
        let mut expired = self.expired_bonds.clone();
        expired.retain(|_, locktime| height < locktime.saturating_add(MAX_FIDELITY_TIMELOCK));
        for maker in &self.makers {
            if let Some(offer) = &maker.offer {
                if maker.proven_bond_has_expired(height) {
                    let bond = &offer.fidelity.bond;
                    expired.insert(bond.outpoint, bond.lock_time.to_consensus_u32());
                }
            }
        }
        expired
    }

    /// The bond `address` has proven, unless it is known to be dead.
    fn undecided_proven_bond(&self, address: &MakerAddress) -> Option<OutPoint> {
        self.makers
            .iter()
            .find(|m| &m.address == address && !m.awaits_replacement_bond())
            .and_then(|m| m.offer.as_ref())
            .map(|offer| offer.fidelity.bond.outpoint)
    }

    /// Removes proven makers whose bond is in `spent` or expired at `height` (0
    /// if the tip is unknown). Judges the bond cached now, since a poll may have
    /// replaced the one the chain was asked about.
    ///
    /// A maker with another bond in `announced` stays, but cannot be picked:
    /// whoever proves that bond must still hold the identity on record. So does
    /// every maker while `announced` is `None`: discovery has not finished, and
    /// may still deliver such a bond. A removed maker leaves its key behind in
    /// `retired_identities`.
    fn retire_dead_bonds(
        &mut self,
        height: u32,
        spent: &HashSet<OutPoint>,
        announced: Option<&HashSet<(MakerAddress, OutPoint)>>,
        now_ts: u64,
    ) -> bool {
        let mut changed = false;
        let retired_identities = &mut self.retired_identities;
        let unbacked_makers = &mut self.unbacked_makers;
        self.makers.retain_mut(|maker| {
            let expired = maker.proven_bond_has_expired(height);
            let is_spent = maker
                .offer
                .as_ref()
                .is_some_and(|offer| spent.contains(&offer.fidelity.bond.outpoint));
            if !(expired || is_spent) || matches!(maker.state, MakerState::Banned(_)) {
                return true;
            }
            let kept = announced.is_none_or(|announced| {
                announced.iter().any(|(address, other)| {
                    *address == maker.address && Some(*other) != maker.bond_outpoint()
                })
            });
            if kept && !maker.awaits_replacement_bond() {
                if maker.state == MakerState::Good {
                    maker.state = MakerState::Unavailable(UnavailableState {
                        reason: if expired {
                            UnavailableReason::BondExpired
                        } else {
                            UnavailableReason::BondReorged
                        },
                        since_ts: Some(now_ts),
                        last_attempt_ts: None,
                        attempts: 0,
                    });
                }
                // Poll for the new proof once its bond is confirmed live, not
                // when the old bond's refresh or retry comes due.
                maker.last_offer_update_ts = None;
                maker.next_offer_check_ts = None;
                changed = true;
            }
            if !kept {
                if let Some(offer) = &maker.offer {
                    retired_identities.insert(maker.address.clone(), offer.tweakable_point);
                }
                unbacked_makers.remove(&maker.address);
                changed = true;
            }
            kept
        });
        changed
    }

    /// Removes makers that have proven no bond for at least two days since they
    /// were first seen. A proven maker leaves through `retire_dead_bonds`.
    fn prune_stale_makers(&mut self, now_ts: u64) -> usize {
        let before = self.makers.len();
        let suppressed_makers = &mut self.suppressed_makers;

        self.makers.retain(|maker| {
            // Hiding a ban would drop the one record that keeps a proven cheat
            // out of every route. Hiding a proven maker would drop its identity.
            if matches!(maker.state, MakerState::Banned(_)) || maker.offer.is_some() {
                return true;
            }

            let age_anchor = maker.last_offer_update_ts.or(maker.first_seen_ts);
            let stale = !maker.backend_retry_pending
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
                        retry_after_ts: now_ts.saturating_add(STALE_MAKER_AGE.as_secs()),
                    },
                );
            }

            !stale
        });

        before - self.makers.len()
    }

    /// Drops suppression records once their fidelity bond can no longer be a
    /// discovery source. Bans and records without known expiry remain.
    fn prune_expired_suppressions(&mut self, current_height: u32) -> usize {
        if current_height == 0 {
            return 0;
        }

        let before = self.suppressed_makers.len();
        self.suppressed_makers.retain(|_, suppressed| {
            matches!(suppressed.state, Some(MakerState::Banned(_)))
                || suppressed
                    .fidelity_expiry_height
                    .is_none_or(|expiry| expiry > current_height)
        });
        before - self.suppressed_makers.len()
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

    /// Forgets an announced bond whose output is missing. A maker that proved
    /// its bond stays, since a missing output alone does not show a spend.
    fn remove_fidelity_outpoint(&mut self, outpoint: OutPoint) -> bool {
        let before = self.makers.len();
        self.makers.retain(|maker| {
            matches!(maker.state, MakerState::Banned(_))
                || maker.offer.is_some()
                || maker.fidelity_outpoint != Some(outpoint)
        });
        let before_suppressed = self.suppressed_makers.len();
        self.suppressed_makers.retain(|_, maker| {
            matches!(maker.state, Some(MakerState::Banned(_)))
                || maker.fidelity_outpoint != Some(outpoint)
        });
        self.makers.len() != before || self.suppressed_makers.len() != before_suppressed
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
        // A verified offer has a confirmed, unspent bond.
        self.unbacked_makers.remove(address);
        if let Some(m) = self.makers.iter_mut().find(|m| &m.address == address) {
            m.mark_success(offer, protocol, features, now_ts);
        }
    }

    fn mark_failure(&mut self, address: &MakerAddress, reason: UnavailableReason, now_ts: u64) {
        if let Some(m) = self.makers.iter_mut().find(|m| &m.address == address) {
            m.mark_failure(reason, now_ts);
        }
    }

    /// Scores a failed fidelity check only when the backend answered. A local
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
            OfferCheckError::BackendDown(e) | OfferCheckError::UnseenBond(e) => {
                let retry_at = now_ts.saturating_add(OFFER_SYNC_INTERVAL.as_secs());
                if let Some(maker) = self
                    .makers
                    .iter_mut()
                    .find(|m| &m.address == address && !matches!(m.state, MakerState::Banned(_)))
                {
                    maker.backend_retry_pending = true;
                    maker.next_offer_check_ts = Some(retry_at);
                }
                log::warn!("Backend failed verifying {address}; retrying at {retry_at}: {e:?}");
            }
        }
        // Not blamed, but a bond the chain does not show cannot back a swap.
        if matches!(err, OfferCheckError::UnseenBond(_)) {
            if let Some(bond) = self.undecided_proven_bond(address) {
                self.record_bond_backing(bond, false);
            }
        }
    }

    fn makers_to_poll(
        &self,
        now_ts: u64,
        live_candidates: &HashMap<MakerAddress, LiveBonds>,
    ) -> Vec<MakerAddress> {
        self.makers
            .iter()
            .filter(|m| !matches!(m.state, MakerState::Banned(_)))
            .filter(|m| match m.fidelity_outpoint {
                _ if m.offer.is_some() => true,
                None => true,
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
            .collect()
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
            .filter(|m| !self.unbacked_makers.contains(&m.address))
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

    /// Every selectable maker, online ones first. A live bond keeps an offline
    /// maker listed, and it must not be picked ahead of one that answers.
    fn good_makers(&self) -> Vec<OfferAndAddress> {
        let mut makers: Vec<_> = self
            .makers
            .iter()
            .filter(|m| !matches!(m.state, MakerState::Banned(_)))
            .filter(|m| !m.awaits_replacement_bond())
            .filter(|m| !self.unbacked_makers.contains(&m.address))
            .filter_map(|m| m.as_offer_and_address())
            .collect();
        makers.sort_by_key(|m| m.state != MakerState::Good);
        makers
    }

    /// Gets all offers.
    pub fn all_makers(&self) -> Vec<MakerOfferCandidate> {
        self.makers.to_vec()
    }

    /// The tweakable key of the offer last stored for `address`, if any, even
    /// if the maker was since removed for a dead bond.
    fn identity(&self, address: &MakerAddress) -> Option<PublicKey> {
        self.makers
            .iter()
            .find(|m| &m.address == address)
            .and_then(|m| m.offer.as_ref())
            .map(|offer| offer.tweakable_point)
            .or_else(|| self.retired_identities.get(address).copied())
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

    /// [`write_to_disk`](Self::write_to_disk), then marks pending records
    /// saved. A failed write leaves them owed, so the next one retries.
    fn save(&mut self, path: &Path) -> Result<(), TakerError> {
        self.write_to_disk(path)?;
        self.bip324_unsaved = false;
        self.sync_unsaved = false;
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
        dial: &PeerDial,
        transports: &Transports,
        identity: Option<&bitcoin::PublicKey>,
        shutdown: &AtomicBool,
    ) -> Option<OfferAndAddress> {
        for attempt in 1..=FIRST_CONNECT_ATTEMPTS {
            if shutdown.load(Ordering::Relaxed) {
                return None;
            }
            match self.clone().download_offer_auto(dial, transports, identity) {
                Ok(offer) => return Some(offer),
                Err(e) if attempt < FIRST_CONNECT_ATTEMPTS => {
                    log::debug!(
                        "Failed to fetch offer from {} (attempt {}/{}): {:?}",
                        self,
                        attempt,
                        FIRST_CONNECT_ATTEMPTS,
                        e
                    );
                    let delay = Duration::from_millis(FIRST_CONNECT_SLEEP_DELAY_SEC);
                    let mut remaining = delay;
                    while !remaining.is_zero() {
                        if shutdown.load(Ordering::Relaxed) {
                            return None;
                        }
                        let slice = remaining.min(Duration::from_millis(100));
                        sleep(slice);
                        remaining -= slice;
                    }
                }
                Err(e) => {
                    log::debug!("Exhausted retries fetching offer from {}: {:?}", self, e);
                }
            }
        }
        None
    }

    fn download_offer_auto(
        self,
        dial: &PeerDial,
        transports: &Transports,
        identity: Option<&bitcoin::PublicKey>,
    ) -> Result<OfferAndAddress, TakerError> {
        let (offer, protocol, features) = self.fetch_offer(dial, transports, identity)?;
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
    /// [`Transports::open`].
    fn fetch_offer(
        &self,
        dial: &PeerDial,
        transports: &Transports,
        identity: Option<&bitcoin::PublicKey>,
    ) -> Result<(Offer, MakerProtocol, Vec<String>), TakerError> {
        if !is_valid_maker_address(&self.0) {
            return Err(TakerError::General("invalid maker address".into()));
        }
        log::debug!("Downloading offer from maker: {}", self);

        let connect = |most| -> Result<std::net::TcpStream, TakerError> {
            let socket = dial_maker_within(
                &self.0,
                dial,
                Duration::from_secs(FIRST_CONNECT_ATTEMPT_TIMEOUT_SEC),
                capped(most, Duration::from_secs(TOR_CONNECT_TIMEOUT_SEC)),
            )?;
            socket
                .set_write_timeout(Some(Duration::from_secs(FIRST_CONNECT_ATTEMPT_TIMEOUT_SEC)))?;
            Ok(socket)
        };
        let (mut socket, features) = transports.open(
            connect,
            dial.network,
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
        let offer = match serde_cbor::from_slice(&offer_bytes)? {
            PeerOfferReply::Offer(offer) => Offer::from(*offer),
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
        if identity.is_some_and(|known| known != &offer.tweakable_point) {
            return Err(TakerError::General(
                "maker's offer key differs from the one on record".into(),
            ));
        }
        socket.authenticate(&offer.tweakable_point)?;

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

    #[cfg(feature = "integration-test")]
    fn regtest_dial() -> PeerDial {
        PeerDial {
            connection_type: ConnectionType::Tor,
            socks_port: 0,
            network: Network::Regtest,
            relays: None,
        }
    }
    use crate::{
        wallet::{blockchain::mock_electrum, CoreRPC, CoreRpcConfig, Electrum, ElectrumConfig},
        watch_tower::{
            utils::FidelityAnnouncement,
            watcher::tests::{mock_core_rpc, Node},
        },
    };
    use bitcoin::{
        absolute::LockTime,
        hashes::Hash,
        secp256k1::{Message, Secp256k1, SecretKey},
        transaction::Version,
        Amount, OutPoint, Transaction, TxOut, Txid,
    };
    use bitcoind::tempfile::tempdir;
    use serde_json::{json, Value};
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

    pub(crate) fn candidate(address: MakerAddress) -> MakerOfferCandidate {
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
            protocol::common_messages::{Hello, MakerToTakerMessage as RouterMakerToTakerMessage},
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
        let fetched = address.fetch_offer(&regtest_dial(), &transports, identity);
        maker.join().unwrap();
        fetched
    }

    /// An offer refresh is accepted only from the key on record: a session
    /// that proves another key, its own offer's, is refused before its offer
    /// can replace it.
    #[cfg(feature = "integration-test")]
    #[test]
    fn an_offer_refresh_must_come_from_the_key_on_record() {
        let secp = Secp256k1::new();
        let own = dummy_offer("unused").tweakable_point;
        let other =
            bitcoin::PublicKey::new(SecretKey::from_slice(&[9; 32]).unwrap().public_key(&secp));

        let error = fetch_from_dummy_maker(Some(&other)).unwrap_err();
        assert!(
            format!("{error:?}").contains("did not prove its key on record"),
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
        let mut offer = dummy_offer(&address.to_string());
        offer.fidelity.bond.outpoint = outpoint;
        MakerOfferCandidate {
            address: address.clone(),
            fidelity_outpoint: Some(outpoint),
            fidelity_expiry_height: Some(500),
            offer: Some(offer),
            state: MakerState::Good,
            legacy_proven_violation: false,
            protocol: Some(MakerProtocol::Taproot),
            features: Vec::new(),
            last_offer_update_ts: Some(now),
            first_seen_ts: Some(now),
            backend_retry_pending: false,
            next_offer_check_ts: None,
        }
    }

    /// Core's reply for an output that is still unspent.
    fn unspent_output() -> Result<Value, Value> {
        Ok(json!({
            "bestblock": "00".repeat(32),
            "confirmations": 1,
            "value": 0.00001,
            "scriptPubKey": { "asm": "", "hex": "", "type": "nonstandard" },
            "coinbase": false,
        }))
    }

    /// The offerbook after one sync of `maker`, and the calls Core was asked.
    /// Discovery is complete and knows `claims` for the maker's address. Core
    /// replies with `answer`; it cannot name its chain, so due polls are only
    /// marked as pending. A maker that leaves must not return on the next sync.
    fn sync_maker(
        maker: MakerOfferCandidate,
        claims: &[OutPoint],
        answer: impl Fn(&str, &Value) -> Result<Value, Value> + Send + Sync + 'static,
    ) -> (OfferBook, Vec<String>) {
        let dir = tempdir().unwrap();
        let registry = FileRegistry::new();
        for claim in claims {
            let announcement = FidelityAnnouncement {
                onion: maker.address.to_string(),
                expires_at_height: 2_000,
            };
            assert!(registry.insert_fidelity(claim.txid, announcement).unwrap());
        }
        let handle = OfferBookHandle::load_or_create(dir.path()).unwrap();
        handle.inner.write().unwrap().makers.push(maker);
        let (url, calls) = mock_core_rpc(answer);
        let config = CoreRpcConfig {
            url,
            ..CoreRpcConfig::default()
        };
        let service = OfferSyncService::new(
            handle.clone(),
            registry,
            0,
            Arc::new(AnyBlockchain::CoreRPC(CoreRPC::new(&config).unwrap())),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
        );
        service.run_once().unwrap();
        let calls = calls.lock().unwrap().clone();
        let book = handle.snapshot().unwrap();
        if book.makers.is_empty() {
            service.run_once().unwrap();
            assert!(handle.snapshot().unwrap().makers.is_empty());
        }
        (book, calls)
    }

    /// Only an expired or provably spent bond removes a maker that proved it,
    /// on either side of the stale age. It is polled only while its bond is
    /// known to be live, and every check names the output its proof names.
    #[test]
    fn a_verified_maker_leaves_only_when_its_bond_is_dead() {
        let funding = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut::NULL, TxOut::NULL],
        };
        let bond = OutPoint::new(funding.compute_txid(), 1);
        let conflicting = OutPoint::new(Txid::from_slice(&[35; 32]).unwrap(), 0);
        let down = || Err(json!({ "code": -32603, "message": "backend unavailable" }));
        let null = || Ok(Value::Null);
        let tip = |height: u32| Ok(json!(height));
        // The bond is locked until height 1000. Per case: the tip, the output
        // with and without the mempool, whether the funding is mined (`None`
        // if that lookup fails), and whether the maker stays.
        let cases = [
            (
                "live",
                tip(1_000),
                unspent_output(),
                null(),
                Some(true),
                true,
            ),
            ("spent", tip(1_000), null(), null(), Some(true), false),
            (
                "expired",
                tip(1_001),
                unspent_output(),
                null(),
                Some(true),
                false,
            ),
            ("unknown", tip(1_000), null(), null(), Some(false), true),
            (
                "unmined spend",
                tip(1_000),
                null(),
                unspent_output(),
                Some(true),
                true,
            ),
            (
                "output check fails",
                tip(1_000),
                down(),
                down(),
                Some(true),
                true,
            ),
            ("spend check fails", tip(1_000), null(), null(), None, true),
            (
                "unknown tip",
                down(),
                unspent_output(),
                null(),
                Some(true),
                true,
            ),
        ];
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for (case, tip, with_mempool, confirmed, mined, stays) in cases {
            for age in [STALE_MAKER_AGE.as_secs() - 60, STALE_MAKER_AGE.as_secs()] {
                let mut maker = good_maker(addr("6130"), bond, now - age);
                maker.fidelity_outpoint = Some(conflicting);
                let identity = maker.offer.as_ref().unwrap().tweakable_point;
                let mut node = Node::default();
                node.mine(vec![]);
                if mined == Some(true) {
                    node.mine(vec![funding.clone()]);
                }
                let (tip, with_mempool, confirmed) =
                    (tip.clone(), with_mempool.clone(), confirmed.clone());
                let asked = Arc::new(Mutex::new(Vec::new()));
                let seen = asked.clone();
                let (book, _) = sync_maker(maker, &[], move |method, params| {
                    if method == "gettxout" {
                        let output = (params[0].clone(), params[1].clone());
                        seen.lock().unwrap().push(output);
                    }
                    match method {
                        "getblockcount" => tip.clone(),
                        "gettxout" if params[2] == json!(true) => with_mempool.clone(),
                        "gettxout" => confirmed.clone(),
                        "getrawtransaction" if mined.is_none() => down(),
                        _ => node.answer(method, params),
                    }
                });
                let asked = asked.lock().unwrap();
                assert!(!asked.is_empty(), "{}", case);
                let output = (json!(bond.txid), json!(bond.vout));
                assert!(asked.iter().all(|a| *a == output), "{}: {:?}", case, asked);

                assert_eq!(book.makers.len(), usize::from(stays), "{case}, age {age}");
                assert!(book.suppressed_makers.is_empty(), "{}, age {}", case, age);
                if stays {
                    assert_eq!(book.identity(&addr("6130")), Some(identity), "{case}");
                    assert_eq!(book.makers[0].state, MakerState::Good, "{case}");
                    let missing = ["unknown", "unmined spend", "spend check fails"];
                    assert_selectable(&book, !missing.contains(&case), case);
                    let polled = ["live", "unknown tip"].contains(&case);
                    assert_eq!(book.makers[0].backend_retry_pending, polled, "{case}");
                }
            }
        }

        // An announcement that outlives the signed locktime does not bring the
        // maker back.
        let bond = OutPoint::new(funding.compute_txid(), 0);
        let maker = good_maker(addr("6130"), bond, now);
        let (book, _) = sync_maker(maker, &[bond], |method, _| match method {
            "getblockcount" => Ok(json!(1_001)),
            "gettxout" => unspent_output(),
            _ => Err(json!({ "code": -32603, "message": "backend unavailable" })),
        });
        assert!(book.makers.is_empty());

        // A reorg that drops the funding between Core's two answers leaves a
        // mined funding and a missing output, which is not a spend.
        let bond = OutPoint::new(funding.compute_txid(), 1);
        let mut node = Node::default();
        node.mine(vec![]);
        node.mine(vec![funding]);
        let node = Mutex::new(node);
        let maker = good_maker(addr("6130"), bond, now);
        let (book, _) = sync_maker(maker, &[], move |method, params| {
            let mut node = node.lock().unwrap();
            match method {
                "getblockcount" => Ok(json!(1_000)),
                "gettxout" if params[2] == json!(false) => {
                    *node = Node::default();
                    (0..3).for_each(|_| node.mine(vec![]));
                    Ok(Value::Null)
                }
                _ => node.answer(method, params),
            }
        });
        assert_eq!(book.makers.len(), 1);
        assert_eq!(book.makers[0].state, MakerState::Good);
        assert_selectable(&book, false, "reorged");
    }

    fn assert_selectable(book: &OfferBook, selectable: bool, case: &str) {
        let expected = usize::from(selectable);
        assert_eq!(book.good_makers().len(), expected, "{case}");
        let active = book.active_makers(&MakerProtocol::Taproot);
        assert_eq!(active.len(), expected, "{case}");
    }

    /// A bond with no confirmation keeps its maker unpicked until the chain
    /// shows it mined.
    #[test]
    fn an_unconfirmed_bond_cannot_be_picked_until_it_is_mined() {
        let bond = OutPoint::new(Txid::from_slice(&[47; 32]).unwrap(), 0);
        let maker = good_maker(addr("6139"), bond, 0);
        let (mut book, _) = sync_maker(maker, &[], |method, _| match method {
            "getblockcount" => Ok(json!(1_000)),
            "gettxout" => unspent_output().map(|mut output| {
                output["confirmations"] = json!(0);
                output
            }),
            _ => Err(json!({ "code": -32603, "message": "backend unavailable" })),
        });
        assert_eq!(book.makers[0].state, MakerState::Good);
        assert_selectable(&book, false, "0-conf");

        book.record_bond_backing(bond, true);
        assert_selectable(&book, true, "mined");
    }

    /// A missing output alone keeps a proven maker, unpicked until it is back.
    #[test]
    fn a_missing_bond_cannot_be_picked_until_it_is_backed() {
        let bond = OutPoint::new(Txid::from_slice(&[50; 32]).unwrap(), 0);
        let maker = good_maker(addr("6142"), bond, 0);
        let (book, _) = sync_maker(maker, &[], |method, _| match method {
            "getblockcount" => Ok(json!(1_000)),
            "gettxout" => Ok(Value::Null),
            _ => Err(json!({ "code": -32603, "message": "backend unavailable" })),
        });
        assert_eq!(book.makers[0].state, MakerState::Good);
        assert_selectable(&book, false, "missing");
        let saved = serde_json::to_string(&book).unwrap();
        let mut book: OfferBook = serde_json::from_str(&saved).unwrap();
        assert_selectable(&book, false, "reloaded");

        book.record_bond_backing(bond, true);
        assert!(book.unbacked_makers.is_empty());
        assert_selectable(&book, true, "backed");
    }

    /// A failed offerbook save logs and keeps polling, while leaving the sync
    /// dirty so the next sync retries persisting `unbacked_makers` even when
    /// nothing else changes.
    #[test]
    fn an_unbacked_maker_that_failed_to_save_is_saved_by_the_next_sync() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offerbook.json");
        let address = addr("6143");
        let other = addr("6144");
        let bond = OutPoint::new(Txid::from_slice(&[51; 32]).unwrap(), 0);
        let book = OfferBook {
            makers: vec![good_maker(address.clone(), bond, 0)],
            ..Default::default()
        };
        book.write_to_disk(&path).unwrap();

        let (url, _) = mock_core_rpc(|method, _| match method {
            "getblockcount" => Ok(json!(1_000)),
            "gettxout" => Ok(Value::Null),
            _ => Err(json!({ "code": -32603, "message": "backend unavailable" })),
        });
        let config = CoreRpcConfig {
            url,
            ..CoreRpcConfig::default()
        };
        let offerbook = OfferBookHandle::load_or_create(dir.path()).unwrap();
        let service = OfferSyncService::new(
            offerbook.clone(),
            FileRegistry::new(),
            0,
            Arc::new(AnyBlockchain::CoreRPC(CoreRPC::new(&config).unwrap())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );

        let blocker = path.with_extension("partial");
        std::fs::create_dir(&blocker).unwrap();
        service.run_once().unwrap();
        lock_debug!(offerbook.inner.write())
            .unwrap()
            .makers
            .push(candidate(other.clone()));
        service.run_once().unwrap();
        assert!(offerbook.last_sync_ts() > 0);
        assert!(
            offerbook
                .snapshot()
                .unwrap()
                .makers
                .iter()
                .find(|m| m.address == other)
                .unwrap()
                .backend_retry_pending
        );
        assert!(OfferBook::read_from_disk(&path)
            .unwrap()
            .unbacked_makers
            .is_empty());

        std::fs::remove_dir(&blocker).unwrap();
        service.run_once().unwrap();

        let reloaded = OfferBook::read_from_disk(&path).unwrap();
        assert!(reloaded.unbacked_makers.contains(&address));
        assert_selectable(&reloaded, false, "reloaded");
    }

    #[test]
    fn an_uncontested_replacement_forgets_the_retired_outpoint() {
        let address = addr("6141");
        let old = OutPoint::new(Txid::from_slice(&[48; 32]).unwrap(), 0);
        let new = OutPoint::new(Txid::from_slice(&[49; 32]).unwrap(), 0);
        let mut book = OfferBook {
            makers: vec![good_maker(address.clone(), old, 0)],
            ..Default::default()
        };

        book.adopt_proven_bond(&address, old);
        assert_eq!(book.makers[0].fidelity_outpoint, Some(old));

        book.adopt_proven_bond(&address, new);
        assert_eq!(book.makers[0].fidelity_outpoint, None);
        assert_eq!(book.makers[0].fidelity_expiry_height, None);
    }

    /// Until discovery finishes, an expired maker stays with its identity but
    /// cannot be picked. Once it is removed, its key stays on record and its
    /// announcement stays refused after a restart, unless the tip rolls back to
    /// the locktime. This holds for a maker that was added by hand.
    #[test]
    fn an_expired_maker_waits_for_discovery_then_stays_gone() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offerbook.json");
        let address = addr("6133");
        let bond = OutPoint::new(Txid::from_slice(&[36; 32]).unwrap(), 0);
        let height = Arc::new(AtomicU64::new(1_001));
        let tip = height.clone();
        let (url, _) = mock_core_rpc(move |method, _| match method {
            "getblockcount" if tip.load(Ordering::SeqCst) > 0 => {
                Ok(json!(tip.load(Ordering::SeqCst)))
            }
            "gettxout" => unspent_output(),
            _ => Err(json!({ "code": -32603, "message": "backend unavailable" })),
        });
        let config = CoreRpcConfig {
            url,
            ..CoreRpcConfig::default()
        };
        // Each call is a fresh start that loads the offerbook from disk.
        let sync = |announce: bool, discovered: bool| {
            let registry = FileRegistry::new();
            if announce {
                let announcement = FidelityAnnouncement {
                    onion: address.to_string(),
                    expires_at_height: 2_000,
                };
                assert!(registry.insert_fidelity(bond.txid, announcement).unwrap());
            }
            OfferSyncService::new(
                OfferBookHandle::load_or_create(dir.path()).unwrap(),
                registry,
                0,
                Arc::new(AnyBlockchain::CoreRPC(CoreRPC::new(&config).unwrap())),
                Arc::new(AtomicBool::new(discovered)),
                Arc::new(AtomicBool::new(false)),
            )
            .run_once()
            .unwrap();
            OfferBook::read_from_disk(&path).unwrap()
        };
        let mut maker = good_maker(address.clone(), bond, 0);
        maker.fidelity_outpoint = None;
        maker.fidelity_expiry_height = None;
        let identity = maker.offer.as_ref().unwrap().tweakable_point;
        let book = OfferBook {
            makers: vec![maker],
            ..Default::default()
        };
        book.write_to_disk(&path).unwrap();

        let book = sync(false, false);
        assert_eq!(book.identity(&address), Some(identity));
        assert!(book.good_makers().is_empty());
        assert!(!book.makers[0].backend_retry_pending);

        // The announcement may also arrive only after the maker is gone.
        assert!(sync(false, true).makers.is_empty());
        let book = sync(true, true);
        assert!(book.makers.is_empty());
        assert_eq!(book.expired_bonds, HashMap::from([(bond, 1_000)]));
        assert_eq!(book.expired_bonds_at(0), book.expired_bonds);
        // No valid announcement of this bond lasts longer.
        let last = 1_000 + MAX_FIDELITY_TIMELOCK;
        assert_eq!(book.expired_bonds_at(last - 1), book.expired_bonds);
        assert!(book.expired_bonds_at(last).is_empty());

        height.store(1_000, Ordering::SeqCst);
        let book = sync(true, true);
        assert_eq!(book.makers.len(), 1);
        assert!(book.makers[0].offer.is_none());
        assert_eq!(book.identity(&address), Some(identity));

        // A failed tip lookup keeps the row and its retry state.
        assert!(book.makers[0].backend_retry_pending);
        height.store(0, Ordering::SeqCst);
        assert_eq!(sync(true, true).makers, book.makers);

        // The tip passes the locktime again before the maker re-proves the bond.
        height.store(1_001, Ordering::SeqCst);
        let book = sync(true, true);
        assert!(book.makers.is_empty());
        assert_eq!(book.identity(&address), Some(identity));

        // A failed tip lookup does not let the announcement back in.
        height.store(0, Ordering::SeqCst);
        assert!(sync(true, true).makers.is_empty());

        let handle = OfferBookHandle::load_or_create(dir.path()).unwrap();
        assert!(handle.remove(&address).unwrap());
        assert_eq!(handle.identity(&address.to_string()).unwrap(), None);
    }

    /// Once Core leaves a check unanswered, the rest of the sync asks it nothing
    /// and defers the poll that is due.
    #[test]
    fn a_core_outage_is_waited_out_once_per_sync() {
        let (url, calls) = mock_core_rpc(|method, _| match method {
            "getblockcount" => Ok(json!(1_000)),
            "gettxout" => panic!("closes the connection without a reply"),
            _ => Err(json!({ "code": -32603, "message": "backend unavailable" })),
        });
        let config = CoreRpcConfig {
            url,
            ..CoreRpcConfig::default()
        };
        let dir = tempdir().unwrap();
        let handle = OfferBookHandle::load_or_create(dir.path()).unwrap();
        for n in 42..47 {
            let bond = OutPoint::new(Txid::from_slice(&[n; 32]).unwrap(), 0);
            let maker = good_maker(addr(&format!("61{n}")), bond, 0);
            handle.inner.write().unwrap().makers.push(maker);
        }
        let mut due = candidate(addr("6147"));
        due.first_seen_ts = Some(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        );
        let state = due.state.clone();
        handle.inner.write().unwrap().makers.push(due);
        OfferSyncService::new(
            handle.clone(),
            FileRegistry::new(),
            0,
            Arc::new(AnyBlockchain::CoreRPC(CoreRPC::new(&config).unwrap())),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
        )
        .run_once()
        .unwrap();

        assert_eq!(handle.good_makers().unwrap().len(), 5);
        let due = handle.all_makers().unwrap().pop().unwrap();
        assert!(due.backend_retry_pending);
        assert_eq!(due.state, state);
        let calls = calls.lock().unwrap();
        let lookups = calls.iter().filter(|call| *call == "gettxout").count();
        // The RPC client may resend a request once on a fresh connection.
        assert!((1..=2).contains(&lookups), "{} lookups", lookups);
        assert!(!calls.iter().any(|call| call == "getblockchaininfo"));
    }

    /// Only the first failed check of a sync waits out an Electrum outage, and
    /// no maker is polled during it.
    #[test]
    fn an_electrum_outage_is_waited_out_once_per_sync() {
        let server = mock_electrum(|_, _| Ok(Value::Null));
        let config = ElectrumConfig {
            url: server.url.clone(),
            max_retries: 1,
            ..Default::default()
        };
        let blockchain = AnyBlockchain::Electrum(Electrum::new(&config).unwrap());
        // The tip is still served; each bond lookup drops the connection.
        server.drop_requests_for(Some("blockchain.transaction.get"));

        let dir = tempdir().unwrap();
        let handle = OfferBookHandle::load_or_create(dir.path()).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for n in 37..40 {
            let bond = OutPoint::new(Txid::from_slice(&[n; 32]).unwrap(), 0);
            let maker = good_maker(addr(&format!("61{n}")), bond, now);
            handle.inner.write().unwrap().makers.push(maker);
        }
        let mut due = candidate(addr("6140"));
        due.first_seen_ts = Some(now);
        let state = due.state.clone();
        handle.inner.write().unwrap().makers.push(due);
        OfferSyncService::new(
            handle.clone(),
            FileRegistry::new(),
            0,
            Arc::new(blockchain),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
        )
        .run_once()
        .unwrap();

        assert_eq!(handle.good_makers().unwrap().len(), 3);
        let due = handle.all_makers().unwrap().pop().unwrap();
        assert!(due.backend_retry_pending);
        assert_eq!(due.state, state);
        let calls = server.calls.lock().unwrap();
        let lookups = calls
            .iter()
            .filter(|call| *call == "blockchain.transaction.get")
            .count();
        // One lookup and its one retry.
        assert_eq!(lookups, 2);
    }

    /// A proven bond our backend cannot see is retried without blame, unless
    /// that bond is known to be dead. A bad proof still counts.
    #[test]
    fn an_unseen_proven_bond_is_not_held_against_its_maker() {
        let address = addr("6134");
        let bond = OutPoint::new(Txid::from_slice(&[41; 32]).unwrap(), 0);
        let mut book = OfferBook {
            makers: vec![good_maker(address.clone(), bond, 0)],
            ..Default::default()
        };
        assert_eq!(book.undecided_proven_bond(&address), Some(bond));
        let down = OfferCheckError::BackendDown(TakerError::General("down".into()));
        book.record_offer_failure(&address, &down, 1);
        assert_selectable(&book, true, "backend down");
        for reason in [
            UnavailableReason::BondReorged,
            UnavailableReason::BondUnconfirmed,
            UnavailableReason::BondUnverified,
        ] {
            let unseen = OfferCheckError::Lifecycle(reason, TakerError::General("gone".into()));
            book.record_offer_failure(&address, &defer_unseen_bond(unseen), 1);
            assert_eq!(book.makers[0].state, MakerState::Good);
            assert!(book.makers[0].backend_retry_pending);
            assert_selectable(&book, false, "unseen bond");
        }
        let offer = book.makers[0].offer.clone().unwrap();
        book.mark_success(&address, offer, MakerProtocol::Taproot, Vec::new(), 2);
        assert_selectable(&book, true, "verified again");
        assert!(book.unbacked_makers.is_empty());
        for error in [
            FidelityError::BondLocktimeExpired,
            FidelityError::InvalidBondLocktime,
        ] {
            assert!(matches!(
                defer_unseen_bond(classify_bond_failure(error.into())),
                OfferCheckError::Lifecycle(..)
            ));
        }

        assert!(book.retire_dead_bonds(0, &HashSet::from([bond]), None, 1));
        assert_eq!(book.undecided_proven_bond(&address), None);
    }

    /// Only the bond this maker already proved is retried when our backend
    /// cannot see it. Any other unseen bond counts against the offer.
    #[test]
    fn only_the_proven_bond_is_retried_when_unseen() {
        let bond = OutPoint::new(Txid::from_slice(&[42; 32]).unwrap(), 0);
        let other = OutPoint::new(Txid::from_slice(&[43; 32]).unwrap(), 0);
        let oa = good_maker(addr("6135"), bond, 0)
            .as_offer_and_address()
            .unwrap();
        // Core's "no such transaction", which is not an outage.
        let (url, _) = mock_core_rpc(|_, _| Err(json!({ "code": -5, "message": "unknown" })));
        let config = CoreRpcConfig {
            url,
            ..CoreRpcConfig::default()
        };
        let blockchain = AnyBlockchain::CoreRPC(CoreRPC::new(&config).unwrap());

        assert!(matches!(
            verify_offered_bond(&blockchain, &oa, None, Some(bond)),
            Err(OfferCheckError::UnseenBond(_))
        ));
        assert!(matches!(
            verify_offered_bond(&blockchain, &oa, None, Some(other)),
            Err(OfferCheckError::Lifecycle(
                UnavailableReason::BondUnverified,
                _
            ))
        ));
    }

    /// A maker added by hand has no discovered bond, so its proof decides. A
    /// forged claim on its address neither replaces that bond nor blocks it.
    #[test]
    fn a_manually_verified_maker_is_kept_by_its_proof() {
        let address = addr("6131");
        let proven = OutPoint::new(Txid::from_slice(&[31; 32]).unwrap(), 0);
        let forged = OutPoint::new(Txid::from_slice(&[32; 32]).unwrap(), 0);
        let answer = |method: &str, _: &Value| match method {
            "getblockcount" => Ok(json!(1_000)),
            "gettxout" => unspent_output(),
            _ => Err(json!({ "code": -32603, "message": "backend unavailable" })),
        };
        let mut maker = good_maker(address.clone(), proven, 0);
        maker.fidelity_outpoint = None;

        let (book, _) = sync_maker(maker.clone(), &[], answer);
        assert!(book.makers[0].backend_retry_pending);
        assert_eq!(book.expected_bonds(&address), None);

        let (book, _) = sync_maker(maker.clone(), &[forged], answer);
        assert_eq!(book.makers[0].fidelity_outpoint, None);
        assert!(book.expected_bonds(&address).unwrap().contains(&proven));

        // A bond known from both sources is looked up once.
        let (book, calls) = sync_maker(maker, &[proven], answer);
        assert_eq!(book.makers[0].fidelity_outpoint, Some(proven));
        assert_eq!(calls.iter().filter(|call| *call == "gettxout").count(), 1);
    }

    /// When a bond expires and another is announced for the address, the old
    /// identity stays on a maker no swap can pick until the new bond is proven.
    #[test]
    fn a_rotated_bond_keeps_the_identity_until_it_is_proven() {
        let address = addr("6132");
        let old = OutPoint::new(Txid::from_slice(&[33; 32]).unwrap(), 0);
        let new = OutPoint::new(Txid::from_slice(&[34; 32]).unwrap(), 0);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let maker = good_maker(address.clone(), old, now);
        let mut offer = maker.offer.clone().unwrap();

        // A failed check of the new bond, or a missing output, keeps the maker.
        // It is not polled: its proof of that bond would be held against it.
        let down = || Err(json!({ "code": -32603, "message": "backend unavailable" }));
        for new_output in [down(), Ok(Value::Null)] {
            let (book, _) = sync_maker(maker.clone(), &[new], move |method, params| match method {
                "getblockcount" => Ok(json!(1_001)),
                "gettxout" if params[0] == json!(new.txid) => new_output.clone(),
                "gettxout" => unspent_output(),
                _ => down(),
            });
            assert_eq!(book.identity(&address), Some(offer.tweakable_point));
            assert!(book.good_makers().is_empty());
            assert!(!book.makers[0].backend_retry_pending);
        }

        // The old bond's refresh and retry times do not delay the first poll
        // for the new one. A failure of that poll then backs off as usual.
        let mut failing = maker.clone();
        failing.mark_failure(UnavailableReason::NoOfferResponse, now);
        let mut book = OfferBook {
            makers: vec![failing],
            ..Default::default()
        };
        // A timeout alone leaves the maker selectable.
        assert_eq!(book.good_makers().len(), 1);
        let live = HashMap::from([(address.clone(), BTreeMap::from([(new, Some(2_000))]))]);
        let announced = HashSet::from([(address.clone(), new)]);
        assert!(book.retire_dead_bonds(1_001, &HashSet::new(), Some(&announced), now));
        book.apply_live_candidates(&live, now);
        assert!(book.good_makers().is_empty());
        assert_eq!(book.makers_to_poll(now, &live), vec![address.clone()]);
        book.mark_failure(&address, UnavailableReason::NoOfferResponse, now);
        assert!(!book.retire_dead_bonds(1_001, &HashSet::new(), Some(&announced), now));
        assert!(book.makers_to_poll(now, &live).is_empty());
        assert!(book.good_makers().is_empty());

        // A confirmed spend says nothing about the locktime.
        let mut book = OfferBook {
            makers: vec![maker.clone()],
            ..Default::default()
        };
        assert!(book.retire_dead_bonds(0, &HashSet::from([old]), Some(&announced), now));
        assert!(matches!(
            &book.makers[0].state,
            MakerState::Unavailable(state) if state.reason == UnavailableReason::BondReorged
        ));

        let (mut book, _) = sync_maker(maker, &[new], |method, _| match method {
            "getblockcount" => Ok(json!(1_001)),
            "gettxout" => unspent_output(),
            _ => Err(json!({ "code": -32603, "message": "backend unavailable" })),
        });
        assert_eq!(book.identity(&address), Some(offer.tweakable_point));
        assert!(matches!(
            &book.makers[0].state,
            MakerState::Unavailable(state) if state.reason == UnavailableReason::BondExpired
                && state.since_ts.is_some_and(|since| since >= now)
        ));
        assert!(book.good_makers().is_empty());
        // The fresh offer does not delay the poll that proves the new bond.
        assert!(book.makers[0].backend_retry_pending);
        assert!(book.expected_bonds(&address).unwrap().contains(&new));

        offer.fidelity.bond.outpoint = new;
        book.adopt_proven_bond(&address, new);
        book.mark_success(&address, offer, MakerProtocol::Taproot, Vec::new(), now);
        assert_eq!(book.makers[0].fidelity_outpoint, Some(new));
        // A verdict on the old bond no longer applies to this maker.
        assert!(!book.retire_dead_bonds(0, &HashSet::from([old]), Some(&HashSet::new()), now));
        assert_eq!(book.good_makers().len(), 1);
    }

    /// A poll must be free to verify the replacement of a retired bond, even
    /// while that bond is announced but not yet confirmed live.
    #[test]
    fn a_retired_bond_is_not_expected_of_its_maker() {
        let address = addr("6136");
        let old = OutPoint::new(Txid::from_slice(&[44; 32]).unwrap(), 0);
        let new = OutPoint::new(Txid::from_slice(&[45; 32]).unwrap(), 0);
        let mut book = OfferBook {
            makers: vec![good_maker(address.clone(), old, 0)],
            ..Default::default()
        };
        assert_eq!(book.expected_bonds(&address), Some(vec![old]));

        let announced = HashSet::from([(address.clone(), new)]);
        assert!(book.retire_dead_bonds(1_001, &HashSet::new(), Some(&announced), 1));
        assert_eq!(book.expected_bonds(&address), None);
    }

    #[test]
    fn online_makers_are_listed_before_unavailable_ones() {
        let bond = OutPoint::new(Txid::from_slice(&[46; 32]).unwrap(), 0);
        let offline = |port: &str| {
            let mut maker = good_maker(addr(port), bond, 0);
            maker.mark_failure(UnavailableReason::NoOfferResponse, 1);
            maker
        };
        let book = OfferBook {
            makers: vec![
                offline("6137"),
                good_maker(addr("6138"), bond, 0),
                offline("6142"),
                good_maker(addr("6143"), bond, 0),
            ],
            ..Default::default()
        };
        let listed: Vec<_> = book.good_makers().into_iter().map(|m| m.address).collect();
        let expected = ["6138", "6143", "6137", "6142"].map(addr);
        assert_eq!(listed, expected);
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
        book.apply_live_candidates(&live, now);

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
        assert!(book.apply_live_candidates(&live, now));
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
        book.apply_live_candidates(&settled, now);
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
        book.apply_live_candidates(&live, now);
        assert_eq!(book.makers.len(), 1);
        assert_eq!(book.makers[0].state, MakerState::Good);
        assert_eq!(book.makers[0].fidelity_outpoint, Some(cached));

        let due = now + OFFER_MAX_AGE_BEFORE_REFRESH.as_secs();
        assert_eq!(book.makers_to_poll(due, &live), vec![address.clone()]);
        let expected = book.expected_bonds(&address).unwrap();
        assert_eq!(expected, vec![claimed, cached]);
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

    fn bond_announcing(announced: &str, lock: u32) -> bitcoin::Transaction {
        use bitcoin::{
            absolute::{Height, LockTime},
            script::PushBytesBuf,
            transaction::Version,
            Amount, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
        };
        let expiry = lock + crate::wallet::MIN_FIDELITY_TIMELOCK;
        let payload = PushBytesBuf::try_from(format!("{announced}#{expiry}").into_bytes()).unwrap();
        let mut bond = vec![0x00, 0x20];
        bond.extend_from_slice(&[1u8; 32]);
        Transaction {
            version: Version(2),
            lock_time: LockTime::Blocks(Height::from_consensus(lock).unwrap()),
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ZERO,
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(crate::wallet::MIN_FIDELITY_BOND_AMOUNT_SATS),
                    script_pubkey: bond.into(),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(payload),
                },
            ],
        }
    }

    #[test]
    fn a_bond_offered_for_an_npub_must_announce_it() {
        use nostr::nips::nip19::ToBech32;
        let npub = |byte: u8| {
            nostr::Keys::new(nostr::SecretKey::from_slice(&[byte; 32]).unwrap())
                .public_key()
                .to_bech32()
                .unwrap()
        };
        let (ours, theirs) = (npub(3), npub(4));
        let lock = 500;
        assert!(ensure_bond_announces_npub(&bond_announcing(&ours, lock), lock, &ours).is_ok());
        assert!(matches!(
            ensure_bond_announces_npub(&bond_announcing(&theirs, lock), lock, &ours),
            Err(OfferCheckError::Lifecycle(
                UnavailableReason::BondUnverified,
                _
            ))
        ));
        let onion = addr("6116").to_string();
        assert!(ensure_bond_announces_npub(&bond_announcing(&theirs, lock), lock, &onion).is_ok());
    }

    #[test]
    fn a_clearnet_run_keeps_onion_makers_for_a_return_to_tor() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offerbook.json");
        let address = addr("6115");
        let offer = dummy_offer(&address.to_string());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let refreshed = now - STALE_MAKER_AGE.as_secs() - 1;
        let book = OfferBook {
            makers: vec![MakerOfferCandidate {
                address: address.clone(),
                fidelity_outpoint: Some(offer.fidelity.bond.outpoint),
                fidelity_expiry_height: Some(1_000),
                offer: Some(offer.clone()),
                state: MakerState::Good,
                legacy_proven_violation: false,
                protocol: Some(MakerProtocol::Taproot),
                features: Vec::new(),
                last_offer_update_ts: Some(refreshed),
                first_seen_ts: Some(refreshed),
                backend_retry_pending: false,
                next_offer_check_ts: None,
            }],
            ..Default::default()
        };
        book.write_to_disk(&path).unwrap();
        let handle = OfferBookHandle::load_or_create(dir.path()).unwrap();
        let config = CoreRpcConfig {
            url: "127.0.0.1:0".to_string(),
            ..CoreRpcConfig::default()
        };
        let service = OfferSyncService::new(
            handle.clone(),
            FileRegistry::new(),
            0,
            Arc::new(AnyBlockchain::CoreRPC(CoreRPC::new(&config).unwrap())),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
        )
        .reach_with(
            ConnectionType::Clearnet,
            Arc::new(crate::nostr_tunnel::RelayDialer::new(
                Vec::new(),
                crate::maker::nostr::NostrRoute::Direct,
                bitcoin::Network::Regtest,
            )),
        );

        service.run_once().unwrap();
        assert!(handle.all_makers().unwrap().is_empty());
        assert!(handle.good_makers().unwrap().is_empty());
        assert!(handle.snapshot().unwrap().makers.is_empty());
        let mut stored = OfferBook::read_from_disk(&path).unwrap();
        assert_eq!(stored.makers.len(), 1, "the onion maker left the offerbook");
        assert_eq!(stored.makers[0].offer, Some(offer.clone()));
        assert_eq!(
            stored.prune_stale_makers(now + STALE_MAKER_AGE.as_secs()),
            0,
            "back on Tor, the maker went stale before a poll could reach it"
        );

        handle.set_reach(ConnectionType::Tor, true);
        let back = handle.all_makers().unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].offer, Some(offer));
        let selectable = |makers: Vec<OfferAndAddress>| {
            makers.into_iter().map(|m| m.address).collect::<Vec<_>>() == [address.clone()]
        };
        assert!(
            selectable(handle.good_makers().unwrap())
                && selectable(handle.active_makers(&MakerProtocol::Taproot).unwrap()),
            "back on Tor, the maker is not selectable as it would be had it stayed in reach"
        );
    }

    #[test]
    fn sync_removes_cached_fidelity_without_exact_registry_match() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offerbook.json");
        let address = addr("6109");
        let outpoint = OutPoint::new(Txid::from_slice(&[2; 32]).unwrap(), 0);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // The maker has proven no bond, so only its registry entry keeps it.
        let mut book = OfferBook {
            makers: vec![MakerOfferCandidate {
                address,
                fidelity_outpoint: Some(outpoint),
                fidelity_expiry_height: Some(1_000),
                offer: None,
                state: MakerState::Good,
                legacy_proven_violation: false,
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
            is_syncing: Arc::new(AtomicBool::new(false)),
            last_sync_ts: Arc::new(AtomicU64::new(0)),
            bip324_required: Arc::new(AtomicBool::new(false)),
            reach: Arc::new(RwLock::new(Reach::default())),
        };
        let config = CoreRpcConfig {
            url: "127.0.0.1:0".to_string(),
            ..CoreRpcConfig::default()
        };
        let registry = FileRegistry::new();
        let initial_sync_complete = Arc::new(AtomicBool::new(false));
        let service = OfferSyncService::new(
            handle.clone(),
            registry.clone(),
            0,
            Arc::new(AnyBlockchain::CoreRPC(CoreRPC::new(&config).unwrap())),
            initial_sync_complete.clone(),
            Arc::new(AtomicBool::new(false)),
        );

        service.run_once().unwrap();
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
        service.run_once().unwrap();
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
            .fetch_offer(&regtest_dial(), &transports, None)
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
            .fetch_offer(&regtest_dial(), &transports, None)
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
            // The maker that proved a bond leaves when it expires, not by age.
            assert_eq!(book.prune_stale_makers(prune_ts), 1);
            assert!(book.retire_dead_bonds(
                1_001,
                &HashSet::new(),
                Some(&HashSet::new()),
                prune_ts
            ));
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
        let now = crate::utill::now_secs();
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
            now,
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
            book.insert_candidate(honest.clone(), None, None, now, None);
            book.mark_failure(&honest, UnavailableReason::NoOfferResponse, now);
            book.mark_success(
                &honest,
                dummy_offer(&honest.to_string()),
                MakerProtocol::Taproot,
                Vec::new(),
                now,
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
        let blockchain = Arc::new(AnyBlockchain::CoreRPC(CoreRPC::new(&config).unwrap()));
        let backend_error = format!(
            "{:?}",
            TakerError::from(blockchain.chain_name().unwrap_err())
        );
        let service = OfferSyncService::new(
            offerbook.clone(),
            FileRegistry::new(),
            0,
            blockchain,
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
            is_syncing: Arc::new(AtomicBool::new(false)),
            last_sync_ts: Arc::new(AtomicU64::new(0)),
            bip324_required: Arc::new(AtomicBool::new(false)),
            reach: Arc::new(RwLock::new(Reach::default())),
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
            is_syncing: Arc::new(AtomicBool::new(false)),
            last_sync_ts: Arc::new(AtomicU64::new(0)),
            bip324_required: Arc::new(AtomicBool::new(false)),
            reach: Arc::new(RwLock::new(Reach::default())),
        };
        let config = CoreRpcConfig {
            url: "127.0.0.1:0".to_string(),
            ..CoreRpcConfig::default()
        };
        let service = OfferSyncService::new(
            handle,
            FileRegistry::new(),
            0,
            Arc::new(AnyBlockchain::CoreRPC(CoreRPC::new(&config).unwrap())),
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

        service.run_once().unwrap();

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

    /// A manual poll the backend cannot serve fails, after scheduling the same
    /// non-penalizing retry, so the maker is not pruned for it either.
    #[test]
    fn a_manual_poll_the_backend_cannot_serve_keeps_the_maker_due() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offerbook.json");
        let (service, address, now) = sync_of_a_nearly_stale_maker(&path);

        assert!(service.poll_one(address.clone()).is_err());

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

    /// Failing to save those retries does not fail the sync: it still
    /// finishes, and the retries hold in memory.
    #[test]
    fn a_sync_that_cannot_save_its_deferred_polls_still_finishes() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("offerbook.json");
        let (service, _, now) = sync_of_a_nearly_stale_maker(&path);
        std::fs::create_dir(path.with_extension("partial")).unwrap();

        service.run_once().unwrap();

        assert!(service.offerbook.last_sync_ts.load(Ordering::Relaxed) >= now);
        assert!(service.offerbook.snapshot().unwrap().makers[0].backend_retry_pending);
        assert!(!OfferBook::read_from_disk(&path).unwrap().makers[0].backend_retry_pending);
    }

    #[test]
    fn draining_sync_requests_preserves_polls_and_removals() {
        let dir = tempdir().unwrap();
        let offerbook = OfferBookHandle::load_or_create(dir.path()).unwrap();
        let address = addr("6107");
        // A banned maker can be polled without network access.
        offerbook
            .record_proven_violation(&address, BanReason::ProvenViolation)
            .unwrap();
        let config = CoreRpcConfig {
            url: "127.0.0.1:0".into(),
            ..CoreRpcConfig::default()
        };
        let service = OfferSyncService::new(
            offerbook.clone(),
            FileRegistry::new(),
            0,
            Arc::new(AnyBlockchain::CoreRPC(CoreRPC::new(&config).unwrap())),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
        );
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (sync_tx, sync_rx) = mpsc::channel();
        let (poll_tx, poll_rx) = mpsc::channel();
        let (remove_tx, remove_rx) = mpsc::channel();
        let (last_tx, last_rx) = mpsc::channel();
        cmd_tx.send(SyncCommand::SyncNow(sync_tx)).unwrap();
        cmd_tx
            .send(SyncCommand::PollMaker {
                address: address.clone(),
                done: poll_tx,
            })
            .unwrap();
        cmd_tx
            .send(SyncCommand::RemoveMaker {
                address: address.clone(),
                done: remove_tx,
            })
            .unwrap();
        cmd_tx.send(SyncCommand::SyncNow(last_tx)).unwrap();

        assert!(service.drain_and_ack(&cmd_rx).is_none());

        sync_rx.try_recv().unwrap();
        assert_eq!(
            poll_rx.try_recv().unwrap().unwrap().unwrap().address,
            address
        );
        assert!(remove_rx.try_recv().unwrap().unwrap());
        last_rx.try_recv().unwrap();
        assert!(offerbook.all_makers().unwrap().is_empty());
        assert!(OfferBook::read_from_disk(&offerbook.path)
            .unwrap()
            .makers
            .is_empty());
    }

    /// A test `Stop` that arrives while a manual sync runs must not be acked
    /// and dropped by the drain: the service would sync again afterwards and
    /// could restore an offerbook entry the test has just changed.
    #[cfg(feature = "integration-test")]
    #[test]
    fn stop_queued_behind_a_sync_is_handed_back_unacked() {
        let dir = tempdir().unwrap();
        let offerbook = OfferBookHandle::load_or_create(dir.path()).unwrap();
        let config = CoreRpcConfig {
            url: "127.0.0.1:0".into(),
            ..CoreRpcConfig::default()
        };
        let service = OfferSyncService::new(
            offerbook,
            FileRegistry::new(),
            0,
            Arc::new(AnyBlockchain::CoreRPC(CoreRPC::new(&config).unwrap())),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
        );
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (before_tx, before_rx) = mpsc::channel();
        let (stop_tx, stop_rx) = mpsc::channel();
        let (after_tx, after_rx) = mpsc::channel();
        cmd_tx.send(SyncCommand::SyncNow(before_tx)).unwrap();
        cmd_tx.send(SyncCommand::Stop(stop_tx)).unwrap();
        cmd_tx.send(SyncCommand::SyncNow(after_tx)).unwrap();

        let stop = service
            .drain_and_ack(&cmd_rx)
            .expect("the Stop is handed back to end the service");

        before_rx.try_recv().unwrap();
        // Not acked yet: the caller acks only once the loop is ending.
        assert!(stop_rx.try_recv().is_err());
        // Nothing behind the Stop runs, so no further sync is started.
        assert!(after_rx.try_recv().is_err());
        assert!(matches!(cmd_rx.try_recv(), Ok(SyncCommand::SyncNow(_))));
        stop.send(()).unwrap();
        stop_rx.try_recv().unwrap();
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

    /// The shutdown flag is the whole taker's: setting it over one failed thread
    /// would stop the watcher and the backends under a funded swap. The workers
    /// that did start empty the shared queue, so no maker goes unpolled.
    #[test]
    fn a_failed_worker_spawn_leaves_the_taker_running() {
        for started in [0, 1] {
            let dir = tempdir().unwrap();
            let offerbook = OfferBookHandle::load_or_create(dir.path()).unwrap();
            let makers = vec![addr("1"), addr("2")];
            {
                let mut book = lock_debug!(offerbook.inner.write()).unwrap();
                for maker in &makers {
                    book.insert_candidate(maker.clone(), None, None, 170000, None);
                }
            }
            let config = CoreRpcConfig {
                url: "127.0.0.1:1".to_string(),
                ..CoreRpcConfig::default()
            };
            let shutdown = Arc::new(AtomicBool::new(false));
            let service = OfferSyncService::new(
                offerbook.clone(),
                FileRegistry::new(),
                0,
                Arc::new(AnyBlockchain::CoreRPC(CoreRPC::new(&config).unwrap())),
                Arc::new(AtomicBool::new(true)),
                shutdown.clone(),
            );

            let mut spawned = 0;
            let mut injected_failure = false;
            let result =
                service.spawn_offer_workers_with(makers, Network::Regtest, 2, |builder, worker| {
                    if spawned == started {
                        injected_failure = true;
                        return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
                    }
                    spawned += 1;
                    builder.spawn(worker)
                });

            assert!(
                injected_failure,
                "expected a spawn failure after {} workers",
                started
            );
            assert!(!shutdown.load(Ordering::Relaxed));
            if started == 0 {
                assert!(result.is_err());
                continue;
            }
            OfferSyncService::join_offer_workers(result.unwrap());
            for maker in offerbook.all_makers().unwrap() {
                assert!(
                    matches!(&maker.state, MakerState::Unavailable(u) if u.attempts == 1),
                    "{} was not polled: {:?}",
                    maker.address,
                    maker.state
                );
            }
        }
    }

    #[test]
    fn timed_sync_uses_current_book_when_ack_is_missing() {
        let (cmd_tx, cmd_rx) = mpsc::channel();

        sync_and_wait(&cmd_tx, Duration::ZERO).unwrap();
        assert!(matches!(cmd_rx.recv().unwrap(), SyncCommand::SyncNow(_)));
    }
}
