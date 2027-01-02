//! Taker API for both Legacy (ECDSA) and Taproot (MuSig2) protocols.

use std::{
    collections::HashSet,
    convert::TryFrom,
    fs,
    net::TcpStream,
    path::PathBuf,
    sync::{atomic::AtomicBool, mpsc, Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard},
    thread,
    time::{Duration, Instant},
};

use bitcoin::{
    hashes::{hash160::Hash as Hash160, Hash},
    secp256k1::{
        rand::{rngs::OsRng, RngCore},
        SecretKey,
    },
    Amount, OutPoint, PublicKey, Transaction,
};
use bitcoind::bitcoincore_rpc::json::ListUnspentResultEntry;
use zeroize::Zeroizing;

use super::background_services::PeerDial;
use crate::{
    bip324_stream::{Bip324Error, Bip324Stream, PeerStream, PlaintextStream},
    blocklist::{AddOutcome, AddressBlocklist, BlocklistEntry},
    error::NetError,
    lock_debug,
    maker::nostr::{NostrRoute, NOSTR_RELAYS},
    nostr_tunnel::RelayDialer,
    protocol::{
        common_messages::{
            GetOffer, Hello, MakerToTakerMessage, Offer, PeerOfferReply, PrivateKeyHandover,
            ProtocolVersion, SwapDetails, SwapPrivkey, TakerToMakerMessage,
        },
        contract::calculate_pubkey_from_nonce,
        features::{
            choose_pins, recognized, supported, unmet_by_session, unmet_for_flow, unmet_for_swap,
            BIP324,
        },
    },
    utill::{
        funding_fee_policy_sats, generate_maker_keys, get_taker_dir, set_config_key,
        sweep_fee_policy_sats, MAX_TX_COUNT, MIN_RELAY_FEE_RATE,
    },
    wallet::{
        blockchain::BackendConnector,
        funding::{net_policy_fees, CreateFundingTxesResult, SplitPlan},
        p2tr_min_non_dust_sats,
        seed_cli::WalletInUse,
        swapcoin::{IncomingSwapCoin, OutgoingSwapCoin, WatchOnlySwapCoin},
        AnyBlockchain, BackendConfig, Blockchain, CoreRpcConfig,
        MakerFeeInfo as ReportMakerFeeInfo, RecoveryOutcome, ReportUtxo, RestoreOptions,
        SwapStatus, TakerReport, Wallet,
    },
    watch_tower::{
        registry_storage::FileRegistry,
        service::WatchService,
        utils::clearnet_identity,
        watcher::{Role, Watcher},
    },
};

use super::{
    background_services::{BreachDetector, RecoveryLoop},
    config::TakerConfig,
    error::TakerError,
    offers::{
        sort_makers_by_fee, MakerAddress, MakerOfferCandidate, MakerProtocol, OfferAndAddress,
        OfferBook, OfferBookHandle, OfferSyncClient, OfferSyncHandle, OfferSyncService,
    },
    payment::{hop_net_sats, HopFeeTerms, PaymentQuote},
};

#[cfg(feature = "integration-test")]
use crate::protocol::taproot_messages::TaprootContractData;
#[cfg(not(feature = "integration-test"))]
use crate::utill::check_tor_status;
#[cfg(not(any(test, feature = "integration-test")))]
use crate::utill::socks5_connect;
#[cfg(feature = "integration-test")]
use crate::wallet::min_contract_value_sats;

pub use crate::utill::ConnectionType;

/// Timeout for connecting to makers.
pub const CONNECT_TIMEOUT_SECS: u64 = 30;

/// How long the taker waits for a maker's response. A maker can take minutes
/// to answer contract data — it waits for our contracts to confirm first, and
/// that wait is block-bound, not message-bound.
#[cfg(not(feature = "integration-test"))]
const MAKER_RESPONSE_TIMEOUT_SECS: u64 = 1800;
/// Over Electrum-via-Tor the maker's answer (confirmation wait plus three
/// broadcasts) has measured past 60s on a slow circuit day; 180s keeps a dead
/// maker failing fast without timing out a live one.
#[cfg(feature = "integration-test")]
const MAKER_RESPONSE_TIMEOUT_SECS: u64 = 180;

/// How long the taker waits for the handover reply on a handover connection. A maker answers a handover without waiting
/// on the chain. It checks the keys, saves them and replies before it sweeps.
/// A stalled Tor stream delivers neither the reply nor the close, and a
/// draining maker keeps its replay cache only for
/// `maker::api::HANDOVER_REPLAY_GRACE`, which counts this wait. So the taker
/// must give up and retry well before [`MAKER_RESPONSE_TIMEOUT_SECS`].
#[cfg(not(feature = "integration-test"))]
pub(crate) const HANDOVER_RESPONSE_TIMEOUT: Duration = Duration::from_secs(300);
#[cfg(feature = "integration-test")]
pub(crate) const HANDOVER_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);

/// How long the taker gives a connected maker to finish the BIP324 handshake
/// and answer the Hello. A maker answers both at once, so a silent one means a
/// stalled stream; only the later replies wait on confirmations and need
/// [`MAKER_RESPONSE_TIMEOUT_SECS`]. The TCP or Tor connect has its own
/// [`CONNECT_TIMEOUT_SECS`] before this starts.
pub(crate) const HELLO_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the taker waits for the maker's Hello reply on a handover
/// connection. A maker answers a Hello at once, so a silent one means a stalled
/// stream. A retry that waited as long as [`HANDOVER_RESPONSE_TIMEOUT`] here
/// could outlast the draining maker's replay window, which counts this wait.
#[cfg(not(feature = "integration-test"))]
pub(crate) const HANDOVER_HELLO_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(feature = "integration-test")]
pub(crate) const HANDOVER_HELLO_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the taker waits for a maker's funding to show on-chain before
/// declaring the swap failed. A live maker broadcasts right after processing;
/// if nothing appears, the maker is gone and waiting longer helps no one.
#[cfg(not(feature = "integration-test"))]
pub(crate) const MAKER_FUNDING_TIMEOUT: Duration = Duration::from_secs(900);
#[cfg(feature = "integration-test")]
pub(crate) const MAKER_FUNDING_TIMEOUT: Duration = Duration::from_secs(120);

/// Gap between route keepalive pings. Must stay comfortably below the maker's
/// idle timeout, or a maker reads a live swap as dropped and starts recovery.
#[cfg(feature = "integration-test")]
pub(crate) const ROUTE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
#[cfg(not(feature = "integration-test"))]
pub(crate) const ROUTE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);

/// Base refund locktime (in blocks) for the innermost hop.
///
/// In integration tests the idle-connection timeout fires after ~200 blocks
/// (60 s at 10 blocks / 3 s).  The base must exceed that so makers have time
/// to detect the drop and sweep via hashlock before the outer timelocks expire.
#[cfg(not(feature = "integration-test"))]
pub(crate) const REFUND_LOCKTIME_BASE: u16 = 20;
#[cfg(feature = "integration-test")]
pub(crate) const REFUND_LOCKTIME_BASE: u16 = 150;

/// Locktime increment per hop in the swap route.
#[cfg(not(feature = "integration-test"))]
pub(crate) const REFUND_LOCKTIME_STEP: u16 = 20;
#[cfg(feature = "integration-test")]
pub(crate) const REFUND_LOCKTIME_STEP: u16 = 75;

/// Headroom over the swap amount that the wallet must also cover, for the
/// taker's own funding-transaction mining fees.
pub(super) const FUNDING_FEE_BUFFER: Amount = Amount::from_sat(10_000);

/// Maximum number of finalization attempts before triggering recovery.
#[cfg(not(feature = "integration-test"))]
pub(crate) const MAX_FINALIZE_ATTEMPTS: u32 = 3;
#[cfg(feature = "integration-test")]
pub(crate) const MAX_FINALIZE_ATTEMPTS: u32 = 2;

/// Delay between finalization retry attempts.
#[cfg(not(feature = "integration-test"))]
pub(crate) const FINALIZE_RETRY_DELAY: Duration = Duration::from_secs(15);
#[cfg(feature = "integration-test")]
pub(crate) const FINALIZE_RETRY_DELAY: Duration = Duration::from_secs(5);

/// Maximum number of blocks between consecutive hop confirmations.
/// If a maker's funding confirms more than this many blocks after the previous
/// hop, the relative timelock staggering may be compromised (legacy CSV only).
/// In integration tests, blocks are mined in rapid batches so the gap is larger;
/// over Tor a single hop step takes ~90s, which is ~60 blocks at the slow cadence.
#[cfg(not(feature = "integration-test"))]
pub(crate) const CONFIRMATION_HEIGHT_TOLERANCE: u32 = 6;
#[cfg(feature = "integration-test")]
pub(crate) const CONFIRMATION_HEIGHT_TOLERANCE: u32 = 150;

/// Taker configuration.
#[derive(Clone)]
pub struct TakerInitConfig {
    /// Data directory path.
    pub data_dir: Option<PathBuf>,
    /// Selected blockchain backend (Bitcoin Core or Electrum) and its settings.
    pub backend: BackendConfig,
    /// On-disk wallet name; drives the wallet path and, for the Core backend, the
    /// node-side wallet name.
    pub wallet_name: String,
    /// Tor control port (optional).
    pub control_port: Option<u16>,
    /// Tor authentication password (optional).
    pub tor_auth_password: Option<String>,
    /// SOCKS port for Tor.
    pub socks_port: u16,
    /// Whether funding inputs should be checked against the address blocklist (optional).
    pub check_blocklist: Option<bool>,
    /// Wallet password (optional).
    pub password: Option<String>,
    /// Connection type (Tor or Clearnet).
    pub connection_type: ConnectionType,
    /// Whether `init` requires a reachable Tor control port. On by default.
    /// Wallet-only callers can turn it off: they never open a Tor circuit.
    pub check_tor: bool,
    /// Nostr relay URLs for maker discovery.
    pub nostr_relays: Vec<String>,
    /// LDK Server gRPC address (`host:port`, no scheme) for Lightning swaps.
    pub ldk_server_url: Option<String>,
    /// Path to the LDK Server API key file.
    pub ldk_api_key_path: Option<String>,
    /// Path to the LDK Server TLS certificate.
    pub ldk_tls_cert_path: Option<String>,
}

impl std::fmt::Debug for TakerInitConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TakerInitConfig")
            .field("wallet_name", &self.wallet_name)
            .field("password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl Default for TakerInitConfig {
    fn default() -> Self {
        TakerInitConfig {
            data_dir: None,
            backend: BackendConfig::CoreRpc(CoreRpcConfig::default()),
            wallet_name: "taker-wallet".to_string(),
            control_port: None,
            tor_auth_password: None,
            socks_port: 9050,
            check_blocklist: None,
            password: None,
            connection_type: ConnectionType::Tor,
            check_tor: true,
            nostr_relays: NOSTR_RELAYS.iter().map(|s| s.to_string()).collect(),
            ldk_server_url: None,
            ldk_api_key_path: None,
            ldk_tls_cert_path: None,
        }
    }
}

impl TakerInitConfig {
    /// Set the data directory.
    pub fn with_data_dir(mut self, path: PathBuf) -> Self {
        self.data_dir = Some(path);
        self
    }

    /// Set the blockchain backend (Bitcoin Core or Electrum).
    pub fn with_backend(mut self, backend: BackendConfig) -> Self {
        self.backend = backend;
        self
    }

    /// Skip the Tor control port check at init, for commands that never use Tor.
    pub fn without_tor_check(mut self) -> Self {
        self.check_tor = false;
        self
    }

    /// Set the Nostr relay URLs.
    pub fn with_nostr_relays(mut self, relays: Vec<String>) -> Self {
        self.nostr_relays = relays;
        self
    }

    /// How this taker reaches its Nostr relays: directly over clearnet, else
    /// through Tor.
    pub(crate) fn nostr_route(&self) -> NostrRoute {
        match self.connection_type {
            ConnectionType::Clearnet => NostrRoute::Direct,
            ConnectionType::Tor => NostrRoute::Tor {
                socks_port: self.socks_port,
                auth_password: self.tor_auth_password.clone().unwrap_or_default(),
            },
        }
    }
}

/// Swap parameters.
#[derive(Debug, Clone, Default)]
pub struct SwapParams {
    /// Protocol version to use for this swap.
    pub protocol: ProtocolVersion,
    /// Total amount to swap.
    pub send_amount: Amount,
    /// Number of makers (hops) to use.
    pub maker_count: usize,
    /// Maximum funding transactions per hop; each carries one contract. A maker
    /// that cannot cover this many splits forwards fewer — the exact count it
    /// commits to arrives per hop as `incoming_count`. Defaults to 2.
    pub tx_count: u32,
    /// Optional per-hop maximums (Taproot only) overriding `tx_count`, one per
    /// funding hop (`maker_count + 1`): index 0 caps the taker's own funding,
    /// index `i + 1` caps maker `i`'s forwarding, so `[1, 3, 1]` lets the first
    /// maker fan out to 3 splits. Empty means `tx_count` on every hop.
    pub tx_counts: Vec<u32>,
    /// Maximum inputs per forwarding tx whose fee the taker covers.
    /// The maker may use more inputs; that is not a violation —
    /// the taker simply does not pay for the excess.
    pub max_input_budget: u32,
    /// Swap feerate in sats/vB for every transaction in this swap. Defaults
    /// to the 1 sat/vB relay floor; lower values are rejected at prepare time.
    pub feerate: u64,
    /// Required confirmations for funding transactions. At least 1:
    /// `prepare_swap` rejects 0.
    pub required_confirms: u32,
    /// User-selected UTXOs (optional).
    pub manually_selected_outpoints: Option<Vec<OutPoint>>,
    /// Manually specified maker addresses (optional). When set, these makers
    /// are used instead of auto-discovery from the offerbook.
    pub preferred_makers: Option<Vec<String>>,
    /// (optional) PaySwap: settle the final incoming swapcoin to this
    /// third-party address. When set, `send_amount` is the exact amount the
    /// receiver gets; the gross route amount is solved during `prepare_swap`.
    pub payment_address: Option<bitcoin::Address<bitcoin::address::NetworkUnchecked>>,
}

impl SwapParams {
    /// Create new swap parameters.
    pub fn new(protocol: ProtocolVersion, send_amount: Amount, maker_count: usize) -> Self {
        SwapParams {
            protocol,
            send_amount,
            maker_count,
            tx_count: 2,
            tx_counts: Vec::new(),
            max_input_budget: 2,
            feerate: MIN_RELAY_FEE_RATE as u64,
            required_confirms: 1,
            manually_selected_outpoints: None,
            preferred_makers: None,
            payment_address: None,
        }
    }

    /// Set the maximum number of funding transactions per hop.
    pub fn with_tx_count(mut self, tx_count: u32) -> Self {
        self.tx_count = tx_count;
        self
    }

    /// Set a separate maximum for each funding hop; see [`SwapParams::tx_counts`].
    /// Validated at prepare time, not here.
    pub fn with_tx_counts(mut self, tx_counts: Vec<u32>) -> Self {
        self.tx_counts = tx_counts;
        self
    }

    /// The split ceiling of every funding hop, `maker_count + 1` entries:
    /// `tx_counts` when it has that length, else `tx_count` on every hop.
    /// `prepare_swap` rejects any other length, so the fallback never hides one.
    pub(crate) fn hop_tx_counts(&self) -> Vec<u32> {
        if self.tx_counts.len() == self.maker_count + 1 {
            self.tx_counts.clone()
        } else {
            vec![self.tx_count; self.maker_count + 1]
        }
    }

    /// Checks the split ceilings before any swap state exists: every hop in
    /// `1..=MAX_TX_COUNT`, and a uniform route on Legacy, where per-hop
    /// maximums are out of scope.
    fn validate_tx_counts(&self) -> Result<(), TakerError> {
        if !self.tx_counts.is_empty() && self.tx_counts.len() != self.maker_count + 1 {
            return Err(TakerError::General(format!(
                "Per-hop transaction counts need {} entries (makers + 1), got {}",
                self.maker_count + 1,
                self.tx_counts.len()
            )));
        }
        // Zero splits fund nothing; above the cap the per-split messages grow
        // unbounded. The maker refuses both too — failing here is clearer.
        let hop_tx_counts = self.hop_tx_counts();
        if let Some(&count) = hop_tx_counts
            .iter()
            .find(|&&count| count == 0 || count > MAX_TX_COUNT)
        {
            return Err(TakerError::General(format!(
                "Transaction count {} is outside the protocol bounds 1..={}",
                count, MAX_TX_COUNT
            )));
        }
        if self.protocol == ProtocolVersion::Legacy
            && hop_tx_counts.iter().any(|&count| count != hop_tx_counts[0])
        {
            return Err(TakerError::General(format!(
                "Per-hop transaction counts are Taproot only; Legacy needs one count for every hop, got {hop_tx_counts:?}"
            )));
        }
        Ok(())
    }

    /// Set the maximum inputs per forwarding tx whose fee the taker covers.
    pub fn with_max_input_budget(mut self, max_input_budget: u32) -> Self {
        self.max_input_budget = max_input_budget;
        self
    }

    /// Set the swap feerate in sats/vB. Values below the 1 sat/vB relay floor
    /// are rejected at prepare time, not repaired.
    pub fn with_feerate(mut self, feerate: u64) -> Self {
        self.feerate = feerate;
        self
    }

    /// The configured swap feerate. `prepare_swap` rejects rates below the
    /// relay floor, so this never repairs one.
    pub(crate) fn swap_feerate(&self) -> f64 {
        self.feerate as f64
    }

    /// Set the required confirmations.
    pub fn with_required_confirms(mut self, confirms: u32) -> Self {
        self.required_confirms = confirms;
        self
    }

    /// Set manual UTXO selection.
    pub fn with_utxos(mut self, outpoints: Vec<OutPoint>) -> Self {
        self.manually_selected_outpoints = Some(outpoints);
        self
    }

    /// Set preferred maker addresses (e.g. `"host:port"` strings).
    /// When set, these makers are used directly instead of auto-discovery.
    pub fn with_preferred_makers(mut self, makers: Vec<String>) -> Self {
        self.preferred_makers = Some(makers);
        self
    }

    /// Set the payment address: settle the swap to a third-party receiver's address.
    pub fn with_payment_address(
        mut self,
        address: bitcoin::Address<bitcoin::address::NetworkUnchecked>,
    ) -> Self {
        self.payment_address = Some(address);
        self
    }
}

/// Per-maker fee breakdown returned in SwapSummary.
#[derive(Debug, Clone)]
pub struct MakerFeeInfo {
    /// Maker's network address.
    pub address: String,
    /// Protocol version negotiated with this maker.
    pub protocol: ProtocolVersion,
    /// Base fee in satoshis.
    pub base_fee: u64,
    /// Percentage fee relative to swap amount.
    pub amount_relative_fee_pct: f64,
    /// Percentage fee for time-locked funds.
    pub time_relative_fee_pct: f64,
    /// Locktime (blocks) for this hop.
    pub locktime: u16,
    /// Estimated fee for this hop in satoshis.
    pub estimated_fee_sats: u64,
}

/// Summary returned after the prepare phase, before the user commits funds.
#[derive(Debug, Clone)]
pub struct SwapSummary {
    /// Unique swap ID (use this to call `start_swap`).
    pub swap_id: String,
    /// Protocol version.
    pub protocol: ProtocolVersion,
    /// Amount the taker is sending.
    pub send_amount: Amount,
    /// Per-maker fee breakdown (one entry per hop, in route order).
    pub makers: Vec<MakerFeeInfo>,
    /// Ceiling on total swap cost: maker service fees plus the negotiated
    /// maximum funding and sweep reimbursements, the taker's own funding,
    /// and any PaySwap settlement budget.
    pub total_estimated_fee: Amount,
    /// Amount the taker receives if every cost reaches its ceiling. Zero on a
    /// PaySwap: the receiver is paid `payment.amount` and nothing comes back.
    pub estimated_receive_amount: Amount,
    /// PaySwap cost breakdown; present only when a payment-address was set.
    pub payment: Option<PaymentQuote>,
}

/// State for an ongoing swap.
#[derive(Debug, Clone, Default)]
pub(crate) struct OngoingSwapState {
    /// Unique swap ID.
    pub(crate) id: String,
    /// The hash preimage for this swap.
    pub(crate) preimage: [u8; 32],
    /// Swap parameters.
    pub(crate) params: SwapParams,
    /// Selected makers for this swap.
    pub(crate) makers: Vec<MakerConnection>,
    /// Outgoing swapcoins (our side of the swap).
    pub(crate) outgoing_swapcoins: Vec<OutgoingSwapCoin>,
    /// Incoming swapcoins (receiving side of the swap).
    pub(crate) incoming_swapcoins: Vec<IncomingSwapCoin>,
    /// Watch-only swapcoins for intermediate hops (between makers).
    pub(crate) watchonly_swapcoins: Vec<WatchOnlySwapCoin>,
    /// Multisig nonces for each outgoing swapcoin (Legacy only, used in ProofOfFunding).
    /// Empty for Taproot swaps.
    pub(crate) multisig_nonces: Vec<SecretKey>,
    /// Hashlock nonces for each outgoing swapcoin (used in ProofOfFunding).
    pub(crate) hashlock_nonces: Vec<SecretKey>,
    /// Spare maker addresses available to substitute if a selected maker rejects during negotiation.
    pub(crate) spare_makers: Vec<MakerAddress>,
    /// Reference block height captured during negotiation for consistent Taproot CLTV timelocks.
    /// Taproot uses absolute heights, so all timelock calculations must use the same base height.
    pub(crate) reference_height: Option<u32>,
    /// Our own hop-0 funding, planned once at negotiation. Maker 0 is declared
    /// its split values and the funding build spends exactly this plan.
    pub(crate) hop0_plan: Hop0Plan,
    /// PaySwap state; `None` for regular swaps. When set, `params.send_amount`
    /// holds the solved gross route amount.
    pub(crate) payment: Option<PaymentQuote>,
}

/// The taker's own hop-0 funding plan.
#[derive(Debug, Clone, Default)]
pub(crate) struct Hop0Plan {
    /// One entry per funding tx, valued at what its contract receives.
    pub(crate) splits: Vec<SplitPlan>,
    /// What each funding tx takes from the wallet: its value plus the priced
    /// funding fee, so the spends sum to the send amount and the splits to
    /// less. `None` for PaySwap, which pays the fee on top at the swap feerate.
    pub(crate) spends: Option<Vec<Amount>>,
}

impl Hop0Plan {
    /// What maker 0 is declared: the sum of the split values.
    pub(crate) fn declared_amount(&self) -> Amount {
        self.splits.iter().map(|split| split.value).sum()
    }
}

/// Connection state for a maker in the swap route.
#[derive(Debug, Clone)]
pub(crate) struct MakerConnection {
    /// Maker's network address.
    pub(crate) address: MakerAddress,
    /// Protocol version negotiated with this maker.
    pub(crate) protocol: ProtocolVersion,
    /// Exact feature names this hop's swap uses. Every reconnect checks the
    /// maker still lists them. Empty until negotiated.
    pub(crate) pins: Vec<String>,
    /// Tweakable point for this swap.
    pub(crate) tweakable_point: Option<PublicKey>,
    /// Maker's offer (fee schedule), if known from offerbook discovery.
    pub(crate) offer: Option<Offer>,
    /// The timelock value sent to this maker in `SwapDetails`.
    /// For Legacy this is a relative CSV offset; for Taproot an absolute CLTV height.
    pub(crate) negotiated_timelock: u32,
    /// Exact incoming amount declared to this hop in `SwapDetails`.
    /// Zero until negotiated; the next hop's amount derives from it.
    pub(crate) amount: Amount,
    /// Exact incoming contract count declared to this hop.
    pub(crate) incoming_count: u32,
    /// The maker's frozen plan shape from its ack: one entry per planned
    /// funding tx, valued by input count. Empty until the ack arrives.
    pub(crate) funding_splits: Vec<u32>,
}

impl MakerConnection {
    /// A hop with nothing negotiated yet. `amount` and `incoming_count` stay
    /// zero until this hop's own terms are agreed.
    pub(crate) fn new(
        address: MakerAddress,
        protocol: ProtocolVersion,
        offer: Option<Offer>,
    ) -> Self {
        Self {
            address,
            protocol,
            pins: Vec::new(),
            tweakable_point: None,
            offer,
            negotiated_timelock: 0,
            amount: Amount::ZERO,
            incoming_count: 0,
            funding_splits: Vec::new(),
        }
    }

    /// Names this maker's Hello must list on every reconnect: the pins, or
    /// just the protocol before they are negotiated.
    pub(crate) fn needed(&self) -> Vec<String> {
        if self.pins.is_empty() {
            vec![self.protocol.feature_name().to_string()]
        } else {
            self.pins.clone()
        }
    }
}

impl Taker {
    /// What a maker may forward for one hop: its declared incoming amount less
    /// its advertised swap fee and the sweep price of the declared count. The
    /// funding fee is priced later, at verification. `None` without an offer.
    pub(crate) fn forwardable_for_hop(&self, maker_idx: usize) -> Option<Amount> {
        let swap = self.swap_state().ok()?;
        let maker = &swap.makers[maker_idx];
        let offer = maker.offer.as_ref()?;
        let maker_count = swap.makers.len();
        let locktime = match maker.protocol {
            ProtocolVersion::Legacy => maker.negotiated_timelock,
            ProtocolVersion::Taproot => {
                (REFUND_LOCKTIME_BASE + REFUND_LOCKTIME_STEP * (maker_count - maker_idx - 1) as u16)
                    as u32
            }
        };
        let sweep_fee = sweep_fee_policy_sats(maker.protocol, swap.params.swap_feerate())
            .and_then(|per_contract| per_contract.checked_mul(maker.incoming_count as u64))?;
        Some(Amount::from_sat(hop_net_sats(
            &HopFeeTerms::from_offer(offer, locktime),
            sweep_fee,
            maker.amount.to_sat(),
        )))
    }
}

/// Taker client.
pub struct Taker {
    /// Configuration.
    pub(crate) config: TakerInitConfig,
    /// Feature names a swap must pin where they apply, from `require_features` in config.toml.
    pub(crate) require_features: Vec<String>,
    /// Wallet for managing funds.
    pub(crate) wallet: Arc<RwLock<Wallet>>,
    /// The wallet's network, which also sets the BIP324 network magic.
    pub(crate) network: bitcoin::Network,
    /// Opens backend connections without taking the wallet lock.
    pub(crate) backend: BackendConnector,
    /// Stops the role and every backend connection it owns.
    shutdown: Arc<AtomicBool>,
    /// Offer book for managing maker offers.
    pub(crate) offerbook: OfferBookHandle,
    /// Watch service for transaction monitoring.
    pub(crate) watch_service: WatchService,
    /// Handle for offer sync background service.
    offer_sync_handle: OfferSyncHandle,
    /// Opens sessions with makers known by their `npub`, over the relays.
    relay_dialer: Arc<RelayDialer>,
    /// Ongoing swap state (`None` when no swap is active).
    pub(crate) ongoing_swap: Option<OngoingSwapState>,
    /// Excludes the active swap from wallet recovery.
    pub(crate) live_swap: Arc<Mutex<Option<String>>>,
    /// Background recovery loop (active when incomplete swap recovery is in progress).
    recovery_loop: Option<RecoveryLoop>,
    /// Breach detector for legacy swaps (monitors funding outpoints for adversarial contract broadcasts).
    pub(crate) breach_detector: Option<BreachDetector>,
    /// Lightning backend for submarine swaps, when configured.
    #[cfg(feature = "lightning")]
    pub(crate) lightning: Option<Arc<dyn crate::lightning::LightningBackend>>,
    /// Test behavior.
    #[cfg(feature = "integration-test")]
    pub behavior: TakerBehavior,
    /// Lightning recovery spends handed to the wallet backend, accepted or
    /// not, so a test can check none was sent without reading logs.
    #[cfg(all(feature = "integration-test", feature = "lightning-core"))]
    pub(crate) ln_recovery_submissions: std::sync::atomic::AtomicUsize,
}

impl Drop for Taker {
    fn drop(&mut self) {
        log::info!("Shutting down taker.");
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
        // Shut down background recovery loop (if running)
        if let Some(recovery) = self.recovery_loop.take() {
            log::info!("Shutting down recovery loop");
            drop(recovery);
        }
        // Shut down breach detector (if running)
        if let Some(detector) = self.breach_detector.take() {
            log::info!("Shutting down breach detector");
            detector.stop();
        }
        log::info!("Shutting down offer sync background job");
        self.offer_sync_handle.shutdown();
        log::info!("Shutting down watch service background job");
        self.watch_service.shutdown();
        log::info!(
            "shutdown_phase_start pid={} component=taker phase=state_save",
            std::process::id()
        );
        let mut save_ok = true;
        if let Err(e) = self.offerbook.persist() {
            log::error!("Failed to persist offerbook: {:?}", e);
            save_ok = false;
        }
        if let Ok(wallet) = lock_debug!(self.wallet.write()) {
            if let Err(e) = wallet.save_to_disk() {
                log::error!("Failed to save wallet: {:?}", e);
                save_ok = false;
            }
        } else {
            log::error!("Failed to lock wallet while saving shutdown state");
            save_ok = false;
        }
        log::info!(
            "shutdown_phase_done pid={} component=taker phase=state_save outcome={}",
            std::process::id(),
            if save_ok { "ok" } else { "error" }
        );
    }
}

impl Role for Taker {
    const RUN_DISCOVERY: bool = true;
}

impl Taker {
    /// Acquire a read lock on the wallet.
    pub(crate) fn read_wallet(&self) -> Result<RwLockReadGuard<'_, Wallet>, TakerError> {
        lock_debug!(self.wallet.read())
            .map_err(|_| TakerError::General("Failed to lock wallet".to_string()))
    }

    /// Acquire a write lock on the wallet.
    pub(crate) fn write_wallet(&self) -> Result<RwLockWriteGuard<'_, Wallet>, TakerError> {
        lock_debug!(self.wallet.write())
            .map_err(|_| TakerError::General("Failed to lock wallet".to_string()))
    }

    /// Syncs and saves the wallet in one attempt. A failure is only logged,
    /// as the next sync catches up: retrying here would hold the wallet's
    /// write lock for as long as the backend is down.
    #[cfg(feature = "lightning-core")]
    pub(crate) fn sync_wallet_once(&self) -> Result<(), TakerError> {
        let synced = self.write_wallet()?.sync_and_save_once(&self.shutdown);
        if let Err(e) = synced {
            log::warn!("Wallet sync failed, the next sync catches up: {e:?}");
        }
        Ok(())
    }

    /// What a hop may forward once the policy funding fee for `input_counts`
    /// comes off. The swap fee and sweep price are already inside
    /// `forwardable`, so this is an exact figure, not a minimum.
    pub(crate) fn expected_hop_total(
        &self,
        forwardable: Amount,
        mut input_counts: impl Iterator<Item = usize>,
    ) -> Result<Amount, TakerError> {
        let params = &self.swap_state()?.params;
        let funding_fee = input_counts
            .try_fold(0u64, |acc, inputs| {
                funding_fee_policy_sats(inputs, params.max_input_budget, params.swap_feerate())
                    .and_then(|fee| acc.checked_add(fee))
            })
            .ok_or_else(|| TakerError::General("Maker funding fee overflow".to_string()))?;
        forwardable
            .checked_sub(Amount::from_sat(funding_fee))
            .ok_or_else(|| {
                TakerError::General("Maker funding fee exceeds the forwardable amount".to_string())
            })
    }

    /// Get a shared reference to the ongoing swap state.
    pub(crate) fn swap_state(&self) -> Result<&OngoingSwapState, TakerError> {
        self.ongoing_swap
            .as_ref()
            .ok_or_else(|| TakerError::General("No active swap".to_string()))
    }

    /// Get a mutable reference to the ongoing swap state.
    pub(crate) fn swap_state_mut(&mut self) -> Result<&mut OngoingSwapState, TakerError> {
        self.ongoing_swap
            .as_mut()
            .ok_or_else(|| TakerError::General("No active swap".to_string()))
    }

    /// Initialize a new taker. The backend is resolved from `config` via [`TakerInitConfig::backend`].
    pub fn init(mut config: TakerInitConfig) -> Result<Self, TakerError> {
        let mut password = config.password.take().map(Zeroizing::new);
        // Init the Wallet
        let wallet_name = config.wallet_name.clone();

        // For the Core backend, bind the node-side wallet name to the on-disk
        // wallet name (no-op for Electrum, which has no server-side wallet).
        let mut backend = config.backend.clone();
        if let BackendConfig::CoreRpc(cfg) = &mut backend {
            cfg.wallet_name = wallet_name.clone();
        }
        let data_dir = config
            .data_dir
            .clone()
            .map(Ok)
            .unwrap_or_else(get_taker_dir)?;
        std::fs::create_dir_all(&data_dir)?;
        let wallet_path = data_dir.join("wallets").join(&wallet_name);
        let wallet_lock = WalletInUse::for_daemon(&wallet_path)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let blockchain = AnyBlockchain::from_config_with_shutdown(&backend, shutdown.clone())?;
        // Misconfiguration (no txindex, dead ZMQ) must fail here, not mid-swap.
        if let AnyBlockchain::CoreRPC(core) = &blockchain {
            core.check_node_requirements()?;
        }
        // Take the passphrase out of the config: the wallet keeps the derived
        // key material, so the cleartext passphrase must not linger in the
        // long-lived server config.
        let wallet = Wallet::load_or_init_with_lock(
            &wallet_path,
            blockchain,
            password.take(),
            wallet_lock,
            &shutdown,
        )?;
        let network = wallet.store.network;
        // Validate the blocklist on startup when screening is enabled.
        if config.check_blocklist.unwrap_or(false) {
            AddressBlocklist::load(&data_dir, network)?;
        }

        // Init Watch Service
        let (watch_service, registry, initial_sync_complete) =
            Self::init_watch_service(&config, &backend, shutdown.clone())?;

        // The watcher starts empty, so re-arm every contract still live in the
        // wallet. Without this a restart leaves them undefended.
        let mut watches = wallet.incoming_contract_outpoints(None);
        watches.extend(wallet.outgoing_contract_outpoints(None));
        watches.extend(wallet.watchonly_contract_outpoints());
        if let Err(e) = watch_service.rebuild_watches(watches) {
            log::error!("could not rebuild watches on startup: {e}; recovery remains active");
        }

        let require_features = Self::init_taker_config(&config, &data_dir)?;

        let connector = BackendConnector::new(backend, shutdown.clone());

        // Init OfferBook Sync
        let offerbook = OfferBookHandle::load_or_create(&data_dir)?;
        offerbook.require_bip324(unmet_by_session(&require_features, false).is_err());
        let relay_dialer = Arc::new(RelayDialer::new(
            config.nostr_relays.clone(),
            config.nostr_route(),
            network,
        ));
        let offer_sync_handle = OfferSyncService::new(
            offerbook.clone(),
            registry,
            config.socks_port,
            Arc::new(connector.connect()?),
            initial_sync_complete,
            shutdown.clone(),
        )
        .reach_with(config.connection_type, relay_dialer.clone())
        .start()?;

        let mut taker = Taker {
            config,
            require_features,
            wallet: Arc::new(RwLock::new(wallet)),
            network,
            backend: connector,
            shutdown,
            offerbook,
            watch_service,
            offer_sync_handle,
            relay_dialer,
            ongoing_swap: None,
            live_swap: Arc::new(Mutex::new(None)),
            recovery_loop: None,
            breach_detector: None,
            #[cfg(feature = "lightning")]
            lightning: None,
            #[cfg(feature = "integration-test")]
            behavior: TakerBehavior::Normal,
            #[cfg(all(feature = "integration-test", feature = "lightning-core"))]
            ln_recovery_submissions: std::sync::atomic::AtomicUsize::new(0),
        };
        // A build without the node backend (`lightning-core`, or none) cannot
        // use a sidecar; say so rather than ignore the setting silently.
        #[cfg(not(feature = "lightning"))]
        if taker.config.ldk_server_url.is_some() {
            log::warn!(
                "ldk_server_url is set but this taker was built without the `lightning` \
                 feature, so it is ignored: only routed Lightning swaps (or none) are available"
            );
        }
        #[cfg(feature = "lightning")]
        {
            let network = taker
                .read_wallet()
                .map(|wallet| wallet.store.network)
                .unwrap_or(bitcoin::Network::Bitcoin);
            taker.lightning = super::lightning_swap::init_lightning_backend(&taker.config, network);
        }

        // Freeing coins must never block recovery of funds already on-chain:
        // a failed sweep leaves the claims for the next start.
        if let Err(e) = taker.release_orphan_reservations() {
            log::error!("Startup: could not release orphan funding claims: {:?}", e);
        }
        taker.init_recover_wallet();
        // Lightning records are resolved by nothing else: a claim left
        // unconfirmed, or a refund that matured while we were down, would
        // wait for a manual `ln-recover`.
        #[cfg(feature = "lightning-core")]
        taker.run_ln_recovery("startup");
        Ok(taker)
    }

    /// After a restart nothing in memory owns a funding claim. A claim is saved
    /// with its swap's coins, so one whose swap left no coins never sent a tx.
    /// Claims of swaps still in recovery stay until recovery cleans them up.
    fn release_orphan_reservations(&self) -> Result<(), TakerError> {
        let mut wallet = self.write_wallet()?;
        let owned = wallet.swap_ids();
        let orphans: Vec<String> = wallet
            .store
            .swap_locks
            .keys()
            .filter(|id| !owned.contains(*id))
            .cloned()
            .collect();
        for id in &orphans {
            log::info!("Releasing the funding claim of swap {id}: no unfinished swap owns it");
            wallet.release_swap_locks(id, None);
        }
        if !orphans.is_empty() {
            wallet.save_to_disk()?;
        }
        Ok(())
    }

    /// Called on startup to recover funds from incomplete swaps.
    ///
    /// Sweeps incoming swapcoins (hashlock path), recovers timelocked outgoing
    /// swapcoins, and spawns the background RecoveryLoop that finishes each
    /// failed swap.
    fn init_recover_wallet(&mut self) {
        log::info!("Checking wallet for unresolved swap contracts...");

        let scope = RecoveryLoop::scope(&self.live_swap, &self.wallet)
            .inspect_err(|e| log::warn!("Startup recovery: scope: {e}"))
            .ok();
        if scope
            .as_ref()
            .is_some_and(|(swap_ids, _)| swap_ids.is_empty())
        {
            log::info!("startup recovery: Not needed, no failed swaps");
            return;
        }

        // Recovery takes the wallet lock itself and drops it across its wait,
        // so a stuck counterparty tx cannot wedge taker startup.
        let chain = scope
            .is_some()
            .then(|| self.backend.connect())
            .and_then(|r| {
                r.inspect_err(|e| log::warn!("Startup recovery: no backend connection: {:?}", e))
                    .ok()
            });

        if let (Some(chain), Some((swap_ids, incoming_contract_txids))) = (&chain, scope) {
            match Wallet::recover_swapcoins(
                &self.wallet,
                chain,
                &crate::utill::NO_SHUTDOWN,
                &incoming_contract_txids,
                &swap_ids,
                &|_| true,
                &|_| false,
            ) {
                Ok((swept, recovered)) if !swept.is_empty() || !recovered.is_empty() => {
                    log::info!(
                        "Startup recovery: swept {} incoming, recovered {} timelocked outgoing swapcoins",
                        swept.resolved.len(),
                        recovered.len()
                    );
                }
                Ok(_) => {}
                Err(e) => log::warn!("Startup recovery failed: {:?}", e),
            }
        }

        // The loop handles contracts that did not mature during startup.
        match RecoveryLoop::start(
            self.wallet.clone(),
            self.backend.clone(),
            self.live_swap.clone(),
            self.watch_service.clone(),
        ) {
            Ok(rl) => self.recovery_loop = Some(rl),
            // Without the loop, remaining contracts are never swept.
            Err(e) => log::error!("Failed to spawn recovery loop: {e}"),
        }
    }

    /// Initialize the watch service and spawn the watcher thread.
    /// Returns the watch service, a clone of the registry, and the initial-sync-complete flag.
    fn init_watch_service(
        config: &TakerInitConfig,
        backend: &BackendConfig,
        shutdown: Arc<AtomicBool>,
    ) -> Result<(WatchService, FileRegistry, Arc<AtomicBool>), TakerError> {
        let blockchain =
            AnyBlockchain::from_config_with_shutdown(&backend.for_watcher(), shutdown.clone())?;

        let registry = FileRegistry::new();
        let registry_clone = registry.clone();

        let (tx_requests, rx_requests) = mpsc::channel();

        let initial_sync_complete = Arc::new(AtomicBool::new(false));
        let initial_sync_clone = initial_sync_complete.clone();

        let nostr_relays = config.nostr_relays.clone();
        let mut watcher = Watcher::<Taker>::new(
            blockchain,
            registry,
            rx_requests,
            nostr_relays,
            None,
            shutdown.clone(),
        )
        .with_nostr_route(config.nostr_route());
        let tip = watcher.tip.clone();
        let watch_service = WatchService::spawn(tx_requests, shutdown, tip, move || {
            watcher.run(initial_sync_clone)
        })
        .map_err(|e| TakerError::General(format!("failed to spawn watcher thread: {e}")))?;

        Ok((watch_service, registry_clone, initial_sync_complete))
    }

    /// Load/merge taker config and check Tor status. Returns `require_features`.
    fn init_taker_config(
        config: &TakerInitConfig,
        data_dir: &std::path::Path,
    ) -> Result<Vec<String>, TakerError> {
        let config_path = data_dir.join("config.toml");
        let loaded = TakerConfig::new(Some(&config_path))?;
        let mut taker_config = loaded.clone();

        if let Some(control_port) = config.control_port {
            taker_config.control_port = control_port;
        }

        if let Some(ref tor_auth_password) = config.tor_auth_password {
            taker_config.tor_auth_password = tor_auth_password.clone();
        }

        taker_config.socks_port = config.socks_port;

        if let Some(check_blocklist) = config.check_blocklist {
            taker_config.check_blocklist = check_blocklist;
        }

        // Saved like every other setting above: the CLI
        // rebuilds `TakerInitConfig` from this file on the next launch, so
        // dropping these would silently disable the Lightning backend — and
        // with it the automatic recovery of any swap still in flight.
        if config.ldk_server_url.is_some() {
            taker_config.ldk_server_url = config.ldk_server_url.clone();
        }

        if config.ldk_api_key_path.is_some() {
            taker_config.ldk_api_key_path = config.ldk_api_key_path.clone();
        }

        if config.ldk_tls_cert_path.is_some() {
            taker_config.ldk_tls_cert_path = config.ldk_tls_cert_path.clone();
        }

        #[cfg(not(feature = "integration-test"))]
        if config.check_tor && config.connection_type == ConnectionType::Tor {
            check_tor_status(
                taker_config.control_port,
                taker_config.tor_auth_password.as_str(),
            )?;
        }

        // Write only what changed: a full rewrite drops keys this build doesn't know.
        let fields = |c: &TakerConfig| {
            [
                ("control_port", c.control_port.to_string()),
                ("socks_port", c.socks_port.to_string()),
                ("tor_auth_password", c.tor_auth_password.clone()),
                ("check_blocklist", c.check_blocklist.to_string()),
                (
                    "ldk_server_url",
                    c.ldk_server_url.clone().unwrap_or_default(),
                ),
                (
                    "ldk_api_key_path",
                    c.ldk_api_key_path.clone().unwrap_or_default(),
                ),
                (
                    "ldk_tls_cert_path",
                    c.ldk_tls_cert_path.clone().unwrap_or_default(),
                ),
            ]
        };
        for ((key, old), (_, new)) in fields(&loaded).iter().zip(&fields(&taker_config)) {
            if old != new {
                set_config_key(&config_path, key, new)?;
            }
        }
        Ok(loaded.require_features)
    }

    /// A taker over `wallet` with no background services, whose watcher
    /// reports every outpoint as unwatched.
    #[cfg(all(test, feature = "lightning"))]
    pub(crate) fn for_test(wallet: Wallet, data_dir: &std::path::Path) -> Self {
        let shutdown = Arc::new(AtomicBool::new(false));
        let config = TakerInitConfig::default();
        let offerbook = OfferBookHandle::load_or_create(data_dir).expect("empty offerbook");
        let relay_dialer = Arc::new(RelayDialer::new(
            Vec::new(),
            config.nostr_route(),
            wallet.store.network,
        ));
        Taker {
            backend: BackendConnector::new(config.backend.clone(), shutdown.clone()),
            config,
            require_features: Vec::new(),
            network: wallet.store.network,
            wallet: Arc::new(RwLock::new(wallet)),
            shutdown,
            offer_sync_handle: OfferSyncHandle::idle(offerbook.clone()),
            offerbook,
            relay_dialer,
            watch_service: crate::watch_tower::service::answering(
                crate::watch_tower::watcher::WatcherEvent::NoOutpoint,
            ),
            ongoing_swap: None,
            live_swap: Arc::new(Mutex::new(None)),
            recovery_loop: None,
            breach_detector: None,
            lightning: None,
            #[cfg(feature = "integration-test")]
            behavior: TakerBehavior::Normal,
            #[cfg(all(feature = "integration-test", feature = "lightning-core"))]
            ln_recovery_submissions: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Get reference to the wallet.
    pub fn get_wallet(&self) -> &Arc<RwLock<Wallet>> {
        &self.wallet
    }

    /// The config this taker was built from. To rebuild after a shutdown,
    /// provide the wallet password again in `TakerInitConfig::password`.
    pub fn config(&self) -> &TakerInitConfig {
        &self.config
    }

    /// Log unresolved swaps retained in the wallet.
    pub fn log_tracker_state(&self) {
        if let Ok(wallet) = self.read_wallet() {
            log::info!("Unresolved wallet swaps: {:?}", wallet.swap_ids());
        }
    }

    /// Check whether the background recovery loop has completed.
    /// Returns `true` if no recovery is needed or if all contracts are resolved.
    pub fn is_recovery_complete(&self) -> bool {
        match &self.recovery_loop {
            Some(loop_) => loop_.is_complete(),
            None => true,
        }
    }

    /// Block until every unresolved contract is recovered; `false` means some
    /// are still unresolved with nothing retrying them. A refund waits out its
    /// timelock, so this can block for days. Interrupting is safe — each step
    /// is persisted as it happens and a re-run resumes.
    pub fn wait_for_recovery(&mut self) -> bool {
        if let Some(recovery) = self.recovery_loop.take() {
            return recovery.join();
        }

        match self.read_wallet() {
            Ok(wallet) => {
                wallet.get_outgoing_swapcoins_count() + wallet.get_incoming_swapcoins_count() == 0
            }
            Err(e) => {
                log::error!("Could not read wallet to check recovery progress: {:?}", e);
                false
            }
        }
    }

    /// Prepare a openswap: discover makers, negotiate, and return a summary.
    ///
    /// No funds are committed. The caller reviews the summary and then calls
    /// `start_swap` with the returned `swap_id` to execute.
    ///
    /// The summary is bound to the coins planned here. If one of them is spent
    /// or locked before `start_swap`, `start_swap` fails before anything is
    /// broadcast; prepare again to plan from the coins left.
    pub fn prepare_swap(&mut self, params: SwapParams) -> Result<SwapSummary, TakerError> {
        // A prepared swap that was never started has nothing committed, so a
        // new prepare replaces it, as it did before the live slot existed.
        if self.ongoing_swap.is_some() {
            if !self.no_outgoing_funding_on_chain() {
                return Err(TakerError::General("A swap is already active".into()));
            }
            self.abort_unfunded_swap()?;
        }
        let result = self.prepare_swap_inner(params);
        if result.is_err() && self.ongoing_swap.is_some() {
            self.abort_unfunded_swap()?;
        }
        result
    }

    fn prepare_swap_inner(&mut self, params: SwapParams) -> Result<SwapSummary, TakerError> {
        log::info!(
            "Preparing openswap: amount={}, makers={}, protocol={:?}",
            params.send_amount,
            params.maker_count,
            params.protocol
        );

        // Below the relay floor the swap's transactions would not propagate;
        // reject the rate here instead of repairing it later.
        if params.feerate < MIN_RELAY_FEE_RATE as u64 {
            return Err(TakerError::General(format!(
                "Swap feerate {} sats/vB is below the {} sats/vB relay floor",
                params.feerate, MIN_RELAY_FEE_RATE as u64
            )));
        }

        // A 0-conf peer can replace its funding after we commit to the next
        // step. Nothing downstream defends against that, so refuse it here.
        if params.required_confirms == 0 {
            return Err(TakerError::General(
                "Required confirmations must be at least 1".to_string(),
            ));
        }

        params.validate_tx_counts()?;

        // The maker enforces the same bound on the input budget; an
        // out-of-range value would otherwise only fail mid-negotiation.
        if params.max_input_budget == 0 || params.max_input_budget > MAX_TX_COUNT {
            return Err(TakerError::General(format!(
                "Max input budget {} is outside the protocol bounds 1..={}",
                params.max_input_budget, MAX_TX_COUNT
            )));
        }

        let available = self.read_wallet()?.get_balances()?.spendable;
        let required = params.send_amount + FUNDING_FEE_BUFFER;
        if available < required {
            return Err(TakerError::General(format!(
                "Insufficient balance: available={}, required={}",
                available, required
            )));
        }

        if let Some(preferred_makers) = &params.preferred_makers {
            let mut seen = HashSet::new();
            for maker in preferred_makers {
                if !seen.insert(maker.trim()) {
                    return Err(TakerError::General(format!(
                        "Duplicate maker in route: {}",
                        maker
                    )));
                }
            }
        }

        // PaySwap: reject an invalid receiver before any swap state exists.
        let payment_address = self.payment_validate_params(&params)?;

        let mut preimage = [0u8; 32];
        OsRng.fill_bytes(&mut preimage);

        let swap_id = format!("{:016x}", OsRng.next_u64());
        log::info!("Preparing openswap with id: {}", swap_id);

        let maker_count = params.maker_count;
        let should_sync_offerbook = params.preferred_makers.is_none();

        {
            let mut live = lock_debug!(self.live_swap.lock())
                .map_err(|_| TakerError::General("live swap lock poisoned".into()))?;
            if live.is_some() {
                return Err(TakerError::General("A swap still owns the wallet".into()));
            }
            *live = Some(swap_id.clone());
        }
        self.ongoing_swap = Some(OngoingSwapState {
            id: swap_id.clone(),
            preimage,
            params,
            makers: Vec::new(),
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

        // Only auto-discovery needs a fresh offerbook. Preferred makers are
        // selected directly and queried individually before their offers are
        // relied upon, so waiting for a full sync would not affect the route.
        if should_sync_offerbook {
            self.sync_offerbook_and_wait()?;
        }
        self.discover_makers()?;

        // PaySwap: solve the gross route amount before any amount is quoted.
        if let Some(address) = payment_address {
            self.payment_prepare_route(address)?;
        }

        #[cfg(feature = "integration-test")]
        if self.behavior == TakerBehavior::AlterPaymentQuoteBeforeNegotiation
            && self.swap_state()?.payment.is_some()
        {
            let quoted_offer = self
                .swap_state_mut()?
                .makers
                .first_mut()
                .and_then(|maker| maker.offer.as_mut())
                .ok_or_else(|| {
                    TakerError::General(
                        "Test: payment route has no quoted maker offer to alter".to_string(),
                    )
                })?;
            quoted_offer.base_fee = quoted_offer.base_fee.saturating_add(1);
        }

        #[cfg(feature = "integration-test")]
        if self.behavior == TakerBehavior::CloseEarly {
            log::warn!("Test behavior: closing early after maker selection");
            return Err(TakerError::General(
                "Test: Closing early after maker selection".to_string(),
            ));
        }

        self.negotiate_swap_details()?;

        // Build the summary from negotiated state. Re-read the amount: a
        // payment route solve rewrites it to the gross.
        let swap = self.swap_state()?;
        let send_amount = swap.params.send_amount;
        let protocol = swap.params.protocol;
        let mut maker_fees = Vec::with_capacity(maker_count);

        // Each maker prices its fee on the amount it was declared. That is
        // below the previous hop's net: funding and sweep fees come out too.
        for (i, mc) in swap.makers.iter().enumerate() {
            let amount_sats = mc.amount.to_sat() as f64;
            let locktime =
                REFUND_LOCKTIME_BASE + REFUND_LOCKTIME_STEP * (maker_count - i - 1) as u16;

            let (base_fee, amt_pct, time_pct) = match &mc.offer {
                Some(offer) => (
                    offer.base_fee,
                    offer.amount_relative_fee_pct,
                    offer.time_relative_fee_pct,
                ),
                None => (0, 0.0, 0.0),
            };

            let fee = base_fee as f64
                + (amount_sats * amt_pct) / 100.0
                + (amount_sats * locktime as f64 * time_pct) / 100.0;
            let fee_sats = fee.ceil() as u64;

            maker_fees.push(MakerFeeInfo {
                address: mc.address.to_string(),
                protocol: mc.protocol,
                base_fee,
                amount_relative_fee_pct: amt_pct,
                time_relative_fee_pct: time_pct,
                locktime,
                estimated_fee_sats: fee_sats,
            });
        }

        let service_fee_sats: u64 = maker_fees.iter().map(|m| m.estimated_fee_sats).sum();

        // The headline number is a ceiling, so every cost is priced at its
        // negotiated maximum: all splits delivered at the full input budget
        // and every incoming contract swept at policy price.
        let swap_feerate = swap.params.swap_feerate();
        let policy_err = || TakerError::General("fee policy price overflow".to_string());
        let split_funding_sats = funding_fee_policy_sats(
            swap.params.max_input_budget as usize,
            swap.params.max_input_budget,
            swap_feerate,
        )
        .ok_or_else(policy_err)?;
        // Maker `i` sweeps at most `hop_tx_counts[i]` incoming contracts and
        // forwards at most `hop_tx_counts[i + 1]` splits.
        let hop_tx_counts = swap.params.hop_tx_counts();
        let mut ceiling_sats = service_fee_sats;
        for (i, mc) in swap.makers.iter().enumerate() {
            let sweep_sats =
                sweep_fee_policy_sats(mc.protocol, swap_feerate).ok_or_else(policy_err)?;
            let hop_sats = sweep_sats
                .checked_mul(u64::from(hop_tx_counts[i]))
                .zip(split_funding_sats.checked_mul(u64::from(hop_tx_counts[i + 1])))
                .and_then(|(sweeps, funding)| sweeps.checked_add(funding))
                .ok_or_else(policy_err)?;
            ceiling_sats = ceiling_sats.checked_add(hop_sats).ok_or_else(policy_err)?;
        }
        // The taker's own hop-0 funding pays its real plan: hop 0 has no input
        // budget, so the ceiling must price every input it actually takes.
        let hop0_sats = swap
            .hop0_plan
            .splits
            .iter()
            .try_fold(0u64, |acc, split| {
                funding_fee_policy_sats(split.utxos.len(), u32::MAX, swap_feerate)
                    .and_then(|fee| acc.checked_add(fee))
            })
            .ok_or_else(policy_err)?;
        ceiling_sats = ceiling_sats.checked_add(hop0_sats).ok_or_else(policy_err)?;
        if let Some(payment) = &swap.payment {
            ceiling_sats = ceiling_sats
                .checked_add(payment.settlement_budget.to_sat())
                .ok_or_else(policy_err)?;
        }

        // A PaySwap route is priced gross, so subtracting the ceiling here
        // would leave a residual the taker never receives. Nothing returns to
        // the taker: the receiver is paid and any surplus burns as miner fee.
        let estimated_receive = if swap.payment.is_some() {
            Amount::ZERO
        } else {
            send_amount
                .checked_sub(Amount::from_sat(ceiling_sats))
                .unwrap_or(Amount::ZERO)
        };

        let summary = SwapSummary {
            swap_id,
            protocol,
            send_amount,
            makers: maker_fees,
            total_estimated_fee: Amount::from_sat(ceiling_sats),
            estimated_receive_amount: estimated_receive,
            payment: swap.payment.clone(),
        };

        log::info!(
            "Swap prepared: id={}, estimated_fee={}, estimated_receive={}",
            summary.swap_id,
            summary.total_estimated_fee,
            summary.estimated_receive_amount
        );

        Ok(summary)
    }

    /// Execute a prepared openswap. Call after reviewing the `SwapSummary`
    /// from `prepare_swap`.
    ///
    /// Commits funds on-chain: creates funding transactions, exchanges
    /// contracts with makers, finalizes, and sweeps.
    pub fn start_swap(&mut self, swap_id: &str) -> Result<TakerReport, TakerError> {
        // A wrong id must leave the prepared swap alone, not abort it.
        let current_id = self.swap_state()?.id.clone();
        if current_id != swap_id {
            return Err(TakerError::General(format!(
                "No prepared swap with id '{}' (current: '{}')",
                swap_id, current_id
            )));
        }
        let result = self.start_swap_inner(swap_id);
        if let Err(error) = &result {
            if let Err(reconcile_error) = self.reconcile_start_failure(error) {
                log::error!(
                    "Failed to persist/recover swap after {:?}: {:?}",
                    error,
                    reconcile_error
                );
            }
        }
        result
    }

    /// Reconcile any error that escaped swap execution after funding may have
    /// reached the network. This boundary covers failures from sweep, wallet
    /// sync, cleanup, and other `?` exits as well as protocol errors.
    fn reconcile_start_failure(&mut self, error: &TakerError) -> Result<(), TakerError> {
        if self.ongoing_swap.is_none() {
            return Ok(());
        }
        log::warn!("Swap failed: {error:?}");
        if self.no_outgoing_funding_on_chain() {
            self.abort_unfunded_swap()
        } else {
            self.recover_active_swap()
        }
    }

    fn start_swap_inner(&mut self, swap_id: &str) -> Result<TakerReport, TakerError> {
        let swap_start_time = Instant::now();
        #[cfg(feature = "integration-test")]
        if self.behavior == TakerBehavior::StopWatcherBeforeSwap {
            self.watch_service.stop_watcher_for_test();
        }
        if !self.watch_service.is_alive() {
            return Err(TakerError::General("watchtower is down".into()));
        }
        // A maker drops a swap left idle since admission; learn that before
        // funding, while failing still costs nothing.
        self.revalidate_admissions()?;

        let initial_utxos = self.read_wallet()?.list_all_utxo();

        log::info!("Starting openswap execution for id: {}", swap_id);

        // Taproot has no breach case: its contract output cannot be spent
        // mid-swap — key-path needs both keys, the hashlock needs the
        // taker's preimage, timelocks are immature — so no detector starts.
        if self.swap_state()?.params.protocol == ProtocolVersion::Legacy {
            let backend = self.backend.connect()?;
            self.breach_detector = Some(super::background_services::BreachDetector::start(
                self.watch_service.clone(),
                backend,
            )?);
        }

        self.funding_initialize()?;

        #[cfg(feature = "integration-test")]
        if self.behavior == TakerBehavior::PayFromPlannedCoinsBeforeBroadcast {
            self.pay_from_planned_coins()?;
        }

        // Protocol-specific exchange and funding.
        let protocol = self.swap_state()?.params.protocol;
        // Taproot knows its final route here, so one heartbeat can span both
        // exchange and finalization. Legacy owns an exchange-local heartbeat
        // because spare substitution may change its route; after exchange we
        // reconnect a heartbeat to the settled route for finalization.
        let mut route_heartbeat = if protocol == ProtocolVersion::Taproot {
            let swap_id = self.swap_state()?.id.clone();
            self.start_route_heartbeat(&swap_id)
        } else {
            None
        };

        match protocol {
            ProtocolVersion::Legacy => {
                let mut exchange_result = self.exchange_legacy();

                // Pre-funding spare substitution: retry with a spare only
                // while the broadcast loop was never entered. A partial batch
                // must never reach reinitialization, which deletes recovery
                // material.
                while let Err(ref _e) = exchange_result {
                    // Payment routes cannot substitute makers (see
                    // negotiate_swap_details); aborting pre-funding is safe.
                    let payment_swap = self
                        .swap_state()
                        .map(|s| s.payment.is_some())
                        .unwrap_or(false);
                    if !payment_swap && self.no_outgoing_funding_on_chain() {
                        if let Some(spare) = self.take_eligible_spare()? {
                            log::warn!(
                                "Pre-funding exchange failure, substituting maker 0 with spare"
                            );
                            if let Err(sub_err) = self.substitute_and_negotiate_spare(0, spare) {
                                log::error!("Failed to negotiate with spare: {:?}", sub_err);
                                break;
                            }
                            if let Err(fund_err) = self.funding_reinitialize() {
                                log::error!("Failed to reinitialize funding: {:?}", fund_err);
                                break;
                            }
                            exchange_result = self.exchange_legacy();
                            continue;
                        }
                    }
                    break;
                }

                match exchange_result {
                    Ok(()) => {}
                    Err(e) => {
                        log::error!("Legacy contract exchange failed: {:?}", e);
                        self.emit_failure_report(&initial_utxos, swap_start_time, &e);
                        // Clean up only while the broadcast loop was never
                        // entered; past it the swap goes to recovery.
                        if !self.no_outgoing_funding_on_chain() {
                            log::warn!("Funding txs were broadcast, triggering recovery");
                        } else {
                            log::info!("No funds on-chain — safe to abort");
                            self.abort_unfunded_swap()?;
                        }
                        return Err(e);
                    }
                }
            }
            ProtocolVersion::Taproot => match self.exchange_taproot() {
                Ok(()) => {}
                Err(e) => {
                    log::error!("Taproot exchange failed: {:?}", e);
                    self.emit_failure_report(&initial_utxos, swap_start_time, &e);
                    // Same predicate as Legacy: clean up only while the
                    // broadcast loop was never entered; a swap_state failure
                    // reads as uncertain, so fail toward recovery.
                    if !self.no_outgoing_funding_on_chain() {
                        log::warn!("Funds were broadcast, triggering recovery");
                    } else {
                        log::info!("No funds on-chain — safe to abort");
                        self.abort_unfunded_swap()?;
                    }
                    return Err(e);
                }
            },
        }

        // Legacy's exchange-local heartbeat ended with exchange_legacy().
        // Refresh every maker in the final route while private keys march
        // forward, including retry delays and earlier makers' wallet sweeps.
        if protocol == ProtocolVersion::Legacy {
            let swap_id = self.swap_state()?.id.clone();
            route_heartbeat = self.start_route_heartbeat(&swap_id);
        }

        #[cfg(feature = "integration-test")]
        if self.behavior == TakerBehavior::BroadcastContractAfterFullSetup {
            log::warn!("Test behavior: broadcasting contract txs after full setup, then closing");
            // Broadcast outgoing contract transactions to trigger recovery paths
            let wallet = self.read_wallet()?;
            for outgoing in &self.swap_state()?.outgoing_swapcoins {
                let _ = wallet.send_tx(&outgoing.contract_tx);
            }
            drop(wallet);
            let err = TakerError::General("Test: broadcast contract after full setup".to_string());
            return Err(err);
        }

        #[cfg(feature = "integration-test")]
        if self.behavior == TakerBehavior::BroadcastContractBeforeHandover {
            log::warn!("Test behavior: broadcasting our contract, then handing over keys");
            self.broadcast_own_contract(true)?;
            // The maker's watcher records spends once per loop pass; handing over
            // within that pass is the post-handover race, not this breach.
            std::thread::sleep(crate::utill::HEART_BEAT_INTERVAL * 2);
        }

        #[cfg(feature = "integration-test")]
        if self.behavior == TakerBehavior::DropAfterFundsBroadcast {
            log::warn!("Test behavior: dropping after contract exchange");
            let err = TakerError::General("Test: dropped after contract exchange".to_string());
            return Err(err);
        }

        // Die with the contracts accepted but nothing settled and no recovery
        // run — the window where incoming coins would exist only in memory.
        #[cfg(feature = "integration-test")]
        if self.behavior == TakerBehavior::CrashAfterContractExchange {
            log::warn!("Test behavior: crashing after contract exchange");
            let err = TakerError::General("Test: crashed after contract exchange".to_string());
            return Err(err);
        }

        // Crash with every contract funded and persisted but nothing settled, so
        // no counterparty has been handed a key either.
        #[cfg(feature = "integration-test")]
        if self.behavior == TakerBehavior::CrashBeforeRecovery {
            log::warn!("Test behavior: crashing before finalization");
            let err = TakerError::General("Test: crashed before finalization".to_string());
            return Err(err);
        }

        match self.finalize_swap() {
            Ok(()) => {}
            Err(e) => {
                log::error!("Finalization failed after retries: {:?}", e);
                self.emit_failure_report(&initial_utxos, swap_start_time, &e);
                return Err(e);
            }
        }

        // Every maker has now completed its handover. Keeping the route
        // heartbeat alive during the wallet sweep would only ping makers whose
        // live swap state has already been removed.
        drop(route_heartbeat);

        // Finalization succeeded — disarm and stop the breach detector.
        if let Some(detector) = self.breach_detector.take() {
            detector.disarm(&self.watch_service);
            detector.stop();
        }

        // Success path: sweep + report (shared by both protocols)
        let incoming_contract_txids: HashSet<_> = self
            .swap_state()?
            .incoming_swapcoins
            .iter()
            .map(|swapcoin| swapcoin.contract_tx.compute_txid())
            .collect();
        let expected_incoming_swapcoins = incoming_contract_txids.len();
        #[cfg(feature = "integration-test")]
        let incoming_contract_txids = {
            let mut txids = incoming_contract_txids;
            if matches!(
                self.behavior,
                TakerBehavior::DeferLastIncomingSweep | TakerBehavior::FailSaveAfterPartialSweep
            ) {
                if let Some(last) = self.swap_state()?.incoming_swapcoins.last() {
                    log::warn!("Test behavior: leaving the last incoming swapcoin to recovery");
                    txids.remove(&last.contract_tx.compute_txid());
                }
            }
            txids
        };
        let chain = self.backend.connect()?;
        let swept = Wallet::sweep_incoming_swapcoins(
            &self.wallet,
            &chain,
            &crate::utill::NO_SHUTDOWN,
            Some(&incoming_contract_txids),
        )?;
        log::info!("Swept {} incoming swapcoins", swept.resolved.len());
        let result = self.finish_swept_swap(
            &initial_utxos,
            swap_start_time,
            &swept,
            expected_incoming_swapcoins,
        );
        if result.is_err() {
            // On any error the swap goes to recovery, which re-adds its coins
            // from memory. A swept coin left the wallet once its sweep
            // confirmed; brought back, a Legacy one waits on a contract output
            // that is never spent.
            let resolved: HashSet<_> = swept.resolved.iter().map(|(txid, _)| *txid).collect();
            if let Ok(swap) = self.swap_state_mut() {
                swap.incoming_swapcoins
                    .retain(|coin| !resolved.contains(&coin.contract_tx.compute_txid()));
            }
        }
        result
    }

    /// Everything after the finalization sweep: save, fail a partial sweep,
    /// then report and clean up. Split out so `start_swap_inner` can drop the
    /// swept coins from the swap on any error here.
    fn finish_swept_swap(
        &mut self,
        initial_utxos: &[ListUnspentResultEntry],
        swap_start_time: Instant,
        swept: &RecoveryOutcome,
        expected_incoming_swapcoins: usize,
    ) -> Result<TakerReport, TakerError> {
        #[cfg(feature = "integration-test")]
        if matches!(
            self.behavior,
            TakerBehavior::FailSaveAfterSweep | TakerBehavior::FailSaveAfterPartialSweep
        ) {
            return Err(TakerError::General(
                "Test behavior: failing the save after the finalization sweep".to_string(),
            ));
        }
        self.write_wallet()?
            .sync_and_save(&crate::utill::NO_SHUTDOWN)?;
        if expected_incoming_swapcoins == 0 || swept.resolved.len() < expected_incoming_swapcoins {
            let err = TakerError::General(format!(
                "Swap finalization swept {}/{} incoming swapcoins",
                swept.resolved.len(),
                expected_incoming_swapcoins
            ));
            self.emit_failure_report(initial_utxos, swap_start_time, &err);
            return Err(err);
        }

        // Generate, save, and return the SwapReport
        let report = self.generate_swap_report(
            initial_utxos,
            swap_start_time,
            SwapStatus::Success,
            None,
            Some(swept),
        )?;

        {
            let swap_id = self.swap_state()?.id.clone();
            let mut live = lock_debug!(self.live_swap.lock())
                .map_err(|_| TakerError::General("live swap lock poisoned".into()))?;
            let mut wallet = self.write_wallet()?;
            wallet.remove_swap_coins_and_save(&swap_id, false, true)?;
            *live = None;
        }
        self.ongoing_swap = None;
        log::info!("OpenSwap completed successfully: {:?}", report);
        Ok(report)
    }

    /// Discover and select makers for the swap.
    ///
    /// If `preferred_makers` is set in swap params, those addresses are used
    /// directly (no offerbook lookup). Otherwise, makers are auto-selected
    /// from the offerbook.
    fn discover_makers(&mut self) -> Result<(), TakerError> {
        let swap = self.swap_state()?;
        let maker_count = swap.params.maker_count;
        let send_amount = swap.params.send_amount;
        let is_payswap = swap.params.payment_address.is_some();
        let protocol = swap.params.protocol;
        let preferred = swap.params.preferred_makers.clone();

        log::info!("Discovering makers for {} hops...", maker_count);

        // If preferred makers are specified, use them directly.
        let (selected_makers, spares) = if let Some(addrs) = preferred {
            let parsed: Vec<MakerAddress> = addrs
                .iter()
                .filter_map(|s| match MakerAddress::try_from(s.clone()) {
                    Ok(addr) => Some(addr),
                    Err(e) => {
                        log::warn!("Invalid maker address '{}': {:?}", s, e);
                        None
                    }
                })
                .collect();

            // A ban outlives the route it was earned on, so naming a maker by
            // address does not get past it. An address we have never seen is
            // not banned, and stays usable.
            let mut allowed = Vec::with_capacity(parsed.len());
            for address in parsed {
                if self.offerbook.is_banned(&address)? {
                    log::warn!("Skipping banned preferred maker {address}");
                    continue;
                }
                allowed.push(address);
            }
            let parsed = allowed;

            if parsed.len() < maker_count {
                return Err(TakerError::General(format!(
                    "Not enough usable preferred makers. Required: {}, usable: {} (unreadable or banned addresses are dropped)",
                    maker_count,
                    parsed.len()
                )));
            }

            let mut addrs = parsed;
            let spare_addrs = addrs.split_off(maker_count);
            let makers: Vec<MakerConnection> = addrs
                .into_iter()
                .map(|address| MakerConnection::new(address, protocol, None))
                .collect();
            (makers, spare_addrs)
        } else {
            // Auto-select from offerbook.
            let maker_protocol = match protocol {
                ProtocolVersion::Legacy => MakerProtocol::Legacy,
                ProtocolVersion::Taproot => MakerProtocol::Taproot,
            };

            let flow = protocol.feature_name();
            let mut available_makers = self.offerbook.active_makers(&maker_protocol)?;
            let mut excluded = 0;
            available_makers.retain(|maker| {
                match may_serve_flow(&maker.features, &self.require_features, flow) {
                    Ok(()) => true,
                    Err(missing) => {
                        excluded += 1;
                        log::info!(
                            "Skipping maker {} for {flow}, missing features {missing:?}",
                            maker.address
                        );
                        false
                    }
                }
            });
            if excluded > 0 {
                log::info!("Excluded {excluded} maker(s) with incompatible features for {flow}");
            }

            if available_makers.is_empty() {
                return Err(TakerError::NotEnoughMakersInOfferBook);
            }

            // Maker 0 is declared the send amount less our hop-0 funding fees,
            // so filter and rank on that. A PaySwap pays them on top. An amount
            // hop 0 cannot fund keeps the gross; negotiation reports why.
            let first_hop_amount = if is_payswap {
                send_amount
            } else {
                self.plan_hop0()
                    .map_or(send_amount, |plan| plan.declared_amount())
            };
            let mut suitable_makers: Vec<OfferAndAddress> = available_makers
                .into_iter()
                .filter(|maker| {
                    let min_ok = first_hop_amount.to_sat() >= maker.offer.min_size;
                    let max_ok = first_hop_amount.to_sat() <= maker.offer.max_size;
                    min_ok && max_ok
                })
                .collect();

            if suitable_makers.len() < maker_count {
                log::error!(
                    "Not enough suitable makers. Required: {}, Available: {}",
                    maker_count,
                    suitable_makers.len()
                );
                return Err(TakerError::NotEnoughMakersInOfferBook);
            }

            // Price every offer at the same amount and first-hop locktime.
            let locktime =
                REFUND_LOCKTIME_BASE + REFUND_LOCKTIME_STEP * maker_count.saturating_sub(1) as u16;
            sort_makers_by_fee(&mut suitable_makers, first_hop_amount.to_sat(), locktime);

            let spare_count = suitable_makers.len().saturating_sub(maker_count).min(2);
            let total_select = maker_count + spare_count;

            let mut selected: Vec<OfferAndAddress> =
                suitable_makers.into_iter().take(total_select).collect();

            let spare_oas = selected.split_off(maker_count);
            // Spares are consumed with pop(), so try the cheapest first.
            let spare_addrs: Vec<MakerAddress> =
                spare_oas.into_iter().rev().map(|oa| oa.address).collect();
            let makers: Vec<MakerConnection> = selected
                .into_iter()
                .map(|oa| MakerConnection::new(oa.address, protocol, Some(oa.offer)))
                .collect();
            (makers, spare_addrs)
        };

        log::info!(
            "Selected {} makers (+ {} spares): {}",
            selected_makers.len(),
            spares.len(),
            selected_makers
                .iter()
                .enumerate()
                .map(|(i, m)| format!("#{} {}", i + 1, m.address))
                .collect::<Vec<_>>()
                .join(", ")
        );

        let swap = self.swap_state_mut()?;
        swap.makers = selected_makers;
        swap.spare_makers = spares;
        #[cfg(debug_assertions)]
        log::debug!(
            "[SWAP_ROUTE] Source: taker::api::discover_makers | SwapID: {} | Protocol: {:?} | SelectedMakers: {} | SpareMakers: {} | Amount: {}",
            swap.id,
            swap.params.protocol,
            swap.makers.len(),
            swap.spare_makers.len(),
            swap.params.send_amount.to_sat()
        );
        Ok(())
    }

    /// Negotiate swap details with each maker, substituting spare makers on failure.
    fn negotiate_swap_details(&mut self) -> Result<(), TakerError> {
        log::info!("Negotiating swap details with makers...");

        let swap = self.swap_state()?;
        let maker_count = swap.params.maker_count;
        let swap_id = swap.id.clone();
        let hop_tx_counts = swap.params.hop_tx_counts();
        let protocol = swap.params.protocol;

        // Get reference height once for consistent absolute timelocks (Taproot).
        // Store it in swap state so funding_create_taproot uses the same height.
        let reference_height =
            {
                let wallet = self.read_wallet()?;
                wallet.blockchain.get_block_count().map_err(|e| {
                    TakerError::General(format!("Failed to get block count: {:?}", e))
                })? as u32
            };
        self.swap_state_mut()?.reference_height = Some(reference_height);

        // Plan our own hop-0 funding before the first declaration: maker 0 is
        // declared the plan's count and value, and the funding build spends
        // this same plan. Planned again rather than reused from discovery: a
        // PaySwap only knows its gross amount now, and a regular plan that
        // changed with the wallet is refused before anything is signed.
        let hop0_plan = self.plan_hop0()?;
        let planned_hop0_count = hop0_plan.splits.len() as u32;
        let declared_amount = hop0_plan.declared_amount();
        self.swap_state_mut()?.hop0_plan = hop0_plan;
        self.payment_check_dust_floor()?;

        self.walk_route(0, declared_amount, planned_hop0_count, reference_height)?;

        #[cfg(debug_assertions)]
        log::debug!(
            "[SWAP_ROUTE] Source: taker::api::negotiate_swap_details | SwapID: {} | NegotiatedMakers: {} | Protocol: {:?} | ReferenceHeight: {} | TxCounts: {:?}",
            swap_id,
            maker_count,
            protocol,
            reference_height,
            hop_tx_counts
        );
        Ok(())
    }

    /// Plan our own hop-0 funding. A regular swap spends exactly the send
    /// amount: each split's funding fee, priced at its own input count, comes
    /// out of its value, and its coins leave non-dust change so nothing more
    /// leaves the wallet. A PaySwap pays the fee on top of the solved gross.
    fn plan_hop0(&self) -> Result<Hop0Plan, TakerError> {
        let swap = self.swap_state()?;
        let swap_feerate = swap.params.swap_feerate();
        let exact = swap.payment.is_none();
        let wallet = self.read_wallet()?;
        // Netting can push a split under the floor where fewer, larger splits
        // would pass, so retry one split fewer, as maker admission does.
        let mut max_splits = swap.params.hop_tx_counts()[0];
        let (splits, spends) = loop {
            let mut splits = wallet.plan_funding_with_change(
                swap.params.send_amount,
                max_splits,
                swap_feerate,
                // Our own hop has no input budget and no over-budget guard.
                u32::MAX,
                None,
                swap.params.manually_selected_outpoints.clone(),
                None,
                swap.params.protocol,
                exact.then(p2tr_min_non_dust_sats),
            )?;
            if !exact {
                return Ok(Hop0Plan {
                    splits,
                    spends: None,
                });
            }
            let spends: Vec<Amount> = splits.iter().map(|split| split.value).collect();
            let inputs: Vec<usize> = splits.iter().map(|split| split.utxos.len()).collect();
            match net_policy_fees(
                &mut splits,
                &inputs,
                u32::MAX,
                swap_feerate,
                swap.params.protocol,
            ) {
                Ok(()) => break (splits, spends),
                Err(_) if splits.len() > 1 => {
                    max_splits = splits.len() as u32 - 1;
                    log::info!("Hop-0 fees push a split below the floor; retrying with {max_splits} split(s)");
                }
                Err(e) => return Err(e.into()),
            }
        };
        // QA: even splits keep the count and the total exact, so only the maker's
        // per-contract floor can refuse the one split skewed a sat below it. The
        // spends move with the values, so each split still pays its own fee.
        #[cfg(feature = "integration-test")]
        let (splits, spends) = {
            let (mut splits, mut spends) = (splits, spends);
            if self.behavior == TakerBehavior::SkewSplitBelowFloor && splits.len() > 1 {
                let floor = min_contract_value_sats(swap.params.protocol, swap_feerate)
                    .expect("test: the swap feerate always prices the floor");
                let skimmed = Amount::from_sat(splits[0].value.to_sat() - (floor - 1));
                splits[0].value -= skimmed;
                splits[1].value += skimmed;
                spends[0] -= skimmed;
                spends[1] += skimmed;
            }
            (splits, spends)
        };
        Ok(Hop0Plan {
            splits,
            spends: Some(spends),
        })
    }

    /// Derive the next hop's declaration from maker `i`'s frozen shape:
    /// amount = forwardable − Σ policy funding fee over the reported splits,
    /// count = the reported split count.
    fn derive_next_hop(&self, i: usize) -> Result<(Amount, u32), TakerError> {
        let swap = self.swap_state()?;
        let forwardable = self.forwardable_for_hop(i).ok_or_else(|| {
            TakerError::General(format!(
                "Maker {i} has no negotiated shape to derive the next hop from"
            ))
        })?;
        let funding_fees = swap.makers[i]
            .funding_splits
            .iter()
            .try_fold(0u64, |acc, &inputs| {
                funding_fee_policy_sats(
                    inputs as usize,
                    swap.params.max_input_budget,
                    swap.params.swap_feerate(),
                )
                .and_then(|fee| acc.checked_add(fee))
            })
            .ok_or_else(|| TakerError::General("Funding fee arithmetic overflow".to_string()))?;
        let next_amount = forwardable
            .checked_sub(Amount::from_sat(funding_fees))
            .ok_or_else(|| {
                TakerError::General(format!("Maker {i}'s fees exceed the hop amount"))
            })?;
        Ok((next_amount, swap.makers[i].funding_splits.len() as u32))
    }

    /// Declare the carried amount and count to each hop in turn, deriving the
    /// next from the previous ack's frozen shape. A failed maker is swapped for
    /// a spare and retried; payment routes abort instead, since their gross was
    /// solved against the exact makers quoted.
    fn walk_route(
        &mut self,
        start_idx: usize,
        start_amount: Amount,
        start_count: u32,
        reference_height: u32,
    ) -> Result<(), TakerError> {
        let swap = self.swap_state()?;
        let maker_count = swap.params.maker_count;
        let swap_id = swap.id.clone();
        let hop_tx_counts = swap.params.hop_tx_counts();
        let protocol = swap.params.protocol;

        let mut next_amount = start_amount;
        let mut next_count = start_count;
        let mut i = start_idx;
        while i < maker_count {
            // Maker `i` forwards on hop `i + 1`, so that hop's maximum caps its plan.
            let result = self.negotiate_with_maker(
                i,
                &swap_id,
                next_amount,
                next_count,
                hop_tx_counts[i + 1],
                maker_count,
                reference_height,
            );

            match result {
                Ok(()) => {
                    if i + 1 < maker_count {
                        let (amount, count) = self.derive_next_hop(i)?;
                        next_amount = amount;
                        next_count = count;
                    }
                    i += 1;
                }
                Err(e) => {
                    log::warn!("Maker {} failed during negotiation: {:?}", i, e);

                    if self.swap_state()?.payment.is_some() {
                        return Err(TakerError::General(format!(
                            "Maker {} failed during payment swap negotiation: {:?}",
                            i, e
                        )));
                    }
                    let spare = self.take_eligible_spare()?;
                    if let Some(spare_addr) = spare {
                        log::info!("Substituting maker {} with spare at {}", i, spare_addr);
                        let mut replacement = MakerConnection::new(spare_addr, protocol, None);
                        replacement.amount = next_amount;
                        replacement.incoming_count = next_count;
                        self.swap_state_mut()?.makers[i] = replacement;
                        // Don't increment i — retry with the replacement
                    } else {
                        return Err(TakerError::General(format!(
                            "Maker {} failed and no spare makers available: {:?}",
                            i, e
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Negotiate swap details with a single maker at the given route index.
    /// `amount` and `incoming_count` are the exact per-hop declaration; the
    /// negotiated shape is stored on the maker's connection on acceptance.
    #[allow(clippy::too_many_arguments)]
    fn negotiate_with_maker(
        &mut self,
        maker_idx: usize,
        swap_id: &str,
        amount: Amount,
        incoming_count: u32,
        tx_count: u32,
        maker_count: usize,
        reference_height: u32,
    ) -> Result<(), TakerError> {
        let maker_address = self.swap_state()?.makers[maker_idx].address.to_string();
        log::info!("Connecting to maker {} at {}", maker_idx, maker_address);

        let negotiated_protocol = self.swap_state()?.params.protocol;
        let flow = negotiated_protocol.feature_name();
        let (mut stream, features) = self.net_connect_with(&maker_address, &[flow.to_string()])?;
        let pins = choose_pins(flow, &features);
        // Checked before anything is funded: a maker that can't meet our
        // requirements for this flow is skipped like any refusing maker.
        unmet_for_swap(&self.require_features, &pins, flow, stream.is_encrypted()).map_err(
            |missing| {
                TakerError::General(format!(
                    "Maker {} cannot meet required features {:?}",
                    maker_idx, missing
                ))
            },
        )?;
        log::info!("Handshake complete, pins: {:?}", pins);

        // Fetch the maker's offer before proposing swap details.
        // This gives us the fee schedule for amount verification later.
        stream.send_message(&TakerToMakerMessage::GetOffer(GetOffer))?;
        match stream.read_message()? {
            PeerOfferReply::Offer(offer) => {
                let offer = Offer::from(*offer);
                log::info!(
                    "Received offer from maker {}: base_fee={}, amt_pct={}, time_pct={}",
                    maker_idx,
                    offer.base_fee,
                    offer.amount_relative_fee_pct,
                    offer.time_relative_fee_pct
                );
                // The maker we picked from the offerbook must still own the
                // same tweakable key, and must prove it for this channel. A
                // spare carries no route offer, so its offerbook entry counts.
                // A preferred maker never seen in the offerbook has no known
                // key: it is trusted on first use, bound to the key in its own
                // offer (as before BIP324).
                let address = self.swap_state()?.makers[maker_idx].address.to_string();
                if let Some(expected) = self.maker_identity(&address)? {
                    if offer.tweakable_point != expected {
                        return Err(TakerError::General(format!(
                            "Maker {} changed offer tweakable point: expected {}, got {}",
                            maker_idx, expected, offer.tweakable_point,
                        )));
                    }
                }
                stream.authenticate(&offer.tweakable_point)?;
                Self::validate_offer(&offer, maker_idx, amount)?;
                // A repricing since the payment quote would silently move the
                // receiver's amount; abort while nothing is funded. Bitwise
                // float comparison is intentional: any change is a repricing.
                if let (Some(quoted), true) = (
                    self.swap_state()?.makers[maker_idx].offer.as_ref(),
                    self.swap_state()?.payment.is_some(),
                ) {
                    if quoted.base_fee != offer.base_fee
                        || quoted.amount_relative_fee_pct.to_bits()
                            != offer.amount_relative_fee_pct.to_bits()
                        || quoted.time_relative_fee_pct.to_bits()
                            != offer.time_relative_fee_pct.to_bits()
                    {
                        return Err(TakerError::General(format!(
                            "Maker {} repriced its offer between the payment quote and negotiation",
                            maker_idx
                        )));
                    }
                }
                self.swap_state_mut()?.makers[maker_idx].offer = Some(offer);
            }
            other => {
                return Err(TakerError::General(format!(
                    "Expected Offer from maker {}, got {:?}",
                    maker_idx, other
                )));
            }
        }

        let refund_locktime_offset =
            REFUND_LOCKTIME_BASE + REFUND_LOCKTIME_STEP * (maker_count - maker_idx - 1) as u16;

        // Legacy: send relative offset (CSV). Taproot: send absolute height (CLTV).
        let timelock = if negotiated_protocol == ProtocolVersion::Taproot {
            reference_height + refund_locktime_offset as u32
        } else {
            refund_locktime_offset as u32
        };

        // The replayed contract's timelock script pins the absolute height the
        // maker re-derives; declare the same timelock or structural
        // verification rejects the replay before the spent/seen checks run.
        #[cfg(feature = "integration-test")]
        let timelock = match replay_contract_cache_get(&maker_address) {
            Some((pinned, _))
                if matches!(
                    self.behavior,
                    TakerBehavior::ReplayTaprootContractData
                        | TakerBehavior::ReplayTaprootContractDataInFlight
                ) =>
            {
                pinned
            }
            _ => timelock,
        };

        let swap_details = SwapDetails {
            id: swap_id.to_string(),
            features: pins.clone(),
            amount,
            tx_count,
            incoming_count,
            max_input_budget: self.swap_state()?.params.max_input_budget,
            feerate: self.swap_state()?.params.swap_feerate() as u64,
            timelock,
            refund_locktime_offset,
        };

        #[cfg(feature = "integration-test")]
        let mut swap_details = self.forge_swap_details(swap_details);

        stream.send_message(&TakerToMakerMessage::SwapDetails(swap_details.clone()))?;

        let msg: MakerToTakerMessage = stream.read_message()?;

        match msg {
            MakerToTakerMessage::AckSwapDetails(ack) => {
                if let Some(tweakable_point) = ack.tweakable_point {
                    // The ack must name the key this channel was authenticated with.
                    let offer_point = self.swap_state()?.makers[maker_idx]
                        .offer
                        .as_ref()
                        .map(|offer| offer.tweakable_point);
                    if offer_point != Some(tweakable_point) {
                        return Err(TakerError::General(format!(
                            "Maker {} acked with tweakable point {}, offer has {:?}",
                            maker_idx, tweakable_point, offer_point,
                        )));
                    }
                    // An accept must carry the frozen plan shape the next hop
                    // derives from; an empty or over-ceiling shape is a rejection.
                    if ack.funding_splits.is_empty() || ack.funding_splits.len() > tx_count as usize
                    {
                        return Err(TakerError::General(format!(
                            "Maker {} accepted with an invalid plan shape: {} splits",
                            maker_idx,
                            ack.funding_splits.len()
                        )));
                    }
                    let swap = self.swap_state_mut()?;
                    swap.makers[maker_idx].tweakable_point = Some(tweakable_point);
                    swap.makers[maker_idx].protocol = negotiated_protocol;
                    swap.makers[maker_idx].pins = pins;
                    swap.makers[maker_idx].negotiated_timelock = timelock;
                    swap.makers[maker_idx].amount = amount;
                    swap.makers[maker_idx].incoming_count = incoming_count;
                    swap.makers[maker_idx].funding_splits = ack.funding_splits.clone();
                    log::info!("Maker {} accepted swap with tweakable point", maker_idx);

                    #[cfg(feature = "integration-test")]
                    if self.behavior == TakerBehavior::ResendMutatedDetails {
                        let identical = self.resend_swap_details(&maker_address, &swap_details)?;
                        if !matches!(identical, MakerToTakerMessage::AckSwapDetails(ref ack) if ack.tweakable_point.is_some())
                        {
                            return Err(TakerError::General(
                                "Maker rejected identical resent SwapDetails".to_string(),
                            ));
                        }
                        // A resend with any negotiated field changed must be
                        // rejected; amount is checked below, feerate here.
                        swap_details.feerate += 1;
                        let feerate_resend =
                            self.resend_swap_details(&maker_address, &swap_details);
                        swap_details.feerate -= 1;
                        if matches!(feerate_resend, Ok(MakerToTakerMessage::AckSwapDetails(ref ack)) if ack.tweakable_point.is_some())
                        {
                            return Err(TakerError::General(
                                "Maker accepted feerate-mutated resent SwapDetails".to_string(),
                            ));
                        }
                        swap_details.amount += Amount::from_sat(1);
                        return Err(TakerError::General(
                            match self.resend_swap_details(&maker_address, &swap_details) {
                                Ok(MakerToTakerMessage::AckSwapDetails(ack)) => {
                                    if ack.tweakable_point.is_none() {
                                        "Maker rejected mutated resent SwapDetails".to_string()
                                    } else {
                                        "Maker accepted mutated resent SwapDetails".to_string()
                                    }
                                }
                                Ok(other) => format!(
                                    "Maker rejected mutated resent SwapDetails: {:?}",
                                    other
                                ),
                                Err(e) => {
                                    format!("Maker rejected mutated resent SwapDetails: {:?}", e)
                                }
                            },
                        ));
                    }

                    #[cfg(feature = "integration-test")]
                    if self.behavior == TakerBehavior::CloseAtAckResponse {
                        log::warn!(
                            "Test behavior: closing after receiving AckSwapDetails from maker {}",
                            maker_idx
                        );
                        return Err(TakerError::General(
                            "Test: closing at ack response".to_string(),
                        ));
                    }

                    Ok(())
                } else {
                    Err(TakerError::General(format!(
                        "Maker {} rejected swap",
                        maker_idx
                    )))
                }
            }
            _ => Err(TakerError::General(format!(
                "Unexpected message from maker {}: expected AckSwapDetails",
                maker_idx
            ))),
        }
    }

    /// Whether this funding-step message should also be raced to `maker_address`.
    #[cfg(feature = "integration-test")]
    pub(crate) fn races_funding_step(&self, maker_address: &str) -> Result<bool, TakerError> {
        Ok(self.behavior == TakerBehavior::RaceFundingStep
            && self.swap_state()?.makers[0].address.to_string() == maker_address)
    }

    /// Waits until the maker has entered `swap_id`'s funding step more than
    /// `entered` times, i.e. the copy just sent holds the guard.
    #[cfg(feature = "integration-test")]
    pub(crate) fn wait_for_funding_step(
        &self,
        swap_id: &str,
        entered: usize,
    ) -> Result<(), TakerError> {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        while crate::maker::handlers::funding_steps_entered(swap_id) <= entered {
            if std::time::Instant::now() > deadline {
                return Err(TakerError::General(
                    "Maker never entered the funding step".to_string(),
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    /// Sends a Legacy funding-step message again on a second connection, once
    /// the first copy holds the maker's funding step.
    #[cfg(feature = "integration-test")]
    pub(crate) fn race_legacy_funding_step(
        &self,
        maker_address: &str,
        swap_id: &str,
        entered: usize,
        msg: &TakerToMakerMessage,
    ) -> Result<(), TakerError> {
        if !self.races_funding_step(maker_address)? {
            return Ok(());
        }
        self.wait_for_funding_step(swap_id, entered)?;
        log::warn!("Test behavior: racing a duplicate funding-step message to {maker_address}");
        let mut stream = self.net_connect(maker_address)?;
        stream.send_message(msg)?;
        Ok(())
    }

    /// Send `details` to `maker_address` on a fresh connection and return the
    /// maker's raw response, accept or reject.
    pub(crate) fn resend_swap_details(
        &self,
        maker_address: &str,
        details: &SwapDetails,
    ) -> Result<MakerToTakerMessage, TakerError> {
        // A replay can target a swap that already aborted and cleared the live
        // state, so the maker must list what the replayed details use.
        let (mut stream, _) = self.net_connect_with(maker_address, &details.features)?;
        self.authenticate_route_maker(&stream, maker_address)?;
        stream.send_message(&TakerToMakerMessage::GetOffer(GetOffer))?;
        stream.read_frame(None)?;
        stream.send_message(&TakerToMakerMessage::SwapDetails(details.clone()))?;
        Ok(serde_cbor::from_slice(&stream.read_frame(None)?)?)
    }

    /// Rebuild the SwapDetails this swap negotiated with `maker_idx`, so they can
    /// be resent the way a reconnecting client would.
    pub(crate) fn current_swap_details(&self, maker_idx: usize) -> Result<SwapDetails, TakerError> {
        let swap = self.swap_state()?;
        let refund_locktime_offset = REFUND_LOCKTIME_BASE
            + REFUND_LOCKTIME_STEP * (swap.makers.len() - maker_idx - 1) as u16;
        let details = SwapDetails {
            id: swap.id.clone(),
            features: swap.makers[maker_idx].needed(),
            amount: swap.makers[maker_idx].amount,
            tx_count: swap.params.hop_tx_counts()[maker_idx + 1],
            incoming_count: swap.makers[maker_idx].incoming_count,
            max_input_budget: swap.params.max_input_budget,
            feerate: swap.params.swap_feerate() as u64,
            timelock: swap.makers[maker_idx].negotiated_timelock,
            refund_locktime_offset,
        };
        #[cfg(feature = "integration-test")]
        let details = self.forge_swap_details(details);
        Ok(details)
    }

    /// Apply the declaration-forging test hooks, so a resend repeats exactly
    /// what admission sent.
    #[cfg(feature = "integration-test")]
    fn forge_swap_details(&self, mut details: SwapDetails) -> SwapDetails {
        match self.behavior {
            TakerBehavior::ForgeBounds(amount) => details.amount = amount,
            TakerBehavior::ForgeIncomingCount(count) => details.incoming_count = count,
            TakerBehavior::ForgeFeerate(feerate) => details.feerate = feerate,
            TakerBehavior::ForgeTxCount(count) => details.tx_count = count,
            TakerBehavior::ForgeMaxInputBudget(budget) => details.max_input_budget = budget,
            _ => {}
        }
        details
    }

    /// Resend every hop's SwapDetails and require the same accepted plan shape.
    /// A maker that dropped or re-planned the swap fails it here, before funding.
    fn revalidate_admissions(&self) -> Result<(), TakerError> {
        for maker_idx in 0..self.swap_state()?.makers.len() {
            let details = self.current_swap_details(maker_idx)?;
            let maker = &self.swap_state()?.makers[maker_idx];
            match self.resend_swap_details(&maker.address.to_string(), &details)? {
                MakerToTakerMessage::AckSwapDetails(ack)
                    if ack.tweakable_point.is_some()
                        && ack.tweakable_point == maker.tweakable_point
                        && ack.funding_splits == maker.funding_splits => {}
                _ => {
                    return Err(TakerError::General(format!(
                        "Maker {maker_idx} no longer holds this swap's plan; prepare a new swap"
                    )))
                }
            }
        }
        Ok(())
    }

    /// Test hook: the SwapDetails this swap negotiated with `maker_idx`.
    #[cfg(feature = "integration-test")]
    pub fn test_current_swap_details(&self, maker_idx: usize) -> Result<SwapDetails, TakerError> {
        self.current_swap_details(maker_idx)
    }

    /// Test hook: send `details` to `maker_address` and return the raw answer.
    #[cfg(feature = "integration-test")]
    pub fn test_send_swap_details(
        &self,
        maker_address: &str,
        details: &SwapDetails,
    ) -> Result<MakerToTakerMessage, TakerError> {
        self.resend_swap_details(maker_address, details)
    }

    /// Resend the negotiated SwapDetails to `maker_idx` on a fresh connection
    /// and return the maker's raw response, accept or reject.
    #[cfg(feature = "integration-test")]
    pub fn test_resend_swap_details(
        &self,
        maker_idx: usize,
    ) -> Result<MakerToTakerMessage, TakerError> {
        let details = self.current_swap_details(maker_idx)?;
        let address = self.swap_state()?.makers[maker_idx].address.to_string();
        self.resend_swap_details(&address, &details)
    }

    /// Exchange feature Hellos, then send `WaitingFundingConfirmation` keepalives
    /// for `swap_ids`, in order and `gap` apart, on one connection, the way the route
    /// heartbeat does. Test hook for the keepalive tests; the maker answers
    /// with silence either way, so acceptance vs refusal is observable in its
    /// log only.
    #[cfg(feature = "integration-test")]
    pub fn test_send_keepalives(
        &self,
        maker_address: &str,
        swap_ids: &[&str],
        gap: std::time::Duration,
    ) -> Result<(), TakerError> {
        let (mut stream, _) = self.net_connect_with(maker_address, &[])?;
        for (i, swap_id) in swap_ids.iter().enumerate() {
            if i > 0 {
                std::thread::sleep(gap);
            }
            stream.send_message(&TakerToMakerMessage::WaitingFundingConfirmation(
                swap_id.to_string(),
            ))?;
        }
        Ok(())
    }

    /// Validate a maker's offer for fee sanity and size limits.
    pub(super) fn validate_offer(
        offer: &Offer,
        maker_idx: usize,
        send_amount: Amount,
    ) -> Result<(), TakerError> {
        offer
            .validate_shape()
            .map_err(|e| TakerError::General(format!("Maker {maker_idx} {e}")))?;

        // Base fee must not exceed the send amount (that would consume everything)
        if offer.base_fee > send_amount.to_sat() {
            return Err(TakerError::General(format!(
                "Maker {} offer base_fee ({} sats) exceeds send amount ({} sats)",
                maker_idx,
                offer.base_fee,
                send_amount.to_sat()
            )));
        }

        // Send amount must fall within the maker's accepted range
        let send_sats = send_amount.to_sat();
        if send_sats < offer.min_size {
            return Err(TakerError::General(format!(
                "Send amount ({} sats) is below maker {} min_size ({} sats)",
                send_sats, maker_idx, offer.min_size
            )));
        }
        if send_sats > offer.max_size {
            return Err(TakerError::General(format!(
                "Send amount ({} sats) exceeds maker {} max_size ({} sats)",
                send_sats, maker_idx, offer.max_size
            )));
        }

        Ok(())
    }

    /// Next spare with no ban on record. A banned spare is dropped rather than
    /// returned, so it cannot end the retry that would have used it.
    pub(crate) fn take_eligible_spare(&mut self) -> Result<Option<MakerAddress>, TakerError> {
        loop {
            let spare = self.swap_state_mut()?.spare_makers.pop();
            let Some(spare) = spare else {
                return Ok(None);
            };
            if self.offerbook.is_banned(&spare)? {
                log::warn!("Skipping banned spare maker {spare}");
                continue;
            }
            return Ok(Some(spare));
        }
    }

    /// Put a spare in a failed maker's place and negotiate only with it.
    /// Downstream hops keep their admitted declarations, so the spare must
    /// derive the identical next hop or the swap aborts. The last hop has no
    /// downstream admission, so there the spare need only match the receive.
    pub(crate) fn substitute_and_negotiate_spare(
        &mut self,
        target_idx: usize,
        spare_addr: MakerAddress,
    ) -> Result<(), TakerError> {
        log::info!(
            "Substituting maker {} with spare at {}",
            target_idx,
            spare_addr
        );

        // Spares are picked at discovery and used much later, by which time one
        // may have earned a ban.
        if self.offerbook.is_banned(&spare_addr)? {
            return Err(TakerError::General(format!(
                "Spare maker {spare_addr} is banned"
            )));
        }

        // Payment routes are priced against the exact makers they were solved
        // for; substitution would invalidate the gross.
        if self.swap_state()?.payment.is_some() {
            return Err(TakerError::General(
                "Cannot substitute a maker in a payment swap".to_string(),
            ));
        }

        let (amount, incoming_count, swap_id, tx_count, maker_count) = {
            let swap = self.swap_state()?;
            let old = &swap.makers[target_idx];
            (
                old.amount,
                old.incoming_count,
                swap.id.clone(),
                swap.params.hop_tx_counts()[target_idx + 1],
                swap.params.maker_count,
            )
        };
        // For the last hop no downstream admission pins the spare's shape, so
        // capture what the failed maker's stored terms delivered before
        // overwriting them.
        let prior_delivered = self.derive_next_hop(target_idx).ok().map(|(a, _)| a);
        let protocol = self.swap_state()?.params.protocol;
        let mut replacement = MakerConnection::new(spare_addr, protocol, None);
        replacement.amount = amount;
        replacement.incoming_count = incoming_count;
        self.swap_state_mut()?.makers[target_idx] = replacement;

        let reference_height =
            {
                let wallet = self.read_wallet()?;
                wallet.blockchain.get_block_count().map_err(|e| {
                    TakerError::General(format!("Failed to get block count: {:?}", e))
                })? as u32
            };
        self.swap_state_mut()?.reference_height = Some(reference_height);
        self.negotiate_with_maker(
            target_idx,
            &swap_id,
            amount,
            incoming_count,
            tx_count,
            maker_count,
            reference_height,
        )?;
        // A spare whose offer or plan shape prices the hop differently than
        // the failed maker cannot take its place: the next hop's admitted
        // terms would no longer match, so the swap must abort.
        if target_idx + 1 < maker_count {
            let (next_amount, next_count) = self.derive_next_hop(target_idx)?;
            let downstream = &self.swap_state()?.makers[target_idx + 1];
            if next_amount != downstream.amount || next_count != downstream.incoming_count {
                return Err(TakerError::General(format!(
                    "Spare at hop {} forwards a different shape than the failed maker; aborting swap",
                    target_idx
                )));
            }
        } else {
            // The last hop has no downstream admission to check against, so
            // compare what the hop actually delivers: forwardable minus the
            // acked splits' funding fee. A shortfall aborts the swap.
            let prior = prior_delivered.ok_or_else(|| {
                TakerError::General(format!(
                    "Maker {target_idx} has no negotiated shape to price the last hop from"
                ))
            })?;
            let spare = self.derive_next_hop(target_idx)?.0;
            if spare < prior {
                return Err(TakerError::General(format!(
                    "Spare at the last hop forwards {} sats where the failed maker forwarded {} sats; aborting swap",
                    spare.to_sat(),
                    prior.to_sat()
                )));
            }
        }
        #[cfg(debug_assertions)]
        log::debug!(
            "[SWAP_ROUTE] Source: taker::api::substitute_and_negotiate_spare | SwapID: {} | Action: substitute_maker | MakerIndex: {} | Address: {} | ReferenceHeight: {}",
            swap_id,
            target_idx,
            self.swap_state()?.makers[target_idx].address,
            reference_height
        );
        Ok(())
    }

    /// Test-only: pay a little from the signed hop-0 plan's coins through the
    /// public wallet API, as a library caller could while the swap runs.
    #[cfg(feature = "integration-test")]
    fn pay_from_planned_coins(&self) -> Result<(), TakerError> {
        let planned: Vec<OutPoint> = self
            .swap_state()?
            .hop0_plan
            .splits
            .iter()
            .flat_map(|split| split.utxos.iter().copied())
            .collect();
        let swap_id = self.swap_state()?.id.clone();
        let mut wallet = self.write_wallet()?;
        // Manual selection reports a missing, locked or claimed coin with one
        // error. With every planned coin still in the wallet, unlocked and
        // held by this swap's claim, only the claim can have refused it.
        let listed: HashSet<OutPoint> = wallet
            .list_all_utxo()
            .iter()
            .map(|utxo| OutPoint::new(utxo.txid, utxo.vout))
            .collect();
        let locked = wallet.list_lock_unspent();
        let only_the_claim_excludes = planned.iter().all(|outpoint| {
            listed.contains(outpoint)
                && !locked.contains(outpoint)
                && wallet
                    .store
                    .swap_locks
                    .get(&swap_id)
                    .is_some_and(|locks| locks.outpoints.contains(outpoint))
        });
        let address = wallet.get_next_external_address(crate::wallet::AddressType::P2WPKH)?;
        match wallet.send_to_address(10_000, address.to_string(), None, Some(planned)) {
            Ok(txid) => {
                log::warn!("Test behavior: payment from planned funding coins sent: {txid}")
            }
            Err(crate::wallet::WalletError::General(msg))
                if only_the_claim_excludes
                    && msg.starts_with("Some manually selected UTXOs are unavailable") =>
            {
                log::warn!("Test behavior: payment from planned funding coins refused by funding claim")
            }
            Err(e) => log::warn!(
                "Test behavior: payment from planned funding coins refused for another reason: {e:?}"
            ),
        }
        Ok(())
    }

    /// Outpoints this taker's wallet still holds claimed for a swap.
    #[cfg(feature = "integration-test")]
    pub fn reserved_inputs(&self) -> Result<usize, TakerError> {
        Ok(self.read_wallet()?.reserved_inputs())
    }

    /// Only uncommitted recovery keys may be replaced by a spare route.
    fn no_outgoing_funding_on_chain(&self) -> bool {
        match self.swap_state() {
            Ok(swap) => swap.outgoing_swapcoins.iter().all(|coin| !coin.committed),
            Err(_) => false,
        }
    }

    /// Rebuild funding against a substituted first maker. This destroys the
    /// old swapcoins' recovery material, so the call site must first prove
    /// nothing is on-chain.
    pub(crate) fn funding_reinitialize(&mut self) -> Result<(), TakerError> {
        log::info!("Re-initializing funding after maker substitution");

        // Remove old outgoing swapcoins from wallet.
        let swap_id = self.swap_state()?.id.clone();
        {
            let mut wallet = self.write_wallet()?;
            let old_keys = wallet.outgoing_keys_for_swap(&swap_id);
            #[cfg(debug_assertions)]
            log::debug!(
                "[FUNDING_STATE] Source: taker::api::funding_reinitialize | SwapID: {} | Action: reset_after_substitution | OutgoingSwapcoinsRemoved: {}",
                swap_id,
                old_keys.len()
            );
            for key in &old_keys {
                wallet.remove_outgoing_swapcoin(key);
            }
            wallet.save_to_disk()?;
        }

        // Clear outgoing swapcoins from swap state.
        self.swap_state_mut()?.outgoing_swapcoins.clear();

        // Re-create funding with the new first maker.
        self.funding_initialize()
    }

    /// Initialize swap funding by creating outgoing swapcoins.
    fn funding_initialize(&mut self) -> Result<(), TakerError> {
        log::info!("Initializing swap funding...");

        let swap = self.swap_state()?;

        let first_maker = swap
            .makers
            .first()
            .ok_or_else(|| TakerError::General("No makers in swap route".to_string()))?;

        let tweakable_point = first_maker.tweakable_point.ok_or_else(|| {
            TakerError::General("First maker missing tweakable point".to_string())
        })?;

        let protocol = first_maker.protocol;

        let maker_count = swap.params.maker_count;
        let refund_locktime_offset =
            REFUND_LOCKTIME_BASE + REFUND_LOCKTIME_STEP * maker_count as u16;

        let hashvalue = Hash160::hash(&swap.preimage);
        let preimage = swap.preimage;
        let swap_id = swap.id.clone();
        // Fund hop 0 with the count declared at negotiation: the planned
        // count, which may be below the `tx_count` ceiling on a thin wallet.
        let hop0_tx_count = first_maker.incoming_count as usize;
        let hop0_plan = swap.hop0_plan.clone();
        let reference_height = swap.reference_height;
        let swap_feerate = swap.params.swap_feerate();

        let (multisig_pubkeys, multisig_nonces, hashlock_pubkeys, hashlock_nonces) =
            generate_maker_keys(
                &tweakable_point,
                if protocol == ProtocolVersion::Legacy {
                    first_maker.incoming_count
                } else {
                    1
                },
            )?;

        // For Taproot, generate hashlock nonces for ALL hops (one per maker)
        // and derive the tweaked hashlock pubkey for the first hop.
        let (taproot_hashlock_nonces, taproot_hashlock_pubkey) =
            if protocol == ProtocolVersion::Taproot {
                let nonces: Vec<SecretKey> = (0..maker_count)
                    .map(|_| SecretKey::new(&mut OsRng))
                    .collect();
                let pubkey = calculate_pubkey_from_nonce(&tweakable_point, &nonces[0])?;
                (Some(nonces), Some(pubkey))
            } else {
                (None, None)
            };

        {
            let swap = self.swap_state_mut()?;
            // Multisig nonces are only used by Legacy for ProofOfFunding recovery.
            // Taproot uses a single aggregated key, so these are not needed.
            if protocol == ProtocolVersion::Legacy {
                swap.multisig_nonces = multisig_nonces;
            }
            if let Some(ref nonces) = taproot_hashlock_nonces {
                swap.hashlock_nonces = nonces.clone();
            } else {
                swap.hashlock_nonces = hashlock_nonces;
            }
        }

        let mut wallet = self.write_wallet()?;

        // Claim the planned coins before signing them: unclaimed, a payment
        // made through the public wallet handle could spend them before the
        // broadcast. The executor ignores claims, so ours does not block it.
        let planned_inputs: Vec<OutPoint> = hop0_plan
            .splits
            .iter()
            .flat_map(|split| split.utxos.iter().copied())
            .collect();
        if !wallet.claim_or_hold_swap_inputs(&swap_id, &planned_inputs) {
            return Err(TakerError::General(
                "A planned funding input is no longer free; prepare the swap again".to_string(),
            ));
        }

        let network = wallet.store.network;

        let built = match protocol {
            ProtocolVersion::Legacy => Self::funding_create_legacy(
                &mut wallet,
                &multisig_pubkeys,
                &hashlock_pubkeys,
                hashvalue,
                refund_locktime_offset,
                &hop0_plan,
                &swap_id,
                network,
                swap_feerate,
            ),
            ProtocolVersion::Taproot => taproot_hashlock_pubkey
                .ok_or_else(|| TakerError::General("taproot hashlock pubkey not set".into()))
                .and_then(|hashlock_pubkey| {
                    Self::funding_create_taproot(
                        &mut wallet,
                        &vec![tweakable_point; hop0_tx_count],
                        &vec![hashlock_pubkey; hop0_tx_count],
                        preimage,
                        refund_locktime_offset,
                        &hop0_plan,
                        &swap_id,
                        network,
                        reference_height,
                        swap_feerate,
                    )
                }),
        };
        // Nothing was signed for the network, so the claim must not outlive
        // the failed build.
        let swapcoins = match built {
            Ok(swapcoins) => swapcoins,
            Err(e) => {
                // A failed save leaves the claim on disk for the startup sweep;
                // the build error is the one the caller needs.
                if wallet.release_swap_locks(&swap_id, None) {
                    if let Err(err) = wallet.save_to_disk() {
                        log::error!("Failed to persist the funding claim release: {:?}", err);
                    }
                }
                return Err(e);
            }
        };

        for swapcoin in &swapcoins {
            wallet.add_outgoing_swapcoin(swapcoin);
        }

        wallet.save_to_disk()?;
        drop(wallet);

        let swap = self.swap_state_mut()?;
        let num_swapcoins = swapcoins.len();
        swap.outgoing_swapcoins = swapcoins;

        #[cfg(debug_assertions)]
        log::debug!(
            "[FUNDING_STATE] Source: taker::api::funding_initialize | SwapID: {} | Protocol: {:?} | OutgoingSwapcoins: {} | SendAmount: {} | ManualUtxos: {}",
            swap.id,
            protocol,
            num_swapcoins,
            swap.params.send_amount.to_sat(),
            swap.params
                .manually_selected_outpoints
                .as_ref()
                .map(Vec::len)
                .unwrap_or_default()
        );
        log::info!("Created {} outgoing swapcoins for funding", num_swapcoins);
        Ok(())
    }

    /// Connect to a maker on the live swap and exchange Hellos. The maker must
    /// still list this hop's pins, and once its offer is known, must prove it
    /// holds the offer's tweakable key for this BIP324 session.
    pub(crate) fn net_connect(&self, address: &str) -> Result<PeerStream, TakerError> {
        let read_timeout = Duration::from_secs(MAKER_RESPONSE_TIMEOUT_SECS);
        self.net_connect_within(address, HELLO_TIMEOUT, read_timeout)
    }

    /// [`net_connect`](Self::net_connect), giving the maker `hello_timeout`
    /// after the connect for the BIP324 handshake and its Hello, and
    /// `read_timeout` for each later read.
    fn net_connect_within(
        &self,
        address: &str,
        hello_timeout: Duration,
        read_timeout: Duration,
    ) -> Result<PeerStream, TakerError> {
        let swap = self.swap_state()?;
        let maker = swap
            .makers
            .iter()
            .find(|m| m.address.to_string() == address);
        let needed = match maker {
            Some(maker) => maker.needed(),
            None => vec![swap.params.protocol.feature_name().to_string()],
        };
        let identity = self.maker_identity(address)?;
        let (stream, _) = self.transports().greet(
            &self.dial(),
            address,
            identity.as_ref(),
            &needed,
            hello_timeout,
            read_timeout,
        )?;
        if let Some(tweakable_point) = identity {
            stream.authenticate(&tweakable_point)?;
        }
        Ok(stream)
    }

    /// Check that `stream`'s peer holds the tweakable key of the offer this
    /// swap recorded for `address`, or, once the swap is gone (a replay after
    /// an abort), of its verified offer in the offerbook, when one is known.
    fn authenticate_route_maker(
        &self,
        stream: &PeerStream,
        address: &str,
    ) -> Result<(), TakerError> {
        if let Some(tweakable_point) = self.maker_identity(address)? {
            stream.authenticate(&tweakable_point)?;
        }
        Ok(())
    }

    /// The tweakable key `address` must hold: that of the offer this swap
    /// recorded for it, else of its verified offer in the offerbook (a spare,
    /// or a replay after an abort). `None` when neither is known.
    fn maker_identity(&self, address: &str) -> Result<Option<PublicKey>, TakerError> {
        let recorded = self.swap_state().ok().and_then(|swap| {
            swap.makers
                .iter()
                .find(|m| m.address.to_string() == address)
                .and_then(|m| m.offer.as_ref())
                .map(|offer| offer.tweakable_point)
        });
        if recorded.is_some() {
            return Ok(recorded);
        }
        self.offerbook.identity(address)
    }

    /// How this taker chooses and learns the transport to each maker.
    pub(crate) fn transports(&self) -> Transports {
        Transports {
            offerbook: self.offerbook.clone(),
            #[cfg(feature = "integration-test")]
            plaintext_only: self.behavior == TakerBehavior::PlaintextOnly,
        }
    }

    /// How this taker reaches makers.
    pub(crate) fn dial(&self) -> PeerDial {
        PeerDial {
            connection_type: self.config.connection_type,
            socks_port: self.config.socks_port,
            network: self.network,
            relays: Some(self.relay_dialer.clone()),
        }
    }

    /// Connect to a maker directly or through Tor and exchange Hellos. The
    /// maker must list every name in `needed`; returns the names it listed.
    /// The channel is not yet bound to the maker's identity: callers that know
    /// its tweakable point check it with [`PeerStream::authenticate`].
    pub(crate) fn net_connect_with(
        &self,
        address: &str,
        needed: &[String],
    ) -> Result<(PeerStream, Vec<String>), TakerError> {
        let identity = self.maker_identity(address)?;
        self.transports().greet(
            &self.dial(),
            address,
            identity.as_ref(),
            needed,
            HELLO_TIMEOUT,
            Duration::from_secs(MAKER_RESPONSE_TIMEOUT_SECS),
        )
    }

    /// [`net_connect_with`](Self::net_connect_with), finished by `deadline`:
    /// see [`Transports::greet_by`]. Only the Lightning swap-out's
    /// authorization exchange bounds its reconnect this way.
    #[cfg(feature = "lightning-core")]
    pub(crate) fn net_connect_with_within(
        &self,
        address: &str,
        needed: &[String],
        deadline: Instant,
    ) -> Result<(PeerStream, Vec<String>), TakerError> {
        let identity = self.maker_identity(address)?;
        self.transports().greet_by(
            &self.dial(),
            address,
            identity.as_ref(),
            needed,
            Duration::from_secs(MAKER_RESPONSE_TIMEOUT_SECS),
            deadline,
        )
    }
}

/// Chooses how to reach each maker and remembers which serve BIP324. Cheap
/// to clone, so a background thread reads the current choice at every
/// reconnect.
#[derive(Clone)]
pub(crate) struct Transports {
    offerbook: OfferBookHandle,
    /// Test only: a taker from before BIP324.
    #[cfg(feature = "integration-test")]
    plaintext_only: bool,
}

impl Transports {
    /// The makers this offerbook knows for BIP324.
    pub(crate) fn from_offerbook(offerbook: OfferBookHandle) -> Self {
        Self {
            offerbook,
            #[cfg(feature = "integration-test")]
            plaintext_only: false,
        }
    }

    /// The offerbook that records which makers serve BIP324.
    #[cfg(test)]
    pub(crate) fn offerbook(&self) -> &OfferBookHandle {
        &self.offerbook
    }

    /// How to reach `address`: BIP324 for a maker known by its `npub`, which
    /// is reached only over the relays and never in plaintext; BIP324 when
    /// this taker requires it or the maker has answered over BIP324 with a
    /// Hello listing it; else a probe. First contact is authenticated by the
    /// maker's onion address, or by the `npub` only its maker can answer as.
    pub(crate) fn of(&self, address: &str) -> Result<Transport, TakerError> {
        if clearnet_identity(address).is_some() {
            return Ok(Transport::Bip324);
        }
        #[cfg(feature = "integration-test")]
        if self.plaintext_only {
            return Ok(Transport::PlaintextOnly);
        }
        self.offerbook.transport(address)
    }

    /// [`open`](Self::open) over a connection [`PeerDial`] makes to `address`.
    pub(crate) fn greet(
        &self,
        dial: &PeerDial,
        address: &str,
        identity: Option<&PublicKey>,
        needed: &[String],
        hello_timeout: Duration,
        read_timeout: Duration,
    ) -> Result<(PeerStream, Vec<String>), TakerError> {
        self.open(
            |most| {
                dial_maker_within(
                    address,
                    dial,
                    read_timeout,
                    capped(most, Duration::from_secs(CONNECT_TIMEOUT_SECS)),
                )
            },
            dial.network,
            address,
            identity,
            needed,
            hello_timeout,
            None,
        )
    }

    /// [`greet`](Self::greet), finished by `deadline`: each connect gets what
    /// is left of it (at most `CONNECT_TIMEOUT_SECS`), and the BIP324
    /// handshake and the Hello, a plaintext retry included, end by it too.
    /// Once it has passed, nothing is dialed. Later reads keep `read_timeout`.
    #[cfg(feature = "lightning-core")]
    pub(crate) fn greet_by(
        &self,
        dial: &PeerDial,
        address: &str,
        identity: Option<&PublicKey>,
        needed: &[String],
        read_timeout: Duration,
        deadline: Instant,
    ) -> Result<(PeerStream, Vec<String>), TakerError> {
        let left = || {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                Err(TakerError::General(format!(
                    "no time left to reach maker {address}"
                )))
            } else {
                Ok(left)
            }
        };
        let hello_timeout = left()?;
        self.open(
            |most| {
                dial_maker_within(
                    address,
                    dial,
                    read_timeout,
                    capped(most, left()?.min(Duration::from_secs(CONNECT_TIMEOUT_SECS))),
                )
            },
            dial.network,
            address,
            identity,
            needed,
            hello_timeout,
            Some(deadline),
        )
    }

    /// [`open_maker_session`] to `address` over the transport for it, read
    /// again before any plaintext retry. A session that fails to prove
    /// `identity`, the key the maker is known by, is refused. A maker whose
    /// Hello over BIP324 lists it is never reached in plaintext again, whether
    /// or not it lists `needed`, once the session has proved `identity`, or,
    /// with none known, when its onion address vouches for it: a Hello from
    /// any other address proves nothing and records nothing. Failing to save
    /// that record keeps the session, as the record already holds in memory.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open(
        &self,
        connect: impl Fn(Option<Duration>) -> Result<TcpStream, TakerError>,
        network: bitcoin::Network,
        address: &str,
        identity: Option<&PublicKey>,
        needed: &[String],
        hello_timeout: Duration,
        hello_by: Option<Instant>,
    ) -> Result<(PeerStream, Vec<String>), TakerError> {
        let (stream, features) = open_maker_session(
            connect,
            network,
            || self.of(address),
            &[],
            hello_timeout,
            hello_by,
        )?;
        let proven = match identity {
            Some(key) => {
                stream.authenticate(key).map_err(|e| {
                    TakerError::General(format!(
                        "Maker {address} did not prove its key on record {key}: {e:?}"
                    ))
                })?;
                true
            }
            None => vouches_for_its_maker(address),
        };
        if stream.is_encrypted() && proven {
            if let Err(e) = self.offerbook.learn_transport(address, &features) {
                log::warn!("failed to save that {address} serves BIP324: {e:?}");
            }
        }
        require_listed(needed, &features)?;
        Ok((stream, features))
    }
}

/// How the taker may reach a maker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    /// The maker has listed BIP324, so it never gets plaintext: anyone able
    /// to break the handshake could otherwise strip the encryption and the
    /// identity check.
    Bip324,
    /// Nothing is known yet: BIP324, or plaintext when the maker closes
    /// during the handshake, as a release before BIP324 does. A plaintext
    /// Hello that lists BIP324 is still refused.
    Probe,
    /// Test only: a taker from before BIP324.
    #[cfg(feature = "integration-test")]
    PlaintextOnly,
}

/// Exchange Hellos over a connected stream. The maker must list every name in
/// `needed`. Returns the names it listed that this build recognizes; the rest
/// mean nothing here. Free of `Taker` so background threads can reconnect.
/// With a `deadline`, the maker's whole Hello must arrive before it; pass the
/// one the BIP324 handshake used, so the two share a single budget.
pub(crate) fn handshake_with_maker(
    stream: &mut PeerStream,
    needed: &[String],
    deadline: Option<Instant>,
) -> Result<Vec<String>, TakerError> {
    let hello = Hello {
        features: supported().into_iter().map(String::from).collect(),
        session_id_sig: None,
    };
    stream.send_message(&TakerToMakerMessage::Hello(hello))?;

    let msg: MakerToTakerMessage = serde_cbor::from_slice(&stream.read_frame(deadline)?)?;
    let features = match msg {
        MakerToTakerMessage::Hello(hello) => {
            stream.set_maker_session_sig(hello.session_id_sig);
            hello.features
        }
        MakerToTakerMessage::Unsupported(refusal) => {
            return Err(TakerError::General(format!(
                "Maker refused our Hello: {}",
                refusal.reason
            )))
        }
        other => {
            return Err(TakerError::General(format!(
                "Expected Hello, got {other:?}"
            )))
        }
    };
    // Registry order, each name once: repeats can't grow what we keep.
    let features: Vec<String> = recognized()
        .filter(|known| features.iter().any(|name| name == known))
        .map(String::from)
        .collect();
    require_listed(needed, &features)?;
    Ok(features)
}

/// Check the last cached Hello before allocating a route slot or spare.
/// A maker that upgrades can remain excluded until its next offer refresh.
/// Negotiation checks the live Hello, including transport requirements.
/// Older books have no cached features, so an empty list leaves the maker eligible.
fn may_serve_flow(features: &[String], required: &[String], flow: &str) -> Result<(), Vec<String>> {
    if features.is_empty() {
        return Ok(());
    }
    let mut missing = unmet_for_flow(required, &choose_pins(flow, features), flow)
        .err()
        .unwrap_or_default();
    if !features.iter().any(|name| name == flow) {
        missing.push(flow.to_string());
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing)
    }
}

/// Fails unless `features` holds every name in `needed`.
fn require_listed(needed: &[String], features: &[String]) -> Result<(), TakerError> {
    let missing: Vec<&String> = needed.iter().filter(|n| !features.contains(n)).collect();
    if !missing.is_empty() {
        return Err(TakerError::General(format!(
            "Maker does not list {missing:?}"
        )));
    }
    Ok(())
}

/// Connect to a maker directly or through Tor over `transport` and exchange
/// Hellos. Once connected, the maker gets `hello_timeout` for the handshake and
/// its whole Hello together; later reads wait up to `read_timeout`. Free of
/// `Taker`, and of the BIP324 record [`Transports`] keeps.
#[cfg(test)]
pub(crate) fn greet_maker(
    dial: &PeerDial,
    address: &str,
    transport: Transport,
    needed: &[String],
    hello_timeout: Duration,
    read_timeout: Duration,
) -> Result<(PeerStream, Vec<String>), TakerError> {
    open_maker_session(
        |most| {
            dial_maker_within(
                address,
                dial,
                read_timeout,
                capped(most, Duration::from_secs(CONNECT_TIMEOUT_SECS)),
            )
        },
        dial.network,
        || Ok(transport),
        needed,
        hello_timeout,
        None,
    )
}

/// Open a session over a connection from `connect` and exchange Hellos. The
/// maker gets `hello_timeout` from the first connect, and no later than
/// `hello_by`, for the BIP324 handshake and its whole Hello, a plaintext
/// retry included. A
/// [`Transport::Probe`] that the maker closes during the handshake connects
/// again in plaintext, unless `transport` no longer reads as a probe by then.
/// `connect` is given the most a dial may take: nothing for the first, and
/// what is left of the Hello budget for the retry, which is not dialed once
/// that budget is spent.
pub(crate) fn open_maker_session(
    connect: impl Fn(Option<Duration>) -> Result<TcpStream, TakerError>,
    network: bitcoin::Network,
    transport: impl Fn() -> Result<Transport, TakerError>,
    needed: &[String],
    hello_timeout: Duration,
    hello_by: Option<Instant>,
) -> Result<(PeerStream, Vec<String>), TakerError> {
    let socket = connect(None)?;
    let after = Instant::now() + hello_timeout;
    let deadline = hello_by.map_or(after, |by| by.min(after));
    let first = transport()?;
    #[cfg(feature = "integration-test")]
    if first == Transport::PlaintextOnly {
        let mut stream = PeerStream::Plaintext(PlaintextStream::new(socket)?);
        let features = handshake_with_maker(&mut stream, needed, Some(deadline))?;
        return Ok((stream, features));
    }
    let mut stream =
        match Bip324Stream::new(socket, network, bip324::Role::Initiator, Some(deadline)) {
            Ok(stream) => stream.into(),
            Err(e)
                if first == Transport::Probe
                    && closed_during_handshake(&e)
                    && transport()? == Transport::Probe =>
            {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(TakerError::General(
                        "Maker closed the BIP324 handshake with no time left to retry in plaintext"
                            .to_string(),
                    ));
                }
                log::info!("Maker closed the BIP324 handshake; retrying in plaintext");
                let socket = connect(Some(left))?;
                PeerStream::Plaintext(PlaintextStream::new(socket)?)
            }
            Err(e) => return Err(e.into()),
        };
    let features = handshake_with_maker(&mut stream, needed, Some(deadline))?;
    if !stream.is_encrypted() && features.iter().any(|f| f == BIP324) {
        return Err(TakerError::General(
            "Maker lists BIP324 but answered in plaintext; refusing the downgrade".to_string(),
        ));
    }
    if !stream.is_encrypted() && transport()? != Transport::Probe {
        return Err(TakerError::General(
            "Maker became known for BIP324 during the plaintext retry; refusing the downgrade"
                .to_string(),
        ));
    }
    Ok((stream, features))
}

/// Whether the peer hung up during the BIP324 handshake, which is how a
/// maker that predates BIP324 refuses the preamble.
fn closed_during_handshake(error: &NetError) -> bool {
    let closed = |e: &std::io::Error| {
        matches!(
            e.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
        )
    };
    match error {
        NetError::Bip324Error(Bip324Error::ConnectionClosed) => true,
        NetError::Bip324Error(Bip324Error::ProtocolError(bip324::io::ProtocolError::Io(e, _))) => {
            closed(e)
        }
        NetError::IO(e) => closed(e),
        _ => false,
    }
}

/// Dial `ip:port` directly within the same TCP budget as Tor, as tests do in
/// place of Tor.
#[cfg(any(test, feature = "integration-test"))]
fn connect_directly(address: &str, timeout: Duration) -> Result<TcpStream, TakerError> {
    // Clearnet endpoints use IP:port. Parsing also keeps DNS resolution
    // outside the handover retry path.
    let endpoint: std::net::SocketAddr = address.parse().map_err(|err| {
        TakerError::General(format!("Invalid clearnet maker address {address}: {err}"))
    })?;
    TcpStream::connect_timeout(&endpoint, timeout)
        .map_err(|err| TakerError::General(format!("Failed to connect to {address}: {err}")))
}

/// `timeout`, shortened to `most` when that is less.
pub(crate) fn capped(most: Option<Duration>, timeout: Duration) -> Duration {
    most.map_or(timeout, |most| most.min(timeout))
}

/// Open a connection to a maker within `timeout`: over the Nostr relays to an
/// `npub`, else through Tor, or directly in integration tests.
pub(crate) fn dial_maker_within(
    address: &str,
    dial: &PeerDial,
    read_timeout: Duration,
    timeout: Duration,
) -> Result<TcpStream, TakerError> {
    log::debug!("Connecting to maker at {}", address);

    let socket = if let Some(maker) = clearnet_identity(address) {
        let relays = dial.relays.as_ref().ok_or_else(|| {
            TakerError::General(format!("no Nostr relays to reach maker {address}"))
        })?;
        relays.connect(maker, timeout).map_err(|e| {
            TakerError::General(format!(
                "Failed to reach {address} over the Nostr relays: {e}"
            ))
        })?
    } else {
        dial_onion(address, dial, timeout)?
    };

    // Reads can block for minutes: a maker answers contract data only after
    // our contracts confirm, and that wait is block-bound, not message-bound.
    socket
        .set_read_timeout(Some(read_timeout))
        .and_then(|_| socket.set_write_timeout(Some(timeout)))
        .map_err(|e| TakerError::General(format!("Failed to set socket timeout: {}", e)))?;
    Ok(socket)
}

/// Whether reaching `address` proves the maker on first contact, as an onion
/// address does. Integration tests reach every maker [`dial_onion`] serves
/// at a loopback address standing in for its onion.
fn vouches_for_its_maker(address: &str) -> bool {
    if cfg!(feature = "integration-test") {
        clearnet_identity(address).is_none()
    } else {
        address.ends_with(".onion")
    }
}

/// A connection to a maker known by its onion, through Tor. A clearnet taker
/// has no Tor and reaches makers only as `npub`s over the relays, so it dials
/// nothing here.
fn dial_onion(address: &str, dial: &PeerDial, timeout: Duration) -> Result<TcpStream, TakerError> {
    match dial.connection_type {
        ConnectionType::Clearnet => Err(TakerError::General(format!(
            "maker {address} is reachable only over Tor, and this taker runs without it"
        ))),
        ConnectionType::Tor => through_tor(address, dial, timeout),
    }
}

/// A connection to `address` through the Tor proxy `dial` names.
#[cfg(not(any(test, feature = "integration-test")))]
fn through_tor(address: &str, dial: &PeerDial, timeout: Duration) -> Result<TcpStream, TakerError> {
    use crate::protocol::common_messages::OPENSWAP_PORT;

    socks5_connect(dial.socks_port, address, OPENSWAP_PORT, None, timeout)
        .map_err(|e| TakerError::General(format!("Failed to connect to {address} via Tor: {e}")))
}

/// Tests reach makers at loopback addresses standing in for onions.
#[cfg(any(test, feature = "integration-test"))]
fn through_tor(address: &str, _: &PeerDial, timeout: Duration) -> Result<TcpStream, TakerError> {
    connect_directly(address, timeout)
}

impl Taker {
    /// Start the heartbeat that keeps every route maker's idle timer warm while
    /// we negotiate each hop. The thread owns connecting and reconnecting, so a
    /// maker that is unreachable now is retried rather than left uncovered, and
    /// this returns without waiting on a Tor connect sweep.
    pub(crate) fn start_route_heartbeat(
        &self,
        swap_id: &str,
    ) -> Option<super::background_services::RouteHeartbeat> {
        let state = self.swap_state().ok()?;
        let peers = state
            .makers
            .iter()
            .map(|maker| {
                let address = maker.address.to_string();
                Ok(super::background_services::HeartbeatTarget {
                    needed: maker.needed(),
                    identity: self.maker_identity(&address)?,
                    address,
                })
            })
            .collect::<Result<Vec<_>, TakerError>>()
            .ok()?;
        let dial = self.dial();
        match super::background_services::RouteHeartbeat::start(
            swap_id,
            peers,
            dial,
            self.transports(),
        ) {
            Ok(heartbeat) => Some(heartbeat),
            Err(e) => {
                log::warn!("route heartbeat failed to start: {e:?}");
                None
            }
        }
    }

    /// Finalize the swap by exchanging private keys with all makers.
    fn finalize_swap(&mut self) -> Result<(), TakerError> {
        log::info!("Finalizing swap...");

        self.finalize_exchange_privkeys()?;

        self.persist_incoming_swapcoins()?;

        log::info!("Swap finalized successfully");
        Ok(())
    }

    /// Exchange private keys with all makers in forward order.
    /// Each maker receives the privkey for their incoming contract and
    /// responds with their outgoing privkey.
    fn finalize_exchange_privkeys(&mut self) -> Result<(), TakerError> {
        let swap = self.swap_state()?;
        let num_makers = swap.makers.len();
        let protocol = swap.params.protocol;
        let swap_id = swap.id.clone();

        // Start with the taker's own outgoing privkeys (for Maker[0]'s incoming)
        let mut current_privkeys: Vec<SecretKey> = swap
            .outgoing_swapcoins
            .iter()
            .filter_map(|sc| sc.my_privkey)
            .collect();
        if current_privkeys.is_empty() {
            return Err(TakerError::General("No outgoing privkey".to_string()));
        }

        for i in 0..num_makers {
            #[cfg(feature = "integration-test")]
            if self.behavior == TakerBehavior::StallBeforeLastHandover && i + 1 == num_makers {
                let stall = crate::maker::server::IDLE_CONNECTION_TIMEOUT
                    + Duration::from_secs(2 * crate::utill::HEART_BEAT_INTERVAL.as_secs());
                log::warn!(
                    "Test behavior: stalling {:?} before last maker handover",
                    stall
                );
                thread::sleep(stall);
            }

            let received_privkeys = {
                let mut attempt = 1;
                loop {
                    let result = (|| -> Result<Vec<SecretKey>, TakerError> {
                        let maker_address = self.swap_state()?.makers[i].address.to_string();
                        let mut stream = self.net_connect_within(
                            &maker_address,
                            HANDOVER_HELLO_TIMEOUT,
                            HANDOVER_RESPONSE_TIMEOUT,
                        )?;

                        log::info!("Sending privkey to maker {} and awaiting response", i);

                        let msg =
                            Self::msg_build_handover(protocol, swap_id.clone(), &current_privkeys);
                        stream.send_message(&msg)?;

                        let msg_bytes =
                            stream.read_frame(Some(Instant::now() + HANDOVER_RESPONSE_TIMEOUT))?;
                        let msg: MakerToTakerMessage = serde_cbor::from_slice(&msg_bytes)?;

                        match msg {
                            MakerToTakerMessage::LegacyPrivateKeyHandover(handover)
                            | MakerToTakerMessage::TaprootPrivateKeyHandover(handover) => {
                                log::info!("Received private key from maker {}", i);
                                if handover.privkeys.is_empty() {
                                    return Err(TakerError::General(format!(
                                        "Empty privkey response from maker {}",
                                        i
                                    )));
                                }
                                Ok(handover.privkeys.iter().map(|p| p.key).collect())
                            }
                            _ => Err(TakerError::General(format!(
                                "Unexpected response from maker {}: expected PrivateKeyHandover",
                                i
                            ))),
                        }
                    })();

                    match result {
                        Ok(privkeys) => break privkeys,
                        Err(e) => {
                            log::warn!(
                                "Finalization with maker {} attempt {}/{} failed: {:?}",
                                i,
                                attempt,
                                MAX_FINALIZE_ATTEMPTS,
                                e
                            );
                            if self
                                .breach_detector
                                .as_ref()
                                .is_some_and(|detector| detector.requires_abort())
                            {
                                log::error!(
                                    "Contract broadcast detected during finalization — aborting retries"
                                );
                                return Err(TakerError::General(
                                    "Contract broadcast detected during finalization".to_string(),
                                ));
                            }
                            if attempt >= MAX_FINALIZE_ATTEMPTS {
                                return Err(e);
                            }
                            log::info!("Retrying maker {} in {:?}...", i, FINALIZE_RETRY_DELAY);
                            thread::sleep(FINALIZE_RETRY_DELAY);
                            attempt += 1;
                        }
                    }
                }
            };
            #[cfg(debug_assertions)]
            log::debug!(
                "[FINALIZATION] SwapID: {} | MakerIndex: {} | MakersTotal: {} | PrivkeyReceived: true | PrivkeyForwarded: true",
                swap_id,
                i,
                num_makers
            );

            // For the last maker: validate and set their privkey on taker's incoming swapcoins.
            // Derive the public key from the received private key and verify it matches
            // the expected other_pubkey on the incoming swapcoins, preventing a malicious
            // maker from sending a garbage key that would make funds unspendable.
            if i == num_makers - 1 {
                let secp = bitcoin::secp256k1::Secp256k1::new();
                let incoming = &self.swap_state()?.incoming_swapcoins;
                // `zip` stops at the shorter side, so a short reply would leave
                // later swapcoins without the key that makes them spendable.
                if received_privkeys.len() != incoming.len() {
                    self.note_proven_violation(i);
                    return Err(TakerError::General(format!(
                        "Last maker {} sent {} private keys for {} incoming swapcoins",
                        i,
                        received_privkeys.len(),
                        incoming.len()
                    )));
                }

                for (incoming, received_privkey) in incoming.iter().zip(received_privkeys.iter()) {
                    let derived_pubkey = PublicKey {
                        compressed: true,
                        inner: bitcoin::secp256k1::PublicKey::from_secret_key(
                            &secp,
                            received_privkey,
                        ),
                    };
                    // Without the expected key there is nothing to check against,
                    // and an unchecked key can leave the coin unspendable.
                    let Some(expected_pubkey) = incoming.other_pubkey else {
                        return Err(TakerError::General(format!(
                            "Incoming swapcoin has no expected pubkey to check maker {i}'s key"
                        )));
                    };
                    if derived_pubkey != expected_pubkey {
                        self.note_proven_violation(i);
                        return Err(TakerError::General(format!(
                            "Last maker {} sent incorrect private key: derived pubkey {} \
                             does not match expected {}",
                            i, derived_pubkey, expected_pubkey
                        )));
                    }
                }
                for (incoming, received_privkey) in self
                    .swap_state_mut()?
                    .incoming_swapcoins
                    .iter_mut()
                    .zip(received_privkeys.iter())
                {
                    incoming.set_other_privkey(*received_privkey);
                }
                log::info!(
                    "Validated and set taker's incoming swapcoin other_privkeys from last maker ({})",
                    i
                );
            }

            current_privkeys = received_privkeys;
        }

        Ok(())
    }

    /// Persist incoming swapcoins, keyed by contract txid so repeats overwrite.
    /// Called when contracts are accepted — a crash before finalization must not
    /// lose what the taker is owed — and again after the privkey handover.
    pub(crate) fn persist_incoming_swapcoins(&mut self) -> Result<(), TakerError> {
        let incoming = self.swap_state()?.incoming_swapcoins.clone();
        let mut wallet = self.write_wallet()?;
        for swapcoin in &incoming {
            wallet.add_incoming_swapcoin(swapcoin);
        }

        wallet.save_to_disk()?;
        #[cfg(debug_assertions)]
        log::debug!(
            "[WALLET_STATE] Action: persist_incoming | Added: {} | IncomingStored: {}",
            incoming.len(),
            wallet.get_incoming_swapcoins_count()
        );
        drop(wallet);
        Ok(())
    }

    /// Create a protocol-appropriate private key handover message.
    fn msg_build_handover(
        protocol: ProtocolVersion,
        swap_id: String,
        privkeys: &[SecretKey],
    ) -> TakerToMakerMessage {
        let handover = PrivateKeyHandover {
            id: swap_id,
            privkeys: privkeys
                .iter()
                .map(|key| SwapPrivkey {
                    identifier: bitcoin::ScriptBuf::new(),
                    key: *key,
                })
                .collect(),
        };
        match protocol {
            ProtocolVersion::Legacy => TakerToMakerMessage::LegacyPrivateKeyHandover(handover),
            ProtocolVersion::Taproot => TakerToMakerMessage::TaprootPrivateKeyHandover(handover),
        }
    }

    fn abort_unfunded_swap(&mut self) -> Result<(), TakerError> {
        let swap_id = self.swap_state()?.id.clone();
        let mut live = lock_debug!(self.live_swap.lock())
            .map_err(|_| TakerError::General("live swap lock poisoned".into()))?;
        {
            let mut wallet = self.write_wallet()?;
            wallet.remove_swap_coins_and_save(&swap_id, true, true)?;
        }
        *live = None;
        drop(live);
        self.ongoing_swap = None;
        Ok(())
    }

    /// Keep all outgoing recovery keys before either funding broadcast loop.
    /// Only the first send's coin is committed ahead of it, which sends the
    /// swap to recovery from here; each other coin is committed by its loop
    /// once its own send is accepted. Recovery drops a coin whose send failed
    /// unless the backend has seen its funding.
    pub(crate) fn commit_outgoing_swapcoins(&mut self) -> Result<(), TakerError> {
        if let Some(coin) = self.swap_state_mut()?.outgoing_swapcoins.first_mut() {
            coin.committed = true;
        }
        let mut wallet = self.write_wallet()?;
        for coin in &self.swap_state()?.outgoing_swapcoins {
            wallet.add_outgoing_swapcoin(coin);
        }
        wallet.save_to_disk()?;
        Ok(())
    }

    /// Print the swap report and save it inside the wallet: UTXO diffs,
    /// per-maker fees, contract and funding txids. `swept` is `None` on failure
    /// paths where no sweep ran.
    fn generate_swap_report(
        &self,
        initial_utxos: &[ListUnspentResultEntry],
        start_time: Instant,
        status: SwapStatus,
        error_message: Option<String>,
        swept: Option<&RecoveryOutcome>,
    ) -> Result<TakerReport, TakerError> {
        let swap = self.swap_state()?;
        let swap_duration = start_time.elapsed();

        let wallet = self.read_wallet()?;

        // UTXO tracking: compute consumed inputs and new outputs
        let all_regular_utxo = wallet.list_descriptor_utxo_spend_info();

        let initial_outpoints: HashSet<OutPoint> = initial_utxos
            .iter()
            .map(|utxo| OutPoint {
                txid: utxo.txid,
                vout: utxo.vout,
            })
            .collect();

        // Every category the wallet still holds, not just seed coins: a coin
        // the taker swapped earlier rests as a swept or swap coin, and reading
        // only seed coins would count it as spent by this swap.
        let current_outpoints: HashSet<OutPoint> = wallet
            .list_all_utxo_spend_info()
            .iter()
            .map(|(utxo, _)| OutPoint {
                txid: utxo.txid,
                vout: utxo.vout,
            })
            .collect();

        // Input UTXOs consumed by the swap (present initially, absent now)
        let input_utxos: Vec<u64> = initial_utxos
            .iter()
            .filter(|utxo| {
                !current_outpoints.contains(&OutPoint {
                    txid: utxo.txid,
                    vout: utxo.vout,
                })
            })
            .map(|utxo| utxo.amount.to_sat())
            .collect();

        // New regular UTXOs created (present now, absent initially)
        let output_regular_utxos: Vec<&(ListUnspentResultEntry, _)> = all_regular_utxo
            .iter()
            .filter(|(utxo, _)| {
                !initial_outpoints.contains(&OutPoint {
                    txid: utxo.txid,
                    vout: utxo.vout,
                })
            })
            .collect();

        let output_change_amounts: Vec<u64> = output_regular_utxos
            .iter()
            .map(|(utxo, _)| utxo.amount.to_sat())
            .collect();

        let network = wallet.store.network;
        let incoming_contract_txids: HashSet<_> = swap
            .incoming_swapcoins
            .iter()
            .map(|swapcoin| swapcoin.contract_tx.compute_txid())
            .collect();
        let resolved_sweep_txids: HashSet<_> = swept
            .into_iter()
            .flat_map(|outcome| outcome.resolved.iter())
            .filter(|(contract_txid, _)| incoming_contract_txids.contains(contract_txid))
            .map(|(_, sweep_txid)| *sweep_txid)
            .collect();

        let output_swap_utxos: Vec<(u64, String)> = wallet
            .list_swept_incoming_swap_utxos()
            .iter()
            .filter(|(utxo, _)| resolved_sweep_txids.contains(&utxo.txid))
            .map(|(utxo, _)| {
                let address = utxo
                    .address
                    .as_ref()
                    .and_then(|address| address.clone().require_network(network).ok())
                    .or_else(|| bitcoin::Address::from_script(&utxo.script_pub_key, network).ok())
                    .map(|address| address.to_string())
                    .unwrap_or_else(|| "Unknown".to_string());
                (utxo.amount.to_sat(), address)
            })
            .collect();
        // Released here: the report is saved through the write lock below.
        drop(wallet);

        let output_swap_amounts: Vec<u64> = output_swap_utxos
            .iter()
            .map(|(amount, _)| *amount)
            .collect();

        let output_change_utxos: Vec<(u64, String)> = output_regular_utxos
            .iter()
            .map(|(utxo, _)| {
                let address = utxo
                    .address
                    .as_ref()
                    .and_then(|address| address.clone().require_network(network).ok())
                    .or_else(|| bitcoin::Address::from_script(&utxo.script_pub_key, network).ok())
                    .map(|address| address.to_string())
                    .unwrap_or_else(|| "Unknown".to_string());
                (utxo.amount.to_sat(), address)
            })
            .collect();

        let output_utxos = [output_change_amounts.clone(), output_swap_amounts.clone()].concat();
        let total_input_amount: u64 = input_utxos.iter().sum();
        let total_output_amount: u64 = output_utxos.iter().sum();
        let total_output_swap_amount: u64 = output_swap_amounts.iter().sum();

        // Maker addresses
        let maker_count = swap.params.maker_count;
        let maker_addresses: Vec<String> = swap
            .makers
            .iter()
            .take(maker_count)
            .map(|m| m.address.to_string())
            .collect();

        // Funding txids from outgoing swapcoins
        let funding_txids: Vec<Vec<String>> = if !swap.outgoing_swapcoins.is_empty() {
            vec![swap
                .outgoing_swapcoins
                .iter()
                .filter_map(|sc| {
                    sc.funding_tx
                        .as_ref()
                        .map(|tx| tx.compute_txid().to_string())
                })
                .collect()]
        } else {
            vec![]
        };

        // Per-maker fee breakdown, each priced on that maker's declared amount.
        let mut maker_fee_info = Vec::new();
        let completed_hops = swap.makers.len().min(maker_count);

        log::info!(
            "Calculating fees for {} makers, maker count: {}",
            swap.makers.len(),
            maker_count,
        );

        let total_maker_fees: u64 = (0..completed_hops)
            .map(|maker_index| {
                let maker_refund_locktime = REFUND_LOCKTIME_BASE
                    + REFUND_LOCKTIME_STEP * (maker_count - maker_index - 1) as u16;
                let temp_target_amount = swap.makers[maker_index].amount.to_sat();

                let (base_fee, amount_rel_fee, time_rel_fee) = if let Some(offer) =
                    swap.makers[maker_index].offer.as_ref()
                {
                    let bf = offer.base_fee;
                    let arf = ((offer.amount_relative_fee_pct * temp_target_amount as f64) / 100.0)
                        .ceil() as u64;
                    let trf = ((offer.time_relative_fee_pct
                        * maker_refund_locktime as f64
                        * temp_target_amount as f64)
                        / 100.0)
                        .ceil() as u64;
                    (bf, arf, trf)
                } else {
                    (0, 0, 0)
                };

                let total_maker_fee = base_fee + amount_rel_fee + time_rel_fee;

                maker_fee_info.push(ReportMakerFeeInfo {
                    maker_index,
                    maker_address: swap.makers[maker_index].address.to_string(),
                    base_fee: base_fee as f64,
                    amount_relative_fee: amount_rel_fee as f64,
                    time_relative_fee: time_rel_fee as f64,
                    total_fee: total_maker_fee as f64,
                });

                total_maker_fee
            })
            .sum();

        // A PaySwap settlement pays an external receiver, so it does not appear
        // among this wallet's outputs. Account for the confirmed receiver output
        // before deriving fees; otherwise the payment principal is mislabeled as
        // mining/maker fees in the report.
        let payment = swap.payment.as_ref().map(|p| {
            let resolved = swept
                .map(|outcome| outcome.resolved.as_slice())
                .unwrap_or(&[]);
            // Pair each of this swap's incoming coins with the spend that
            // settled it, dropping any the sweep did not resolve.
            let settled = swap.incoming_swapcoins.iter().filter_map(|swapcoin| {
                let contract_txid = swapcoin.contract_tx.compute_txid();
                resolved
                    .iter()
                    .find(|(resolved_txid, _)| *resolved_txid == contract_txid)
                    .map(|(_, spending_txid)| (swapcoin, spending_txid))
            });

            let (settlement_txids, delivered_amount) = settled.fold(
                (Vec::new(), 0u64),
                |(mut txids, delivered), (swapcoin, spending_txid)| {
                    txids.push(spending_txid.to_string());
                    let paid = swapcoin
                        .payment_target
                        .as_ref()
                        .map_or(0, |target| target.amount.to_sat());
                    (txids, delivered + paid)
                },
            );

            // `sweep_incoming_swapcoins` adds an entry to `resolved` only after
            // the settlement transaction has reached one confirmation.
            let all_settlements_confirmed = !swap.incoming_swapcoins.is_empty()
                && settlement_txids.len() == swap.incoming_swapcoins.len();
            crate::wallet::PaymentResult {
                receiver_address: p.address.to_string(),
                requested_amount: p.amount.to_sat(),
                delivered_amount,
                settlement_txids,
                confirmed: all_settlements_confirmed && delivered_amount == p.amount.to_sat(),
            }
        });

        let delivered_payment = payment.as_ref().map_or(0, |p| p.delivered_amount);
        let accounted_output_amount = total_output_amount.saturating_add(delivered_payment);
        let total_fee = total_input_amount.saturating_sub(accounted_output_amount);
        let mining_fee = total_fee.saturating_sub(total_maker_fees);
        let fee_denominator = payment
            .as_ref()
            .map_or(swap.params.send_amount.to_sat(), |p| p.requested_amount);
        let fee_percentage = if fee_denominator == 0 {
            0.0
        } else {
            (total_fee as f64 / fee_denominator as f64) * 100.0
        };

        let funding_inputs: HashSet<OutPoint> = swap
            .outgoing_swapcoins
            .iter()
            .filter_map(|swapcoin| match swapcoin.protocol {
                ProtocolVersion::Legacy => swapcoin.funding_tx.as_ref(),
                ProtocolVersion::Taproot => Some(&swapcoin.contract_tx),
            })
            .flat_map(|funding_tx| funding_tx.input.iter().map(|input| input.previous_output))
            .collect();
        let outgoing_utxos = initial_utxos
            .iter()
            .filter(|utxo| {
                funding_inputs.contains(&OutPoint {
                    txid: utxo.txid,
                    vout: utxo.vout,
                })
            })
            .filter_map(|utxo| {
                let address = utxo
                    .address
                    .as_ref()
                    .and_then(|address| address.clone().require_network(network).ok())
                    .or_else(|| {
                        bitcoin::Address::from_script(&utxo.script_pub_key, network).ok()
                    })?;
                Some(ReportUtxo {
                    address: address.to_string(),
                    value: utxo.amount.to_sat(),
                })
            })
            .collect();

        let incoming_utxos = if payment.is_some() {
            Vec::new()
        } else {
            output_swap_utxos
                .iter()
                .map(|(value, address)| ReportUtxo {
                    address: address.clone(),
                    value: *value,
                })
                .collect()
        };

        let swap_end_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let report = TakerReport {
            status: status.clone(),
            swap_id: swap.id.clone(),
            swap_duration_seconds: swap_duration.as_secs_f64(),
            outgoing_amount: swap.params.send_amount.to_sat(),
            incoming_amount: if payment.is_some() {
                0
            } else {
                total_output_swap_amount
            },
            fee_paid: total_fee,
            makers_count: maker_count,
            maker_addresses,
            funding_txids,
            total_maker_fees,
            mining_fee,
            fee_percentage,
            maker_fee_info,
            input_utxos,
            output_change_amounts,
            output_swap_amounts,
            output_change_utxos,
            output_swap_utxos,
            network: network.to_string(),
            error_message,
            outgoing_utxos,
            incoming_utxos,
            end_timestamp: swap_end_ts,
            start_timestamp: swap_end_ts.saturating_sub(swap_duration.as_secs()),
            deniability_proof: None,
            payment,
        }
        .with_proof(
            swap.incoming_swapcoins.last(),
            swap.outgoing_swapcoins.last(),
        );

        report.print();
        if let Err(e) = report.save_to_wallet(&mut *self.write_wallet()?) {
            log::warn!("Failed to save taker swap report: {:?}", e);
        }

        Ok(report)
    }

    /// Emit a failure report for the current swap (best-effort, does not propagate errors).
    fn emit_failure_report(
        &self,
        initial_utxos: &[ListUnspentResultEntry],
        start_time: Instant,
        error: &TakerError,
    ) {
        if let Err(e) = self.generate_swap_report(
            initial_utxos,
            start_time,
            SwapStatus::Failed,
            Some(format!("{:?}", error)),
            None,
        ) {
            log::warn!("Failed to generate failure report: {:?}", e);
        }
    }

    /// Recover from a failed swap by persisting swapcoins to wallet and
    /// spawning a background `RecoveryLoop` for sweep/timelock recovery.
    ///
    /// The background loop retries unresolved contracts until they confirm.
    pub fn recover_active_swap(&mut self) -> Result<(), TakerError> {
        // A crashed process never reaches its recovery. Gate here rather than at
        // each failure site, so every path into recovery is covered. The legacy
        // replay behavior dies the same way: its recovery would spend the
        // funding the replayed proof presents. A malicious taker just walks away.
        #[cfg(feature = "integration-test")]
        if matches!(
            self.behavior,
            TakerBehavior::CrashBeforeRecovery
                | TakerBehavior::CrashAfterContractExchange
                | TakerBehavior::BroadcastContractAfterFullSetup
                | TakerBehavior::ReplayLegacyProofOfFunding
        ) {
            log::warn!("Test behavior: crashing instead of recovering");
            // A real crash loses the in-memory swap; the replay test then
            // prepares swap 2 on this same taker.
            if self.behavior == TakerBehavior::ReplayLegacyProofOfFunding {
                self.ongoing_swap = None;
                *lock_debug!(self.live_swap.lock())
                    .map_err(|_| TakerError::General("live swap lock poisoned".into()))? = None;
            }
            return Ok(());
        }

        log::warn!("Starting swap recovery...");

        let mut live = lock_debug!(self.live_swap.lock())
            .map_err(|_| TakerError::General("live swap lock poisoned".into()))?;
        let swap_id = if let Some(ref swap) = self.ongoing_swap {
            let id = swap.id.clone();
            let mut wallet = self.write_wallet()?;
            for outgoing in &swap.outgoing_swapcoins {
                wallet.add_outgoing_swapcoin(outgoing);
            }
            for incoming in &swap.incoming_swapcoins {
                wallet.add_incoming_swapcoin(incoming);
            }
            RecoveryLoop::finish_handover(&wallet, &mut live)?;
            id
        } else {
            // Cross-session recovery: get swap_id from persisted swapcoins
            let wallet = self.read_wallet()?;
            wallet
                .onchain_swap_ids()
                .into_iter()
                .next()
                .ok_or(TakerError::NothingToRecover)?
        };

        drop(live);

        #[cfg(debug_assertions)]
        log::debug!(
            "[SWAP_STATE] Source: taker::api::recover_active_swap | SwapID: {} | Action: clear_active_for_recovery",
            swap_id
        );
        self.ongoing_swap = None;

        if let Some(recovery) = self.recovery_loop.take() {
            drop(recovery);
        }
        log::info!("Spawning recovery loop for swap {}", swap_id);
        self.recovery_loop = Some(RecoveryLoop::start(
            self.wallet.clone(),
            self.backend.clone(),
            self.live_swap.clone(),
            self.watch_service.clone(),
        )?);

        Ok(())
    }

    /// Verify the deniability proof for a specific swap.
    pub fn verify_deniability(&self, swap_id: &str) -> Result<bool, std::io::Error> {
        lock_debug!(self.wallet.read())
            .map_err(|e| std::io::Error::other(format!("wallet lock poisoned: {e}")))?
            .verify_deniability(swap_id)
    }

    // ── CLI helper methods ──────────────────────────────────────────────

    /// Returns the current offerbook snapshot.
    pub fn fetch_offers(&self) -> Result<OfferBook, TakerError> {
        self.offerbook.snapshot()
    }

    /// Test hook: insist on `required`, as `require_features` in config.toml
    /// would.
    #[cfg(feature = "integration-test")]
    pub fn test_set_require_features(&mut self, required: Vec<String>) {
        self.offerbook
            .require_bip324(unmet_by_session(&required, false).is_err());
        self.require_features = required;
    }

    /// Test hook: make the offerbook expect `point` as `address`'s tweakable
    /// key, as if whoever answers there is not the verified maker. Stops the
    /// offer sync first, so a refresh cannot restore the real key.
    #[cfg(feature = "integration-test")]
    pub fn test_set_offerbook_tweakable_point(
        &self,
        address: &str,
        point: PublicKey,
    ) -> Result<bool, TakerError> {
        self.offer_sync_handle.stop_sync_for_test()?;
        self.offerbook.set_tweakable_point(address, point)
    }

    /// Test hook: ban `address` in the offerbook for a proven violation.
    #[cfg(feature = "integration-test")]
    pub fn test_ban_maker(&self, address: &str) -> Result<(), TakerError> {
        let address = MakerAddress::try_from(address.to_string())
            .map_err(|e| TakerError::General(e.to_string()))?;
        self.offerbook
            .record_proven_violation(&address, super::offers::BanReason::ProvenViolation)
    }

    /// Triggers a manual offerbook sync and blocks until it completes.
    pub fn sync_offerbook_and_wait(&self) -> Result<(), TakerError> {
        self.offer_sync_handle.sync_and_wait()
    }

    /// Returns a clone-able client for triggering offer sync operations from
    /// other threads (e.g. background workers) without requiring access to the
    /// `Taker` itself. Useful for callers that want to run a manual sync off
    /// the main thread while leaving the `Taker` free for concurrent reads.
    pub fn offer_sync_client(&self) -> OfferSyncClient {
        self.offer_sync_handle.client()
    }

    /// Fetches the offer from a single maker, verifies its fidelity proof, and
    /// stores the result in the offerbook. Adds the maker to the offerbook if
    /// it is not already present. Blocks until the poll completes and returns
    /// the maker's final state.
    pub fn poll_maker(&self, address: String) -> Result<MakerOfferCandidate, TakerError> {
        let parsed = MakerAddress::try_from(address)
            .map_err(|e| TakerError::General(format!("Invalid maker address: {e}")))?;
        self.offer_sync_handle.poll_maker(parsed)
    }

    /// Removes a maker from the offerbook by address. Returns `true` if an
    /// entry was removed, `false` if no matching address was found.
    pub fn remove_maker(&self, address: String) -> Result<bool, TakerError> {
        let parsed = MakerAddress::try_from(address)
            .map_err(|e| TakerError::General(format!("Invalid maker address: {e}")))?;
        self.offer_sync_handle.remove_maker(parsed)
    }

    /// Add a funding-source address to the shared blocklist, or update its label.
    pub fn add_blocklist_entry(
        &self,
        address: String,
        label: Option<String>,
    ) -> Result<AddOutcome, TakerError> {
        let data_dir = self
            .config
            .data_dir
            .clone()
            .map(Ok)
            .unwrap_or_else(get_taker_dir)?;
        let network = self.read_wallet()?.store.network;
        let mut blocklist =
            AddressBlocklist::load(&data_dir, network).map_err(TakerError::Blocklist)?;

        blocklist
            .add(vec![BlocklistEntry::new(address, label)])
            .map_err(TakerError::Blocklist)
    }

    /// Remove a funding-source address from the shared blocklist.
    pub fn remove_blocklist_entry(&self, address: String) -> Result<usize, TakerError> {
        let data_dir = self
            .config
            .data_dir
            .clone()
            .map(Ok)
            .unwrap_or_else(get_taker_dir)?;
        let network = self.read_wallet()?.store.network;
        let mut blocklist =
            AddressBlocklist::load(&data_dir, network).map_err(TakerError::Blocklist)?;

        blocklist
            .remove(vec![address])
            .map_err(TakerError::Blocklist)
    }

    /// Screen funding for the taker's incoming coins against the blocklist when
    /// `check_blocklist` is on. A match is local policy: the caller aborts the
    /// swap, and nothing is recorded against the maker.
    pub(crate) fn screen_funding_tx(&self, tx: &Transaction) -> Result<(), TakerError> {
        if !self.config.check_blocklist.unwrap_or(false) {
            return Ok(());
        }
        let data_dir = self
            .config
            .data_dir
            .clone()
            .map(Ok)
            .unwrap_or_else(get_taker_dir)?;
        let wallet = self.read_wallet()?;
        crate::blocklist::screen_funding_tx(&data_dir, wallet.store.network, &wallet, tx)
            .map_err(TakerError::Blocklist)
    }

    /// Restore a wallet from a backup file, or from a seed phrase prompted for
    /// when `backup_file` is `None` (static — no taker instance needed).
    /// A backup restore with no wallet name keeps the backup's filename; a
    /// phrase restore falls back to `taker-wallet`.
    pub fn restore_wallet(
        data_dir: Option<PathBuf>,
        wallet_file_name: Option<String>,
        backend: BackendConfig,
        backup_file: Option<&String>,
        options: RestoreOptions,
    ) -> Result<(), TakerError> {
        let wallets_dir = data_dir
            .map(Ok)
            .unwrap_or_else(get_taker_dir)
            .map_err(|e| TakerError::General(format!("wallet restore failed: {e}")))?
            .join("wallets");
        // Missing, `wallets` would read as the wallet file's own name.
        fs::create_dir_all(&wallets_dir)?;

        match backup_file {
            // A nameless path resolves to the backup's filename inside `Wallet::restore_prepared`.
            Some(file) => {
                let path = match wallet_file_name {
                    Some(name) => wallets_dir.join(name),
                    None => wallets_dir,
                };
                Wallet::restore_interactive(&PathBuf::from(file), &backend, &path, options)?;
            }
            None => {
                let name = wallet_file_name.unwrap_or_else(|| "taker-wallet".to_string());
                Wallet::restore_from_mnemonic_interactive(
                    &wallets_dir.join(name),
                    &backend,
                    options,
                )?;
            }
        }
        Ok(())
    }
}

/// Replay caches for the `Replay*` test behaviors, keyed by maker address so a
/// second taker can replay what the first cached against the same maker
/// (concurrent-replay tests) without same-process tests sharing entries.
#[cfg(feature = "integration-test")]
static REPLAY_CONTRACT_CACHE: std::sync::Mutex<Vec<(String, (u32, TaprootContractData))>> =
    std::sync::Mutex::new(Vec::new());
#[cfg(feature = "integration-test")]
static REPLAY_POF_CACHE: std::sync::Mutex<
    Vec<(String, crate::protocol::legacy_messages::ProofOfFunding)>,
> = std::sync::Mutex::new(Vec::new());

/// Commit an outgoing coin once its funding send is accepted, and save it
/// before the next send can fail. A crash in between leaves it to recovery,
/// which keeps a coin whose funding the backend has seen.
pub(crate) fn commit_sent_swapcoin(
    wallet: &mut Wallet,
    swapcoin: &OutgoingSwapCoin,
) -> Result<(), TakerError> {
    let mut sent = swapcoin.clone();
    sent.committed = true;
    wallet.add_outgoing_swapcoin(&sent);
    wallet.save_to_disk()?;
    Ok(())
}

/// The outpoints `tx` spends.
pub(crate) fn spent_inputs(tx: &bitcoin::Transaction) -> Vec<OutPoint> {
    tx.input.iter().map(|input| input.previous_output).collect()
}

/// Fund every destination of the taker's own hop from the plan negotiated
/// for it, or none of them. The plan is never re-derived: maker 0 was
/// declared its values, and a planned coin gone since fails the funding
/// before anything is broadcast. A fresh `prepare_swap` plans from what is left.
pub(crate) fn fund_all_or_nothing(
    wallet: &mut Wallet,
    hop0_plan: &Hop0Plan,
    destinations: &[bitcoin::Address],
    feerate: f64,
) -> Result<CreateFundingTxesResult, TakerError> {
    let plan = &hop0_plan.splits;
    if plan.len() != destinations.len() {
        return Err(TakerError::General(format!(
            "hop-0 plan has {} splits for {} funding transactions",
            plan.len(),
            destinations.len()
        )));
    }
    Ok(match &hop0_plan.spends {
        Some(spends) => wallet.execute_exact_funding_plan(plan, spends, destinations, feerate)?,
        None => wallet.execute_funding_plan(plan, destinations, feerate)?,
    })
}

/// Last value stashed for `maker_address`, if any.
#[cfg(feature = "integration-test")]
fn replay_cache_get<T: Clone>(
    cache: &std::sync::Mutex<Vec<(String, T)>>,
    maker_address: &str,
) -> Option<T> {
    cache
        .lock()
        .unwrap()
        .iter()
        .find(|(addr, _)| addr == maker_address)
        .map(|(_, value)| value.clone())
}

/// Replaces whatever `maker_address` had stashed.
#[cfg(feature = "integration-test")]
fn replay_cache_put<T>(cache: &std::sync::Mutex<Vec<(String, T)>>, maker_address: &str, value: T) {
    let mut cache = cache.lock().unwrap();
    cache.retain(|(addr, _)| addr != maker_address);
    cache.push((maker_address.to_string(), value));
}

#[cfg(feature = "integration-test")]
pub(crate) fn replay_contract_cache_get(maker_address: &str) -> Option<(u32, TaprootContractData)> {
    replay_cache_get(&REPLAY_CONTRACT_CACHE, maker_address)
}

#[cfg(feature = "integration-test")]
pub(crate) fn replay_contract_cache_put(
    maker_address: &str,
    timelock: u32,
    data: &TaprootContractData,
) {
    replay_cache_put(
        &REPLAY_CONTRACT_CACHE,
        maker_address,
        (timelock, data.clone()),
    );
}

#[cfg(feature = "integration-test")]
pub(crate) fn replay_pof_cache_get(
    maker_address: &str,
) -> Option<crate::protocol::legacy_messages::ProofOfFunding> {
    replay_cache_get(&REPLAY_POF_CACHE, maker_address)
}

#[cfg(feature = "integration-test")]
pub(crate) fn replay_pof_cache_put(
    maker_address: &str,
    pof: &crate::protocol::legacy_messages::ProofOfFunding,
) {
    replay_cache_put(&REPLAY_POF_CACHE, maker_address, pof.clone());
}

/// Taker behavior for testing.
#[cfg(feature = "integration-test")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TakerBehavior {
    /// Normal behavior.
    #[default]
    Normal,
    /// Try to broadcast the funding txs a Legacy maker hands out with its
    /// contract-sig request, then stop: the handout must not be broadcastable.
    BroadcastHandedOutFunding,
    /// Stop the watcher immediately before the taker's funding gate.
    StopWatcherBeforeSwap,
    /// Stop the watcher after Legacy breach sentinels are armed.
    StopWatcherAfterSentinels,
    /// Replace the validated amount before sending SwapDetails.
    ForgeBounds(Amount),
    /// Declare a different incoming count than planned, so the contract data
    /// that follows cannot match it (maker count-equality rejection tests).
    ForgeIncomingCount(u32),
    /// Re-send identical then mutated SwapDetails after admission.
    ResendMutatedDetails,
    /// Send each funding-step message to the route's first maker a second
    /// time, on another connection, while the first is still being handled.
    RaceFundingStep,
    /// Act like a release before BIP324: plaintext with every maker, and no
    /// check of what its Hello lists.
    PlaintextOnly,
    /// Close connection early (after maker selection).
    CloseEarly,
    /// Drop after funds/contracts are broadcast but before finalization.
    /// Simulates a taker crash after funds are on-chain.
    DropAfterFundsBroadcast,
    /// Broadcast contract transactions after full setup, then close (malice scenario).
    BroadcastContractAfterFullSetup,
    /// Legacy: broadcast our signed contract after maker 0's contract data, before
    /// sending it the signatures that make it fund (legacy_contract_breach).
    BroadcastContractBeforeMakerFunding,
    /// Legacy: broadcast our signed contract after full setup, then still attempt
    /// the key handover (legacy_contract_breach).
    BroadcastContractBeforeHandover,
    /// Close connection after receiving AckSwapDetails (taproot taker abort).
    CloseAtAckResponse,
    /// Close connection when sending sender's contract data (taproot taker abort).
    CloseAtSendersContract,
    /// Send a Taproot contract amount that does not match the transaction output.
    InvalidTaprootContractAmount,
    /// Repeat the same incoming funding outpoint in the maker request.
    DuplicateFundingOutpoint,
    /// Append one more funding entry than negotiated (maker count guard).
    ExtraFundingTxEntry,
    /// Repeat the priciest funding entry in place of the cheapest, keeping the
    /// count but pushing the declared sum over the swap amount (maker sum guard).
    OverstatedFundingAmount,
    /// Close connection when receiving maker's contract data response (taproot taker abort).
    CloseAtSendersContractFromMaker,
    /// Skip the Legacy sender-signature request, broadcast real funding, and
    /// send ProofOfFunding directly (maker_rejects_proof_of_funding_with_missing_contract_cache).
    SkipSenderContractSigs,
    /// Spend the funding output through the contract path, then still name that
    /// outpoint in ProofOfFunding (maker_rejects_spent_funding_outpoint).
    ReplaySpentFundingOutpoint,
    /// Same replay, but only wait until the spend is visible in the mempool, so
    /// the maker must reject it without a confirmation to go on
    /// (maker_rejects_spent_funding_outpoint).
    ReplaySpentFundingOutpointMempool,
    /// Keep the route alive with keepalives but never finish the swap, so only the
    /// maker's refund deadline can end it (maker_recovers_swap_past_refund_deadline).
    StallAfterProofOfFunding,
    /// Die just before finalization, with every contract funded and persisted but
    /// no key handed over and no recovery run. Leaves every party's contract
    /// unclaimed so only a restart can settle them (restart_rebuilds_watches).
    CrashBeforeRecovery,
    /// Die right after the contract exchange, before finalization and with no
    /// recovery run — the window where incoming coins would otherwise exist only
    /// in memory (crash_after_contract_exchange).
    CrashAfterContractExchange,
    /// Alter the cached PaySwap quote before negotiation so the freshly fetched
    /// maker offer exercises the repricing guard.
    AlterPaymentQuoteBeforeNegotiation,
    /// Fail the Legacy taker's second funding-tx broadcast, leaving a partial
    /// batch with only the first split in the mempool (taker-side
    /// partial-broadcast recovery).
    FailSecondFundingBroadcast,
    /// Re-send the previous swap's Taproot contract data under the new swap id.
    /// The maker must reject the replay instead of funding a second hop.
    ReplayTaprootContractData,
    /// Like `ReplayTaprootContractData`, but the first swap dies right after the
    /// maker answers its contract data, so the replay lands while the first
    /// swap's claim is still in flight.
    ReplayTaprootContractDataInFlight,
    /// Cache the first swap's Legacy proof of funding, die right after the maker
    /// answers it (no recovery, which would spend the funding), then resend the
    /// cached proof under the second swap's id.
    ReplayLegacyProofOfFunding,
    /// Send a different feerate than negotiated on the wire, so the maker's own
    /// admission guard is what refuses (relay-floor rejection tests).
    ForgeFeerate(u64),
    /// Send a different split count than planned on the wire (maker admission
    /// rejection tests).
    ForgeTxCount(u32),
    /// Send a different input budget than planned on the wire (maker admission
    /// rejection tests).
    ForgeMaxInputBudget(u32),
    /// When the maker drops mid-exchange, re-admit this swap on a fresh
    /// connection and resend the same contract data (resume-after-partial-
    /// broadcast test). Only the maker's same-swap exemptions let this pass.
    ResumeAfterMakerDrop,
    /// Broadcast the funding but skip the confirmation waits, so the swap moves
    /// on while the funding and contracts are only mempool-visible.
    SkipFundingConfirmWait,
    /// Withhold the contract tx broadcast and skip the wait, so the maker
    /// claims funding txids no backend can see (evidence-gated keepalive).
    WithholdFundingBroadcast,
    /// Pause before the last private-key handover for longer than the maker
    /// idle timeout. The route heartbeat must keep that last maker live after
    /// the earlier makers have completed.
    StallBeforeLastHandover,
    /// Leave the last incoming coin out of the post-finalization sweep, as a
    /// contract a reorg put back in the mempool would be: the swap fails with
    /// the other coins swept, and recovery must claim the last one.
    DeferLastIncomingSweep,
    /// Fail the save that follows the finalization sweep, so the swap goes to
    /// recovery with its incoming coins already swept.
    FailSaveAfterSweep,
    /// [`Self::DeferLastIncomingSweep`] and [`Self::FailSaveAfterSweep`]
    /// together: the save fails after a partial sweep, before the swap's
    /// partial-sweep failure branch runs.
    FailSaveAfterPartialSweep,
    /// Skew one funding split a sat below the contract floor while keeping the
    /// count and total exact (maker per-contract floor rejection tests).
    SkewSplitBelowFloor,
    /// Announce a swap-in HTLC value one sat above the funded output, so the
    /// maker must refuse the funding message (Lightning swap-in mismatch test).
    ForgeSwapInFundedValue,
    /// Once the hop-0 funding is signed and before it is broadcast, pay from
    /// its planned coins through the public wallet API. The funding claim must
    /// refuse the payment, and the swap must go on.
    PayFromPlannedCoinsBeforeBroadcast,
}

#[cfg(test)]
mod tests {
    #[test]
    fn clearnet_connect_enforces_the_supplied_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        assert!(connect_directly(&address, Duration::ZERO).is_err());
        let stream = connect_directly(&address, Duration::from_secs(1)).unwrap();
        assert_eq!(stream.peer_addr().unwrap(), listener.local_addr().unwrap());
    }

    /// A Tor taker reaches its relays through its own Tor proxy, password
    /// and all; a clearnet taker reaches them directly.
    #[test]
    fn a_taker_reaches_its_relays_the_way_it_runs() {
        let config = |connection_type, tor_auth_password: Option<&str>| TakerInitConfig {
            connection_type,
            socks_port: 9150,
            tor_auth_password: tor_auth_password.map(String::from),
            ..TakerInitConfig::default()
        };
        assert_eq!(
            config(ConnectionType::Tor, Some("secret")).nostr_route(),
            NostrRoute::Tor {
                socks_port: 9150,
                auth_password: "secret".to_string(),
            }
        );
        assert_eq!(
            config(ConnectionType::Tor, None).nostr_route(),
            NostrRoute::Tor {
                socks_port: 9150,
                auth_password: String::new(),
            }
        );
        assert_eq!(
            config(ConnectionType::Clearnet, Some("secret")).nostr_route(),
            NostrRoute::Direct
        );
    }

    /// A clearnet taker dials no maker address, even one that would answer:
    /// it reaches makers only as `npub`s over the relays.
    #[test]
    fn a_clearnet_taker_dials_no_maker_address() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let clearnet = PeerDial {
            connection_type: ConnectionType::Clearnet,
            ..test_dial()
        };
        for address in [address.as_str(), MAKER_ONION] {
            let error = dial_maker_within(
                address,
                &clearnet,
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .unwrap_err();
            assert!(
                matches!(&error, TakerError::General(msg) if msg.contains("reachable only over Tor")),
                "{:?}",
                error
            );
        }
        assert!(dial_maker_within(
            &address,
            &test_dial(),
            Duration::from_secs(1),
            Duration::from_secs(1)
        )
        .is_ok());
    }

    /// The swap-out authorization's reconnect is bounded by one deadline:
    /// against a maker that accepts and never answers, it fails by the
    /// deadline, not a fresh Hello timeout after the connect; and once the
    /// deadline has passed it does not connect at all.
    #[cfg(feature = "lightning-core")]
    #[test]
    fn a_greeting_by_a_deadline_ends_by_it() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();

        let (_dir, transports) = temp_transports();
        let expired = std::time::Instant::now();
        thread::sleep(Duration::from_millis(5));
        let result = transports.greet_by(
            &test_dial(),
            &address,
            None,
            &[],
            Duration::from_secs(60),
            expired,
        );
        assert!(result.is_err(), "a passed deadline is an error");
        listener.set_nonblocking(true).unwrap();
        assert!(
            listener.accept().is_err(),
            "a passed deadline must not open a connection"
        );
        listener.set_nonblocking(false).unwrap();

        let (sender, receiver) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let started = std::time::Instant::now();
            let result = transports.greet_by(
                &test_dial(),
                &address,
                None,
                &[],
                Duration::from_secs(60),
                started + Duration::from_millis(400),
            );
            let _ = sender.send((result.is_err(), started.elapsed()));
        });
        let (_silent_maker, _) = listener.accept().unwrap();
        let (failed, took) = receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("the greeting outlived its deadline");
        assert!(failed, "an unanswered Hello is an error");
        assert!(took < Duration::from_secs(2), "took {:?}", took);
    }

    /// A maker that accepts the connection and never answers the BIP324
    /// handshake or the Hello. Both are read with the Hello timeout the caller
    /// gave, not the long read timeout, so a stalled handover retry gives up
    /// in time.
    #[test]
    fn a_hello_that_is_never_answered_times_out_at_the_given_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (sender, receiver) = std::sync::mpsc::channel();
        // The call runs in a thread: a Hello that waits the full response
        // timeout must fail this test fast, not hang it for half an hour.
        thread::spawn(move || {
            let started = std::time::Instant::now();
            let result = greet_maker(
                &test_dial(),
                &address,
                Transport::Bip324,
                &[],
                Duration::from_millis(300),
                Duration::from_secs(60),
            );
            let _ = sender.send((result.is_err(), started.elapsed()));
        });
        let (_silent_maker, _) = listener.accept().unwrap();
        let (failed, took) = receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("the Hello read did not use the given timeout");
        assert!(failed, "an unanswered Hello is an error");
        assert!(
            took >= Duration::from_millis(300),
            "gave up early: {:?}",
            took
        );
    }

    /// The Hello deadline covers bytes received before the body stalls.
    #[test]
    fn handover_hello_deadline_includes_a_partial_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (done, finished) = std::sync::mpsc::channel();
        let maker = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut server = Bip324Stream::new(
                socket,
                bitcoin::Network::Regtest,
                bip324::Role::Responder,
                None,
            )
            .unwrap();
            let _: TakerToMakerMessage = server.read_message().unwrap();
            thread::sleep(Duration::from_millis(200));
            server.send_partial_for_test(1);
            let _ = finished.recv();
        });

        let started = Instant::now();
        let result = greet_maker(
            &test_dial(),
            &address,
            Transport::Bip324,
            &[],
            Duration::from_millis(400),
            Duration::from_secs(3),
        );
        let took = started.elapsed();
        assert!(
            matches!(
                result,
                Err(TakerError::Net(crate::error::NetError::Bip324Error(
                    crate::bip324_stream::Bip324Error::ReadDeadlineExpired
                )))
            ),
            "{:?}",
            result
        );
        assert!(took >= Duration::from_millis(400) && took < Duration::from_secs(2));
        done.send(()).unwrap();
        maker.join().unwrap();
    }

    /// A maker on its own thread that answers each connection's Hello in
    /// plaintext with `features`, the way a release before BIP324 does. It
    /// reads the BIP324 preamble as an oversized length and hangs up. Returns
    /// its address and how many connections it accepted.
    fn plaintext_maker(features: &[&str]) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = accepted.clone();
        let hello = serde_cbor::to_vec(&MakerToTakerMessage::Hello(Hello {
            features: features.iter().map(|f| f.to_string()).collect(),
            ..Default::default()
        }))
        .unwrap();
        thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(socket) = socket else { return };
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut peer = PlaintextStream::new(socket).unwrap();
                if peer.read_frame(None).is_ok() {
                    let _ = peer.send_frame(&hello);
                }
            }
        });
        (address, accepted)
    }

    fn open_test_session(
        address: &str,
        transport: Transport,
    ) -> Result<(PeerStream, Vec<String>), TakerError> {
        open_maker_session(
            |_| {
                let socket = TcpStream::connect(address)?;
                socket.set_read_timeout(Some(Duration::from_secs(2)))?;
                Ok(socket)
            },
            bitcoin::Network::Regtest,
            || Ok(transport),
            &["taproot".to_string()],
            Duration::from_secs(2),
            None,
        )
    }

    /// A maker that answers its first connection over BIP324, listing it, and
    /// every later one the way an on-path peer would downgrade it: it breaks
    /// the handshake and answers a plaintext Hello that drops BIP324. Counts
    /// the connections after the first.
    fn downgraded_after_first_contact() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let later = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = later.clone();
        let stripped = serde_cbor::to_vec(&MakerToTakerMessage::Hello(Hello {
            features: vec!["taproot".to_string()],
            ..Default::default()
        }))
        .unwrap();
        thread::spawn(move || {
            let mut incoming = listener.incoming();
            let Some(Ok(socket)) = incoming.next() else {
                return;
            };
            let mut server = Bip324Stream::new(
                socket,
                bitcoin::Network::Regtest,
                bip324::Role::Responder,
                None,
            )
            .unwrap();
            let _: TakerToMakerMessage = server.read_message().unwrap();
            let reply = MakerToTakerMessage::Hello(Hello {
                features: supported().into_iter().map(String::from).collect(),
                ..Default::default()
            });
            server.send_message(&reply).unwrap();
            for socket in incoming {
                let Ok(socket) = socket else { return };
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut peer = PlaintextStream::new(socket).unwrap();
                if peer.read_frame(None).is_ok() {
                    let _ = peer.send_frame(&stripped);
                }
            }
        });
        (address, later)
    }

    /// A maker known by its `npub` gets BIP324 from first contact, with no
    /// probe and so no plaintext retry, and is reached only over relays: a
    /// taker without them reaches none, and one without Tor reaches no onion.
    #[test]
    fn an_npub_maker_gets_bip324_only_and_only_over_relays() {
        use nostr::nips::nip19::ToBech32;
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let transports =
            Transports::from_offerbook(OfferBookHandle::load_or_create(dir.path()).unwrap());
        let Ok(npub) = nostr::Keys::generate().public_key().to_bech32();
        assert_eq!(transports.of(&npub).unwrap(), Transport::Bip324);
        assert_eq!(transports.of("127.0.0.1:1").unwrap(), Transport::Probe);

        let without_relays = test_dial();
        assert!(!without_relays.can_reach(&npub));
        let error = dial_maker_within(
            &npub,
            &without_relays,
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(
            format!("{:?}", error).contains("no Nostr relays"),
            "{:?}",
            error
        );

        let with_relays = |connection_type| PeerDial {
            connection_type,
            relays: Some(Arc::new(RelayDialer::new(
                Vec::new(),
                NostrRoute::Direct,
                bitcoin::Network::Regtest,
            ))),
            ..test_dial()
        };
        assert!(with_relays(ConnectionType::Clearnet).can_reach(&npub));
        assert!(with_relays(ConnectionType::Tor).can_reach(&npub));
        let onion = "a".repeat(56) + ".onion";
        assert!(with_relays(ConnectionType::Tor).can_reach(&onion));
        assert!(!with_relays(ConnectionType::Clearnet).can_reach(&onion));
        let error = dial_maker_within(
            &npub,
            &with_relays(ConnectionType::Clearnet),
            Duration::from_secs(1),
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(
            format!("{:?}", error).contains("Nostr relays"),
            "{:?}",
            error
        );
    }

    /// Once a maker answered over BIP324 listing it, a reset handshake and a
    /// plaintext Hello that drops BIP324 get no plaintext session, from this
    /// taker or after a restart.
    #[test]
    fn a_maker_met_over_bip324_is_never_downgraded_by_a_stripped_hello() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let transports =
            Transports::from_offerbook(OfferBookHandle::load_or_create(dir.path()).unwrap());
        let (local, later) = downgraded_after_first_contact();
        let needed = ["taproot".to_string()];

        assert_eq!(transports.of(MAKER_ONION).unwrap(), Transport::Probe);
        let (stream, _) = greet_onion(&transports, &local, None, &needed).unwrap();
        assert!(stream.is_encrypted());
        assert_eq!(transports.of(MAKER_ONION).unwrap(), Transport::Bip324);

        assert!(greet_onion(&transports, &local, None, &needed).is_err());
        let restarted =
            Transports::from_offerbook(OfferBookHandle::load_or_create(dir.path()).unwrap());
        assert!(greet_onion(&restarted, &local, None, &needed).is_err());
        assert_eq!(later.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    const MAKER_ONION: &str = "aeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaea37ead.onion";

    /// [`Transports::open`] to [`MAKER_ONION`], served by the maker listening
    /// at `local`, as Tor would reach it.
    fn greet_onion(
        transports: &Transports,
        local: &str,
        identity: Option<&PublicKey>,
        needed: &[String],
    ) -> Result<(PeerStream, Vec<String>), TakerError> {
        transports.open(
            |_| {
                let socket = TcpStream::connect(local)?;
                socket.set_read_timeout(Some(Duration::from_secs(2)))?;
                Ok(socket)
            },
            bitcoin::Network::Regtest,
            MAKER_ONION,
            identity,
            needed,
            Duration::from_secs(2),
            None,
        )
    }

    /// A maker that serves one connection over BIP324 and answers its Hello
    /// listing `features`, without a session signature.
    fn bip324_maker(features: &[&str]) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let features: Vec<String> = features.iter().map(|f| f.to_string()).collect();
        let maker = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut server = Bip324Stream::new(
                socket,
                bitcoin::Network::Regtest,
                bip324::Role::Responder,
                None,
            )
            .unwrap();
            let _: TakerToMakerMessage = server.read_message().unwrap();
            let reply = MakerToTakerMessage::Hello(Hello {
                features,
                ..Default::default()
            });
            server.send_message(&reply).unwrap();
        });
        (address, maker)
    }

    fn temp_transports() -> (bitcoind::tempfile::TempDir, Transports) {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let transports =
            Transports::from_offerbook(OfferBookHandle::load_or_create(dir.path()).unwrap());
        (dir, transports)
    }

    /// A maker refused for lacking a needed feature has still answered over
    /// BIP324 listing it, so it is never reached in plaintext again.
    #[test]
    fn a_hello_refused_for_a_missing_feature_still_records_bip324() {
        let (_dir, transports) = temp_transports();
        let (local, maker) = bip324_maker(&["legacy", BIP324]);
        let error = greet_onion(&transports, &local, None, &["taproot".to_string()]).unwrap_err();
        maker.join().unwrap();
        assert!(
            matches!(&error, TakerError::General(msg) if msg.contains("does not list")),
            "{:?}",
            error
        );
        assert_eq!(transports.of(MAKER_ONION).unwrap(), Transport::Bip324);
    }

    /// A maker known by its offer key gets no session that fails to prove
    /// that key, and is not recorded for BIP324 by it. Whoever else completes
    /// the handshake, such as a hostile proxy, cannot lock the real maker out
    /// of plaintext.
    #[test]
    fn a_bip324_hello_from_an_unproven_peer_is_refused_and_records_nothing() {
        let (_dir, transports) = temp_transports();
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let key = bitcoin::secp256k1::SecretKey::from_slice(&[3; 32]).unwrap();
        let identity = PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &key));
        let (local, maker) = bip324_maker(&["taproot", BIP324]);
        let error = greet_onion(&transports, &local, Some(&identity), &[]).unwrap_err();
        maker.join().unwrap();
        assert!(
            matches!(
                &error,
                TakerError::General(msg)
                    if msg.contains("did not prove its key on record")
                        && msg.contains("MissingSessionIdSig")
            ),
            "{:?}",
            error
        );
        assert_eq!(transports.of(MAKER_ONION).unwrap(), Transport::Probe);
    }

    /// A Hello over BIP324 from a clearnet address, with no key to prove,
    /// could come from anyone on the path, so it records nothing.
    #[cfg(not(feature = "integration-test"))]
    #[test]
    fn a_bip324_hello_from_a_clearnet_address_records_nothing() {
        let (_dir, transports) = temp_transports();
        let (address, maker) = bip324_maker(&["taproot", BIP324]);
        let (stream, _) = transports
            .greet(
                &test_dial(),
                &address,
                None,
                &[],
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .unwrap();
        maker.join().unwrap();
        assert!(stream.is_encrypted());
        assert_eq!(transports.of(&address).unwrap(), Transport::Probe);
    }

    /// Failing to save that a maker serves BIP324 keeps the session, and the
    /// record still holds in memory.
    #[test]
    fn a_bip324_record_that_cannot_be_saved_keeps_the_session() {
        let (dir, transports) = temp_transports();
        std::fs::create_dir(dir.path().join("offerbook.partial")).unwrap();
        let (local, maker) = bip324_maker(&["taproot", BIP324]);
        let (stream, _) = greet_onion(&transports, &local, None, &[]).unwrap();
        maker.join().unwrap();
        assert!(stream.is_encrypted());
        assert_eq!(transports.of(MAKER_ONION).unwrap(), Transport::Bip324);
    }

    /// A maker recorded for BIP324 while a probe's handshake is in flight gets
    /// no plaintext retry when that handshake is cut.
    #[test]
    fn a_maker_recorded_during_a_probe_gets_no_plaintext_retry() {
        let (_dir, transports) = temp_transports();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = accepted.clone();
        let offerbook = transports.offerbook().clone();
        let pinned = address.clone();
        let stripped = serde_cbor::to_vec(&MakerToTakerMessage::Hello(Hello {
            features: vec!["taproot".to_string()],
            ..Default::default()
        }))
        .unwrap();
        thread::spawn(move || {
            let mut incoming = listener.incoming();
            let Some(Ok(mut first)) = incoming.next() else {
                return;
            };
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut preamble = [0u8; 64];
            std::io::Read::read_exact(&mut first, &mut preamble).unwrap();
            offerbook
                .learn_transport(&pinned, &[BIP324.to_string()])
                .unwrap();
            drop(first);
            for socket in incoming {
                let Ok(socket) = socket else { return };
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut peer = PlaintextStream::new(socket).unwrap();
                if peer.read_frame(None).is_ok() {
                    let _ = peer.send_frame(&stripped);
                }
            }
        });
        assert!(transports
            .greet(
                &test_dial(),
                &address,
                None,
                &[],
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .is_err());
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A maker recorded for BIP324 while the plaintext retry is in flight,
    /// after the check before it, still gets no plaintext session.
    #[test]
    fn a_maker_recorded_during_the_plaintext_retry_is_refused() {
        let (_dir, transports) = temp_transports();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let offerbook = transports.offerbook().clone();
        let pinned = address.clone();
        let stripped = serde_cbor::to_vec(&MakerToTakerMessage::Hello(Hello {
            features: vec!["taproot".to_string()],
            ..Default::default()
        }))
        .unwrap();
        thread::spawn(move || {
            let mut incoming = listener.incoming();
            let Some(Ok(mut first)) = incoming.next() else {
                return;
            };
            let mut preamble = [0u8; 64];
            std::io::Read::read_exact(&mut first, &mut preamble).unwrap();
            drop(first);
            let Some(Ok(second)) = incoming.next() else {
                return;
            };
            offerbook
                .learn_transport(&pinned, &[BIP324.to_string()])
                .unwrap();
            let mut peer = PlaintextStream::new(second).unwrap();
            if peer.read_frame(None).is_ok() {
                let _ = peer.send_frame(&stripped);
            }
        });
        let error = transports
            .greet(
                &test_dial(),
                &address,
                None,
                &[],
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .unwrap_err();
        assert!(
            matches!(&error, TakerError::General(msg) if msg.contains("downgrade")),
            "{:?}",
            error
        );
    }

    /// A taker whose `require_features` asks for BIP324 never falls back to
    /// plaintext, on first contact or any reconnect, even to a maker it has
    /// not recorded for BIP324.
    #[test]
    fn a_taker_requiring_bip324_never_retries_in_plaintext() {
        let (_dir, transports) = temp_transports();
        transports.offerbook().require_bip324(true);
        let (address, accepted) = plaintext_maker(&["taproot"]);
        assert_eq!(transports.of(&address).unwrap(), Transport::Bip324);
        assert!(transports
            .greet(
                &test_dial(),
                &address,
                None,
                &[],
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .is_err());
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// The plaintext retry spends what is left of the Hello budget rather
    /// than a fresh one, so a maker that cuts the handshake late and then
    /// stalls its Hello holds the caller for one budget, not two. Its dial
    /// gets only what is left too, while the first dial keeps its own limit.
    #[test]
    fn a_plaintext_retry_shares_the_hello_budget() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        thread::spawn(move || {
            let mut held = Vec::new();
            for (n, socket) in listener.incoming().enumerate() {
                let Ok(socket) = socket else { return };
                if n == 0 {
                    thread::sleep(Duration::from_millis(1500));
                    drop(socket);
                } else {
                    held.push(socket);
                }
            }
        });
        let dials = Mutex::new(Vec::new());
        let started = Instant::now();
        let result = open_maker_session(
            |most| {
                dials.lock().unwrap().push(most);
                Ok(TcpStream::connect(&address)?)
            },
            bitcoin::Network::Regtest,
            || Ok(Transport::Probe),
            &[],
            Duration::from_secs(2),
            None,
        );
        assert!(result.is_err());
        assert!(
            started.elapsed() < Duration::from_millis(3000),
            "{:?}",
            started.elapsed()
        );
        let dials = dials.into_inner().unwrap();
        assert_eq!(dials.len(), 2, "{:?}", dials);
        assert_eq!(dials[0], None);
        assert!(
            dials[1].is_some_and(|most| most <= Duration::from_millis(500)),
            "{:?}",
            dials
        );
    }

    /// A maker that cuts the handshake once the Hello budget is spent gets no
    /// plaintext retry: nothing is left to dial with.
    #[test]
    fn a_plaintext_retry_is_not_dialed_once_the_hello_budget_is_spent() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let dials = Mutex::new(0);
        let result = open_maker_session(
            |_| {
                *dials.lock().unwrap() += 1;
                let socket = TcpStream::connect(&address)?;
                let (accepted, _) = listener.accept()?;
                drop(accepted);
                Ok(socket)
            },
            bitcoin::Network::Regtest,
            || Ok(Transport::Probe),
            &[],
            Duration::ZERO,
            None,
        );
        assert!(result.is_err());
        assert_eq!(dials.into_inner().unwrap(), 1);
    }

    /// New taker, old maker: the maker hangs up on the BIP324 preamble, so
    /// a probe connects again and talks plaintext.
    #[test]
    fn a_probe_reaches_a_maker_from_before_bip324_in_plaintext() {
        let (address, accepted) = plaintext_maker(&["legacy", "taproot"]);
        let (stream, features) = open_test_session(&address, Transport::Probe).unwrap();
        assert!(!stream.is_encrypted());
        assert_eq!(features, ["legacy", "taproot"]);
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// New taker, new maker: a probe stays on BIP324 and keeps the maker's
    /// BIP324 name, so later connections require it.
    #[test]
    fn a_probe_stays_on_bip324_with_a_maker_that_serves_it() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let maker = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut server = Bip324Stream::new(
                socket,
                bitcoin::Network::Regtest,
                bip324::Role::Responder,
                None,
            )
            .unwrap();
            let _: TakerToMakerMessage = server.read_message().unwrap();
            let reply = MakerToTakerMessage::Hello(Hello {
                features: supported().into_iter().map(String::from).collect(),
                ..Default::default()
            });
            server.send_message(&reply).unwrap();
        });
        let (stream, features) = open_test_session(&address, Transport::Probe).unwrap();
        maker.join().unwrap();
        assert!(stream.is_encrypted());
        assert!(features.iter().any(|f| f == BIP324));
    }

    /// A maker that has listed BIP324 is never reached in plaintext, even when
    /// the handshake fails the way an old maker's would.
    #[test]
    fn a_maker_known_for_bip324_is_never_reached_in_plaintext() {
        let (address, accepted) = plaintext_maker(&["taproot", BIP324]);
        assert!(open_test_session(&address, Transport::Bip324).is_err());
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Someone who breaks the handshake of a maker the taker has not met yet
    /// still cannot downgrade it: the plaintext Hello lists BIP324 and the
    /// taker refuses it.
    #[test]
    fn a_plaintext_hello_that_lists_bip324_is_refused() {
        let (address, accepted) = plaintext_maker(&["taproot", BIP324]);
        let error = open_test_session(&address, Transport::Probe).unwrap_err();
        assert!(
            matches!(&error, TakerError::General(msg) if msg.contains("downgrade")),
            "{:?}",
            error
        );
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// Once the Hello is answered, later reads get their own, longer timeout.
    #[test]
    fn the_read_timeout_applies_after_the_hello() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let maker = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut server = Bip324Stream::new(
                socket,
                bitcoin::Network::Regtest,
                bip324::Role::Responder,
                None,
            )
            .unwrap();
            let _: TakerToMakerMessage = server.read_message().unwrap();
            let reply = MakerToTakerMessage::Hello(Hello {
                features: supported().into_iter().map(String::from).collect(),
                ..Default::default()
            });
            server.send_message(&reply).unwrap();
            server
        });
        let (stream, _) = greet_maker(
            &test_dial(),
            &address,
            Transport::Bip324,
            &[],
            Duration::from_millis(300),
            Duration::from_secs(60),
        )
        .expect("a maker that answers the Hello");
        let PeerStream::Encrypted(stream) = stream else {
            panic!("a BIP324 maker gets an encrypted stream");
        };
        assert_eq!(stream.idle_timeout(), Some(Duration::from_secs(60)));
        drop(maker.join().unwrap());
    }

    use super::*;
    use crate::protocol::features::{unmet_for_flow, KNOWN};
    use serde_cbor::{value::to_value, Value};

    fn test_dial() -> PeerDial {
        PeerDial {
            connection_type: ConnectionType::Tor,
            socks_port: 9050,
            network: bitcoin::Network::Regtest,
            relays: None,
        }
    }
    use std::{collections::BTreeMap, net::TcpListener, thread};

    fn compat_hello_reply(reply: Value, needed: &[String]) -> Result<Vec<String>, TakerError> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let peer = thread::spawn(move || {
            let (server, _) = listener.accept().unwrap();
            server
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut server = Bip324Stream::new(
                server,
                bitcoin::Network::Regtest,
                bip324::Role::Responder,
                None,
            )
            .unwrap();
            let message: TakerToMakerMessage = server.read_message().unwrap();
            let TakerToMakerMessage::Hello(hello) = message else {
                panic!("first message must be Hello");
            };
            assert_eq!(hello.features, supported());
            assert_eq!(hello.session_id_sig, None);
            server.send_message(&reply).unwrap();
        });
        let mut client = PeerStream::from(
            Bip324Stream::new(
                client,
                bitcoin::Network::Regtest,
                bip324::Role::Initiator,
                None,
            )
            .unwrap(),
        );
        let result = handshake_with_maker(&mut client, needed, None);
        peer.join().unwrap();
        result
    }

    #[test]
    fn compat_hello_accepts_many_future_names_and_fields() {
        let mut names: Vec<_> = (0..100).map(|i| format!("future-{i}-v1")).collect();
        names.extend(KNOWN.iter().map(|f| f.name.to_string()));
        let mut reply = to_value(MakerToTakerMessage::Hello(Hello {
            features: names,
            ..Default::default()
        }))
        .unwrap();
        let Value::Map(outer) = &mut reply else {
            panic!()
        };
        let Value::Map(body) = outer.get_mut(&Value::Text("Hello".into())).unwrap() else {
            panic!()
        };
        body.insert(
            Value::Text("future_field".into()),
            Value::Array(vec![Value::Integer(1)]),
        );
        let features = compat_hello_reply(reply, &["taproot".into()]).unwrap();
        assert_eq!(features, KNOWN.iter().map(|f| f.name).collect::<Vec<_>>());
        let pins = choose_pins("taproot", &features);
        assert_eq!(
            pins,
            ["taproot", crate::protocol::features::TAPROOT_SIZED_HASHLOCK]
        );
        assert_eq!(unmet_for_flow(&[], &pins, "taproot"), Ok(()));
        assert!(unmet_for_flow(&["future-0-v1".into()], &pins, "taproot").is_err());
    }

    #[test]
    fn compat_hello_keeps_recognized_names_bounded_by_registry() {
        let reply = to_value(MakerToTakerMessage::Hello(Hello {
            features: vec!["taproot".into(); 100],
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(
            compat_hello_reply(reply, &["taproot".into()]).unwrap(),
            ["taproot"]
        );
        let repeated = (0..100)
            .flat_map(|_| KNOWN.iter().rev().map(|f| f.name.to_string()))
            .chain(["future-v1".into()])
            .collect();
        let reply = to_value(MakerToTakerMessage::Hello(Hello {
            features: repeated,
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(
            compat_hello_reply(reply, &[]).unwrap(),
            KNOWN.iter().map(|f| f.name).collect::<Vec<_>>()
        );
    }

    /// A maker sending its Hello one byte every 3 s, inside the 5 s read
    /// timeout, is given up on once the message assembly limit passes, not
    /// when it chooses to finish. Takes about a minute.
    #[test]
    fn hello_sent_slowly_fails_within_the_assembly_limit() {
        let assembly = crate::bip324_stream::MESSAGE_ASSEMBLY_TIMEOUT;
        let (client, mut server) =
            crate::bip324_stream::loopback_pair(Some(Duration::from_secs(5)));
        let hello = MakerToTakerMessage::Hello(Hello {
            features: vec!["x".repeat(40)],
            ..Default::default()
        });
        let peer = thread::spawn(move || {
            let _: TakerToMakerMessage = server.read_message().unwrap();
            server.send_message_slowly_for_test(&hello, Duration::from_secs(3));
        });
        let mut client = PeerStream::from(client);
        let start = Instant::now();
        let result = handshake_with_maker(&mut client, &[], None);
        let took = start.elapsed();
        drop(client);
        peer.join().unwrap();
        assert!(result.is_err(), "{:?}", result);
        assert!(
            took >= assembly && took < assembly + Duration::from_secs(10),
            "took {:?}",
            took
        );
    }

    #[test]
    fn compat_v023_maker_hello_cannot_repin_a_new_taker() {
        let old_hello = Value::Map(BTreeMap::from([(
            Value::Text("MakerHello".into()),
            Value::Map(BTreeMap::from([(
                Value::Text("supported_protocols".into()),
                Value::Array(vec![
                    Value::Text("Legacy".into()),
                    Value::Text("Taproot".into()),
                ]),
            )])),
        )]));
        for needed in [vec![], vec!["taproot".into()]] {
            assert!(matches!(
                compat_hello_reply(old_hello.clone(), &needed),
                Err(TakerError::Deserialize(_))
            ));
        }
    }

    #[test]
    fn compat_hello_requires_exact_reconnect_pins_and_readable_reply() {
        for (features, needed, accepted) in [
            (vec!["taproot"], vec!["taproot"], true),
            (vec!["legacy"], vec!["taproot"], false),
            (vec!["taproot", "future-v2"], vec!["future-v1"], false),
            (vec!["taproot"], vec![], true),
        ] {
            let reply = to_value(MakerToTakerMessage::Hello(Hello {
                features: features.into_iter().map(String::from).collect(),
                ..Default::default()
            }))
            .unwrap();
            let needed = needed.into_iter().map(String::from).collect::<Vec<_>>();
            assert_eq!(compat_hello_reply(reply, &needed).is_ok(), accepted);
        }
        for reply in [
            Value::Text("FutureReply".into()),
            Value::Map(BTreeMap::from([(
                Value::Text("Hello".into()),
                Value::Integer(7),
            )])),
            Value::Map(BTreeMap::from([(
                Value::Text("Unsupported".into()),
                Value::Map(BTreeMap::from([
                    (Value::Text("what".into()), Value::Text("Hello".into())),
                    (
                        Value::Text("reason".into()),
                        Value::Text("required feature missing".into()),
                    ),
                ])),
            )])),
        ] {
            assert!(compat_hello_reply(reply, &[]).is_err());
        }
    }

    #[test]
    fn compat_taker_requirements_survive_cli_merge_and_bind_pins() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "require_features = [\"future-v1\"]\n").unwrap();
        let requirements = Taker::init_taker_config(
            &TakerInitConfig {
                connection_type: ConnectionType::Clearnet,
                ..TakerInitConfig::default()
            },
            dir.path(),
        )
        .unwrap();
        assert_eq!(requirements, ["future-v1"]);
        for flow in ["legacy", "taproot", "ln-swap-in", "ln-swap-out"] {
            let pins = choose_pins(
                flow,
                &supported()
                    .into_iter()
                    .map(String::from)
                    .collect::<Vec<_>>(),
            );
            assert_eq!(
                unmet_for_flow(&requirements, &pins, flow),
                Err(requirements.clone())
            );
        }
    }

    #[test]
    fn compat_maker_connection_carries_pins_into_reconnects() {
        let address = if cfg!(feature = "integration-test") {
            "127.0.0.1:6102"
        } else {
            "aeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaea37ead.onion"
        };
        let mut maker = MakerConnection::new(
            MakerAddress::try_from(address.to_string()).unwrap(),
            ProtocolVersion::Taproot,
            None,
        );
        assert_eq!(maker.needed(), ["taproot"]);
        maker.pins = vec!["taproot".into(), "future-v2".into()];
        assert_eq!(maker.clone().needed(), ["taproot", "future-v2"]);
    }

    #[test]
    fn compat_taker_cli_merge_keeps_unknown_keys_and_requirements() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = "# keep\r\nfuture_key = [\"future\"]\r\n\
            require_features = [\"future-v2\", \"taproot\"]\r\n\
            socks_port = 9050\r\ncontrol_port = 9051\r\n\
            tor_auth_password = \"secret\"\r\ncheck_blocklist = false\r\n\
            ldk_server_url = localhost:3537\r\nldk_api_key_path = /tmp/key\r\n\
            ldk_tls_cert_path = /tmp/cert";
        std::fs::write(&path, original).unwrap();
        let config = TakerInitConfig {
            connection_type: ConnectionType::Clearnet,
            socks_port: 19050,
            control_port: Some(19051),
            check_blocklist: Some(true),
            ..TakerInitConfig::default()
        };
        Taker::init_taker_config(&config, dir.path()).unwrap();
        let expected = original
            .replace("socks_port = 9050", "socks_port = 19050")
            .replace("control_port = 9051", "control_port = 19051")
            .replace("check_blocklist = false", "check_blocklist = true");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), expected);
        let loaded = TakerConfig::new(Some(&path)).unwrap();
        assert_eq!(loaded.require_features, ["future-v2", "taproot"]);
        assert_eq!(loaded.tor_auth_password, "secret");
        assert_eq!(loaded.ldk_server_url.as_deref(), Some("localhost:3537"));
        assert_eq!(loaded.ldk_api_key_path.as_deref(), Some("/tmp/key"));
        assert_eq!(loaded.ldk_tls_cert_path.as_deref(), Some("/tmp/cert"));
    }

    #[test]
    fn compat_taker_cli_merge_skips_unchanged_values() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = "# keep\n  socks_port  =  9050\n\
            tor_auth_password = \"secret\"\nrequire_features = [\"taproot\"]\nfuture = keep";
        std::fs::write(&path, original).unwrap();
        let written_at = std::fs::metadata(&path).unwrap().modified().unwrap();
        let config = TakerInitConfig {
            connection_type: ConnectionType::Clearnet,
            tor_auth_password: Some("secret".to_string()),
            ..TakerInitConfig::default()
        };
        Taker::init_taker_config(&config, dir.path()).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            written_at
        );
        assert!(!path.with_extension("partial").exists());
    }

    #[test]
    fn compat_taker_cli_merge_refuses_bad_requirements_before_changes() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = "require_features = [\"taproot\",]\nsocks_port = 9050\n";
        std::fs::write(&path, original).unwrap();
        let config = TakerInitConfig {
            connection_type: ConnectionType::Clearnet,
            socks_port: 19050,
            ..TakerInitConfig::default()
        };
        assert!(Taker::init_taker_config(&config, dir.path()).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[test]
    fn taker_config_debug_hides_wallet_password() {
        let config = TakerInitConfig {
            password: Some("wallet-secret".to_string()),
            ..TakerInitConfig::default()
        };
        assert!(!format!("{config:?}").contains("wallet-secret"));
    }

    /// A dead control port fails init by default, and not with the opt-out.
    #[cfg(not(feature = "integration-test"))]
    #[test]
    fn tor_check_can_be_skipped_for_wallet_only_use() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        // Nothing listens on this port, so the check can only fail.
        let dead = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = TakerInitConfig {
            control_port: Some(dead),
            ..TakerInitConfig::default()
        };
        assert!(Taker::init_taker_config(&config, dir.path()).is_err());
        assert!(Taker::init_taker_config(&config.clone().without_tor_check(), dir.path()).is_ok());
    }

    /// The CLI rebuilds `TakerInitConfig` from `config.toml` on every launch,
    /// so anything `init_taker_config` fails to write is lost at the next
    /// start. For the Lightning settings that would mean a taker restarting
    /// without a backend, unable to recover a swap still in flight.
    #[test]
    fn init_taker_config_persists_lightning_settings() {
        let dir = std::env::temp_dir().join(format!(
            "taker-init-config-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let config = TakerInitConfig {
            connection_type: ConnectionType::Clearnet,
            ldk_server_url: Some("127.0.0.1:3537".to_string()),
            ldk_api_key_path: Some("/tmp/ldk2/api_key".to_string()),
            ldk_tls_cert_path: Some("/tmp/ldk2/tls.crt".to_string()),
            socks_port: 19050,
            ..TakerInitConfig::default()
        };

        Taker::init_taker_config(&config, &dir).unwrap();

        // Reloaded the way the CLI does on the next launch.
        let reloaded = TakerConfig::new(Some(&dir.join("config.toml"))).unwrap();
        assert_eq!(reloaded.ldk_server_url.as_deref(), Some("127.0.0.1:3537"));
        assert_eq!(
            reloaded.ldk_api_key_path.as_deref(),
            Some("/tmp/ldk2/api_key")
        );
        assert_eq!(
            reloaded.ldk_tls_cert_path.as_deref(),
            Some("/tmp/ldk2/tls.crt")
        );
        assert_eq!(reloaded.socks_port, 19050);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The makers are listed cheapest first, so only its features can keep an
    /// earlier one out of the route and the spares.
    #[cfg(feature = "lightning")]
    #[test]
    fn auto_selection_skips_makers_whose_features_cannot_serve_the_swap() {
        use crate::{
            protocol::features::TAPROOT_SIZED_HASHLOCK,
            taker::offers::{
                tests::{addr, candidate, dummy_offer},
                MakerState,
            },
            wallet::test_wallet,
        };

        let dir = bitcoind::tempfile::tempdir().unwrap();
        let mut taker = Taker::for_test(test_wallet(&dir.path().join("w")), dir.path());
        let makers: [(&str, &[&str]); 4] = [
            ("6102", &["legacy"]),
            ("6103", &["taproot"]),
            ("6104", &["taproot", TAPROOT_SIZED_HASHLOCK]),
            // Saved before features were recorded: its live Hello decides.
            ("6105", &[]),
        ];
        for (base_fee, (id, features)) in makers.iter().enumerate() {
            let mut maker = candidate(addr(id));
            let mut offer = dummy_offer("maker");
            offer.max_size = 1_000;
            offer.base_fee = base_fee as u64;
            maker.offer = Some(offer);
            maker.state = MakerState::Good;
            maker.protocol = Some(MakerProtocol::Unified);
            maker.features = features.iter().map(|name| name.to_string()).collect();
            lock_debug!(taker.offerbook.inner.write())
                .unwrap()
                .makers
                .push(maker);
        }

        let mut select = |protocol, maker_count| {
            taker.ongoing_swap = Some(OngoingSwapState {
                params: SwapParams::new(protocol, Amount::from_sat(1_000), maker_count),
                ..Default::default()
            });
            taker.discover_makers()?;
            let swap = taker.ongoing_swap.take().unwrap();
            let route: Vec<_> = swap.makers.into_iter().map(|m| m.address).collect();
            Ok::<_, TakerError>((route, swap.spare_makers))
        };
        assert_eq!(
            select(ProtocolVersion::Taproot, 1).unwrap(),
            (vec![addr("6104")], vec![addr("6105")])
        );
        assert_eq!(
            select(ProtocolVersion::Legacy, 1).unwrap(),
            (vec![addr("6102")], vec![addr("6105")])
        );
        // Too few able makers fails here, not maker by maker in negotiation.
        assert!(matches!(
            select(ProtocolVersion::Taproot, 3),
            Err(TakerError::NotEnoughMakersInOfferBook)
        ));
    }

    /// `require_features` counts as it does in negotiation.
    #[test]
    fn a_configured_requirement_narrows_maker_selection() {
        let names = |list: &[&str]| -> Vec<String> { list.iter().map(|n| n.to_string()).collect() };
        let maker = names(&["legacy", "taproot", "taproot-sized-hashlock"]);
        assert!(may_serve_flow(&maker, &[], "legacy").is_ok());
        assert!(may_serve_flow(&maker, &[], "taproot").is_ok());
        let unknown = names(&["some-future-rule"]);
        assert_eq!(
            may_serve_flow(&maker, &unknown, "legacy").unwrap_err(),
            unknown
        );
        // The session meets a transport requirement, so it cannot rule one out.
        assert!(may_serve_flow(&maker, &names(&[BIP324]), "legacy").is_ok());
        assert_eq!(
            may_serve_flow(&names(&["taproot"]), &[], "legacy").unwrap_err(),
            ["legacy"]
        );
        assert_eq!(
            may_serve_flow(&names(&["taproot"]), &[], "taproot").unwrap_err(),
            ["taproot-sized-hashlock"]
        );
    }
}
