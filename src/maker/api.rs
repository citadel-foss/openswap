//! Maker API for both Legacy (ECDSA) and Taproot (MuSig2) protocols.

#[cfg(feature = "integration-test")]
use std::net::TcpListener;
use std::{
    collections::{HashMap, HashSet},
    convert::TryFrom,
    io::Write,
    net::TcpStream,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock, PoisonError, RwLock, Weak,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use bitcoin::{
    absolute::LockTime, bip32::ChainCode, Amount, Network, OutPoint, PublicKey, Transaction, Txid,
};
use zeroize::Zeroizing;

use crate::{
    blocklist::AddressBlocklist,
    lock_debug,
    maker::nostr::NOSTR_RELAYS,
    protocol::{
        common_messages::{
            check_fee_pcts, check_maker_name, FidelityProof, MakerToTakerMessage,
            PrivateKeyHandover, ProtocolVersion, SwapDetails, MAX_MAKER_NAME_LEN,
        },
        features::parse_require_features,
    },
    taker::api::{REFUND_LOCKTIME_BASE, REFUND_LOCKTIME_STEP},
    utill::{
        fee_at_rate_sats, funding_fee_policy_sats, get_maker_dir, parse_field, parse_toml,
        set_config_key, sweep_fee_policy_sats, MAX_TX_COUNT, MIN_RELAY_FEE_RATE,
    },
    wallet::{
        blockchain::BackendConnector,
        funding::{fit_declared_shape, net_policy_fees, SplitPlan},
        is_broadcast_refusal, min_contract_value_sats,
        seed_cli::WalletInUse,
        swapcoin::{IncomingSwapCoin, OutgoingSwapCoin},
        AddressType, AnyBlockchain, BackendConfig, Blockchain, BondReplacement, CoreRpcConfig,
        FeePriority, FidelityError, MakerReport, RecoveryOutcome, RestoreOptions, SwapRole, Wallet,
        WalletError, MAX_FIDELITY_TIMELOCK, MIN_FIDELITY_BOND_AMOUNT_SATS, MIN_FIDELITY_TIMELOCK,
    },
    watch_tower::{service::WatchService, watcher::WatcherEvent, watcher_error::WatcherError},
};

#[cfg(feature = "integration-test")]
pub use super::handlers::MakerBehavior;

use super::{
    error::MakerError,
    handlers::{
        past_refund_deadline, ConnectionState, FundingGuard, Maker as MakerTrait, MakerConfig,
        SwapPhase, MAX_CONCURRENT_SWAPS, MAX_UNFUNDED_ADMISSIONS, MIN_CONTRACT_REACTION_TIME,
    },
    legacy_handlers::funding_watch,
    rpc::server::MakerRpc,
};

/// How often a pending fidelity bond is checked for confirmation.
const BOND_POLL_INTERVAL: Duration = Duration::from_secs(10);

// Covers all production response timeouts and finalization retry delays.
const COMPLETED_HANDOVER_TTL: Duration = Duration::from_secs(65 * 60);

/// Plan `old` again from free coins, as the same number of splits forwarding
/// the same total. The taker priced the next hop from `old`'s input counts,
/// so each new split is netted at its old count and spends at least that.
fn replan_funding(
    wallet: &Wallet,
    terms: &NegotiatedTerms,
    service_fee: u64,
    old: &[SplitPlan],
    gross: Amount,
) -> Result<Vec<SplitPlan>, MakerError> {
    let out_of_coins = || MakerError::InsufficientLiquidity {
        available: wallet.plannable_balance(),
        required: gross,
    };
    let fresh = wallet
        .plan_funding(
            gross,
            old.len() as u32,
            terms.swap_feerate,
            terms.max_input_budget,
            Some(service_fee),
            None,
            None,
            terms.protocol,
        )
        .map_err(|e| match e {
            WalletError::InsufficientFund { .. } => out_of_coins(),
            other => MakerError::Wallet(other),
        })?;
    let declared: Vec<usize> = old.iter().map(|split| split.utxos.len()).collect();
    fit_declared_shape(
        fresh,
        &declared,
        wallet.plannable_pools(),
        terms.max_input_budget,
        terms.swap_feerate,
        service_fee,
        terms.protocol,
    )
    .map_err(|e| {
        // The taker only sees the liquidity refusal; keep the cause for the operator.
        log::warn!("Re-plan could not fit the declared funding shape: {e:?}");
        out_of_coins()
    })
}

/// Longest Taproot refund offset accepted, in blocks: about one week. Without
/// a cap, a taker that pays for the time could lock our coins for over a year.
const MAX_TAPROOT_REFUND_OFFSET: u16 = 1008;

/// Blocks the taker's tip may be ahead of ours when it picks the timelock.
/// The fee does not cover these blocks, so this also limits the unpaid lock time.
const MAX_TAKER_TIP_LEAD: u32 = 6;

/// The fee is priced on the offset, so a Taproot timelock further out would
/// lock our coins for unpaid blocks.
fn timelock_exceeds_priced_offset(timelock: u32, offset: u16, tip: u32) -> bool {
    u64::from(timelock) > u64::from(tip) + u64::from(offset) + u64::from(MAX_TAKER_TIP_LEAD)
}

/// What a hop must keep after its own fee: the incoming sweeps plus one
/// single-input outgoing contract. No swap of this shape passes with less.
fn swap_cost_floor(
    protocol: ProtocolVersion,
    feerate: f64,
    incoming_count: u32,
    max_input_budget: u32,
) -> Option<u64> {
    sweep_fee_policy_sats(protocol, feerate)?
        .checked_mul(incoming_count as u64)?
        .checked_add(min_contract_value_sats(protocol, feerate)?)?
        .checked_add(funding_fee_policy_sats(1, max_input_budget, feerate)?)
}

/// The advertised minimum rounds up to a multiple of this, so takers see a
/// round number that still passes.
const MIN_SWAP_STEP_SATS: u64 = 500;

/// Error for fee settings that leave `min_swap_amount` with no answer.
const UNPRICEABLE_FEES: &str = "Fee settings cannot price a minimum swap amount";

/// Refuses fee settings that leave `min_swap_amount` with no answer: no swap
/// could ever be priced, so a fidelity bond for them would only lock coins.
pub(crate) fn check_fees_can_price_a_swap(config: &MakerServerConfig) -> Result<(), MakerError> {
    if min_swap_amount(config) == u64::MAX {
        return Err(MakerError::General(UNPRICEABLE_FEES));
    }
    Ok(())
}

/// Smallest swap every protocol accepts: one coin in, one coin out,
/// at the relay floor and a one-maker lock, rounded up to `MIN_SWAP_STEP_SATS`.
fn min_swap_amount(config: &MakerServerConfig) -> u64 {
    let rel = (config.amount_relative_fee_pct
        + f64::from(REFUND_LOCKTIME_BASE) * config.time_relative_fee_pct)
        / 100.0;
    [ProtocolVersion::Legacy, ProtocolVersion::Taproot]
        .iter()
        .filter_map(|p| swap_cost_floor(*p, MIN_RELAY_FEE_RATE, 1, 1))
        .max()
        // The closed form is exact only while the fee grows with the amount
        // but stays under it; outside that no minimum can be priced.
        .filter(|_| (0.0..1.0).contains(&rel))
        .map(|cost| {
            // Solves `amount - fee(amount) >= cost` for `amount`.
            let exact = (config.base_fee.saturating_add(cost) as f64 / (1.0 - rel)).ceil() as u64;
            exact
                .div_ceil(MIN_SWAP_STEP_SATS)
                .saturating_mul(MIN_SWAP_STEP_SATS)
        })
        .unwrap_or(u64::MAX)
}

/// The terms fixed by the taker's `SwapDetails` at negotiation, including the
/// fee rate. Compared as one value on reconnect so no field can silently
/// change between connections — a hand-written field list dropped the feerate.
#[derive(Debug, Clone, Copy, PartialEq)]
struct NegotiatedTerms {
    swap_amount: Amount,
    tx_count: u32,
    incoming_count: u32,
    max_input_budget: u32,
    timelock: u32,
    protocol: ProtocolVersion,
    /// Locked duration declared at negotiation; kept so a fee recomputed on a
    /// later message comes out the same.
    refund_locktime_offset: u16,
    /// The wire feerate as an f64; the u64-to-f64 conversion is exact for
    /// every valid rate, so a plain `==` detects a changed rate.
    swap_feerate: f64,
}

impl From<&ConnectionState> for NegotiatedTerms {
    fn from(state: &ConnectionState) -> Self {
        Self {
            swap_amount: state.swap_amount,
            tx_count: state.tx_count,
            incoming_count: state.incoming_count,
            max_input_budget: state.max_input_budget,
            timelock: state.timelock,
            protocol: state.protocol,
            refund_locktime_offset: state.refund_locktime_offset,
            swap_feerate: state.swap_feerate,
        }
    }
}

/// Swap state tracked per swap_id (persisted across connections).
#[derive(Debug, Clone)]
struct SwapState {
    /// The negotiated terms, stored as one value so a replayed SwapDetails is
    /// checked against the whole agreement.
    negotiated: NegotiatedTerms,
    /// Current phase of the swap.
    phase: SwapPhase,
    /// Incoming swapcoins (we receive).
    incoming_swapcoins: Vec<IncomingSwapCoin>,
    /// Outgoing swapcoins (we send).
    outgoing_swapcoins: Vec<OutgoingSwapCoin>,
    /// Incoming contract txids claimed at contract-data admission, before the
    /// swapcoins exist. This is what makes a concurrent duplicate fail at
    /// claim time instead of after both swaps funded the next hop.
    claimed_incoming_txids: Vec<Txid>,
    /// Legacy funding outpoints claimed with those txids. The txid moves with
    /// the negotiated feerate; the outpoint is the money and never does.
    claimed_incoming_outpoints: Vec<OutPoint>,
    /// Watches a Legacy proof registered. Nothing else removes them if the swap
    /// ends before its batch is stored.
    proof_watches: Vec<(OutPoint, bitcoin::ScriptBuf)>,
    /// Pending funding transactions (for Legacy protocol).
    /// Stored until signature exchange completes, then broadcast.
    pending_funding_txes: Vec<Transaction>,
    /// Funding txids broadcast so far, one per tx as the batch progresses. A
    /// partial batch must not read as never broadcast, or recovery discards
    /// recovery material for transactions already on-chain.
    funding_broadcast_txids: Vec<Txid>,
    /// Maker service fee calculated from the accepted offer, excluding mining reimbursement.
    service_fee_sats: u64,
    /// The funding plan frozen at admission, netted of policy fees. Its input
    /// counts are what the taker was charged for; its coins are only a choice.
    funding_plan: Vec<SplitPlan>,
    /// The plan whose coins funding claimed: the frozen one, or its re-plan when
    /// another swap took a coin. Every later pass reuses exactly this claim.
    claimed_plan: Vec<SplitPlan>,
    /// Last activity timestamp.
    last_activity: Instant,
    /// Time when this swap was accepted by the maker.
    swap_start_time: Instant,
    /// Height our incoming funding confirmed at. A Legacy refund deadline is counted
    /// from it, and it cannot be derived later once the swap has moved on.
    /// `None` until that confirmation is observed.
    funding_confirmation_height: Option<u32>,
}

impl Default for SwapState {
    fn default() -> Self {
        SwapState {
            negotiated: NegotiatedTerms {
                swap_amount: Amount::ZERO,
                tx_count: 0,
                incoming_count: 0,
                max_input_budget: 0,
                timelock: 0,
                protocol: ProtocolVersion::Legacy,
                refund_locktime_offset: 0,
                swap_feerate: 0.0,
            },
            phase: SwapPhase::AwaitingHello,
            incoming_swapcoins: Vec::new(),
            outgoing_swapcoins: Vec::new(),
            claimed_incoming_txids: Vec::new(),
            claimed_incoming_outpoints: Vec::new(),
            proof_watches: Vec::new(),
            pending_funding_txes: Vec::new(),
            funding_broadcast_txids: Vec::new(),
            service_fee_sats: 0,
            funding_plan: Vec::new(),
            claimed_plan: Vec::new(),
            last_activity: Instant::now(),
            swap_start_time: Instant::now(),
            funding_confirmation_height: None,
        }
    }
}

impl SwapState {
    /// No funding exists on either side yet, so the swap holds no coins and
    /// nothing on-chain. Claimed incoming txids are not funding: they are
    /// named before the confirmation wait and may never confirm.
    fn is_unfunded(&self) -> bool {
        self.phase == SwapPhase::AwaitingContractData
            && self.incoming_swapcoins.is_empty()
            && self.outgoing_swapcoins.is_empty()
            && self.pending_funding_txes.is_empty()
            && self.funding_broadcast_txids.is_empty()
    }
}

#[derive(Clone)]
struct CompletedHandover {
    protocol: ProtocolVersion,
    request: PrivateKeyHandover,
    response: MakerToTakerMessage,
    completed_at: Instant,
}

/// Maker Server configuration.
#[derive(Clone)]
pub struct MakerServerConfig {
    /// Data directory for the Maker.
    pub data_dir: PathBuf,
    /// Network port for incoming connections.
    pub network_port: u16,
    /// RPC port for maker-cli commands.
    pub rpc_port: u16,
    /// Base fee in satoshis per swap.
    pub base_fee: u64,
    /// Amount-relative fee percentage.
    pub amount_relative_fee_pct: f64,
    /// Time-relative fee percentage.
    pub time_relative_fee_pct: f64,
    /// Required confirmations for funding transactions. At least 1: `init` rejects 0.
    pub required_confirms: u32,
    /// Whether funding inputs should be checked against the address blocklist.
    pub check_blocklist: bool,
    /// Feature names a taker must support, each only in the swaps it applies to.
    pub require_features: Vec<String>,
    /// Fidelity bond amount in satoshis.
    pub fidelity_amount: u64,
    /// Fidelity bond timelock in blocks.
    pub fidelity_timelock: u32,
    /// Fee rate in sats/vB for the fidelity bond transaction.
    /// Defaults to `MIN_RELAY_FEE_RATE`, which is also the floor — lower
    /// rates stop relaying.
    pub fidelity_feerate: f64,
    /// Bitcoin network. `init` replaces it with the wallet's network.
    pub network: Network,
    /// Whether `network` is known: read from `config.toml`, or set by `init`
    /// from the wallet. `write_to_file` writes the key only then, so a
    /// missing key means the network is unknown, not regtest.
    pub network_confirmed: bool,
    /// Selected blockchain backend (Bitcoin Core or Electrum) and its settings.
    pub backend: BackendConfig,
    /// On-disk wallet name; Same as Bitcoin Core watch-only wallet name.
    pub wallet_name: String,
    /// Control port for Tor interface.
    pub control_port: u16,
    /// Socks port for Tor proxy.
    pub socks_port: u16,
    /// Authentication password for Tor interface.
    pub tor_auth_password: String,
    /// Wallet password (optional).
    pub password: Option<String>,
    /// Nostr relay URLs for fidelity bond broadcasting.
    pub nostr_relays: Vec<String>,
    /// Public name sent to takers in the offer.
    pub name: String,
    /// LDK Server gRPC address (`host:port`, no scheme) for the Lightning
    /// backend. Lightning swaps are offered only when this is set (and the
    /// binary is built with the `lightning` feature).
    pub ldk_server_url: Option<String>,
    /// Path to the LDK Server API key file (raw bytes, hex-encoded on load).
    pub ldk_api_key_path: Option<String>,
    /// Path to the LDK Server TLS certificate.
    pub ldk_tls_cert_path: Option<String>,
}

impl std::fmt::Debug for MakerServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MakerServerConfig")
            .field("wallet_name", &self.wallet_name)
            .field("password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl Default for MakerServerConfig {
    fn default() -> Self {
        MakerServerConfig {
            data_dir: PathBuf::from("./data"),
            network_port: 6102,
            rpc_port: 6103,
            base_fee: 500,
            amount_relative_fee_pct: 0.0025,
            time_relative_fee_pct: 0.0001,
            required_confirms: 1,
            check_blocklist: false,
            require_features: Vec::new(),
            fidelity_amount: 10_000,   // 0.0001 BTC
            fidelity_timelock: 15_000, // ~6 months (MAX_FIDELITY_TIMELOCK)
            fidelity_feerate: MIN_RELAY_FEE_RATE,
            network: Network::Regtest,
            network_confirmed: false,
            backend: BackendConfig::CoreRpc(CoreRpcConfig::default()),
            // "maker" predates this branch; changing it would strand an upgrading
            // operator's wallet and fidelity bond.
            wallet_name: "maker".to_string(),
            control_port: 9051,
            socks_port: 9050,
            tor_auth_password: String::new(),
            password: None,
            nostr_relays: NOSTR_RELAYS.iter().map(|s| s.to_string()).collect(),
            name: "default-maker".to_string(),
            ldk_server_url: None,
            ldk_api_key_path: None,
            ldk_tls_cert_path: None,
        }
    }
}

impl MakerServerConfig {
    /// Load configuration from a TOML file at the given path.
    ///
    /// If `config_path` is `None`, defaults to `~/.openswap/maker/config.toml`.
    /// If the file doesn't exist or is empty, a default config file is created.
    /// Fields missing from the file fall back to defaults.
    pub fn new(config_path: Option<&Path>) -> Result<Self, WalletError> {
        let default_config_path = get_maker_dir()?.join("config.toml");
        let config_path = config_path.unwrap_or(&default_config_path);
        let default_config = Self::default();

        if !config_path.exists() || std::fs::metadata(config_path)?.len() == 0 {
            log::warn!(
                "Maker config file not found, creating default at: {}",
                config_path.display()
            );
            default_config.write_to_file(config_path)?;
        }

        let config_map = parse_toml(config_path)?;
        log::info!("Loaded config file from: {}", config_path.display());

        let fidelity_amount = parse_field(
            &config_map,
            "fidelity_amount",
            default_config.fidelity_amount,
        )?;
        // A bond under this floor funds and confirms fine, but every taker's
        // discovery drops the announcement, leaving the maker unreachable with
        // its coins locked. Refuse at startup rather than fail silently.
        if fidelity_amount < MIN_FIDELITY_BOND_AMOUNT_SATS {
            log::warn!(
                "Invalid fidelity_amount: {} sats. Minimum accepted is {} sats.",
                fidelity_amount,
                MIN_FIDELITY_BOND_AMOUNT_SATS
            );
            return Err(WalletError::Fidelity(FidelityError::BondAmountTooLow {
                configured: fidelity_amount,
                minimum: MIN_FIDELITY_BOND_AMOUNT_SATS,
            }));
        }

        let fidelity_timelock = parse_field(
            &config_map,
            "fidelity_timelock",
            default_config.fidelity_timelock,
        )?;
        if !(MIN_FIDELITY_TIMELOCK..=MAX_FIDELITY_TIMELOCK).contains(&fidelity_timelock) {
            log::warn!(
                "Invalid fidelity_timelock: {} blocks. Accepted range is [{}-{}] blocks.",
                fidelity_timelock,
                MIN_FIDELITY_TIMELOCK,
                MAX_FIDELITY_TIMELOCK
            );
            return Err(WalletError::Fidelity(FidelityError::InvalidBondLocktime));
        }

        let fidelity_feerate = parse_field(
            &config_map,
            "fidelity_feerate",
            default_config.fidelity_feerate,
        )?;
        // Non-finite values (TOML allows `nan`/`inf`) bypass a `<` comparison,
        // so they must be filtered out explicitly; rates below the relay floor
        // would not propagate.
        let fidelity_feerate = if fidelity_feerate.is_finite()
            && fidelity_feerate >= MIN_RELAY_FEE_RATE
        {
            fidelity_feerate
        } else {
            log::warn!(
                "Invalid fidelity_feerate {}; must be finite and at least {} sats/vB; using the relay minimum",
                fidelity_feerate,
                MIN_RELAY_FEE_RATE
            );
            MIN_RELAY_FEE_RATE
        };

        let name = parse_field(&config_map, "name", default_config.name)?;
        check_maker_name(&name).map_err(WalletError::General)?;

        let amount_relative_fee_pct = parse_field(
            &config_map,
            "amount_relative_fee_pct",
            default_config.amount_relative_fee_pct,
        )?;
        let time_relative_fee_pct = parse_field(
            &config_map,
            "time_relative_fee_pct",
            default_config.time_relative_fee_pct,
        )?;
        check_fee_pcts(amount_relative_fee_pct, time_relative_fee_pct)
            .map_err(WalletError::General)?;

        // Written by `init` once the wallet is loaded. Readers that can't
        // unlock the wallet use it to tell signet makers from mainnet ones.
        let file_network = config_map
            .get("network")
            .and_then(|value| value.parse::<Network>().ok());

        Ok(MakerServerConfig {
            network_port: parse_field(&config_map, "network_port", default_config.network_port)?,
            rpc_port: parse_field(&config_map, "rpc_port", default_config.rpc_port)?,
            base_fee: parse_field(&config_map, "base_fee", default_config.base_fee)?,
            amount_relative_fee_pct,
            time_relative_fee_pct,
            required_confirms: parse_field(
                &config_map,
                "required_confirms",
                default_config.required_confirms,
            )?,
            check_blocklist: parse_field(
                &config_map,
                "check_blocklist",
                default_config.check_blocklist,
            )?,
            require_features: parse_require_features(config_map.get("require_features"))?,
            fidelity_amount,
            fidelity_timelock,
            fidelity_feerate,
            control_port: parse_field(&config_map, "control_port", default_config.control_port)?,
            socks_port: parse_field(&config_map, "socks_port", default_config.socks_port)?,
            tor_auth_password: parse_field(
                &config_map,
                "tor_auth_password",
                default_config.tor_auth_password,
            )?,
            name,
            ldk_server_url: config_map.get("ldk_server_url").cloned(),
            ldk_api_key_path: config_map.get("ldk_api_key_path").cloned(),
            ldk_tls_cert_path: config_map.get("ldk_tls_cert_path").cloned(),
            // Runtime fields — not read from config file
            data_dir: default_config.data_dir,
            network: file_network.unwrap_or(default_config.network),
            network_confirmed: file_network.is_some(),
            backend: default_config.backend,
            wallet_name: default_config.wallet_name,
            password: default_config.password,
            nostr_relays: default_config.nostr_relays,
        })
    }

    /// Set the blockchain backend (Bitcoin Core or Electrum).
    /// Mirrors `TakerInitConfig::with_backend`.
    pub fn with_backend(mut self, backend: BackendConfig) -> Self {
        self.backend = backend;
        self
    }

    /// Write the current configuration to a TOML file.
    pub fn write_to_file(&self, path: &Path) -> std::io::Result<()> {
        let toml_data = format!(
            "\
# Maker Configuration File

# Network port for client connections
network_port = {}
# RPC port for maker-cli operations
rpc_port = {}
# Socks port for Tor proxy
socks_port = {}
# Control port for Tor interface
control_port = {}
# Authentication password for Tor interface
tor_auth_password = {}
# Fidelity Bond amount in satoshis (must be at least {})
fidelity_amount = {}
# Fidelity Bond timelock in blocks (must be between {} and {})
fidelity_timelock = {}
# Fee rate in sats/vB for the fidelity bond transaction (must be at least {})
fidelity_feerate = {}
# A fixed base fee charged by the Maker for providing its services (in satoshis)
base_fee = {}
# A percentage fee based on the swap amount
amount_relative_fee_pct = {}
# A percentage fee based on the swap duration
time_relative_fee_pct = {}
# Required confirmations for funding transactions
required_confirms = {}
# Check funding inputs against the address blocklist
check_blocklist = {}
# Features a taker must support in the swaps they apply to, on one line, e.g. [\"taproot\"]
require_features = [{}]
# Public name shown to takers (required, at most {} characters, no control characters)
name = \"{}\"
",
            self.network_port,
            self.rpc_port,
            self.socks_port,
            self.control_port,
            self.tor_auth_password,
            MIN_FIDELITY_BOND_AMOUNT_SATS,
            self.fidelity_amount,
            MIN_FIDELITY_TIMELOCK,
            MAX_FIDELITY_TIMELOCK,
            self.fidelity_timelock,
            MIN_RELAY_FEE_RATE,
            self.fidelity_feerate,
            self.base_fee,
            self.amount_relative_fee_pct,
            self.time_relative_fee_pct,
            self.required_confirms,
            self.check_blocklist,
            self.require_features
                .iter()
                .map(|n| format!("\"{n}\""))
                .collect::<Vec<_>>()
                .join(", "),
            MAX_MAKER_NAME_LEN,
            self.name,
        );

        let mut toml_data = toml_data;
        // Omitted until the wallet confirms it, so a default config can't
        // record the regtest default for a maker on another network.
        if self.network_confirmed {
            toml_data.push_str(&format!(
                "# Bitcoin network, taken from the wallet (not a setting)\nnetwork = \"{}\"\n",
                self.network
            ));
        }

        // Optional Lightning backend keys: only present when configured.
        if let Some(url) = &self.ldk_server_url {
            toml_data.push_str(&format!(
                "# LDK Server gRPC address (host:port, no scheme) for Lightning swaps\nldk_server_url = {url}\n"
            ));
        }
        if let Some(path) = &self.ldk_api_key_path {
            toml_data.push_str(&format!(
                "# Path to the LDK Server API key file\nldk_api_key_path = {path}\n"
            ));
        }
        if let Some(path) = &self.ldk_tls_cert_path {
            toml_data.push_str(&format!(
                "# Path to the LDK Server TLS certificate\nldk_tls_cert_path = {path}\n"
            ));
        }

        std::fs::create_dir_all(path.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "config path has no parent directory",
            )
        })?)?;
        let mut file = std::fs::File::create(path)?;
        file.write_all(toml_data.as_bytes())?;
        file.flush()?;
        Ok(())
    }
}

/// Thread pool for managing background threads.
///
/// A connection thread is tracked with a *weak* handle on its socket. Weak so the
/// pool cannot keep a finished connection's socket open, which would leave the
/// peer waiting for an end that never comes.
pub struct ThreadPool {
    threads: Mutex<Vec<PooledThread>>,
    /// Threads that never take the wallet lock and may block on the network
    /// for minutes, so the shutdown save does not wait for them.
    wallet_free: Mutex<Vec<JoinHandle<()>>>,
    /// The client the RPC thread is serving, closed with the connection sockets.
    pub(crate) rpc_client: Mutex<Option<TcpStream>>,
    port: u16,
}

/// A pooled thread, plus the socket it serves when it is a connection handler.
type PooledThread = (JoinHandle<()>, Option<Weak<TcpStream>>);

impl ThreadPool {
    /// Create a new thread pool.
    pub fn new(port: u16) -> Self {
        Self {
            threads: Mutex::new(Vec::new()),
            wallet_free: Mutex::new(Vec::new()),
            rpc_client: Mutex::new(None),
            port,
        }
    }

    /// Add a thread to the pool.
    pub fn add_thread(&self, handle: JoinHandle<()>) -> Result<(), MakerError> {
        self.push(handle, None)
    }

    /// Add a thread that never takes the wallet lock; see [`Self::join_wallet_free_threads`].
    pub(crate) fn add_wallet_free_thread(&self, handle: JoinHandle<()>) -> Result<(), MakerError> {
        lock_debug!(self.wallet_free.lock())
            .map_err(|_| MakerError::General("thread pool lock poisoned"))?
            .push(handle);
        Ok(())
    }

    /// Joins the wallet-free threads that finish within `grace` and leaves the
    /// rest running: one blocked in a network call cannot see the stop flag.
    pub(crate) fn join_wallet_free_threads(&self, grace: Duration) {
        let Ok(mut owned) = lock_debug!(self.wallet_free.lock()) else {
            return;
        };
        let deadline = Instant::now() + grace;
        for handle in std::mem::take(&mut *owned) {
            while !handle.is_finished() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(50));
            }
            if handle.is_finished() {
                self.join_thread(handle);
            } else {
                log::warn!(
                    "[{}] Not waiting for blocked thread {:?}",
                    self.port,
                    handle.thread().name()
                );
            }
        }
    }

    /// Add a connection thread, so shutdown can close the socket it reads from.
    pub fn add_connection(
        &self,
        handle: JoinHandle<()>,
        stream: &Arc<TcpStream>,
    ) -> Result<(), MakerError> {
        self.push(handle, Some(Arc::downgrade(stream)))
    }

    fn push(
        &self,
        handle: JoinHandle<()>,
        stream: Option<Weak<TcpStream>>,
    ) -> Result<(), MakerError> {
        let finished = {
            let mut threads = lock_debug!(self.threads.lock())
                .map_err(|_| MakerError::General("thread pool lock poisoned"))?;
            let (finished, mut running): (Vec<_>, Vec<_>) = std::mem::take(&mut *threads)
                .into_iter()
                .partition(|(handle, _)| handle.is_finished());
            running.push((handle, stream));
            *threads = running;
            finished
        };
        for (handle, _) in finished {
            self.join_thread(handle);
        }
        Ok(())
    }

    /// Join all threads in the pool.
    pub fn join_all_threads(&self) -> Result<(), MakerError> {
        loop {
            let mut threads = {
                let mut owned = lock_debug!(self.threads.lock())
                    .map_err(|_| MakerError::General("Failed to lock threads"))?;
                std::mem::take(&mut *owned)
            };
            if threads.is_empty() {
                log::info!(
                    "shutdown_join_complete pid={} component=maker_pool:{}",
                    std::process::id(),
                    self.port
                );
                return Ok(());
            }

            // Closing every socket first lets connection reads exit before joins begin.
            for (_, stream) in &threads {
                if let Some(stream) = stream.as_ref().and_then(Weak::upgrade) {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
            }
            if let Ok(Some(stream)) = lock_debug!(self.rpc_client.lock()).as_deref() {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }

            while let Some((thread, _)) = threads.pop() {
                self.join_thread(thread);
            }
        }
    }

    /// Records a lifecycle pair so a missing completion identifies the stuck handle.
    fn join_thread(&self, handle: JoinHandle<()>) {
        let component = format!("maker_pool:{}", self.port);
        let thread = handle.thread().clone();
        crate::utill::log_shutdown_join_start(&component, &thread);
        let outcome = if handle.join().is_ok() { "ok" } else { "panic" };
        crate::utill::log_shutdown_join_done(&component, &thread, outcome);
    }
}

/// Latches the server stop request while allowing its backend abort arm to reset
/// after every owned thread has joined.
#[cfg_attr(test, derive(Clone))]
pub struct ShutdownSignal {
    requested: Arc<AtomicBool>,
    backend: Arc<AtomicBool>,
}

impl Default for ShutdownSignal {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownSignal {
    /// Both flags always start in the same state.
    pub fn new() -> Self {
        Self {
            requested: Arc::new(AtomicBool::new(false)),
            backend: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Requests shutdown when the process receives `signal`, like
    /// `store(true, _)`. The handler only sets the two atomics, which is
    /// async-signal-safe; the server's loops poll them as for an RPC stop.
    #[cfg(unix)]
    pub fn stop_on_signal(&self, signal: std::os::raw::c_int) -> std::io::Result<()> {
        signal_hook::flag::register(signal, Arc::clone(&self.requested))?;
        signal_hook::flag::register(signal, Arc::clone(&self.backend))?;
        Ok(())
    }

    /// Reads the terminal latch, which backend rearming never clears.
    pub fn load(&self, ordering: Ordering) -> bool {
        self.requested.load(ordering)
    }

    /// Changes both flags so every stop source cancels active backend retries.
    pub fn store(&self, value: bool, ordering: Ordering) {
        self.requested.store(value, ordering);
        self.backend.store(value, ordering);
    }

    /// Shares backend cancellation without exposing the terminal server latch.
    fn backend_flag(&self) -> Arc<AtomicBool> {
        self.backend.clone()
    }

    /// Rearms wallet access only after all server-owned backend users have joined.
    pub(crate) fn reset_backend(&self) {
        self.backend.store(false, Ordering::Relaxed);
    }
}

impl std::ops::Deref for ShutdownSignal {
    type Target = AtomicBool;

    /// Lets observation-only APIs use the latch without seeing backend rearming.
    fn deref(&self) -> &Self::Target {
        &self.requested
    }
}

/// Maker server implementing the swap protocols and their background services.
pub struct MakerServer {
    /// Configuration.
    pub config: MakerServerConfig,
    /// Wallet.
    pub wallet: Arc<RwLock<Wallet>>,
    /// Opens backend connections without taking the wallet lock.
    pub(crate) backend: BackendConnector,
    /// Shutdown flag.
    pub shutdown: ShutdownSignal,
    /// Is setup complete flag.
    pub is_setup_complete: AtomicBool,
    /// Set while `serve` sets up the fidelity bond at startup. The RPC server answers
    /// then, but refuses spends: they would race the bond for the same coins.
    pub(crate) setting_up: AtomicBool,
    /// Highest fidelity proof.
    pub highest_fidelity_proof: RwLock<Option<FidelityProof>>,
    /// Signs each connection's BIP324 session id for its Hello.
    session_signer: crate::bip324_stream::SessionSigner,
    /// Ongoing swap states by swap_id.
    ongoing_swaps: Mutex<HashMap<String, SwapState>>,
    /// Set by `maker-cli stop`: when the drain gives up on the swaps still
    /// running. Its presence is the draining flag. The first request sets it,
    /// so asking again does not extend the wait.
    drain_deadline: OnceLock<Instant>,
    /// Completed swaps that have left `ongoing_swaps` but are still sweeping
    /// or finalizing. A drain waits for them too.
    settling_swaps: AtomicUsize,
    /// When the last swap finished settling, for the drain's replay grace.
    last_settled: Mutex<Option<Instant>>,
    /// Swaps whose funding step a handler is running.
    funding_in_progress: Mutex<HashSet<String>>,
    /// Swaps handed to recovery, which deletes wallet records by swap id. A new
    /// admission of the id would lose its own records to that cleanup.
    recovering_swaps: Arc<Mutex<HashSet<String>>>,
    /// Recently completed handovers, retained for exact retry replay.
    completed_handovers: Mutex<HashMap<String, CompletedHandover>>,
    /// Watch service for contract monitoring.
    pub watch_service: WatchService,
    /// Thread pool for background threads.
    pub thread_pool: Arc<ThreadPool>,
    /// Data directory.
    pub data_dir: PathBuf,
    /// Nostr relay URLs for fidelity bond broadcasting.
    pub nostr_relays: Vec<String>,
    /// Lightning backend, present when configured. All Lightning swap
    /// handling is disabled when this is `None`.
    #[cfg(feature = "lightning")]
    pub lightning: Option<std::sync::Arc<dyn crate::lightning::LightningBackend>>,
    /// Router distributing Lightning node events to per-swap mailboxes.
    #[cfg(feature = "lightning")]
    pub ln_router: Option<std::sync::Arc<super::lightning_handlers::LnEventRouter>>,
    /// Last computed Lightning offer and when it was computed. Deriving one
    /// costs a gRPC round-trip, and `get_config` runs on every coinswap
    /// message, so the result is cached for [`LN_OFFER_TTL`].
    #[cfg(feature = "lightning")]
    ln_offer_cache: Mutex<
        Option<(
            Instant,
            Option<crate::protocol::lightning_messages::LightningOffer>,
        )>,
    >,
    /// Active Lightning swaps by swap_id (hex payment hash).
    #[cfg(feature = "lightning")]
    pub ln_swaps: Mutex<HashMap<String, super::lightning_handlers::LnMakerSwap>>,
    /// Held for the whole of a Lightning watchdog pass, so a manual
    /// `ln-recover` and the background watchdog never act on the same swap
    /// from two snapshots at once.
    #[cfg(feature = "lightning")]
    pub(crate) ln_watchdog_pass: Mutex<()>,
    /// Test-only behavior override.
    #[cfg(feature = "integration-test")]
    pub behavior: MakerBehavior,
    /// Reserved by the framework at allocation; taken at server start so no
    /// parallel test can snipe the port in between.
    #[cfg(feature = "integration-test")]
    pub reserved_network_listener: Mutex<Option<TcpListener>>,
    /// Same handoff for the RPC port.
    #[cfg(feature = "integration-test")]
    pub reserved_rpc_listener: Mutex<Option<TcpListener>>,
}

/// Keep the replay cache available through the last handover attempt after
/// settlement. A failed retry may never reach the cache and reset the clock,
/// even if the taker waited its full reply deadline. The first attempt has
/// already connected when the maker settles, so each retry budget counts the
/// previous reply wait, the retry delay, the new connect and the new Hello.
/// The production window also includes the maker's final admission budget.
const HANDOVER_REPLAY_GRACE: Duration = {
    use crate::taker::api::{
        FINALIZE_RETRY_DELAY, HANDOVER_HELLO_TIMEOUT, HANDOVER_RESPONSE_TIMEOUT,
        MAX_FINALIZE_ATTEMPTS,
    };

    let retries = (MAX_FINALIZE_ATTEMPTS - 1) as u64;
    let retry = HANDOVER_RESPONSE_TIMEOUT.as_secs()
        + FINALIZE_RETRY_DELAY.as_secs()
        + HANDOVER_HELLO_TIMEOUT.as_secs();
    #[cfg(not(feature = "integration-test"))]
    let seconds = retries * (retry + crate::taker::api::CONNECT_TIMEOUT_SECS)
        + crate::maker::server::PENDING_CONNECTION_TIMEOUT.as_secs()
        + 15;
    #[cfg(feature = "integration-test")]
    let seconds = retries * retry + 5;
    Duration::from_secs(seconds)
};

/// How long `maker-cli stop` waits for the swaps in progress before the maker
/// stops anyway. A peer can keep a swap that holds no funds alive with
/// keepalives, and a later hop cannot tell that apart from one waiting on its
/// upstream maker, so without a limit one peer could hold the stop for ever.
pub const DRAIN_LIMIT: Duration = Duration::from_secs(60 * 60);

/// A completed swap that is still sweeping or finalizing; see
/// [`MakerServer::begin_settling`].
pub(crate) struct SettlingSwap<'a> {
    count: &'a AtomicUsize,
    last_settled: &'a Mutex<Option<Instant>>,
}

impl Drop for SettlingSwap<'_> {
    fn drop(&mut self) {
        if let Ok(mut last) = self.last_settled.lock() {
            *last = Some(Instant::now());
        }
        self.count.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Refuses new admissions of a swap id while its recovery runs; see
/// [`MakerServer::drain_idle_swaps_for_recovery`]. Dropping it releases the
/// recovery hold.
#[must_use = "dropping the guard releases the recovery hold on the swap id"]
pub struct RecoveringSwap {
    recovering: Arc<Mutex<HashSet<String>>>,
    swap_id: String,
}

impl Drop for RecoveringSwap {
    fn drop(&mut self) {
        // Released even if the lock is poisoned, or the id stays refused for good.
        self.recovering
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.swap_id);
    }
}

/// How long a derived Lightning offer is served before it is recomputed.
#[cfg(feature = "lightning")]
const LN_OFFER_TTL: Duration = Duration::from_secs(15);

/// Idle swap data returned by [`MakerServer::drain_idle_swaps`].
pub struct IdleSwapData {
    /// Unique swap identifier.
    pub swap_id: String,
    /// Protocol version used for this swap.
    pub protocol: crate::protocol::common_messages::ProtocolVersion,
    /// Swap amount in satoshis.
    pub swap_amount_sat: u64,
    /// Incoming swapcoins (maker receives).
    pub incoming_swapcoins: Vec<IncomingSwapCoin>,
    /// Outgoing swapcoins (maker sends).
    pub outgoing_swapcoins: Vec<OutgoingSwapCoin>,
    /// Funding txids broadcast so far.
    pub funding_broadcast_txids: Vec<Txid>,
}

impl MakerServer {
    /// Restores `config.wallet_name` from a backup file, or from a seed phrase
    /// prompted for. Runs before `init`, which would create a fresh wallet.
    pub fn restore_wallet(
        config: &MakerServerConfig,
        backup_file: Option<&Path>,
        options: RestoreOptions,
    ) -> Result<(), MakerError> {
        let path = config.data_dir.join("wallets").join(&config.wallet_name);
        match backup_file {
            Some(file) => {
                Wallet::restore_interactive(&file.to_path_buf(), &config.backend, &path, options)?
            }
            None => Wallet::restore_from_mnemonic_interactive(&path, &config.backend, options)?,
        }
        Ok(())
    }

    /// Writes an encrypted backup of the existing wallet. Never creates one.
    pub fn backup_wallet(
        mut config: MakerServerConfig,
        output: Option<PathBuf>,
    ) -> Result<(), MakerError> {
        let mut password = config.password.take().map(Zeroizing::new);
        let path = config.data_dir.join("wallets").join(&config.wallet_name);
        if !path.exists() {
            return Err(WalletError::General(format!("no wallet at {path:?} to back up")).into());
        }
        // Probe first so a down backend gets the clear backup error, not a load error.
        let blockchain = AnyBlockchain::from_config(&config.backend)?;
        Wallet::require_backend(&blockchain)?;
        let wallet = Wallet::load(
            &path,
            blockchain,
            password.as_mut().map(|p| std::mem::take(&mut **p)),
        )?;
        Wallet::backup_interactive(&wallet, output)?;
        Ok(())
    }

    /// Initialize a maker server. The backend (Bitcoin Core or Electrum) is
    /// resolved from `config` via [`MakerServerConfig::backend`].
    pub fn init(config: MakerServerConfig) -> Result<Self, MakerError> {
        Self::init_with_shutdown(config, ShutdownSignal::new())
    }

    /// [`Self::init`] with a caller-owned stop flag, so a stop requested
    /// during the startup sync already interrupts it.
    pub fn init_with_shutdown(
        mut config: MakerServerConfig,
        shutdown: ShutdownSignal,
    ) -> Result<Self, MakerError> {
        let mut password = config.password.take().map(Zeroizing::new);
        // Configs built in code skip `MakerServerConfig::new`, so check here too.
        check_fee_pcts(config.amount_relative_fee_pct, config.time_relative_fee_pct)
            .map_err(|e| MakerError::Wallet(WalletError::General(e)))?;
        // A 0-conf peer can replace its funding after we fund the next hop.
        // Nothing downstream defends against that, so refuse the config.
        if config.required_confirms == 0 {
            return Err(MakerError::General("required_confirms must be at least 1"));
        }
        std::fs::create_dir_all(&config.data_dir).map_err(MakerError::IO)?;
        // For the Core backend, bind the node-side wallet name to the on-disk
        // wallet name (no-op for Electrum, which has no server-side wallet).
        let wallet_name = config.wallet_name.clone();
        if let BackendConfig::CoreRpc(cfg) = &mut config.backend {
            cfg.wallet_name = wallet_name.clone();
        }
        let wallet_path = config.data_dir.join("wallets").join(&wallet_name);
        let wallet_lock = WalletInUse::for_daemon(&wallet_path)?;
        let backend_shutdown = shutdown.backend_flag();
        let blockchain =
            AnyBlockchain::from_config_with_shutdown(&config.backend, backend_shutdown.clone())
                .map_err(MakerError::Wallet)?;
        let backend = BackendConnector::new(config.backend.clone(), backend_shutdown.clone());
        // Misconfiguration (no txindex, dead ZMQ) must fail here, not mid-swap.
        if let AnyBlockchain::CoreRPC(core) = &blockchain {
            core.check_node_requirements().map_err(MakerError::Wallet)?;
        }
        // Take the passphrase out of the config: the wallet keeps the derived
        // key material, so the cleartext passphrase must not linger in the
        // long-lived server config.
        let mut wallet = Wallet::load_or_init_with_lock(
            &wallet_path,
            blockchain,
            password.take(),
            wallet_lock,
            &shutdown,
        )?;
        refuse_unserved_ln_swaps(
            wallet.store.ln_maker_swaps.len(),
            cfg!(feature = "lightning"),
        )?;
        let data_dir = config.data_dir.clone();
        log::info!("Sync at:----MakerServer init----");
        wallet.sync_and_save(&shutdown)?;
        // The wallet is authoritative. Record its network in `config.toml`
        // when the file lacks it or disagrees.
        let wallet_network = wallet.store.network;
        if !config.network_confirmed || config.network != wallet_network {
            if config.network_confirmed {
                log::warn!(
                    "config.toml network ({}) differs from wallet network ({}); using the wallet's",
                    config.network,
                    wallet_network
                );
            }
            config.network = wallet_network;
            config.network_confirmed = true;
            // Only a hint for readers that can't unlock the wallet, so a
            // failed write shouldn't abort startup. Touch only our line when
            // the file exists, so keys this build doesn't know survive.
            let config_path = data_dir.join("config.toml");
            let written = if config_path.exists() {
                set_config_key(&config_path, "network", &format!("\"{wallet_network}\""))
            } else {
                config.write_to_file(&config_path)
            };
            if let Err(e) = written {
                log::warn!("Couldn't record the wallet network in config.toml: {e}");
            }
        }
        // Validate the blocklist on startup when screening is enabled.
        if config.check_blocklist {
            AddressBlocklist::load(&data_dir, config.network)?;
        }
        // Initialize watch service. A failure here aborts init instead of
        // entering recovery-only: that mode polls the same backend that
        // just failed to build, so there is nothing to degrade to.
        let watch_service = crate::watch_tower::service::start_maker_watch_service(
            &config.backend,
            backend_shutdown,
        )
        .map_err(MakerError::Watcher)?;

        // The watcher starts empty, so re-arm every contract still live in the
        // wallet. Without this a restart leaves them undefended. A failed
        // rescan retries inside the watcher, so an Err here means the watcher
        // is gone and the server will start in recovery-only mode.
        let mut watches = wallet.incoming_contract_outpoints(None);
        watches.extend(wallet.outgoing_contract_outpoints(None));

        // Lightning swaps that were in flight when this maker last stopped.
        // Their HTLCs are re-watched alongside the coinswap contracts, and
        // the restored states let the watchdog finish or refund them.
        #[cfg(feature = "lightning")]
        let restored_ln_swaps: HashMap<String, super::lightning_handlers::LnMakerSwap> = {
            let restored: HashMap<_, _> = wallet
                .store
                .ln_maker_swaps
                .clone()
                .into_iter()
                .map(|(swap_id, record)| {
                    let refund = wallet.store.ln_maker_refunds.get(&swap_id).cloned();
                    (
                        swap_id,
                        super::lightning_handlers::LnMakerSwap::from_record(record, refund),
                    )
                })
                .collect();
            for swap in restored.values() {
                if let (Some((outpoint, _)), Ok(spk)) = (swap.funding, swap.htlc.script_pubkey()) {
                    watches.push((outpoint, spk));
                }
            }
            if !restored.is_empty() {
                log::info!(
                    "[{}] Restored {} in-flight Lightning swap(s) from the wallet",
                    config.network_port,
                    restored.len()
                );
            }
            restored
        };
        if let Err(e) = watch_service.rebuild_watches(watches) {
            log::error!("could not initialize watches on startup: {e}; recovery-only mode");
        }

        let nostr_relays = config.nostr_relays.clone();

        #[cfg(feature = "lightning")]
        let lightning = Self::init_lightning_backend(&config);
        #[cfg(feature = "lightning")]
        let ln_router = lightning
            .as_ref()
            .map(|ln| super::lightning_handlers::LnEventRouter::new(std::sync::Arc::clone(ln)));
        #[cfg(feature = "lightning")]
        match &ln_router {
            // Re-open a mailbox per restored swap, or their settlement events
            // would be dropped as belonging to an unknown payment.
            Some(router) => {
                for swap in restored_ln_swaps.values() {
                    router.subscribe(swap.payment_hash);
                }
            }
            None if !restored_ln_swaps.is_empty() => log::error!(
                "{} Lightning swap(s) are in flight but no Lightning backend is configured; \
                 their HTLCs cannot be resolved until one is",
                restored_ln_swaps.len()
            ),
            None => {}
        }

        let session_signer =
            crate::bip324_stream::SessionSigner::new(wallet.get_tweakable_keypair()?.0);
        Ok(MakerServer {
            config: config.clone(),
            session_signer,
            wallet: Arc::new(RwLock::new(wallet)),
            backend,
            shutdown,
            is_setup_complete: AtomicBool::new(false),
            setting_up: AtomicBool::new(false),
            highest_fidelity_proof: RwLock::new(None),
            ongoing_swaps: Mutex::new(HashMap::new()),
            drain_deadline: OnceLock::new(),
            settling_swaps: AtomicUsize::new(0),
            last_settled: Mutex::new(None),
            funding_in_progress: Mutex::new(HashSet::new()),
            recovering_swaps: Arc::new(Mutex::new(HashSet::new())),
            watch_service,
            completed_handovers: Mutex::new(HashMap::new()),
            thread_pool: Arc::new(ThreadPool::new(config.network_port)),
            data_dir,
            nostr_relays,
            #[cfg(feature = "lightning")]
            lightning,
            #[cfg(feature = "lightning")]
            ln_router,
            #[cfg(feature = "lightning")]
            ln_offer_cache: Mutex::new(None),
            #[cfg(feature = "lightning")]
            ln_swaps: Mutex::new(restored_ln_swaps),
            #[cfg(feature = "lightning")]
            ln_watchdog_pass: Mutex::new(()),
            #[cfg(feature = "integration-test")]
            behavior: MakerBehavior::default(),
            #[cfg(feature = "integration-test")]
            reserved_network_listener: Mutex::new(None),
            #[cfg(feature = "integration-test")]
            reserved_rpc_listener: Mutex::new(None),
        })
    }

    pub(super) fn replay_completed_handover(
        &self,
        protocol: ProtocolVersion,
        request: &PrivateKeyHandover,
    ) -> Result<Option<MakerToTakerMessage>, MakerError> {
        let mut completed = lock_debug!(self.completed_handovers.lock())?;
        completed.retain(|_, handover| handover.completed_at.elapsed() < COMPLETED_HANDOVER_TTL);
        let replay = completed
            .get(&request.id)
            .filter(|handover| handover.protocol == protocol && handover.request == *request)
            .map(|handover| handover.response.clone());
        if replay.is_some() {
            // A draining maker keeps serving a taker that is retrying.
            *lock_debug!(self.last_settled.lock()).map_err(|_| MakerError::MutexPossion)? =
                Some(Instant::now());
        }
        Ok(replay)
    }

    pub(super) fn cache_completed_handover(
        &self,
        protocol: ProtocolVersion,
        request: PrivateKeyHandover,
        response: &MakerToTakerMessage,
    ) -> Result<(), MakerError> {
        let mut completed = lock_debug!(self.completed_handovers.lock())?;
        completed.retain(|_, handover| handover.completed_at.elapsed() < COMPLETED_HANDOVER_TTL);
        completed.insert(
            request.id.clone(),
            CompletedHandover {
                protocol,
                request,
                response: response.clone(),
                completed_at: Instant::now(),
            },
        );
        Ok(())
    }

    /// Builds the Lightning backend from config, if configured. Shared with
    /// the taker so a fix to one reaches both.
    #[cfg(feature = "lightning")]
    fn init_lightning_backend(
        config: &MakerServerConfig,
    ) -> Option<std::sync::Arc<dyn crate::lightning::LightningBackend>> {
        crate::lightning::backend_from_settings(
            config.ldk_server_url.as_ref(),
            config.ldk_api_key_path.as_ref(),
            config.ldk_tls_cert_path.as_ref(),
            config.network,
        )
    }

    /// Check if shutdown has been requested.
    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Relaxed)
    }

    /// Sleeps in short slices so long-lived Maker jobs observe shutdown promptly.
    pub(crate) fn wait_for_shutdown(&self, duration: Duration) -> bool {
        let mut remaining = duration;
        while !remaining.is_zero() {
            if self.is_shutdown() {
                return false;
            }
            let slice = remaining.min(Duration::from_secs(1));
            thread::sleep(slice);
            remaining -= slice;
        }
        !self.is_shutdown()
    }

    /// A backend connection of its own for a bond wait, so no connect or poll
    /// holds the wallet guard. A failed connect is retried like a failed poll.
    fn bond_chain(&self) -> Result<AnyBlockchain, MakerError> {
        loop {
            match self.backend.connect() {
                Ok(chain) => return Ok(chain),
                Err(e) => log::warn!(
                    "[{}] Could not connect to the backend for the bond wait: {:?}",
                    self.config.network_port,
                    e
                ),
            }
            if !self.wait_for_shutdown(BOND_POLL_INTERVAL) {
                return Err(MakerError::Shutdown);
            }
        }
    }

    /// Checks once on `chain` whether the bond at `index` confirmed,
    /// rebroadcasting it if the backend has lost it. A backend error reads as "not yet".
    fn check_bond_confirmation(
        &self,
        index: u32,
        chain: &AnyBlockchain,
    ) -> Result<Option<u32>, MakerError> {
        let bond = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .fidelity_bond(index)
            .cloned();
        let checked = bond
            .and_then(|bond| bond.ensure_broadcast(chain))
            .and_then(|txid| chain.tx_block_height(&txid))
            .and_then(|height| {
                height
                    .map(|h| {
                        u32::try_from(h).map_err(|_| {
                            WalletError::General(format!("Bond height {h} is out of range"))
                        })
                    })
                    .transpose()
            });
        match checked {
            // A broken bond record never heals; anything else is the backend.
            Err(e @ WalletError::Fidelity(_)) => Err(MakerError::Wallet(e)),
            Err(e) => {
                log::warn!(
                    "[{}] Could not check fidelity bond {}: {:?}",
                    self.config.network_port,
                    index,
                    e
                );
                Ok(None)
            }
            Ok(height) => Ok(height),
        }
    }

    /// Waits for the bond at `index` to confirm, with no deadline, and returns its height.
    fn wait_for_bond_confirmation(&self, index: u32) -> Result<u32, MakerError> {
        let chain = self.bond_chain()?;
        loop {
            if let Some(height) = self.check_bond_confirmation(index, &chain)? {
                return Ok(height);
            }
            log::info!(
                "[{}] Fidelity bond {} not confirmed yet, checking again in {}s",
                self.config.network_port,
                index,
                BOND_POLL_INTERVAL.as_secs()
            );
            if !self.wait_for_shutdown(BOND_POLL_INTERVAL) {
                return Err(MakerError::Shutdown);
            }
        }
    }

    /// Waits for live but unconfirmed fidelity bonds to confirm and records
    /// their confirmation height. No-op if no such bond exists.
    ///
    /// A bond is registered with `conf_height: None` just before it is
    /// broadcast, so a maker that shut down while broadcasting or waiting for
    /// confirmation restarts with a pending bond in the wallet. Such a bond fails
    /// valuation (`calculate_bond_value` needs the confirmation height) and
    /// would be silently discarded by `get_highest_fidelity_index`, making
    /// the maker create a second bond and doubly lock funds. Finalizing it
    /// here prevents that. Pending bonds are checked together, and once any
    /// bond is live the rest get one check each; the renewal loop checks again.
    /// An unconfirmed bond at its lock height is of no use any more, so it is
    /// not waited for, sent again or replaced. Its record stays unspent, and if
    /// it confirms after all, `redeem_expired_fidelity_bonds` redeems it.
    ///
    /// Returns the indices of the bonds the backend refused, which a new bond
    /// must replace.
    fn finalize_pending_fidelity_bonds(&self, mut live_bond: bool) -> Result<Vec<u32>, MakerError> {
        // Snapshot the pending bonds once: an unrecoverable bond stays
        // pending in the wallet, so re-finding inside the loop would spin
        // on it forever.
        let mut pending: Vec<(u32, bitcoin::Txid, u32)> = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .store
            .fidelity_bond
            .iter()
            .filter(|b| !b.is_spent && b.conf_height.is_none())
            .map(|b| {
                (
                    b.bond_index,
                    b.outpoint.txid,
                    b.lock_time.to_consensus_u32(),
                )
            })
            .collect();
        if !live_bond {
            for (_, txid, _) in &pending {
                log::info!(
                    "[{}] Found unconfirmed fidelity bond {}, waiting for confirmation instead of creating a new one",
                    self.config.network_port,
                    txid
                );
            }
        }

        let mut refused = Vec::new();
        if pending.is_empty() {
            return Ok(refused);
        }
        let chain = self.bond_chain()?;
        while !pending.is_empty() {
            // Read on every pass, since a bond can expire during the wait. A
            // failed read expires nothing.
            let tip = chain.get_block_count().unwrap_or_else(|e| {
                log::warn!(
                    "[{}] Could not read the tip for the bond wait: {:?}",
                    self.config.network_port,
                    e
                );
                0
            });
            let mut unconfirmed = Vec::new();
            for (index, txid, lock_height) in pending {
                if tip >= u64::from(lock_height) {
                    log::warn!(
                        "[{}] Fidelity bond {} expired before it confirmed, not waiting for it",
                        self.config.network_port,
                        txid
                    );
                    // An evicted one keeps its coins out of Core's coin list
                    // until it is abandoned. One the node holds is left as is.
                    if let Err(e) = chain.abandon_transaction(&txid) {
                        log::warn!(
                            "[{}] Could not abandon fidelity bond {}: {:?}",
                            self.config.network_port,
                            txid,
                            e
                        );
                    }
                    continue;
                }
                match self.check_bond_confirmation(index, &chain) {
                    Ok(Some(conf_height)) => {
                        lock_debug!(self.wallet.write())
                            .map_err(|_| MakerError::General("Failed to lock wallet"))?
                            .update_fidelity_bond_conf_details(index, conf_height)
                            .map_err(MakerError::Wallet)?;
                        log::info!(
                            "[{}] Pending fidelity bond {} confirmed at height {}",
                            self.config.network_port,
                            txid,
                            conf_height
                        );
                        live_bond = true;
                    }
                    Ok(None) => unconfirmed.push((index, txid, lock_height)),
                    // The bond was evicted with no stored transaction to
                    // rebroadcast, or the backend refuses the stored one: this
                    // maker cannot get it confirmed. Waiting on it would hold
                    // startup forever — log it, skip it, and fund a new bond.
                    // A refused bond can still confirm elsewhere, so the new
                    // bond spends its coins.
                    Err(MakerError::Wallet(WalletError::Fidelity(
                        e @ (FidelityError::BondTransactionMissing { .. }
                        | FidelityError::BondBroadcastRefused { .. }),
                    ))) => {
                        if matches!(e, FidelityError::BondBroadcastRefused { .. }) {
                            refused.push(index);
                        }
                        log::error!(
                            "[{}] Pending fidelity bond {} cannot be broadcast: {}. \
                             Skipping it and continuing startup.",
                            self.config.network_port,
                            txid,
                            e
                        );
                    }
                    Err(e) => return Err(e),
                }
            }
            pending = unconfirmed;
            if live_bond {
                for (_, txid, _) in &pending {
                    log::info!(
                        "[{}] Fidelity bond {} still unconfirmed; advertising the live bond meanwhile",
                        self.config.network_port,
                        txid
                    );
                }
                break;
            }
            if !pending.is_empty() && !self.wait_for_shutdown(BOND_POLL_INTERVAL) {
                return Err(MakerError::Shutdown);
            }
        }
        Ok(refused)
    }

    /// Setup fidelity bond for this maker.
    pub fn setup_fidelity_bond(&self, maker_address: &str) -> Result<FidelityProof, MakerError> {
        // One deposit and one change address for the whole setup, across
        // every pass, so a pass that starts over doesn't burn and watch new
        // ones.
        let mut deposit = None;
        let mut change = None;
        loop {
            if let Some(proof) =
                self.try_setup_fidelity_bond(maker_address, &mut deposit, &mut change)?
            {
                return Ok(proof);
            }
        }
    }

    /// One pass of [`Self::setup_fidelity_bond`]. `None` means a bond the
    /// backend refused needs another look, so setup starts over.
    /// `deposit` is the address the funds wait asks for, and `change` the one
    /// each bond attempt pays its change to, both allocated by the first pass
    /// that needs them.
    fn try_setup_fidelity_bond(
        &self,
        maker_address: &str,
        deposit: &mut Option<bitcoin::Address>,
        change: &mut Option<bitcoin::Address>,
    ) -> Result<Option<FidelityProof>, MakerError> {
        #[cfg(feature = "integration-test")]
        if self.behavior == super::handlers::MakerBehavior::FailFidelitySetup {
            return Err(MakerError::General("Test: fidelity bond setup failed"));
        }

        // Adopt any bond that was broadcast but not yet confirmed (e.g. the
        // maker shut down while waiting for confirmation) before deciding
        // whether a new bond is needed.
        let live_bond = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .has_live_fidelity_bond()
            .map_err(MakerError::Wallet)?;
        // A just-redeemed bond must not stay advertised while a new one confirms.
        if !live_bond {
            *lock_debug!(self.highest_fidelity_proof.write())
                .map_err(|_| MakerError::General("Failed to lock fidelity proof"))? = None;
        }
        let refused_bonds = self.finalize_pending_fidelity_bonds(live_bond)?;

        let highest_index = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .get_highest_fidelity_index()
            .map_err(MakerError::Wallet)?;

        if let Some(i) = highest_index {
            // Existing fidelity bond found
            let wallet_read = lock_debug!(self.wallet.read())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?;
            let bond = wallet_read
                .fidelity_bond(i)
                .map_err(|_| MakerError::General("fidelity bond index stale"))?
                .clone();
            let (current_height, tip_time) = wallet_read.chain_tip().map_err(MakerError::Wallet)?;
            let bond_value = wallet_read
                .calculate_bond_value(&bond, current_height, tip_time)
                .map_err(MakerError::Wallet)?
                .to_sat();
            drop(wallet_read);

            let highest_proof = lock_debug!(self.wallet.read())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?
                .generate_fidelity_proof(i, maker_address)
                .map_err(MakerError::Wallet)?;

            log::info!(
                "Highest bond at outpoint {} | index {} | Amount {:?} sats | Remaining Timelock: {:?} Blocks | Bond Value: {:?} sats",
                highest_proof.bond.outpoint,
                i,
                bond.amount.to_sat(),
                bond.lock_time
                    .to_consensus_u32()
                    .saturating_sub(current_height as u32),
                bond_value
            );

            *lock_debug!(self.highest_fidelity_proof.write())
                .map_err(|_| MakerError::General("Failed to lock fidelity proof"))? =
                Some(highest_proof);
        } else {
            // Need to create new fidelity bond
            log::info!("No active Fidelity Bonds found. Creating one.");

            let amount = Amount::from_sat(self.config.fidelity_amount);
            log::info!("Fidelity value chosen = {:?} sats", amount.to_sat());

            let current_height = lock_debug!(self.wallet.read())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?
                .blockchain
                .get_block_count()
                .map_err(MakerError::Wallet)?;
            let current_height = u32::try_from(current_height)
                .map_err(|_| MakerError::General("backend tip does not fit u32"))?;

            // Set locktime for test (950 blocks) or production
            #[cfg(feature = "integration-test")]
            let locktime = {
                use super::handlers::MakerBehavior;
                let offset = if self.behavior == MakerBehavior::InvalidFidelityTimelock {
                    log::warn!("Test behavior: using invalid (too short) fidelity timelock");
                    10
                } else {
                    950
                };
                let height = current_height
                    .checked_add(offset)
                    .ok_or(MakerError::General("fidelity locktime height overflows"))?;
                LockTime::from_height(height).map_err(WalletError::Locktime)?
            };
            #[cfg(not(feature = "integration-test"))]
            let locktime = {
                let height = self
                    .config
                    .fidelity_timelock
                    .checked_add(current_height)
                    .ok_or(MakerError::General("fidelity locktime height overflows"))?;
                LockTime::from_height(height).map_err(WalletError::Locktime)?
            };

            log::info!(
                "Fidelity timelock {:?} blocks",
                locktime.to_consensus_u32() - current_height
            );

            // Wait for funds and create fidelity bond
            const SYNC_INTERVAL: Duration = Duration::from_secs(10);
            // One address for the whole wait, so each retry doesn't burn a new one.
            let addr = match deposit {
                Some(addr) => addr.clone(),
                None => {
                    let addr = lock_debug!(self.wallet.write())
                        .map_err(|_| MakerError::General("Failed to lock wallet"))?
                        .get_next_external_address(AddressType::P2TR)
                        .map_err(MakerError::Wallet)?;
                    deposit.insert(addr).clone()
                }
            };

            while !self.shutdown.load(Ordering::Relaxed) {
                log::info!("Sync at:----setup_fidelity_bond----");
                lock_debug!(self.wallet.write())
                    .map_err(|_| MakerError::General("Failed to lock wallet"))?
                    .sync_and_save(&self.shutdown)
                    .map_err(MakerError::Wallet)?;

                // Re-planned after every sync: a refused bond may have reached
                // the backend, or its coins been freed, while funds were awaited.
                let plan = lock_debug!(self.wallet.read())
                    .map_err(|_| MakerError::General("Failed to lock wallet"))?
                    .plan_bond_replacement(&refused_bonds);
                let conflicts = match plan {
                    Ok(BondReplacement::Spend(coins)) => coins,
                    Ok(BondReplacement::Adopt(index)) => {
                        log::info!(
                            "[{}] Refused fidelity bond {} reached the backend; adopting it instead of creating one",
                            self.config.network_port,
                            index
                        );
                        return Ok(None);
                    }
                    other => {
                        log::warn!(
                            "[{}] Not creating a fidelity bond yet: {:?}. Next check in {} secs",
                            self.config.network_port,
                            other,
                            SYNC_INTERVAL.as_secs()
                        );
                        if !self.wait_for_shutdown(SYNC_INTERVAL) {
                            return Err(MakerError::Shutdown);
                        }
                        continue;
                    }
                };

                let mut wallet = lock_debug!(self.wallet.write())
                    .map_err(|_| MakerError::General("Failed to lock wallet"))?;
                let change_addr = match change {
                    Some(addr) => addr.clone(),
                    None => {
                        let addr = wallet
                            .get_next_internal_addresses(1, AddressType::P2TR)
                            .map_err(MakerError::Wallet)?
                            .remove(0);
                        change.insert(addr).clone()
                    }
                };
                let fidelity_result = wallet.create_fidelity_replacing(
                    amount,
                    locktime,
                    Some(maker_address),
                    self.config.fidelity_feerate,
                    &change_addr,
                    &conflicts,
                );
                drop(wallet);

                match fidelity_result {
                    Err(e) => {
                        if let WalletError::InsufficientFund {
                            available,
                            required,
                        } = e
                        {
                            log::warn!("Insufficient funds to create fidelity bond.");
                            // Bond change must also fund the first swap and stay at our minimum
                            // swap size, or the liquidity check right after keeps us off the market.
                            let (op_return_len, swap_feerate) = {
                                let wallet = lock_debug!(self.wallet.read())
                                    .map_err(|_| MakerError::General("Failed to lock wallet"))?;
                                let op_return = wallet
                                    .encode_fidelity_op_return(maker_address, locktime)
                                    .map_err(MakerError::Wallet)?;
                                let rate = match wallet
                                    .blockchain
                                    .estimate_feerate(FeePriority::Urgent)
                                {
                                    Ok(rate) if rate.is_finite() => rate.max(MIN_RELAY_FEE_RATE),
                                    other => {
                                        log::error!("Fee estimation for urgent priority failed, using the relay floor: {other:?}");
                                        MIN_RELAY_FEE_RATE
                                    }
                                };
                                (op_return.len() as u64, rate)
                            };
                            // Coin selection priced only the bond output and coins we hold. The tx
                            // also carries the OP_RETURN, P2TR change and the deposit as a P2TR input.
                            let unpriced_vsize = ((11 + op_return_len + 43) * 4 + 230).div_ceil(4);
                            let needed =
                                fee_at_rate_sats(unpriced_vsize, self.config.fidelity_feerate)
                                    .zip(funding_fee_policy_sats(1, 1, swap_feerate))
                                    .and_then(|(bond_fee, swap_fee)| {
                                        (required - available)
                                            .checked_add(bond_fee)?
                                            .checked_add(swap_fee)?
                                            .checked_add(min_swap_amount(&self.config))
                                    })
                                    .ok_or(MakerError::General(
                                        "Fee settings cannot price the fidelity funding amount",
                                    ))?;
                            log::info!(
                                "Send at least {:.8} BTC to {:?} (fidelity bond + fees + minimum swap liquidity) to be visible in the market",
                                Amount::from_sat(needed).to_btc(),
                                addr
                            );

                            log::info!("Next sync in {} secs", SYNC_INTERVAL.as_secs());
                            if !self.wait_for_shutdown(SYNC_INTERVAL) {
                                return Err(MakerError::Shutdown);
                            }
                        } else if !refused_bonds.is_empty() && is_broadcast_refusal(&e) {
                            // A refused bond may have confirmed after the coins
                            // were picked, so the backend refused the
                            // replacement as a conflict. Start over: setup
                            // adopts the bond, or replaces the new one. Other
                            // errors stop setup, as without refused bonds.
                            log::warn!(
                                "[{}] Fidelity bond creation failed: {:?}. Checking the refused bonds again in {} secs",
                                self.config.network_port,
                                e,
                                SYNC_INTERVAL.as_secs()
                            );
                            if !self.wait_for_shutdown(SYNC_INTERVAL) {
                                return Err(MakerError::Shutdown);
                            }
                            return Ok(None);
                        } else {
                            log::error!(
                                "[{}] Fidelity Bond Creation failed: {:?}",
                                self.config.network_port,
                                e
                            );
                            return Err(MakerError::Wallet(e));
                        }
                    }
                    Ok((index, txid)) => {
                        log::info!(
                            "[{}] Fidelity bond broadcast, waiting for confirmation: {}",
                            self.config.network_port,
                            txid
                        );
                        let conf_height = match self.wait_for_bond_confirmation(index) {
                            Ok(height) => height,
                            // The new bond left the mempool and the backend
                            // refuses it again: evicted, or a refused bond it
                            // conflicts with confirmed first. Start over:
                            // setup adopts that bond, or replaces both.
                            Err(MakerError::Wallet(WalletError::Fidelity(
                                e @ FidelityError::BondBroadcastRefused { .. },
                            ))) => {
                                log::warn!(
                                    "[{}] New fidelity bond {} was refused while awaiting confirmation: {}. Checking the refused bonds again",
                                    self.config.network_port,
                                    txid,
                                    e
                                );
                                return Ok(None);
                            }
                            Err(e) => return Err(e),
                        };

                        // Re-acquire write lock briefly to finalize
                        lock_debug!(self.wallet.write())
                            .map_err(|_| MakerError::General("Failed to lock wallet"))?
                            .update_fidelity_bond_conf_details(index, conf_height)
                            .map_err(MakerError::Wallet)?;

                        log::info!(
                            "[{}] Successfully created fidelity bond",
                            self.config.network_port
                        );
                        let highest_proof = lock_debug!(self.wallet.read())
                            .map_err(|_| MakerError::General("Failed to lock wallet"))?
                            .generate_fidelity_proof(index, maker_address)
                            .map_err(MakerError::Wallet)?;

                        // Locked only to write: held across the bond wait it blocks every reader.
                        *lock_debug!(self.highest_fidelity_proof.write())
                            .map_err(|_| MakerError::General("Failed to lock fidelity proof"))? =
                            Some(highest_proof);

                        log::info!("Sync at end:----setup_fidelity_bond----");
                        lock_debug!(self.wallet.write())
                            .map_err(|_| MakerError::General("Failed to lock wallet"))?
                            .sync_and_save(&self.shutdown)
                            .map_err(MakerError::Wallet)?;
                        break;
                    }
                }
            }
        }

        let proof = lock_debug!(self.highest_fidelity_proof.read())
            .map_err(|_| MakerError::General("Failed to lock fidelity proof"))?
            .clone();
        match proof {
            Some(proof) => Ok(Some(proof)),
            // A stop can land before or between the loop checks above: that is
            // a clean stop, not a missing bond.
            None if self.is_shutdown() => Err(MakerError::Shutdown),
            None => Err(MakerError::General("No fidelity proof after setup")),
        }
    }

    /// Check if maker has enough liquidity for swaps.
    pub fn check_swap_liquidity(&self) -> Result<(), MakerError> {
        const SYNC_INTERVAL: Duration = Duration::from_secs(10);

        #[cfg(feature = "integration-test")]
        if self.behavior == super::handlers::MakerBehavior::FailSwapLiquidityCheck {
            return Err(MakerError::General("Test: swap liquidity check failed"));
        }

        let addr = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .get_next_external_address(AddressType::P2TR)
            .map_err(MakerError::Wallet)?;

        // Fee settings no amount can pay would otherwise wait here forever.
        let min_required = min_swap_amount(&self.config);
        if min_required == u64::MAX {
            return Err(MakerError::General(UNPRICEABLE_FEES));
        }

        while !self.shutdown.load(Ordering::Relaxed) {
            log::info!("Sync at:----check_swap_liquidity----");
            lock_debug!(self.wallet.write())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?
                .sync_and_save(&self.shutdown)
                .map_err(MakerError::Wallet)?;

            let offer_max_size = lock_debug!(self.wallet.read())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?
                .store
                .offer_maxsize;

            if offer_max_size < min_required {
                log::warn!(
                    "Low Swap Liquidity | Min: {min_required} sats | Available: {offer_max_size} sats. Add funds to {addr:?}"
                );

                log::info!("Next sync in {} secs", SYNC_INTERVAL.as_secs());
                if !self.wait_for_shutdown(SYNC_INTERVAL) {
                    break;
                }
            } else {
                log::info!(
                    "Swap Liquidity: {offer_max_size} sats | Min: {min_required} sats | Listening for requests."
                );
                break;
            }
        }

        // Stopped while waiting: not set up, so `serve` must not go on as if it were.
        if self.is_shutdown() {
            return Err(MakerError::Shutdown);
        }
        Ok(())
    }

    /// Atomically release stale unfunded reservations and drain swaps requiring recovery.
    /// Returns swap data only for entries with on-chain recovery material.
    ///
    /// No recovery hold remains on return. A caller that runs recovery must keep new
    /// swaps off the ids itself, or use [`Self::drain_idle_swaps_for_recovery`].
    pub fn drain_idle_swaps(&self, timeout: Duration) -> Result<Vec<IdleSwapData>, MakerError> {
        let drained = self.drain_idle_swaps_for_recovery(timeout)?;
        Ok(drained.into_iter().map(|(idle, _)| idle).collect())
    }

    /// [`Self::drain_idle_swaps`], with a guard per swap that keeps its id refused
    /// at admission. Hold each guard until that swap's recovery ends.
    pub fn drain_idle_swaps_for_recovery(
        &self,
        timeout: Duration,
    ) -> Result<Vec<(IdleSwapData, RecoveringSwap)>, MakerError> {
        // Read before the lock: a chain round trip while holding `ongoing_swaps`
        // would stall every handler. A failure here must not kill the recovery
        // thread, so this cycle falls back to the idle timeout alone.
        let current_height = match self.get_current_height() {
            Ok(height) => Some(height),
            Err(e) => {
                log::warn!(
                    "[{}] Could not read height for refund deadlines: {:?}",
                    self.config.network_port,
                    e
                );
                None
            }
        };

        #[cfg(test)]
        if let Some(hook) = tests::BEFORE_DRAIN.take() {
            hook();
        }
        // Lock order: wallet, then `ongoing_swaps`. An entry and its reservation go
        // together, or a new admission of the id could lose its own reservation.
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let mut swaps =
            lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        let mut idle = Vec::new();

        // An unfunded swap holds no coins and nothing on-chain, so once idle it
        // is dropped without recovery.
        let unfunded_ids: Vec<String> = swaps
            .iter()
            .filter(|(_, state)| state.is_unfunded() && state.last_activity.elapsed() > timeout)
            .map(|(id, _)| id.clone())
            .collect();
        let mut freed = false;
        for id in &unfunded_ids {
            // Unwatched under the lock: once the claims are free, this could remove
            // the next owner's watches.
            if let Some(state) = swaps.remove(id) {
                for (outpoint, spk) in state.proof_watches {
                    self.unwatch_outpoint(outpoint, spk);
                }
            }
            // A swap can claim its coins just before its state stops reading as
            // unfunded; never leave that claim behind with the dropped entry.
            freed |= wallet.release_swap_locks(id, None);
            log::info!(
                "[{}] Released idle unfunded swap {}",
                self.config.network_port,
                id
            );
        }
        // Before the funded swaps leave memory: a failed save must not lose them.
        if freed {
            wallet.save_to_disk().map_err(MakerError::Wallet)?;
        }

        // Carries why each swap was drained: an operator reading "dropped connection"
        // for a taker that never dropped would go looking for the wrong fault.
        let stale_ids: Vec<(String, bool)> = swaps
            .iter()
            .filter_map(|(id, state)| {
                if state.outgoing_swapcoins.is_empty() {
                    return None;
                }
                let past_deadline = current_height.is_some_and(|height| {
                    past_refund_deadline(
                        state.negotiated.protocol,
                        state.negotiated.timelock,
                        state.funding_confirmation_height,
                        height,
                    )
                });
                (past_deadline || state.last_activity.elapsed() > timeout)
                    .then(|| (id.clone(), past_deadline))
            })
            .collect();

        for (id, past_deadline) in stale_ids {
            if past_deadline {
                log::warn!(
                    "[{}] Swap {} reached its refund deadline; recovering now",
                    self.config.network_port,
                    id
                );
            }
            if let Some(state) = swaps.remove(&id) {
                // Held under the swaps lock, so no admission sees the id free.
                let recovering = self.hold_recovering_id(&id);
                let data = IdleSwapData {
                    swap_id: id,
                    protocol: state.negotiated.protocol,
                    swap_amount_sat: state.negotiated.swap_amount.to_sat(),
                    incoming_swapcoins: state.incoming_swapcoins,
                    outgoing_swapcoins: state.outgoing_swapcoins,
                    funding_broadcast_txids: state.funding_broadcast_txids,
                };
                idle.push((data, recovering));
            }
        }

        Ok(idle)
    }

    /// Keeps `swap_id` refused at admission until the guard drops. Never fails: a
    /// poisoned lock must not cost a swap its recovery.
    pub(crate) fn hold_recovering_id(&self, swap_id: &str) -> RecoveringSwap {
        self.recovering_swaps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(swap_id.to_string());
        RecoveringSwap {
            recovering: self.recovering_swaps.clone(),
            swap_id: swap_id.to_string(),
        }
    }

    /// After a restart nothing in memory owns a reservation. Keep one only while
    /// saved swapcoins or a Lightning swap still points at it.
    pub(crate) fn release_orphan_reservations(&self) -> Result<(), MakerError> {
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let owned = wallet.swap_ids();
        let orphans: Vec<String> = wallet
            .store
            .swap_locks
            .keys()
            .filter(|id| !owned.contains(*id))
            .cloned()
            .collect();
        for id in &orphans {
            log::info!(
                "[{}] Releasing reservation of swap {}: nothing left owns it",
                self.config.network_port,
                id
            );
            // A replacement stopped midway: what it held leaves the wallet, as
            // a replaced output does, so no swap builds on it until mined.
            #[cfg(feature = "lightning")]
            if id.starts_with("ln-replace:") {
                for outpoint in wallet.store.swap_locks[id].outpoints.clone() {
                    wallet.retire_output(outpoint);
                }
            }
            wallet.release_swap_locks(id, None);
        }
        if !orphans.is_empty() {
            wallet.save_to_disk().map_err(MakerError::Wallet)?;
        }
        Ok(())
    }

    /// Remove a completed swap's entry from `ongoing_swaps`.
    pub fn remove_swap_state(&self, swap_id: &str) -> Result<(), MakerError> {
        lock_debug!(self.ongoing_swaps.lock())
            .map_err(|_| MakerError::MutexPossion)?
            .remove(swap_id);
        self.release_swap_reservation(swap_id)
    }

    /// Removes a completed swap's entry and counts the swap as settling until
    /// the guard drops, so a drain waits for its sweep and finalization.
    ///
    /// The count goes up under the same lock as the removal. A drain decides
    /// under that lock too, so it never sees the swap in neither place.
    pub(crate) fn begin_settling(&self, swap_id: &str) -> Result<SettlingSwap<'_>, MakerError> {
        let settling = {
            let mut swaps =
                lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
            swaps.remove(swap_id);
            self.settling_swaps.fetch_add(1, Ordering::SeqCst);
            SettlingSwap {
                count: &self.settling_swaps,
                last_settled: &self.last_settled,
            }
        };
        self.release_swap_reservation(swap_id)?;
        Ok(settling)
    }

    /// The swap is over; any reservation it still holds ends with it.
    fn release_swap_reservation(&self, swap_id: &str) -> Result<(), MakerError> {
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        if wallet.release_swap_locks(swap_id, None) {
            wallet.save_to_disk().map_err(MakerError::Wallet)?;
        }
        Ok(())
    }

    /// Starts a drain, as `maker-cli stop` does: new swaps are refused and the
    /// serve loop stops the server once the swaps in progress are done, or
    /// after [`DRAIN_LIMIT`]. The first request sets the deadline; later ones
    /// do not move it.
    pub fn start_drain(&self) {
        self.start_drain_within(DRAIN_LIMIT);
    }

    /// [`start_drain`](Self::start_drain) with a chosen limit.
    pub fn start_drain_within(&self, limit: Duration) {
        if self.drain_deadline.set(Instant::now() + limit).is_ok() {
            log::info!(
                "[{}] Stop requested: refusing new swaps, stopping once the swaps in progress finish or in {}s at the latest",
                self.config.network_port,
                limit.as_secs()
            );
        }
    }

    /// Whether a drain has started.
    pub fn is_draining(&self) -> bool {
        self.drain_deadline.get().is_some()
    }

    /// Stops the server if a drain is running and no swap is left, or its
    /// deadline has passed. Called by the serve loop, and once when `maker-cli
    /// stop` starts the drain before setup completes.
    ///
    /// Swaps in recovery and Lightning swaps are not counted: they are saved in
    /// the wallet, may wait on a timelock for hours, and the next start picks
    /// them up.
    ///
    /// Decides under the `ongoing_swaps` lock, which admission also holds when
    /// it checks for a drain, so a new swap cannot slip in after the decision.
    pub(crate) fn stop_if_drained(&self) -> Result<(), MakerError> {
        self.stop_if_drained_at(Instant::now())
    }

    /// [`stop_if_drained`](Self::stop_if_drained) as of `now`.
    fn stop_if_drained_at(&self, now: Instant) -> Result<(), MakerError> {
        let Some(deadline) = self.drain_deadline.get() else {
            return Ok(());
        };
        let swaps = lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        let left = swaps.len() + self.settling_swaps.load(Ordering::SeqCst);
        // A taker whose handover reply was lost retries and is answered from
        // the in-memory replay cache. Keep it alive for that retry.
        let replay_open = lock_debug!(self.last_settled.lock())
            .map_err(|_| MakerError::MutexPossion)?
            .is_some_and(|at| now.saturating_duration_since(at) < HANDOVER_REPLAY_GRACE);
        if left == 0 && replay_open && now < *deadline {
            return Ok(());
        }
        if left == 0 {
            log::info!(
                "[{}] No swaps left in progress, shutting down",
                self.config.network_port
            );
            self.shutdown.store(true, Ordering::SeqCst);
        } else if now >= *deadline {
            log::warn!(
                "[{}] Drain limit reached with {} swap(s) still in progress ({} running, {} settling), shutting down; recovery finishes them after the restart",
                self.config.network_port,
                left,
                swaps.len(),
                left - swaps.len()
            );
            self.shutdown.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    /// Refuses a new swap while a drain is running.
    fn refuse_if_draining(&self, swap_id: &str) -> Result<(), MakerError> {
        if !self.is_draining() {
            return Ok(());
        }
        log::info!(
            "[{}] Rejecting swap {}: the maker is stopping",
            self.config.network_port,
            swap_id
        );
        Err(MakerError::General(
            "Maker is stopping and takes no new swaps",
        ))
    }

    /// Check if any swaps are currently in progress.
    pub fn has_ongoing_swaps(&self) -> Result<bool, MakerError> {
        Ok(!lock_debug!(self.ongoing_swaps.lock())
            .map_err(|_| MakerError::MutexPossion)?
            .is_empty())
    }

    /// Whether `swap_id` is held in this maker's live swaps.
    #[cfg(feature = "integration-test")]
    pub fn has_ongoing_swap(&self, swap_id: &str) -> Result<bool, MakerError> {
        Ok(lock_debug!(self.ongoing_swaps.lock())
            .map_err(|_| MakerError::MutexPossion)?
            .contains_key(swap_id))
    }

    /// Outpoints this maker still holds reserved for in-flight swaps.
    #[cfg(feature = "integration-test")]
    pub fn reserved_inputs(&self) -> Result<usize, MakerError> {
        Ok(lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .reserved_inputs())
    }

    /// Whether this maker has an unfinished outgoing swapcoin for `swap_id`.
    #[cfg(feature = "integration-test")]
    pub fn has_unfinished_outgoing_swapcoin(&self, swap_id: &str) -> Result<bool, MakerError> {
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let (_, outgoing) = wallet.find_unfinished_swapcoins();
        Ok(outgoing
            .iter()
            .any(|coin| coin.swap_id.as_deref() == Some(swap_id)))
    }

    /// The signed outgoing contract txs of `swap_id`, so a test can publish
    /// one after the maker withheld it.
    #[cfg(feature = "integration-test")]
    pub fn outgoing_contract_txs(&self, swap_id: &str) -> Result<Vec<Transaction>, MakerError> {
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let (_, outgoing) = wallet.find_unfinished_swapcoins();
        Ok(outgoing
            .into_iter()
            .filter(|coin| coin.swap_id.as_deref() == Some(swap_id))
            .map(|coin| coin.contract_tx)
            .collect())
    }

    /// The stored funding txs of `swap_id`, so a test can publish one the
    /// maker never sent. A Taproot contract tx is its own funding.
    #[cfg(feature = "integration-test")]
    pub fn outgoing_funding_txs(&self, swap_id: &str) -> Result<Vec<Transaction>, MakerError> {
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let (_, outgoing) = wallet.find_unfinished_swapcoins();
        Ok(outgoing
            .into_iter()
            .filter(|coin| coin.swap_id.as_deref() == Some(swap_id))
            .filter_map(|coin| match coin.protocol {
                ProtocolVersion::Taproot => Some(coin.contract_tx),
                ProtocolVersion::Legacy => coin.funding_tx,
            })
            .collect())
    }

    /// Verify the deniability proof for a specific swap.
    pub fn verify_deniability(&self, swap_id: &str) -> Result<bool, std::io::Error> {
        lock_debug!(self.wallet.read())
            .map_err(|e| std::io::Error::other(format!("wallet lock poisoned: {e}")))?
            .verify_deniability(swap_id)
    }

    /// Plan this hop's forwarding at admission, on the forwardable amount:
    /// the declared amount minus the service fee and the sweep price of every
    /// incoming contract. Failures map to a liquidity rejection so the taker
    /// hears a refusal, not a dropped connection.
    fn plan_admission(&self, state: &ConnectionState) -> Result<Vec<SplitPlan>, MakerError> {
        let sweep_fee = sweep_fee_policy_sats(state.protocol, state.swap_feerate)
            .and_then(|per_contract| per_contract.checked_mul(state.incoming_count as u64))
            .ok_or(MakerError::General("Sweep fee arithmetic overflow"))?;
        let min_kept = swap_cost_floor(
            state.protocol,
            state.swap_feerate,
            state.incoming_count,
            state.max_input_budget,
        )
        .ok_or(MakerError::General("Swap floor cannot be priced"))?;
        // `min_kept` already covers the sweeps, so the subtraction cannot underflow.
        let forwardable = state
            .swap_amount
            .to_sat()
            .checked_sub(state.service_fee_sats)
            .filter(|kept| *kept >= min_kept)
            .ok_or(MakerError::General(
                "Swap amount below the minimum for its shape",
            ))?
            - sweep_fee;
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let shortfall = || MakerError::InsufficientLiquidity {
            available: wallet.plannable_balance(),
            required: Amount::from_sat(forwardable),
        };
        // Netting can push a split under the floor where fewer, larger splits
        // would pass, so retry one split fewer, re-planning from scratch.
        let mut max_splits = state.tx_count;
        loop {
            let mut plan = wallet
                .plan_funding(
                    Amount::from_sat(forwardable),
                    max_splits,
                    state.swap_feerate,
                    state.max_input_budget,
                    Some(state.service_fee_sats),
                    None,
                    None,
                    state.protocol,
                )
                .map_err(|e| {
                    log::warn!(
                        "[{}] Rejecting swap at admission: cannot fund {} sats forwardable: {:?}",
                        self.config.network_port,
                        forwardable,
                        e
                    );
                    match e {
                        WalletError::InsufficientFund { .. } => shortfall(),
                        other => MakerError::Wallet(other),
                    }
                })?;
            // Forwarding nets the taker-reimbursed fee out of each split; one
            // split the netting still pushes below the floor is a refusal.
            let priced: Vec<usize> = plan.iter().map(|split| split.utxos.len()).collect();
            match net_policy_fees(
                &mut plan,
                &priced,
                state.max_input_budget,
                state.swap_feerate,
                state.protocol,
            ) {
                Ok(()) => return Ok(plan),
                Err(_) if plan.len() > 1 => max_splits = plan.len() as u32 - 1,
                Err(e) => {
                    log::warn!(
                        "[{}] Rejecting swap at admission: policy netting failed: {:?}",
                        self.config.network_port,
                        e
                    );
                    return Err(shortfall());
                }
            }
        }
    }

    /// The funding plan frozen at admission. `amount` must equal the plan's
    /// pre-netting total: the frozen values plus each split's policy fee,
    /// derived from the plan shape at the negotiated rate. A missing or
    /// mismatched plan is a protocol error.
    fn frozen_funding_plan(
        &self,
        swap_id: &str,
        amount: Amount,
    ) -> Result<Vec<SplitPlan>, MakerError> {
        let swaps = lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        let state = swaps
            .get(swap_id)
            .filter(|state| !state.funding_plan.is_empty())
            .ok_or(MakerError::General("No frozen funding plan for this swap"))?;
        let mut gross = 0u64;
        for split in &state.funding_plan {
            let policy_fee = funding_fee_policy_sats(
                split.utxos.len(),
                state.negotiated.max_input_budget,
                state.negotiated.swap_feerate,
            )
            .ok_or(MakerError::General("Funding fee arithmetic overflow"))?;
            gross = gross
                .checked_add(policy_fee)
                .and_then(|total| total.checked_add(split.value.to_sat()))
                .ok_or(MakerError::General("Funding plan total overflow"))?;
        }
        if gross != amount.to_sat() {
            return Err(MakerError::General(
                "Requested amount does not match the frozen funding plan",
            ));
        }
        Ok(state.funding_plan.clone())
    }

    /// Claim the plan's coins, then build and sign one funding tx per split; a
    /// rebuild reuses the plan it claimed before. `gross` is the plan's
    /// pre-netting total. A build failure releases the whole reservation.
    fn execute_frozen_plan(
        &self,
        swap_id: &str,
        swap_start_time: Instant,
        plan: &[SplitPlan],
        gross: Amount,
        addresses: &[bitcoin::Address],
        feerate: f64,
    ) -> Result<(Vec<Transaction>, Vec<u32>, u64), MakerError> {
        // Malice hook: build every split at the relay floor while the taker
        // reimburses the negotiated rate; its real-fee check must catch the
        // shortfall.
        #[cfg(feature = "integration-test")]
        let feerate = if self.behavior() == MakerBehavior::UnderpayFundingFee {
            MIN_RELAY_FEE_RATE
        } else {
            feerate
        };

        // Coins are claimed only now, once the previous party's funding has
        // confirmed: an admission alone costs the taker nothing.
        let plan = {
            // Lock order: wallet, then `ongoing_swaps`. Both stay held through the
            // claim, so two passes cannot both claim, and the claim cannot land on
            // a drained or newer admission of this id.
            let mut wallet = lock_debug!(self.wallet.write())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?;
            let mut swaps =
                lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
            let state = own_admission(&mut swaps, swap_id, swap_start_time)?;
            // Once a swap has claimed coins, every later pass reuses exactly that
            // claim: some of its funding may be out, or a concurrent pass may be
            // building from it.
            let claimed = (!state.claimed_plan.is_empty()).then(|| state.claimed_plan.clone());
            let fresh = claimed.is_none();
            let inputs = |plan: &[SplitPlan]| -> Vec<OutPoint> {
                plan.iter()
                    .flat_map(|split| split.utxos.iter().copied())
                    .collect()
            };
            #[cfg(feature = "integration-test")]
            let stand_in = (self.behavior() == MakerBehavior::ForceReplan)
                .then(|| format!("{swap_id}-stand-in"));
            #[cfg(feature = "integration-test")]
            if let Some(key) = &stand_in {
                wallet.reserve_swap_locks(key, &inputs(plan));
            }
            let selected = if let Some(claimed) = claimed {
                let held = wallet.store.swap_locks.get(swap_id).is_some_and(|locks| {
                    inputs(&claimed)
                        .iter()
                        .all(|input| locks.outpoints.contains(input))
                });
                if held {
                    Ok(claimed)
                } else {
                    Err(MakerError::General(
                        "Funding was already built; refusing to fund from other coins",
                    ))
                }
            } else if wallet.claim_swap_inputs(swap_id, &inputs(plan)) {
                Ok(plan.to_vec())
            } else {
                let (terms, service_fee) = (&state.negotiated, state.service_fee_sats);
                replan_funding(&wallet, terms, service_fee, plan, gross).and_then(|replanned| {
                    if !wallet.claim_swap_inputs(swap_id, &inputs(&replanned)) {
                        return Err(MakerError::General(
                            "Re-planned funding inputs are not free",
                        ));
                    }
                    log::info!(
                        "[{}] Re-planned funding for swap {}: a planned coin went to another swap",
                        self.config.network_port,
                        swap_id
                    );
                    Ok(replanned)
                })
            };
            // Released before any error returns, or the stand-in leaks its coins.
            #[cfg(feature = "integration-test")]
            if let Some(key) = &stand_in {
                wallet.release_swap_locks(key, None);
            }
            let plan = selected?;
            if fresh {
                if let Err(e) = wallet.save_to_disk() {
                    wallet.release_swap_locks(swap_id, None);
                    return Err(MakerError::Wallet(e));
                }
                state.claimed_plan = plan.clone();
            }
            plan
        };
        #[cfg(feature = "integration-test")]
        if self.behavior() == MakerBehavior::AbandonFundingClaim {
            log::warn!(
                "[{}] Test behavior: abandoning the funding claim",
                self.config.network_port
            );
            return Err(MakerError::General("Test: abandoning the funding claim"));
        }

        #[cfg(test)]
        if let Some(hook) = tests::BEFORE_BUILD.take() {
            hook();
        }
        let mut funding_txes = Vec::with_capacity(plan.len());
        let mut payment_output_positions = Vec::with_capacity(plan.len());
        let mut total_miner_fee = 0u64;
        // One wallet lock per split, not per batch: holding it across one
        // RPC-and-sign per split stalls every other connection.
        for (split, address) in plan.iter().zip(addresses.iter()) {
            let executed = {
                let mut wallet = lock_debug!(self.wallet.write())
                    .map_err(|_| MakerError::General("Failed to lock wallet"))?;
                wallet.execute_funding_plan(
                    std::slice::from_ref(split),
                    std::slice::from_ref(address),
                    feerate,
                )
            };
            match executed {
                Ok(result) => {
                    total_miner_fee += result.total_miner_fee;
                    funding_txes.extend(result.funding_txes);
                    payment_output_positions.extend(result.payment_output_positions);
                }
                Err(e) => {
                    let mut wallet = lock_debug!(self.wallet.write())
                        .map_err(|_| MakerError::General("Failed to lock wallet"))?;
                    let mut swaps = lock_debug!(self.ongoing_swaps.lock())
                        .map_err(|_| MakerError::MutexPossion)?;
                    // A drain already dealt with this claim, and the id's
                    // reservation may now belong to a newer admission.
                    if let Ok(state) = own_admission(&mut swaps, swap_id, swap_start_time) {
                        // The claim is gone, so the next pass must claim afresh.
                        state.claimed_plan.clear();
                        // Persist it: `swap_locks` is restored from disk, so an
                        // unsaved release comes back as a stale reservation.
                        if wallet.release_swap_locks(swap_id, None) {
                            let _ = wallet.save_to_disk();
                        }
                    }
                    return Err(MakerError::Wallet(e));
                }
            }
        }
        Ok((funding_txes, payment_output_positions, total_miner_fee))
    }
    /// Injects a Lightning backend (tests only): lets integration tests run
    /// the full swap stack against a mock Lightning node.
    #[cfg(all(feature = "integration-test", feature = "lightning"))]
    pub fn set_lightning_backend(
        &mut self,
        backend: std::sync::Arc<dyn crate::lightning::LightningBackend>,
    ) {
        let router = super::lightning_handlers::LnEventRouter::new(std::sync::Arc::clone(&backend));
        // Mirror init: swaps restored before the backend existed still need
        // their mailboxes, or their settlement events would be dropped.
        if let Ok(swaps) = self.ln_swaps.lock() {
            for swap in swaps.values() {
                router.subscribe(swap.payment_hash);
            }
        }
        self.ln_router = Some(router);
        self.lightning = Some(backend);
    }

    /// Lightning swap terms for the offer, derived from the coinswap fee
    /// schedule and the node's live liquidity. `None` when no backend is
    /// configured (or the build has no lightning support), which keeps the
    /// field out of the offer entirely.
    #[cfg(not(feature = "lightning"))]
    fn lightning_offer(&self) -> Option<crate::protocol::lightning_messages::LightningOffer> {
        None
    }

    /// See the non-lightning variant.
    #[cfg(feature = "lightning")]
    fn lightning_offer(&self) -> Option<crate::protocol::lightning_messages::LightningOffer> {
        // Serve a recent answer if we have one: `get_config` is on the path
        // of every coinswap message, and recomputing means a gRPC call to
        // the sidecar each time. Capacity that goes stale within the window
        // only costs a later rejection, never safety — the funding and
        // payment steps fail closed on their own.
        if let Ok(cache) = lock_debug!(self.ln_offer_cache.lock()) {
            if let Some((computed_at, offer)) = cache.as_ref() {
                if computed_at.elapsed() < LN_OFFER_TTL {
                    return *offer;
                }
            }
        }
        let offer = self.compute_lightning_offer();
        if let Ok(mut cache) = lock_debug!(self.ln_offer_cache.lock()) {
            *cache = Some((Instant::now(), offer));
        }
        offer
    }

    /// Derives the Lightning offer from live node and wallet state.
    #[cfg(feature = "lightning")]
    fn compute_lightning_offer(
        &self,
    ) -> Option<crate::protocol::lightning_messages::LightningOffer> {
        let ln = self.lightning.as_ref()?;
        // Each direction draws on a different resource, so they are sized
        // separately from live channel state rather than from one balance.
        let channels = match ln.list_channels() {
            Ok(channels) => channels,
            Err(e) => {
                log::warn!("lightning channels unavailable, omitting LN offer: {e:?}");
                return None;
            }
        };
        // A wallet we cannot read means no on-chain capacity we can promise,
        // which disables swap-outs rather than advertising an unbounded one.
        let wallet_max = lock_debug!(self.wallet.read())
            .map(|w| w.store.offer_maxsize)
            .unwrap_or(0);
        let capacity = super::lightning_handlers::directional_limits(
            &channels,
            wallet_max,
            min_swap_amount(&self.config),
            self.config.base_fee,
            self.config.amount_relative_fee_pct,
        );
        if !capacity.swap_in && !capacity.swap_out {
            return None;
        }
        Some(crate::protocol::lightning_messages::LightningOffer {
            swap_in: capacity.swap_in,
            swap_out: capacity.swap_out,
            base_fee: self.config.base_fee,
            amount_relative_fee_pct: self.config.amount_relative_fee_pct,
            min_size: min_swap_amount(&self.config),
            max_swap_in: capacity.max_swap_in,
            max_swap_out: capacity.max_swap_out,
        })
    }
}

/// Live swaps split by whether they hold funding, each with its own cap.
/// Funded swaps cost a peer coins on-chain; unfunded admissions cost nothing,
/// so they must not be able to fill the funded swaps' cap.
struct LiveSwapCounts {
    funded: usize,
    unfunded: usize,
}

impl LiveSwapCounts {
    fn of(swaps: &HashMap<String, SwapState>) -> Self {
        let mut counts = LiveSwapCounts {
            funded: 0,
            unfunded: 0,
        };
        for state in swaps.values() {
            if state.phase == SwapPhase::Completed {
                continue;
            }
            if state.is_unfunded() {
                counts.unfunded += 1;
            } else {
                counts.funded += 1;
            }
        }
        counts
    }

    /// A new admission starts unfunded and will fund later, so it needs room
    /// under both caps.
    fn at_cap(&self) -> bool {
        self.funded >= MAX_CONCURRENT_SWAPS || self.unfunded >= MAX_UNFUNDED_ADMISSIONS
    }
}

/// The stored state of `swap_id`, if it is still the admission that began at
/// `swap_start_time`. A handler that outlived its admission must not act on a
/// newer one that reused the id.
fn own_admission<'a>(
    swaps: &'a mut HashMap<String, SwapState>,
    swap_id: &str,
    swap_start_time: Instant,
) -> Result<&'a mut SwapState, MakerError> {
    swaps
        .get_mut(swap_id)
        .filter(|stored| stored.swap_start_time == swap_start_time)
        .ok_or(MakerError::General(
            "Swap plan expired; the taker must send new SwapDetails",
        ))
}

/// True when a swap other than `except_swap_id` already holds one of `txids`,
/// whether it claimed them up front or carries them on a live swapcoin.
fn live_swap_holds(
    swaps: &HashMap<String, SwapState>,
    except_swap_id: &str,
    txids: &[Txid],
) -> bool {
    swaps.iter().any(|(id, state)| {
        id.as_str() != except_swap_id
            && (state
                .claimed_incoming_txids
                .iter()
                .any(|claimed| txids.contains(claimed))
                || state
                    .incoming_swapcoins
                    .iter()
                    .any(|sc| txids.contains(&sc.contract_tx.compute_txid()))
                || state
                    .outgoing_swapcoins
                    .iter()
                    .any(|sc| txids.contains(&sc.contract_tx.compute_txid())))
    })
}

/// True when Lightning swap `swap_id` is in `phase` both in memory and in the
/// wallet store. store_ln_swap writes the wallet before the map, so a stored
/// record in another phase is a newer state that has not reached memory yet.
#[cfg(feature = "lightning")]
fn ln_swap_in_phase(
    wallet: &Wallet,
    swaps: &HashMap<String, super::lightning_handlers::LnMakerSwap>,
    swap_id: &str,
    phase: super::lightning_handlers::LnMakerPhase,
) -> bool {
    swaps.get(swap_id).is_some_and(|swap| swap.phase == phase)
        && wallet
            .store
            .ln_maker_swaps
            .get(swap_id)
            .is_some_and(|record| record.phase == phase)
}

/// Writes a swap's refund bookkeeping beside its record, and returns what it
/// replaced so a failed save can put it back.
#[cfg(feature = "lightning")]
fn store_ln_refund(
    wallet: &mut Wallet,
    swap_id: &str,
    swap: &super::lightning_handlers::LnMakerSwap,
) -> Option<crate::wallet::LnRefundBroadcast> {
    match &swap.refund_bump {
        Some(refund) => wallet
            .store
            .ln_maker_refunds
            .insert(swap_id.to_string(), refund.clone()),
        None => wallet.store.ln_maker_refunds.remove(swap_id),
    }
}

/// Writes a swap, record and refund bookkeeping, to disk and then to the
/// swap map, with both locks held by the caller. A failed save puts the old
/// record back, so the wallet store still matches the map and the disk.
#[cfg(feature = "lightning")]
fn persist_ln_swap(
    wallet: &mut Wallet,
    swaps: &mut HashMap<String, super::lightning_handlers::LnMakerSwap>,
    swap_id: &str,
    swap: super::lightning_handlers::LnMakerSwap,
) -> Result<(), MakerError> {
    // Persist first, as store_ln_swap does: the caller's next step may be
    // a payment, and a crash after it must still find this record.
    let previous = wallet
        .store
        .ln_maker_swaps
        .insert(swap_id.to_string(), swap.to_record());
    let previous_refund = store_ln_refund(wallet, swap_id, &swap);
    if let Err(e) = wallet.save_to_disk() {
        // Put the old record back, so the swap can still be refused or
        // expired.
        if let Some(previous) = previous {
            wallet
                .store
                .ln_maker_swaps
                .insert(swap_id.to_string(), previous);
        }
        match previous_refund {
            Some(refund) => wallet
                .store
                .ln_maker_refunds
                .insert(swap_id.to_string(), refund),
            None => wallet.store.ln_maker_refunds.remove(swap_id),
        };
        return Err(MakerError::Wallet(e));
    }
    swaps.insert(swap_id.to_string(), swap);
    Ok(())
}

impl MakerTrait for MakerServer {
    fn network_port(&self) -> u16 {
        self.config.network_port
    }

    fn get_tweakable_keypair(
        &self,
    ) -> Result<(bitcoin::secp256k1::SecretKey, PublicKey, ChainCode), MakerError> {
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        wallet.get_tweakable_keypair().map_err(MakerError::Wallet)
    }

    fn sign_session_id(
        &self,
        session_id: &bip324::SessionId,
    ) -> bitcoin::secp256k1::ecdsa::Signature {
        self.session_signer.sign(session_id)
    }

    fn get_fidelity_proof(&self) -> Result<FidelityProof, MakerError> {
        let proof = lock_debug!(self.highest_fidelity_proof.read())
            .map_err(|_| MakerError::General("Failed to lock fidelity proof"))?;
        proof
            .clone()
            .ok_or(MakerError::General("No fidelity proof available"))
    }

    fn required_hello_features(&self) -> Vec<String> {
        self.config.require_features.clone()
    }

    fn get_config(&self) -> MakerConfig {
        MakerConfig {
            base_fee: self.config.base_fee,
            amount_relative_fee_pct: self.config.amount_relative_fee_pct,
            time_relative_fee_pct: self.config.time_relative_fee_pct,
            min_swap_amount: min_swap_amount(&self.config),
            max_swap_amount: lock_debug!(self.wallet.read())
                .map(|w| w.store.offer_maxsize)
                .unwrap_or(u64::MAX),
            required_confirms: self.config.required_confirms,
            require_features: self.config.require_features.clone(),
            name: self.config.name.clone(),
        }
    }

    fn lightning_offer(&self) -> Option<crate::protocol::lightning_messages::LightningOffer> {
        MakerServer::lightning_offer(self)
    }

    fn validate_swap_parameters(&self, details: &SwapDetails) -> Result<u16, MakerError> {
        use super::handlers::offset_meets_reaction_time;

        let config = self.get_config();

        // Zero knobs are meaningless: no splits to build, no inputs to price.
        if details.tx_count == 0 {
            return Err(MakerError::General("Transaction count must be non-zero"));
        }
        if details.max_input_budget == 0 {
            return Err(MakerError::General("Input budget must be non-zero"));
        }
        // These counts drive peer-controlled allocation and keygen downstream.
        if details.tx_count > MAX_TX_COUNT {
            return Err(MakerError::General(
                "Transaction count above the protocol maximum",
            ));
        }
        if details.max_input_budget > MAX_TX_COUNT {
            return Err(MakerError::General(
                "Input budget above the protocol maximum",
            ));
        }
        // The declared incoming count is exact and drives the sweep-fee math.
        if details.incoming_count == 0 || details.incoming_count > MAX_TX_COUNT {
            return Err(MakerError::General(
                "Incoming count outside the protocol bounds",
            ));
        }
        // Below the relay floor none of the swap's transactions propagate.
        if details.feerate < MIN_RELAY_FEE_RATE as u64 {
            return Err(MakerError::General("Swap feerate below the relay floor"));
        }

        let protocol = details
            .protocol()
            .ok_or(MakerError::General("Swap details pin no on-chain protocol"))?;

        // Check amount is within bounds
        let amount_sat = details.amount.to_sat();
        // Every incoming contract must be worth recovering at the swap feerate.
        let contract_floor = min_contract_value_sats(protocol, details.feerate as f64)
            .ok_or(MakerError::General("Contract floor cannot be priced"))?;
        if amount_sat < contract_floor.saturating_mul(details.incoming_count as u64) {
            return Err(MakerError::General(
                "Swap amount below the incoming contract floor",
            ));
        }
        if amount_sat > config.max_swap_amount {
            return Err(MakerError::General("Swap amount above maximum"));
        }

        // Check timelock bounds and work out how long the funds stay locked.
        let locked_blocks = if protocol == ProtocolVersion::Legacy {
            if details.timelock < MIN_CONTRACT_REACTION_TIME as u32 {
                log::warn!(
                    "Legacy timelock {} is below minimum reaction time {}",
                    details.timelock,
                    MIN_CONTRACT_REACTION_TIME
                );
                return Err(MakerError::General(
                    "Legacy timelock is below minimum reaction time",
                ));
            }
            details.timelock
        } else {
            // From 500,000,000 up, a locktime is a timestamp, not a height.
            LockTime::from_height(details.timelock)
                .map_err(|_| MakerError::General("Taproot timelock is not a block height"))?;
            if details.refund_locktime_offset > MAX_TAPROOT_REFUND_OFFSET {
                return Err(MakerError::General(
                    "Taproot refund locktime offset above maximum",
                ));
            }
            let current_height = self.get_current_height()?;
            if details.timelock.saturating_add(REFUND_LOCKTIME_STEP as u32)
                < current_height.saturating_add(MIN_CONTRACT_REACTION_TIME as u32)
            {
                log::error!(
                    "Taproot timelock {} leaves less than {} blocks of reaction time at height {}",
                    details.timelock,
                    MIN_CONTRACT_REACTION_TIME,
                    current_height
                );
                return Err(MakerError::General(
                    "Taproot timelock leaves too little contract reaction time",
                ));
            }
            if !offset_meets_reaction_time(details.refund_locktime_offset) {
                log::error!(
                    "Taproot refund locktime offset {} is below minimum reaction time {}",
                    details.refund_locktime_offset,
                    MIN_CONTRACT_REACTION_TIME
                );
                return Err(MakerError::General(
                    "Taproot refund locktime offset is below minimum reaction time",
                ));
            }
            // A resend of admitted terms is exempt, or a reorg that lowers our tip
            // would refuse a live swap. Storage checks again if that swap is gone.
            if timelock_exceeds_priced_offset(
                details.timelock,
                details.refund_locktime_offset,
                current_height,
            ) && !lock_debug!(self.ongoing_swaps.lock())?
                .get(&details.id)
                .is_some_and(|swap| {
                    swap.negotiated.timelock == details.timelock
                        && swap.negotiated.refund_locktime_offset == details.refund_locktime_offset
                })
            {
                return Err(MakerError::General(
                    "Taproot timelock exceeds the priced refund offset",
                ));
            }
            // Price off the offset, not `timelock - current_height`: our own tip moves
            // while we negotiate, which would price the same swap differently each run.
            details.refund_locktime_offset as u32
        };

        if locked_blocks == 0 || locked_blocks > u16::MAX as u32 {
            return Err(MakerError::General("Swap timelock out of range"));
        }

        Ok(locked_blocks as u16)
    }

    fn calculate_swap_fee(&self, amount: Amount, timelock: u32) -> Amount {
        let total_fee = self.config.base_fee as f64
            + (amount.to_sat() as f64 * self.config.amount_relative_fee_pct) / 100.00
            + (amount.to_sat() as f64 * timelock as f64 * self.config.time_relative_fee_pct)
                / 100.00;
        Amount::from_sat(total_fee.ceil() as u64)
    }

    fn network(&self) -> Network {
        self.config.network
    }

    fn is_watchtower_alive(&self) -> bool {
        self.watch_service.is_alive()
    }

    fn create_admitted_funding_transactions(
        &self,
        swap_id: &str,
        swap_start_time: Instant,
        amount: Amount,
        addresses: &[bitcoin::Address],
        feerate: f64,
    ) -> Result<(Vec<Transaction>, Vec<u32>), MakerError> {
        let plan = self.frozen_funding_plan(swap_id, amount)?;

        // Malice hooks: tamper with the frozen plan's values after
        // verification, so the taker's exact checks are what catch it.
        #[cfg(feature = "integration-test")]
        let plan = match self.behavior() {
            MakerBehavior::FeeSkimming => {
                let mut skimmed = plan;
                skimmed[0].value = Amount::from_sat(skimmed[0].value.to_sat() - 1);
                skimmed
            }
            MakerBehavior::UnderfundTaprootContract => {
                // Keep the reported shape; fund only 10_000 sats in total.
                let mut underfunded = plan;
                let per_split = Amount::from_sat(10_000 / underfunded.len() as u64);
                for split in &mut underfunded {
                    split.value = per_split;
                }
                underfunded
            }
            _ => plan,
        };

        let (funding_txes, payment_output_positions, _) =
            self.execute_frozen_plan(swap_id, swap_start_time, &plan, amount, addresses, feerate)?;
        Ok((funding_txes, payment_output_positions))
    }

    fn get_current_height(&self) -> Result<u32, MakerError> {
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        wallet
            .blockchain
            .get_block_count()
            .map(|h| h as u32)
            .map_err(MakerError::Wallet)
    }

    /// Waits on a fresh backend connection so no wallet lock is held for the
    /// wait's duration; the shared wait bounds arrival and confirmation.
    fn wait_for_admitted_txs(
        &self,
        swap_id: &str,
        swap_start_time: Instant,
        txids: &[bitcoin::Txid],
        required_confirms: u32,
    ) -> Result<(), MakerError> {
        log::info!(
            "[{}] Waiting for {} confirmation(s) on tx batch of {}",
            self.config.network_port,
            required_confirms,
            txids.len()
        );
        let chain = self.backend.connect().map_err(MakerError::Wallet)?;
        // The wait can outlast the idle-drain timeout, so the per-poll hook
        // refreshes this swap's stored activity: a live handler never drains.
        // If the swap is gone or its id was admitted anew, the wait stops.
        let keep_alive = || {
            if let Ok(mut swaps) = lock_debug!(self.ongoing_swaps.lock()) {
                if let Ok(state) = own_admission(&mut swaps, swap_id, swap_start_time) {
                    state.last_activity = Instant::now();
                    return false;
                }
            }
            true
        };
        crate::wallet::wait_for_tx_confirmation(
            &chain,
            txids,
            required_confirms,
            crate::utill::TX_BROADCAST_TIMEOUT,
            Some(&self.shutdown),
            Some(&keep_alive),
        )
        .map_err(MakerError::Wallet)?;
        Ok(())
    }

    fn begin_funding(&self, swap_id: &str) -> Result<FundingGuard<'_>, MakerError> {
        FundingGuard::acquire(&self.funding_in_progress, swap_id)
    }

    fn broadcast_transaction(&self, tx: &Transaction) -> Result<bitcoin::Txid, MakerError> {
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;

        wallet.send_tx(tx).map_err(MakerError::Wallet)
    }

    fn screen_funding_tx(&self, tx: &Transaction) -> Result<(), MakerError> {
        if !self.config.check_blocklist {
            return Ok(());
        }

        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        crate::blocklist::screen_funding_tx(&self.data_dir, self.config.network, &wallet, tx)
            .map_err(MakerError::Blocklist)
    }

    fn is_transaction_known(&self, txid: &Txid) -> Result<bool, MakerError> {
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        // A failed query must surface as an error, never as "not known".
        Ok(!wallet
            .blockchain
            .is_tx_unknown(txid)
            .map_err(MakerError::Wallet)?)
    }

    fn record_funding_broadcast(&self, swap_id: &str, txid: &Txid) -> Result<(), MakerError> {
        let mut swaps =
            lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        let state = swaps
            .get_mut(swap_id)
            .ok_or(MakerError::General("No stored state for this swap"))?;
        // Reconnects re-run the broadcast loop; one entry per txid, not per send.
        if !state.funding_broadcast_txids.contains(txid) {
            state.funding_broadcast_txids.push(*txid);
        }
        // Each proved send is activity: a long batch must not read as idle.
        state.last_activity = Instant::now();
        // Broadcast accepted is a proved outcome, so this tx's reserved inputs
        // are released. Legacy keeps its funding txs in `pending_funding_txes`
        // until the batch is sent; Taproot's contract tx is the funding tx.
        let funding_tx = match state.negotiated.protocol {
            ProtocolVersion::Legacy => state
                .pending_funding_txes
                .iter()
                .find(|tx| tx.compute_txid() == *txid),
            ProtocolVersion::Taproot => state
                .outgoing_swapcoins
                .iter()
                .map(|sc| &sc.contract_tx)
                .find(|tx| tx.compute_txid() == *txid),
        };
        let spent_inputs: Vec<OutPoint> = funding_tx
            .map(|tx| tx.input.iter().map(|i| i.previous_output).collect())
            .unwrap_or_default();
        drop(swaps);
        if !spent_inputs.is_empty() {
            let mut wallet = lock_debug!(self.wallet.write())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?;
            if wallet.release_swap_locks(swap_id, Some(&spent_inputs)) {
                wallet.save_to_disk().map_err(MakerError::Wallet)?;
            }
        }
        Ok(())
    }

    fn contract_output_unspent(&self, outpoint: &OutPoint) -> Result<bool, MakerError> {
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        Ok(wallet
            .blockchain
            .get_tx_out(&outpoint.txid, outpoint.vout, None)
            .map_err(MakerError::Wallet)?
            .is_some())
    }

    fn contract_txid_seen(&self, txid: &Txid, except_swap_id: &str) -> Result<bool, MakerError> {
        let swaps = lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        let live_hit = live_swap_holds(&swaps, except_swap_id, &[*txid]);
        drop(swaps);
        if live_hit {
            return Ok(true);
        }
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        // A reconnecting taker replays this swap's own persisted contracts;
        // only another swap's swapcoin makes the txid a replay.
        let txid_string = txid.to_string();
        if let Some(swapcoin) = wallet.find_incoming_swapcoin(&txid_string) {
            return Ok(swapcoin.swap_id.as_deref() != Some(except_swap_id));
        }
        if wallet
            .outgoing_keys_for_swap(except_swap_id)
            .contains(&txid_string)
        {
            return Ok(false);
        }
        Ok(wallet
            .outgoing_contract_outpoints(None)
            .into_iter()
            .any(|(outpoint, _)| outpoint.txid == *txid))
    }

    fn claim_admitted_contract_txids(
        &self,
        swap_id: &str,
        swap_start_time: Instant,
        txids: &[Txid],
    ) -> Result<(), MakerError> {
        let mut swaps =
            lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        let claimed_elsewhere = live_swap_holds(&swaps, swap_id, txids);
        if claimed_elsewhere {
            return Err(MakerError::General("Contract txid already in use"));
        }
        let state = own_admission(&mut swaps, swap_id, swap_start_time)?;
        // A retry re-sends the same contracts. A different list would drop the
        // first claim while its handler still holds those contracts, freeing
        // them for another swap to claim.
        if !state.claimed_incoming_txids.is_empty() && state.claimed_incoming_txids != txids {
            return Err(MakerError::General("Contract txids differ from the claim"));
        }
        state.claimed_incoming_txids = txids.to_vec();
        state.last_activity = Instant::now();
        Ok(())
    }

    fn claim_incoming_funding_outpoints(
        &self,
        swap_id: &str,
        swap_start_time: Instant,
        outpoints: &[OutPoint],
    ) -> Result<(), MakerError> {
        let requested: HashSet<OutPoint> = outpoints.iter().copied().collect();
        if requested.len() != outpoints.len() {
            return Err(MakerError::General("Duplicate funding outpoint"));
        }
        // Lock order: wallet, then `ongoing_swaps`. Both stay held to the end, so
        // a swap cannot move from memory to disk between the two checks.
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let mut swaps =
            lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        let claimed_elsewhere = wallet.other_swap_spends_outpoint(swap_id, &requested)
            || swaps.iter().any(|(id, state)| {
                id.as_str() != swap_id
                    && state
                        .claimed_incoming_outpoints
                        .iter()
                        .chain(
                            state
                                .incoming_swapcoins
                                .iter()
                                .filter_map(|sc| sc.contract_tx.input.first())
                                .map(|input| &input.previous_output),
                        )
                        .any(|outpoint| requested.contains(outpoint))
            });
        if claimed_elsewhere {
            return Err(MakerError::General("Funding outpoint already in use"));
        }
        let state = own_admission(&mut swaps, swap_id, swap_start_time)?;
        // As with the txids, a retry must not swap out what it first claimed.
        if !state.claimed_incoming_outpoints.is_empty()
            && state.claimed_incoming_outpoints != outpoints
        {
            return Err(MakerError::General(
                "Funding outpoints differ from the claim",
            ));
        }
        state.claimed_incoming_outpoints = outpoints.to_vec();
        state.last_activity = Instant::now();
        Ok(())
    }

    fn register_proof_watches(
        &self,
        swap_id: &str,
        swap_start_time: Instant,
        incoming: &[IncomingSwapCoin],
    ) -> Result<(), MakerError> {
        // Held throughout, so a drain sees every watch registered here or none.
        let mut swaps =
            lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        let state = own_admission(&mut swaps, swap_id, swap_start_time)?;
        for coin in incoming {
            let txid = coin.contract_tx.compute_txid();
            let mut watches: Vec<_> = (0..)
                .zip(&coin.contract_tx.output)
                .map(|(vout, txout)| (OutPoint::new(txid, vout), txout.script_pubkey.clone()))
                .collect();
            watches.push(funding_watch(coin).ok_or(MakerError::General(
                "Incoming swapcoin has no funding watch",
            ))?);
            for watch in watches {
                self.register_watch_outpoint(watch.0, watch.1.clone())?;
                // A retried proof registers the same watches again.
                if !state.proof_watches.contains(&watch) {
                    state.proof_watches.push(watch);
                }
            }
        }
        Ok(())
    }

    fn release_unverified_claims(
        &self,
        swap_id: &str,
        swap_start_time: Instant,
    ) -> Result<(), MakerError> {
        let mut swaps =
            lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        // Incoming coins are stored only once a proof has passed, and the swap
        // built on that proof still needs its claims.
        if let Some(state) = swaps.get_mut(swap_id).filter(|stored| {
            stored.swap_start_time == swap_start_time && stored.incoming_swapcoins.is_empty()
        }) {
            // Unwatched before the claims are free, or this could remove the next
            // owner's watches.
            for (outpoint, spk) in state.proof_watches.drain(..) {
                self.unwatch_outpoint(outpoint, spk);
            }
            state.claimed_incoming_outpoints.clear();
            state.claimed_incoming_txids.clear();
            // The next proof may name other funding, with its own refund deadline.
            state.funding_confirmation_height = None;
        }
        Ok(())
    }

    fn save_incoming_swapcoin(
        &self,
        swapcoin: &crate::wallet::swapcoin::IncomingSwapCoin,
    ) -> Result<(), MakerError> {
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        wallet.add_incoming_swapcoin(swapcoin);
        wallet.save_to_disk().map_err(MakerError::Wallet)
    }

    fn save_outgoing_swapcoin(
        &self,
        swapcoin: &crate::wallet::swapcoin::OutgoingSwapCoin,
    ) -> Result<(), MakerError> {
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        wallet.add_outgoing_swapcoin(swapcoin);
        wallet.save_to_disk().map_err(MakerError::Wallet)
    }

    fn save_funding_batch(
        &self,
        swap_id: &str,
        expected_start_time: Instant,
        incoming: &[IncomingSwapCoin],
        outgoing: &[OutgoingSwapCoin],
    ) -> Result<(), MakerError> {
        // Lock order: wallet, then `ongoing_swaps`. Both stay held through the
        // save, so a drain cannot free the claims before the wallet holds them.
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let mut swaps =
            lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        let stored = own_admission(&mut swaps, swap_id, expected_start_time)?;
        let incoming_txs = || incoming.iter().map(|sc| &sc.contract_tx);
        let holds_txids = incoming_txs()
            .map(Transaction::compute_txid)
            .eq(stored.claimed_incoming_txids.iter().copied());
        // Only Legacy claims outpoints: a Taproot contract tx is itself the funding.
        let holds_outpoints = stored.negotiated.protocol != ProtocolVersion::Legacy
            || incoming_txs()
                .flat_map(|tx| &tx.input)
                .map(|input| input.previous_output)
                .eq(stored.claimed_incoming_outpoints.iter().copied());
        if !holds_txids || !holds_outpoints {
            return Err(MakerError::General(
                "Swap no longer holds its incoming funding",
            ));
        }
        #[cfg(test)]
        if let Some(hook) = tests::BEFORE_BATCH_WRITE.take() {
            hook();
        }
        wallet
            .save_funding_batch(incoming, outgoing)
            .map_err(MakerError::Wallet)?;
        // The handler still has work to do; the drain must not read this as idle.
        stored.last_activity = Instant::now();
        Ok(())
    }

    fn restart_funding_grace(&self, swap_id: &str) -> Result<(), MakerError> {
        lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .restart_funding_grace(swap_id)
            .map_err(MakerError::Wallet)
    }

    fn register_watch_outpoint(
        &self,
        outpoint: OutPoint,
        script_pubkey: bitcoin::ScriptBuf,
    ) -> Result<(), MakerError> {
        self.watch_service
            .register_watch_request(outpoint, script_pubkey)
            .map_err(|e| {
                log::error!("watch registration for {outpoint} failed (watcher gone): {e}");
                MakerError::General("watchtower registration failed, aborting swap")
            })
    }

    fn unwatch_outpoint(&self, outpoint: OutPoint, script_pubkey: bitcoin::ScriptBuf) {
        if let Err(e) = self.watch_service.unwatch(outpoint, script_pubkey) {
            log::error!("unwatch for {outpoint} failed (watcher gone): {e}");
        }
    }

    fn sync_and_save_wallet(&self) -> Result<(), MakerError> {
        lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .sync_and_save(&self.shutdown)
            .map_err(MakerError::Wallet)
    }

    fn get_raw_transaction(&self, txid: &bitcoin::Txid) -> Result<Transaction, MakerError> {
        let chain = self.backend.connect().map_err(MakerError::Wallet)?;
        let transaction = chain
            .get_raw_transaction(txid, None)
            .map_err(MakerError::Wallet)?;
        if transaction.compute_txid() != *txid {
            return Err(MakerError::General(
                "backend returned an unexpected transaction",
            ));
        }
        Ok(transaction)
    }

    fn sweep_incoming_swapcoins(
        &self,
        incoming_swapcoins: &[IncomingSwapCoin],
    ) -> Result<RecoveryOutcome, MakerError> {
        #[cfg(feature = "integration-test")]
        if self.behavior() == MakerBehavior::FailSweep {
            return Err(MakerError::General("Test: sweep failed"));
        }
        log::info!(
            "[{}] Sweeping coins after successful swap",
            self.config.network_port
        );

        // Sweep all completed incoming swapcoins. The sweep takes the lock itself and
        // drops it across its waits, so a stuck tx cannot wedge the wallet.
        let chain = self.backend.connect().map_err(MakerError::Wallet)?;
        let contract_txids = incoming_swapcoins
            .iter()
            .map(|swapcoin| swapcoin.contract_tx.compute_txid())
            .collect();
        let sweep_outcome = Wallet::sweep_incoming_swapcoins_for_role(
            &self.wallet,
            &chain,
            &self.shutdown,
            Some(&contract_txids),
            SwapRole::Maker,
        )
        .map_err(MakerError::Wallet)?;

        if !sweep_outcome.is_empty() {
            log::info!(
                "[{}] Successfully swept {} incoming swap coins",
                self.config.network_port,
                sweep_outcome.resolved.len(),
            );
        }

        // Sync and save wallet state
        log::info!(
            "[{}] Sync at:----sweep_incoming_swapcoins----",
            self.config.network_port
        );
        lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .sync_and_save(&self.shutdown)
            .map_err(MakerError::Wallet)?;

        Ok(sweep_outcome)
    }

    fn finalize_successful_swap(
        &self,
        swap_id: &str,
        expected_outgoing: usize,
    ) -> Result<(), MakerError> {
        let outgoing_keys = {
            let wallet = lock_debug!(self.wallet.read())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?;
            let outgoing_keys = wallet.outgoing_keys_for_swap(swap_id);
            if outgoing_keys.len() != expected_outgoing {
                return Err(MakerError::General(
                    "persisted outgoing swapcoin count does not match completed swap",
                ));
            }
            outgoing_keys
        };

        {
            let mut wallet = lock_debug!(self.wallet.write())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?;
            wallet
                .remove_swap_coins_and_save(swap_id, false, true)
                .map_err(MakerError::Wallet)?;
        }

        log::info!(
            "[{}] Finalized successful swap {} and removed {} outgoing swapcoin(s)",
            self.config.network_port,
            swap_id,
            outgoing_keys.len()
        );
        Ok(())
    }

    fn store_admission_state(
        &self,
        swap_id: &str,
        state: &ConnectionState,
        admission: bool,
    ) -> Result<(Instant, Vec<SplitPlan>), MakerError> {
        // Plan before taking the swaps lock for the write: the pool snapshot,
        // the planner's sort and the policy netting are the expensive part, and
        // the wallet read lock is shared. Cheap rejections come first: a fresh
        // swap id costs the sender nothing, so the cap is enforced before any
        // planning runs.
        let mut timelock_refusal = None;
        let planned = if admission {
            let known = lock_debug!(self.ongoing_swaps.lock())?.contains_key(swap_id);
            if known {
                None
            } else {
                self.refuse_if_draining(swap_id)?;
                // After a restart `ongoing_swaps` is empty, so a replayed
                // SwapDetails for a swap still open on disk would re-admit and
                // double-fund it. The open swap is recovered, never re-admitted.
                let persisted_open = lock_debug!(self.wallet.read())
                    .map_err(|_| MakerError::General("Failed to lock wallet"))?
                    .swap_ids()
                    .contains(swap_id);
                if persisted_open {
                    log::warn!(
                        "[{}] Rejecting SwapDetails for {}: swap id belongs to an unfinished swap on disk",
                        self.config.network_port,
                        swap_id,
                    );
                    return Err(MakerError::General("Swap id belongs to an unfinished swap"));
                }
                let counts = LiveSwapCounts::of(&*lock_debug!(self.ongoing_swaps.lock())?);
                if counts.at_cap() {
                    log::warn!(
                        "[{}] Rejecting swap {}: {} funded (cap {}), {} unfunded (cap {})",
                        self.config.network_port,
                        swap_id,
                        counts.funded,
                        MAX_CONCURRENT_SWAPS,
                        counts.unfunded,
                        MAX_UNFUNDED_ADMISSIONS,
                    );
                    return Err(MakerError::TooManySwaps);
                }
                // Validation exempts a resend of a live swap. If that swap expired
                // since, this is a new admission and the bound applies.
                if state.protocol == ProtocolVersion::Taproot {
                    timelock_refusal = match self.get_current_height() {
                        Ok(tip) => timelock_exceeds_priced_offset(
                            state.timelock,
                            state.refund_locktime_offset,
                            tip,
                        )
                        .then_some(MakerError::General(
                            "Taproot timelock exceeds the priced refund offset",
                        )),
                        Err(e) => Some(e),
                    };
                }
                if timelock_refusal.is_some() {
                    None
                } else {
                    Some(self.plan_admission(state)?)
                }
            }
        } else {
            None
        };
        #[cfg(test)]
        if let Some(hook) = tests::AFTER_PLANNING.take() {
            hook(self, swap_id);
        }

        // Lock order: wallet, then `ongoing_swaps`. A new admission holds both to
        // the end, so no funding batch can be saved between its check and insert.
        let wallet = if planned.is_some() {
            Some(
                lock_debug!(self.wallet.read())
                    .map_err(|_| MakerError::General("Failed to lock wallet"))?,
            )
        } else {
            None
        };
        let mut swaps = lock_debug!(self.ongoing_swaps.lock())?;

        // A resent SwapDetails for a live swap is a reconnect after a dropped
        // connection: identical parameters just refresh the idle timer, while
        // different ones must never overwrite the stored swap.
        if admission && swaps.contains_key(swap_id) {
            let swap_state = swaps
                .get_mut(swap_id)
                .expect("entry exists under this lock");
            let mismatched = swap_state.negotiated != NegotiatedTerms::from(state);
            if !mismatched {
                swap_state.last_activity = Instant::now();
            }
            let admitted = (swap_state.swap_start_time, swap_state.funding_plan.clone());
            drop(swaps);
            if mismatched {
                log::warn!(
                    "[{}] Rejecting duplicate SwapDetails for {}: parameters differ from stored swap",
                    self.config.network_port,
                    swap_id,
                );
                return Err(MakerError::SwapParamMismatch);
            }
            return Ok(admitted);
        }
        // Refused only here, because the same swap may have been admitted by
        // another connection since the first lookup; its resend must succeed.
        if let Some(refusal) = timelock_refusal {
            return Err(refusal);
        }
        // Planning was skipped for a live swap that a drain has since removed.
        // Nothing is funded yet, so refusing beats storing this handler's empty plan.
        if admission && planned.is_none() {
            return Err(MakerError::General(
                "Swap expired while admitting; resend SwapDetails",
            ));
        }

        // While we planned, another admission of this id may have saved its funding
        // and drained. Admitting now would let the id reuse that saved funding.
        if wallet
            .as_ref()
            .is_some_and(|wallet| wallet.swap_ids().contains(swap_id))
        {
            log::warn!(
                "[{}] Rejecting SwapDetails for {}: its swap was saved to disk while we planned",
                self.config.network_port,
                swap_id,
            );
            return Err(MakerError::General("Swap id belongs to an unfinished swap"));
        }

        // A recovery may own this id with nothing on disk to show for it: a batch
        // drained before its save. Its cleanup would delete this swap's records.
        if planned.is_some()
            && lock_debug!(self.recovering_swaps.lock())
                .map_err(|_| MakerError::MutexPossion)?
                .contains(swap_id)
        {
            log::warn!(
                "[{}] Rejecting SwapDetails for {}: an earlier swap with this id is in recovery",
                self.config.network_port,
                swap_id,
            );
            return Err(MakerError::General("Swap id is still in recovery"));
        }

        // A drain may have started while we planned. Checked under the lock the
        // drain decides under, so the swap is either rejected here and leaves
        // no state, or inserted before the drain looks and waited for.
        #[cfg(feature = "integration-test")]
        if planned.is_some() && self.behavior == MakerBehavior::DrainDuringAdmission {
            self.start_drain();
        }
        if planned.is_some() {
            self.refuse_if_draining(swap_id)?;
        }

        // The cap read before planning is only a cheap early reject: planning
        // runs unlocked, so racing admissions with distinct ids can all clear
        // it. Only a re-check under the guard that inserts actually binds.
        if planned.is_some() && LiveSwapCounts::of(&swaps).at_cap() {
            drop(swaps);
            log::warn!(
                "[{}] Rejecting swap {}: a swap cap filled while we planned",
                self.config.network_port,
                swap_id,
            );
            return Err(MakerError::TooManySwaps);
        }

        // Only the admission a connection holds may write: a store for a drained
        // swap, or from an older admission of a reused id, would revive a stale
        // plan. A completed swap is removed before settling and may be put back.
        let stale = match swaps.get(swap_id) {
            Some(stored) => stored.swap_start_time != state.swap_start_time,
            None => state.phase != SwapPhase::Completed,
        };
        if !admission && stale {
            log::warn!(
                "[{}] Rejecting late message for swap {}: its plan expired",
                self.config.network_port,
                swap_id
            );
            return Err(MakerError::General(
                "Swap plan expired; the taker must send new SwapDetails",
            ));
        }
        let swap_state = swaps.entry(swap_id.to_string()).or_default();
        #[cfg(debug_assertions)]
        if swap_state.phase != state.phase
            || swap_state.funding_broadcast_txids.len() != state.funding_broadcast_txids.len()
            || swap_state.incoming_swapcoins.len() != state.incoming_swapcoins.len()
            || swap_state.outgoing_swapcoins.len() != state.outgoing_swapcoins.len()
            || swap_state.funding_plan.len() != state.funding_plan.len()
        {
            log::debug!(
                "[SWAP_STATE] Source: maker::api::store_admission_state | Role: Maker | SwapID: {} | Phase: {:?} | FundingBroadcastTxids: {} | Incoming: {} | Outgoing: {} | FundingSplits: {}",
                swap_id,
                state.phase,
                state.funding_broadcast_txids.len(),
                state.incoming_swapcoins.len(),
                state.outgoing_swapcoins.len(),
                state.funding_plan.len()
            );
        }
        swap_state.negotiated = NegotiatedTerms::from(state);
        swap_state.phase = state.phase;
        swap_state.incoming_swapcoins = state.incoming_swapcoins.clone();
        swap_state.outgoing_swapcoins = state.outgoing_swapcoins.clone();
        swap_state.pending_funding_txes = state.pending_funding_txes.clone();
        swap_state.funding_broadcast_txids = state.funding_broadcast_txids.clone();
        swap_state.service_fee_sats = state.service_fee_sats;
        // The plan frozen at admission wins over the handler's empty one;
        // later stores carry the same plan back.
        if let Some(plan) = planned {
            swap_state.funding_plan = plan;
        } else {
            swap_state.funding_plan = state.funding_plan.clone();
        }
        swap_state.last_activity = Instant::now();
        swap_state.swap_start_time = state.swap_start_time;
        log::debug!(
            "[{}] Stored connection state for {}: amount={}, timelock={}, protocol={:?}, outgoing_count={}",
            self.config.network_port,
            swap_id,
            state.swap_amount,
            state.timelock,
            state.protocol,
            state.outgoing_swapcoins.len()
        );
        Ok((swap_state.swap_start_time, swap_state.funding_plan.clone()))
    }

    fn get_connection_state(&self, swap_id: &str) -> Result<Option<ConnectionState>, MakerError> {
        let swaps = lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        Ok(swaps.get(swap_id).map(|s| {
            let mut state = ConnectionState::new(s.negotiated.protocol);
            state.swap_id = Some(swap_id.to_string());
            state.swap_amount = s.negotiated.swap_amount;
            state.tx_count = s.negotiated.tx_count;
            state.incoming_count = s.negotiated.incoming_count;
            state.max_input_budget = s.negotiated.max_input_budget;
            state.timelock = s.negotiated.timelock;
            state.phase = s.phase;
            state.incoming_swapcoins = s.incoming_swapcoins.clone();
            state.outgoing_swapcoins = s.outgoing_swapcoins.clone();
            state.pending_funding_txes = s.pending_funding_txes.clone();
            state.funding_broadcast_txids = s.funding_broadcast_txids.clone();
            state.swap_feerate = s.negotiated.swap_feerate;
            state.service_fee_sats = s.service_fee_sats;
            state.funding_plan = s.funding_plan.clone();
            state.swap_start_time = s.swap_start_time;
            state.refund_locktime_offset = s.negotiated.refund_locktime_offset;
            state.last_activity = s.last_activity;
            state
        }))
    }

    fn touch_connection_state(&self, swap_id: &str) -> Result<(), MakerError> {
        let mut swaps =
            lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        if let Some(state) = swaps.get_mut(swap_id) {
            state.last_activity = Instant::now();
        }
        Ok(())
    }

    fn remove_connection_state(&self, swap_id: &str) -> Result<(), MakerError> {
        self.remove_swap_state(swap_id)
    }

    fn swap_past_refund_deadline(&self, swap_id: &str) -> Result<bool, MakerError> {
        let current_height = self.get_current_height()?;
        let swaps = lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        Ok(swaps.get(swap_id).is_some_and(|state| {
            past_refund_deadline(
                state.negotiated.protocol,
                state.negotiated.timelock,
                state.funding_confirmation_height,
                current_height,
            )
        }))
    }

    fn claimed_funding_unseen(&self, swap_id: &str) -> Result<bool, MakerError> {
        let claimed: Vec<Txid> = {
            let swaps =
                lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
            let Some(state) = swaps.get(swap_id) else {
                return Ok(false);
            };
            // Evidence is the taker's money moving, not our own artifacts.
            // Taproot's claimed txs carry the funding on-chain; a legacy
            // receiver contract is maker-built and never broadcast, so the
            // taker's funding tx behind it is the only live evidence there.
            let legacy = state.negotiated.protocol == ProtocolVersion::Legacy;
            state
                .claimed_incoming_txids
                .iter()
                .copied()
                .filter(|_| !legacy)
                .chain(state.incoming_swapcoins.iter().filter_map(|sc| {
                    if legacy {
                        sc.contract_tx.input.first().map(|i| i.previous_output.txid)
                    } else {
                        Some(sc.contract_tx.compute_txid())
                    }
                }))
                .collect()
        };
        // No funding named yet: a later hop waits on upstream funding it cannot
        // see, so its keepalive still counts.
        if claimed.is_empty() {
            return Ok(false);
        }
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        // Mempool counts: a broadcast-but-unconfirmed funding is live evidence.
        for txid in &claimed {
            if !wallet
                .blockchain
                .is_tx_unknown(txid)
                .map_err(MakerError::Wallet)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn incoming_contract_breached(&self, swap_id: &str) -> Result<Option<Txid>, MakerError> {
        let funding_outpoints: Vec<OutPoint> = {
            let swaps =
                lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
            let Some(state) = swaps.get(swap_id) else {
                return Ok(None);
            };
            if state.negotiated.protocol != ProtocolVersion::Legacy {
                return Ok(None);
            }
            state
                .incoming_swapcoins
                .iter()
                .filter_map(super::legacy_handlers::funding_watch)
                .map(|(outpoint, _)| outpoint)
                .collect()
        };

        for funding_outpoint in funding_outpoints {
            // Before the handover only the previous hop's pre-signed contract can
            // spend the 2-of-2, so any spend ends the swap.
            if let Some(spender) = funding_spender(&self.watch_service, funding_outpoint, swap_id)?
            {
                log::warn!(
                    "[{}] Incoming funding {} of swap {} spent by {}: incoming contract broadcast",
                    self.config.network_port,
                    funding_outpoint,
                    swap_id,
                    spender
                );
                return Ok(Some(spender));
            }
        }
        Ok(None)
    }

    fn save_report(&self, report: &MakerReport) -> Result<(), MakerError> {
        Ok(report.save_to_wallet(&mut *lock_debug!(self.wallet.write())?)?)
    }

    fn verify_and_sign_sender_contract_txs(
        &self,
        txs_info: &[crate::protocol::legacy_messages::ContractTxInfoForSender],
        hashvalue: &crate::protocol::Hash160,
        locktime: u16,
    ) -> Result<Vec<bitcoin::ecdsa::Signature>, MakerError> {
        log::info!(
            "[{}] Verifying and signing {} sender contract txs",
            self.config.network_port,
            txs_info.len()
        );

        // Full verification: multisig format, pubkeys, structure, P2WSH output
        let (tweakable_privkey, tweakable_pubkey, _) = self.get_tweakable_keypair()?;
        super::legacy_verification::verify_req_contract_sigs_for_sender(
            txs_info,
            &tweakable_pubkey,
            hashvalue,
            locktime,
            self.config.network_port,
        )?;

        let bindings = txs_info
            .iter()
            .map(|txinfo| {
                (
                    txinfo.senders_contract_tx.input[0].previous_output,
                    txinfo.senders_contract_tx.output[0].script_pubkey.clone(),
                )
            })
            .collect::<Vec<_>>();
        lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .cache_prevout_to_contract(&bindings)?;

        let mut sigs = Vec::new();
        for txinfo in txs_info {
            // Derive multisig privkey using the nonce
            let multisig_privkey = tweakable_privkey
                .add_tweak(&txinfo.multisig_nonce.into())
                .map_err(|_| MakerError::General("Failed to derive multisig privkey"))?;

            // Sign the contract transaction
            let sig = crate::protocol::contract::sign_contract_tx(
                &txinfo.senders_contract_tx,
                &txinfo.multisig_redeemscript,
                txinfo.funding_input_value,
                &multisig_privkey,
            )
            .map_err(|e| {
                log::error!("Failed to sign contract tx: {:?}", e);
                MakerError::General("Failed to sign contract transaction")
            })?;

            log::debug!("[{}] Signed sender contract tx", self.config.network_port);
            sigs.push(sig);
        }

        log::info!(
            "[{}] Generated {} signatures for sender contracts",
            self.config.network_port,
            sigs.len()
        );
        Ok(sigs)
    }

    fn verify_proof_of_funding_terms(
        &self,
        message: &crate::protocol::legacy_messages::ProofOfFunding,
    ) -> Result<crate::protocol::Hash160, MakerError> {
        use super::handlers::MIN_CONTRACT_REACTION_TIME;
        use crate::{
            protocol::contract::{
                check_hashlock_has_pubkey, check_multisig_has_pubkey,
                check_reedemscript_is_multisig, read_contract_locktime,
                read_hashvalue_from_contract,
            },
            utill::redeemscript_to_scriptpubkey,
        };
        use bitcoin::{hashes::Hash, OutPoint};

        log::info!(
            "[{}] Verifying proof of funding for swap {}",
            self.config.network_port,
            message.id
        );

        if message.confirmed_funding_txes.is_empty() {
            return Err(MakerError::General("No funding txs provided by Taker"));
        }

        let min_reaction_time = MIN_CONTRACT_REACTION_TIME;
        let mut hashvalue: Option<crate::protocol::Hash160> = None;
        let wallet_read = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let (_, tweakable_pubkey, _) = wallet_read.get_tweakable_keypair()?;

        for funding_info in &message.confirmed_funding_txes {
            // Check that the new locktime is sufficiently short enough
            let locktime = read_contract_locktime(&funding_info.contract_redeemscript)?;
            // Use saturating_sub to avoid overflow
            let locktime_diff = locktime.saturating_sub(message.refund_locktime);
            if locktime_diff < min_reaction_time {
                return Err(MakerError::General(
                    "Next hop locktime too close to current hop locktime",
                ));
            }

            // Find the funding output index
            let multisig_spk = redeemscript_to_scriptpubkey(&funding_info.multisig_redeemscript)?;
            let funding_output_index = funding_info
                .funding_tx
                .output
                .iter()
                .position(|o| o.script_pubkey == multisig_spk)
                .ok_or(MakerError::General("Funding output not found"))?
                as u32;

            let funding_outpoint = OutPoint {
                txid: funding_info.funding_tx.compute_txid(),
                vout: funding_output_index,
            };

            check_reedemscript_is_multisig(&funding_info.multisig_redeemscript)?;

            check_multisig_has_pubkey(
                &funding_info.multisig_redeemscript,
                &tweakable_pubkey,
                &funding_info.multisig_nonce,
            )?;

            check_hashlock_has_pubkey(
                &funding_info.contract_redeemscript,
                &tweakable_pubkey,
                &funding_info.hashlock_nonce,
            )?;

            // Check that the provided contract matches the scriptpubkey from the cache
            let contract_spk = redeemscript_to_scriptpubkey(&funding_info.contract_redeemscript)?;

            wallet_read.ensure_prevout_matches_cached_contract(&funding_outpoint, &contract_spk)?;

            // Extract and verify hashvalue
            let this_hashvalue = read_hashvalue_from_contract(&funding_info.contract_redeemscript)?;
            if let Some(ref prev_hashvalue) = hashvalue {
                if *prev_hashvalue != this_hashvalue {
                    return Err(MakerError::General("Hash values in contracts do not match"));
                }
            } else {
                hashvalue = Some(this_hashvalue);
            }
        }

        let hashvalue = hashvalue.ok_or(MakerError::General("No hashvalue found in contracts"))?;
        log::info!(
            "[{}] Proof of funding terms verified, hashvalue={:?}",
            self.config.network_port,
            hashvalue.to_byte_array()
        );
        Ok(hashvalue)
    }

    fn confirm_proof_of_funding(
        &self,
        swap_id: &str,
        swap_start_time: Instant,
        funding_outpoints: &[OutPoint],
    ) -> Result<(), MakerError> {
        // Check the funding txs are confirmed to required depth, one wait for the
        // whole batch. Same confirm source as the taproot path: the operator's
        // config, not a hardcoded 1.
        let funding_txids: Vec<Txid> = funding_outpoints.iter().map(|o| o.txid).collect();
        self.wait_for_admitted_txs(
            swap_id,
            swap_start_time,
            &funding_txids,
            self.config.required_confirms,
        )?;

        let mut funding_confirmed_at: Option<u32> = None;
        for outpoint in funding_outpoints {
            let wallet = lock_debug!(self.wallet.read())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?;
            // A confirmed txid says nothing about its outputs. Without this the taker
            // can prove funding with an outpoint it has already spent, and the maker
            // funds the next hop against value it can never claim. Mempool spends
            // count: a spend we can already see will confirm before our next hop.
            if wallet
                .blockchain
                .get_tx_out(&outpoint.txid, outpoint.vout, None)
                .map_err(MakerError::Wallet)?
                .is_none()
            {
                return Err(MakerError::General("Funding output already spent"));
            }

            // Earliest confirmation binds: that contract's refund window opens first.
            if let Some(height) = wallet
                .blockchain
                .tx_block_height(&outpoint.txid)
                .map_err(MakerError::Wallet)?
            {
                let height = height as u32;
                funding_confirmed_at = Some(match funding_confirmed_at {
                    Some(earliest) => earliest.min(height),
                    None => height,
                });
            }
        }

        // Legacy's refund deadline is counted from this height and nothing later can
        // recover it, so record it while the proof is still in hand.
        let mut swaps =
            lock_debug!(self.ongoing_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        let state = own_admission(&mut swaps, swap_id, swap_start_time)?;
        if funding_confirmed_at.is_some() {
            state.funding_confirmation_height = funding_confirmed_at;
        }
        Ok(())
    }

    fn initialize_admitted_swap(
        &self,
        swap_id: &str,
        swap_start_time: Instant,
        send_amount: Amount,
        next_multisig_pubkeys: &[PublicKey],
        next_hashlock_pubkeys: &[PublicKey],
        hashvalue: crate::protocol::Hash160,
        locktime: u16,
        contract_feerate: f64,
    ) -> Result<(Vec<Transaction>, Vec<OutgoingSwapCoin>, Amount), MakerError> {
        log::info!(
            "[{}] Initializing openswap: amount={} sats, {} pubkeys",
            self.config.network_port,
            send_amount.to_sat(),
            next_multisig_pubkeys.len()
        );

        let plan = self.frozen_funding_plan(swap_id, send_amount)?;
        // The taker derived its key bundles from the shape reported in the
        // Ack: one bundle per frozen split, no more and no fewer.
        if next_multisig_pubkeys.len() != plan.len() {
            return Err(MakerError::General(
                "Next-hop key count does not match the frozen funding plan",
            ));
        }

        // Malice hook: forward one sat less than the frozen plan promised, so
        // the taker's exact-amount check is what catches the skim.
        #[cfg(feature = "integration-test")]
        let plan = if self.behavior() == MakerBehavior::FeeSkimming {
            let mut skimmed = plan;
            skimmed[0].value = Amount::from_sat(skimmed[0].value.to_sat() - 1);
            skimmed
        } else {
            plan
        };

        let (openswap_addresses, my_multisig_privkeys): (Vec<_>, Vec<_>) = {
            let mut wallet = lock_debug!(self.wallet.write())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?;
            next_multisig_pubkeys
                .iter()
                .map(|other_key| wallet.create_and_import_swap_address(other_key))
                .collect::<Result<Vec<_>, _>>()
                .map_err(MakerError::Wallet)?
                .into_iter()
                .unzip()
        };

        let (funding_txes, payment_output_positions, total_miner_fee) = self.execute_frozen_plan(
            swap_id,
            swap_start_time,
            &plan,
            send_amount,
            &openswap_addresses,
            contract_feerate,
        )?;

        let mut outgoing_swapcoins = Vec::new();
        for (
            (((my_funding_tx, &utxo_index), &my_multisig_privkey), &other_multisig_pubkey),
            hashlock_pubkey,
        ) in funding_txes
            .iter()
            .zip(payment_output_positions.iter())
            .zip(my_multisig_privkeys.iter())
            .zip(next_multisig_pubkeys.iter())
            .zip(next_hashlock_pubkeys.iter())
        {
            let (timelock_pubkey, timelock_privkey) = crate::utill::generate_keypair();
            let contract_redeemscript = crate::protocol::contract::create_contract_redeemscript(
                hashlock_pubkey,
                &timelock_pubkey,
                &hashvalue,
                &locktime,
            );
            let funding_amount = my_funding_tx.output[utxo_index as usize].value;
            let my_senders_contract_tx = crate::protocol::contract::create_senders_contract_tx(
                bitcoin::OutPoint {
                    txid: my_funding_tx.compute_txid(),
                    vout: utxo_index,
                },
                funding_amount,
                &contract_redeemscript,
                contract_feerate,
            )?;

            let mut outgoing_swapcoin = OutgoingSwapCoin::new_legacy(
                my_multisig_privkey,
                other_multisig_pubkey,
                my_senders_contract_tx,
                contract_redeemscript,
                timelock_privkey,
                funding_amount,
                contract_feerate as u64,
            );
            outgoing_swapcoin.funding_tx = Some(my_funding_tx.clone());
            outgoing_swapcoins.push(outgoing_swapcoin);
        }

        let mining_fees = Amount::from_sat(total_miner_fee);

        log::info!(
            "[{}] Created {} funding txs and {} outgoing swapcoins, mining_fees={}",
            self.config.network_port,
            funding_txes.len(),
            outgoing_swapcoins.len(),
            mining_fees
        );

        Ok((funding_txes, outgoing_swapcoins, mining_fees))
    }

    fn find_outgoing_swapcoin(
        &self,
        multisig_redeemscript: &bitcoin::ScriptBuf,
    ) -> Option<OutgoingSwapCoin> {
        // Check the ongoing swap states for outgoing swapcoins
        if let Ok(swaps) = lock_debug!(self.ongoing_swaps.lock()) {
            for state in swaps.values() {
                for outgoing in &state.outgoing_swapcoins {
                    if outgoing.protocol == crate::protocol::ProtocolVersion::Legacy {
                        if let (Some(my_pubkey), Some(other_pubkey)) =
                            (&outgoing.my_pubkey, &outgoing.other_pubkey)
                        {
                            let computed_script =
                                crate::protocol::contract::create_multisig_redeemscript(
                                    my_pubkey,
                                    other_pubkey,
                                );
                            if &computed_script == multisig_redeemscript {
                                log::debug!(
                                    "[{}] Found outgoing swapcoin in ongoing swap state",
                                    self.config.network_port
                                );
                                return Some(outgoing.clone());
                            }
                        }
                    }
                }
            }
        }

        // Check outgoing swapcoins in wallet
        if let Ok(wallet) = lock_debug!(self.wallet.read()) {
            if let Some(swapcoin) = wallet.find_outgoing_swapcoin_by_multisig(multisig_redeemscript)
            {
                log::debug!(
                    "[{}] Found outgoing swapcoin in wallet store",
                    self.config.network_port
                );
                return Some(swapcoin.clone());
            }
        }

        log::debug!(
            "[{}] No outgoing swapcoin found for multisig script",
            self.config.network_port
        );
        None
    }

    #[cfg(feature = "integration-test")]
    fn behavior(&self) -> MakerBehavior {
        self.behavior
    }

    #[cfg(feature = "lightning")]
    fn lightning(&self) -> Option<std::sync::Arc<dyn crate::lightning::LightningBackend>> {
        self.lightning.clone()
    }

    #[cfg(feature = "lightning")]
    fn ln_router(&self) -> Option<std::sync::Arc<super::lightning_handlers::LnEventRouter>> {
        self.ln_router.clone()
    }

    #[cfg(feature = "lightning")]
    fn store_ln_swap(
        &self,
        swap_id: &str,
        swap: super::lightning_handlers::LnMakerSwap,
    ) -> Result<(), MakerError> {
        // Persist before the in-memory insert, and before the caller commits
        // anything of value. Every store precedes an irreversible step —
        // paying an invoice, funding an HTLC — so a crash in between must
        // still leave a record that can reach the money.
        {
            let mut wallet = lock_debug!(self.wallet.write())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?;
            wallet
                .store
                .ln_maker_swaps
                .insert(swap_id.to_string(), swap.to_record());
            store_ln_refund(&mut wallet, swap_id, &swap);
            wallet.save_to_disk().map_err(MakerError::Wallet)?;
        }
        lock_debug!(self.ln_swaps.lock())
            .map_err(|_| MakerError::MutexPossion)?
            .insert(swap_id.to_string(), swap);
        Ok(())
    }

    #[cfg(feature = "lightning")]
    fn get_ln_swap(
        &self,
        swap_id: &str,
    ) -> Result<Option<super::lightning_handlers::LnMakerSwap>, MakerError> {
        Ok(lock_debug!(self.ln_swaps.lock())
            .map_err(|_| MakerError::MutexPossion)?
            .get(swap_id)
            .cloned())
    }

    #[cfg(feature = "lightning")]
    fn remove_ln_swap(&self, swap_id: &str) -> Result<(), MakerError> {
        lock_debug!(self.ln_swaps.lock())
            .map_err(|_| MakerError::MutexPossion)?
            .remove(swap_id);
        // Dropped from disk only after the swap is resolved; an interrupted
        // removal just leaves a record the next startup re-resolves. Any
        // inputs this swap reserved for its funding are freed here too, on
        // every resolution path.
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let removed_refund = wallet.store.ln_maker_refunds.remove(swap_id).is_some();
        let removed = wallet.store.ln_maker_swaps.remove(swap_id).is_some() || removed_refund;
        let released = wallet.release_swap_locks(swap_id, None);
        if removed || released {
            wallet.save_to_disk().map_err(MakerError::Wallet)?;
        }
        Ok(())
    }

    #[cfg(feature = "lightning")]
    fn store_ln_swap_if_phase(
        &self,
        swap_id: &str,
        expected: super::lightning_handlers::LnMakerPhase,
        swap: super::lightning_handlers::LnMakerSwap,
    ) -> Result<bool, MakerError> {
        // Wallet first, then the swap map: the order store_ln_swap takes them
        // in, and nothing takes them the other way round. Holding both makes
        // the check and the write one step for every other writer.
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let mut swaps = lock_debug!(self.ln_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        if !ln_swap_in_phase(&wallet, &swaps, swap_id, expected) {
            return Ok(false);
        }
        persist_ln_swap(&mut wallet, &mut swaps, swap_id, swap)?;
        Ok(true)
    }

    #[cfg(feature = "lightning")]
    fn store_ln_swap_out_refund(
        &self,
        swap_id: &str,
        swap: super::lightning_handlers::LnMakerSwap,
    ) -> Result<bool, MakerError> {
        use super::lightning_handlers::LnMakerPhase;
        // Same lock order as store_ln_swap_if_phase, so the check, the merge
        // and the write are one step for every other writer.
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let mut swaps = lock_debug!(self.ln_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        if !ln_swap_in_phase(&wallet, &swaps, swap_id, LnMakerPhase::OutFunded) {
            return Ok(false);
        }
        let (Some(stored), Some(record)) =
            (swaps.get(swap_id), wallet.store.ln_maker_swaps.get(swap_id))
        else {
            return Ok(false);
        };
        // The caller's copy is a snapshot taken before its chain reads. Only
        // what the refund is made of comes from it; the rest, notably an
        // authorization recorded meanwhile, is kept as stored.
        let mut merged = stored.clone();
        merged.authorized_height = stored.authorized_height.or(record.authorized_height);
        merged.refund_txid = swap.refund_txid;
        merged.refund_bump = swap.refund_bump;
        if swap.payout_script.is_some() {
            merged.payout_script = swap.payout_script;
        }
        merged.funding_height = merged.funding_height.or(swap.funding_height);
        merged.updated_at = merged.updated_at.max(swap.updated_at);
        persist_ln_swap(&mut wallet, &mut swaps, swap_id, merged)?;
        Ok(true)
    }

    #[cfg(feature = "lightning")]
    fn remove_ln_swap_if_phase(
        &self,
        swap_id: &str,
        expected: super::lightning_handlers::LnMakerPhase,
    ) -> Result<bool, MakerError> {
        // Same lock order as store_ln_swap_if_phase.
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let mut swaps = lock_debug!(self.ln_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        if !ln_swap_in_phase(&wallet, &swaps, swap_id, expected) {
            return Ok(false);
        }
        if let Some(swap) = swaps.remove(swap_id) {
            // Dropped while the swap map is still locked. A new swap under the
            // same payment hash opens its mailbox only after it finds this id
            // free, so this cannot close a mailbox that belongs to it.
            if let Some(router) = &self.ln_router {
                router.unsubscribe(&swap.payment_hash);
            }
        }
        let removed_refund = wallet.store.ln_maker_refunds.remove(swap_id).is_some();
        let removed = wallet.store.ln_maker_swaps.remove(swap_id).is_some() || removed_refund;
        let released = wallet.release_swap_locks(swap_id, None);
        if removed || released {
            wallet.save_to_disk().map_err(MakerError::Wallet)?;
        }
        Ok(true)
    }

    #[cfg(feature = "lightning")]
    fn fill_ln_funding_height(
        &self,
        swap_id: &str,
        expected: super::lightning_handlers::LnMakerPhase,
        outpoint: OutPoint,
        height: u32,
    ) -> Result<bool, MakerError> {
        // Same lock order as store_ln_swap_if_phase, so the check and the
        // write are one step for every other writer.
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let mut swaps = lock_debug!(self.ln_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        let in_memory = swaps.get(swap_id).is_some_and(|swap| {
            swap.phase == expected
                && swap.funding.map(|(funded, _)| funded) == Some(outpoint)
                && swap.funding_height.is_none()
        });
        let on_disk = wallet
            .store
            .ln_maker_swaps
            .get(swap_id)
            .is_some_and(|record| {
                record.phase == expected
                    && record.funding_outpoint == Some(outpoint)
                    && record.funding_height.is_none()
            });
        if !(in_memory && on_disk) {
            return Ok(false);
        }
        // Persist first, as the other stores do. Only the height changes, on
        // the records already stored, so nothing newer is overwritten.
        if let Some(record) = wallet.store.ln_maker_swaps.get_mut(swap_id) {
            record.funding_height = Some(height);
        }
        if let Err(e) = wallet.save_to_disk() {
            // Put the record back, so the wallet store still matches the map
            // and the disk.
            if let Some(record) = wallet.store.ln_maker_swaps.get_mut(swap_id) {
                record.funding_height = None;
            }
            return Err(MakerError::Wallet(e));
        }
        if let Some(swap) = swaps.get_mut(swap_id) {
            swap.funding_height = Some(height);
        }
        Ok(true)
    }

    #[cfg(feature = "lightning")]
    fn authorize_ln_swap_out(
        &self,
        swap_id: &str,
        chain: super::lightning_handlers::SwapOutChainView,
    ) -> Result<super::lightning_handlers::SwapOutAuthorization, MakerError> {
        use super::lightning_handlers::{LnMakerPhase, SwapOutAuthorization};
        use crate::wallet::Blockchain;
        // Same lock order as store_ln_swap_if_phase, so the check and the
        // write are one step for every other writer.
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        // The caller's checks ran on `chain`, before this lock, which a
        // wallet sync can hold for a long time. Read the tip and then the
        // funding's height again (the funding last, as the snapshot does)
        // and refuse to record anything on a chain that has moved since: a
        // block arriving during the wait could have taken the refund's
        // opening inside the claim budget. Comparing, rather than re-judging
        // here, keeps the lock to these two reads; the caller's retry runs
        // every check on a fresh snapshot. Read before the swap map is
        // locked, so the map is never held across backend I/O.
        let tip = wallet
            .blockchain
            .get_block_count()
            .map_err(MakerError::Wallet)?;
        let confirmed_at = wallet
            .blockchain
            .tx_block_height(&chain.funding_txid)
            .map_err(MakerError::Wallet)?;
        if tip != u64::from(chain.tip) || confirmed_at != Some(u64::from(chain.confirmed_at)) {
            log::info!(
                "Swap-out {swap_id}: the chain moved while the authorization waited for the \
                 wallet (tip {} -> {tip}, funding at {} -> {confirmed_at:?}); not authorizing",
                chain.tip,
                chain.confirmed_at
            );
            return Ok(SwapOutAuthorization::ChainMoved);
        }
        let height = chain.tip;
        let mut swaps = lock_debug!(self.ln_swaps.lock()).map_err(|_| MakerError::MutexPossion)?;
        if !ln_swap_in_phase(&wallet, &swaps, swap_id, LnMakerPhase::OutFunded) {
            return Ok(SwapOutAuthorization::Refused);
        }
        let (Some(swap), Some(record)) =
            (swaps.get(swap_id), wallet.store.ln_maker_swaps.get(swap_id))
        else {
            return Ok(SwapOutAuthorization::Refused);
        };
        // A refund under way means the maker is reclaiming the output.
        // Releasing the secret now would hand the taker a race against it.
        if swap.refund_txid.is_some() || record.refund_txid.is_some() {
            return Ok(SwapOutAuthorization::Refused);
        }
        if swap.authorized_height.is_some() && record.authorized_height.is_some() {
            return Ok(SwapOutAuthorization::Authorized);
        }
        // Persist first, as the other stores do. Only the authorization
        // changes, on the records already stored, so nothing newer is lost.
        let previous = record.authorized_height;
        if let Some(record) = wallet.store.ln_maker_swaps.get_mut(swap_id) {
            record.authorized_height.get_or_insert(height);
        }
        if let Err(e) = wallet.save_to_disk() {
            if let Some(record) = wallet.store.ln_maker_swaps.get_mut(swap_id) {
                record.authorized_height = previous;
            }
            return Err(MakerError::Wallet(e));
        }
        if let Some(swap) = swaps.get_mut(swap_id) {
            swap.authorized_height.get_or_insert(height);
            swap.touch();
        }
        Ok(SwapOutAuthorization::Authorized)
    }

    #[cfg(feature = "lightning")]
    fn tx_confirmations(&self, txid: &bitcoin::Txid) -> Result<Option<u32>, MakerError> {
        use crate::wallet::Blockchain;
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        // Core's txindex still serves a reorged-out transaction under the
        // block that was replaced, so that block's height would keep counting
        // a refund the chain no longer has. Its confirmation count is read
        // from the active chain, and is 0 for such a transaction. An unknown
        // txid (-5) is `None`; any other failure is an error.
        if let AnyBlockchain::CoreRPC(core) = &wallet.blockchain {
            return Ok(core
                .tx_confirmations(txid)
                .map_err(MakerError::Wallet)?
                .filter(|&confirmations| confirmations > 0));
        }
        // Electrum answers from the server's active chain. The tip is read
        // first: a new tip drops the cached script histories, so the height
        // below is never older than the tip it is counted against. In the
        // other order a reorg between the reads could pair a replaced
        // refund's old height with the new tip. A block mined between the
        // reads puts the height above the tip, which counts as one
        // confirmation and only makes a caller wait longer.
        let tip = wallet
            .blockchain
            .get_block_count()
            .map_err(MakerError::Wallet)?;
        // `tx_block_height` distinguishes "not in a block" from a query
        // failure, which matching on an error string would not: Electrum
        // reports an unknown transaction as a message under -32603.
        let Some(height) = wallet
            .blockchain
            .tx_block_height(txid)
            .map_err(MakerError::Wallet)?
        else {
            return Ok(None);
        };
        Ok(Some(
            u32::try_from(tip.saturating_sub(height) + 1).unwrap_or(u32::MAX),
        ))
    }

    #[cfg(feature = "lightning")]
    fn tx_confirmation_height(&self, txid: &bitcoin::Txid) -> Result<Option<u32>, MakerError> {
        use crate::wallet::Blockchain;
        #[cfg(feature = "integration-test")]
        match self.behavior() {
            MakerBehavior::FailFundingHeightLookup => {
                return Err(MakerError::General("Test: funding height lookup failed"))
            }
            MakerBehavior::NoFundingHeight => return Ok(None),
            _ => {}
        }
        let height = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .blockchain
            .tx_block_height(txid)
            .map_err(MakerError::Wallet)?;
        Ok(height.map(|h| h as u32))
    }

    #[cfg(feature = "lightning")]
    fn htlc_spend_feerate(&self) -> f64 {
        match lock_debug!(self.wallet.read()) {
            Ok(wallet) => crate::lightning::swap::htlc_spend_feerate(&wallet.blockchain),
            Err(_) => {
                log::warn!("lightning: wallet lock failed; spending the HTLC at the fixed rate");
                crate::lightning::swap::SPEND_FEE_RATE
            }
        }
    }

    #[cfg(feature = "lightning")]
    fn htlc_replacement_increment(&self) -> f64 {
        match lock_debug!(self.wallet.read()) {
            Ok(wallet) => wallet.blockchain.replacement_increment_rate(),
            Err(_) => crate::utill::MIN_RELAY_FEE_RATE,
        }
    }

    #[cfg(feature = "lightning")]
    fn htlc_pending_spend(
        &self,
        outpoint: &bitcoin::OutPoint,
        script: &bitcoin::ScriptBuf,
    ) -> Result<Option<Transaction>, MakerError> {
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        crate::lightning::swap::pending_htlc_spend(&wallet.blockchain, outpoint, script.as_script())
            .map_err(MakerError::Wallet)
    }

    #[cfg(feature = "lightning")]
    fn mempool_package_fee(
        &self,
        txid: &bitcoin::Txid,
    ) -> Result<Option<crate::lightning::swap::SpendFees>, MakerError> {
        crate::lightning::swap::pending_spend_fees(&self.wallet, txid).map_err(MakerError::Wallet)
    }

    #[cfg(feature = "lightning")]
    fn read_refund_input(&self, txid: &bitcoin::Txid) -> Option<Transaction> {
        // Only on Core: on Electrum each read has no deadline, and the
        // bounded family read already gives the refund's own fee.
        let reads = matches!(
            lock_debug!(self.wallet.read()).ok()?.blockchain,
            AnyBlockchain::CoreRPC(_)
        );
        reads.then(|| self.get_raw_transaction(txid).ok()).flatten()
    }

    #[cfg(feature = "lightning")]
    fn hold_for_replacement(
        &self,
        key: &str,
        outpoint: &bitcoin::OutPoint,
    ) -> Result<bool, MakerError> {
        Ok(lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .hold_for_replacement(key, *outpoint))
    }

    #[cfg(feature = "lightning")]
    fn sync_wallet_once(&self) -> Result<(), MakerError> {
        // One sync attempt, then a save, with no retry: the wallet's lock is
        // held over one round of backend reads at most.
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        wallet.sync(&self.shutdown)?;
        Ok(wallet.save_to_disk()?)
    }

    #[cfg(feature = "lightning")]
    fn release_replacement_hold(&self, key: &str, replaced: &[bitcoin::OutPoint]) {
        if let Ok(mut wallet) = lock_debug!(self.wallet.write()) {
            if !replaced.is_empty() {
                wallet.release_swap_locks(key, Some(replaced));
                for outpoint in replaced {
                    wallet.retire_output(*outpoint);
                }
            }
            wallet.release_swap_locks(key, None);
            // Saved, so a restart keeps the replaced outputs out too.
            if !replaced.is_empty() {
                if let Err(e) = wallet.save_to_disk() {
                    log::warn!("Cannot save the outputs of replaced spends: {e:?}");
                }
            }
        }
    }

    #[cfg(feature = "lightning")]
    fn is_output_unspent(&self, outpoint: &bitcoin::OutPoint) -> Result<bool, MakerError> {
        use crate::wallet::Blockchain;
        Ok(lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .blockchain
            .get_tx_out(&outpoint.txid, outpoint.vout, Some(true))
            .map_err(MakerError::Wallet)?
            .is_some())
    }

    #[cfg(feature = "lightning")]
    fn is_htlc_spend_confirmed(
        &self,
        outpoint: &bitcoin::OutPoint,
        script: &bitcoin::ScriptBuf,
    ) -> Result<bool, MakerError> {
        use crate::wallet::Blockchain;
        lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .blockchain
            .is_confirmed_spend(outpoint, script)
            .map_err(MakerError::Wallet)
    }

    #[cfg(feature = "lightning")]
    fn htlc_output_confirmations(
        &self,
        outpoint: &bitcoin::OutPoint,
    ) -> Result<Option<u32>, MakerError> {
        use crate::wallet::Blockchain;
        Ok(lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .blockchain
            .get_tx_out(&outpoint.txid, outpoint.vout, Some(true))
            .map_err(MakerError::Wallet)?
            .map(|out| out.confirmations))
    }

    #[cfg(feature = "lightning")]
    fn htlc_unspent_and_age(
        &self,
        outpoint: &bitcoin::OutPoint,
    ) -> Result<(bool, u32), MakerError> {
        use crate::wallet::Blockchain;
        let wallet = lock_debug!(self.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        // Mempool included: a spend that is only in the mempool still means
        // the taker is taking this output back.
        let unspent = wallet
            .blockchain
            .get_tx_out(&outpoint.txid, outpoint.vout, Some(true))
            .map_err(MakerError::Wallet)?
            .is_some();
        let tip = wallet
            .blockchain
            .get_block_count()
            .map_err(MakerError::Wallet)?;
        let confirmed_at = wallet
            .blockchain
            .tx_block_height(&outpoint.txid)
            .map_err(MakerError::Wallet)?;
        // An unconfirmed funding has aged zero blocks; the confirmation wait
        // is what decides whether that is acceptable.
        let age = confirmed_at
            .map(|height| tip.saturating_sub(height) as u32)
            .unwrap_or(0);
        Ok((unspent, age))
    }

    #[cfg(feature = "lightning")]
    fn wait_for_htlc_confirmation(
        &self,
        txid: &bitcoin::Txid,
        required_confirms: u32,
    ) -> Result<(), MakerError> {
        // Its own connection, so the wait does not pin the wallet lock.
        let chain = self.backend.connect().map_err(MakerError::Wallet)?;
        crate::wallet::wait_for_tx_confirmation(
            &chain,
            &[*txid],
            required_confirms,
            crate::utill::TX_BROADCAST_TIMEOUT,
            Some(&self.shutdown),
            None,
        )
        .map_err(MakerError::Wallet)?;
        Ok(())
    }

    #[cfg(feature = "lightning")]
    fn fund_htlc(
        &self,
        swap_id: &str,
        amount: Amount,
        address: bitcoin::Address,
    ) -> Result<(Transaction, u32), MakerError> {
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        let htlc_spk = address.script_pubkey();
        // The swap-out hold-window check promises the funding confirms
        // inside a fixed budget, so price it to actually do that. The relay
        // floor cannot keep that promise on a busy chain, and a funding that
        // confirms late moves the CSV refund past the Lightning deadline.
        let feerate = {
            use crate::wallet::Blockchain;
            match wallet.blockchain.estimate_feerate(FeePriority::High) {
                Ok(rate) if rate.is_finite() => rate.max(MIN_RELAY_FEE_RATE),
                other => {
                    log::warn!(
                        "lightning: no feerate estimate for high priority \
                         ({other:?}); funding at the relay floor"
                    );
                    MIN_RELAY_FEE_RATE
                }
            }
        };
        // One split, one destination, no taker-reimbursed input budget.
        let plan = wallet
            .plan_funding(
                amount,
                1,
                feerate,
                u32::MAX,
                None,
                None,
                None,
                // A Lightning HTLC is a script-path P2WSH contract, so it is
                // priced like the Legacy protocol's, not Taproot's.
                ProtocolVersion::Legacy,
            )
            .map_err(MakerError::Wallet)?;
        // Claim the selected inputs under this swap before executing, so a
        // concurrent coinswap admission plans around them instead of
        // selecting the same coins.
        let selected: Vec<_> = plan
            .iter()
            .flat_map(|split| split.utxos.iter().copied())
            .collect();
        wallet.reserve_swap_locks(swap_id, &selected);
        let result = wallet.execute_funding_plan(&plan, &[address], feerate);
        let result = match result {
            Ok(result) => result,
            Err(e) => {
                // Nothing was broadcast, so hand the coins back rather than
                // leaving them reserved for a swap that never funded.
                if wallet.release_swap_locks(swap_id, None) {
                    let _ = wallet.save_to_disk();
                }
                return Err(MakerError::Wallet(e));
            }
        };
        let tx = result
            .funding_txes
            .into_iter()
            .next()
            .ok_or(MakerError::General("No funding tx created"))?;
        // Locate the HTLC by its script rather than by position: a
        // positional fallback could point at the change output, which the
        // HTLC's keys cannot spend, and the swap would be unrefundable.
        let vout = tx
            .output
            .iter()
            .position(|output| output.script_pubkey == htlc_spk)
            .ok_or(MakerError::General("funding tx has no HTLC output"))? as u32;
        Ok((tx, vout))
    }

    #[cfg(feature = "lightning")]
    fn ln_swap_count(&self) -> usize {
        lock_debug!(self.ln_swaps.lock())
            .map(|swaps| swaps.len())
            .unwrap_or(0)
    }

    #[cfg(feature = "lightning")]
    fn is_draining(&self) -> bool {
        MakerServer::is_draining(self)
    }

    #[cfg(feature = "lightning")]
    fn get_receive_address(&self) -> Result<bitcoin::Address, MakerError> {
        let mut wallet = lock_debug!(self.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        wallet
            .get_next_external_address(crate::wallet::AddressType::P2WPKH)
            .map_err(MakerError::Wallet)
    }

    #[cfg(feature = "lightning")]
    fn shutdown_requested(&self) -> bool {
        self.is_shutdown()
    }
}

impl MakerRpc for MakerServer {
    fn wallet(&self) -> &RwLock<Wallet> {
        &self.wallet
    }

    fn data_dir(&self) -> &std::path::Path {
        &self.data_dir
    }

    fn config(&self) -> &MakerServerConfig {
        &self.config
    }

    fn shutdown(&self) -> &ShutdownSignal {
        &self.shutdown
    }

    fn start_drain(&self) {
        MakerServer::start_drain(self);
        // Until setup completes the serve loop may not be checking the drain
        // yet, and no swap can be in progress: check it here too. The check is
        // safe to repeat, as a recovery-only serve loop also runs it.
        if !self.is_setup_complete.load(Ordering::Relaxed) {
            if let Err(e) = self.stop_if_drained() {
                log::error!(
                    "[{}] Failed to check the drain: {:?}",
                    self.config.network_port,
                    e
                );
            }
        }
    }

    fn refuses_spends(&self) -> bool {
        self.setting_up.load(Ordering::Relaxed)
    }

    fn rpc_client(&self) -> Option<&Mutex<Option<TcpStream>>> {
        Some(&self.thread_pool.rpc_client)
    }

    #[cfg(feature = "lightning")]
    fn lightning(&self) -> Option<std::sync::Arc<dyn crate::lightning::LightningBackend>> {
        self.lightning.clone()
    }

    #[cfg(feature = "lightning")]
    fn ln_recover(maker: &std::sync::Arc<Self>) -> usize {
        super::lightning_handlers::ln_recover_now(maker)
    }

    #[cfg(feature = "lightning")]
    fn ln_swap_summaries(&self) -> Result<Vec<crate::maker::rpc::LnSwapSummary>, MakerError> {
        // A poisoned lock means a handler panicked holding it. Say so: an
        // empty list would tell the operator nothing is in flight.
        let swaps = self.ln_swaps.lock().map_err(|e| {
            log::warn!("ln swap list unavailable: {e}");
            MakerError::MutexPossion
        })?;
        let mut summaries: Vec<_> = swaps
            .iter()
            .map(|(swap_id, swap)| crate::maker::rpc::LnSwapSummary {
                swap_id: swap_id.clone(),
                direction: format!("{:?}", swap.direction),
                phase: format!("{:?}", swap.phase),
                amount_sat: swap.amount.to_sat(),
                fee_sat: swap.fee.to_sat(),
                locktime: swap.locktime,
                funding_outpoint: swap.funding.map(|(outpoint, _)| outpoint.to_string()),
                funding_height: swap.funding_height,
                refund_txid: swap.refund_txid.map(|txid| txid.to_string()),
            })
            .collect();
        // A HashMap iterates arbitrarily; sort so repeated calls agree.
        summaries.sort_by(|a, b| a.swap_id.cmp(&b.swap_id));
        Ok(summaries)
    }

    #[cfg(feature = "integration-test")]
    fn take_reserved_rpc_listener(&self) -> Option<TcpListener> {
        self.reserved_rpc_listener.lock().unwrap().take()
    }

    #[cfg(not(feature = "integration-test"))]
    fn get_tor_hostname(&self) -> Result<String, crate::utill::TorError> {
        let tor_key_bytes = lock_debug!(self.wallet.read())
            .map_err(|_| crate::utill::TorError::General("wallet lock poisoned".into()))?
            .derive_tor_key();

        crate::utill::get_tor_hostname(
            &self.data_dir,
            self.config.control_port,
            self.config.network_port,
            &self.config.tor_auth_password,
            tor_key_bytes,
        )
    }
}

/// The txid that spent a swap's incoming funding, as the watcher has it. Any
/// answer but a watched outpoint is an error, never "not breached".
fn funding_spender(
    watch_service: &WatchService,
    funding_outpoint: OutPoint,
    swap_id: &str,
) -> Result<Option<Txid>, MakerError> {
    match watch_service.watch_request(funding_outpoint) {
        // A watched outpoint with no recorded spend replies `spending_tx: None`.
        Ok(WatcherEvent::UtxoSpent { spending_tx, .. }) => {
            Ok(spending_tx.map(|tx| tx.compute_txid()))
        }
        // `NoOutpoint` means the watch armed at ProofOfFunding is gone; the
        // service already turns a watcher `Error` reply into `Err`.
        other => Err(MakerError::Watcher(WatcherError::General(format!(
            "breach query for funding {funding_outpoint} of swap {swap_id} failed: {other:?}"
        )))),
    }
}

/// Refuses to start a maker that holds Lightning swaps it cannot serve.
///
/// A `lightning-core` build knows the Lightning record layouts, so it opens a
/// wallet holding them, but only the full `lightning` build restores those
/// swaps and runs the event pump and watchdog that settle or refund them.
/// Started without it, a maker would leave its HTLCs unwatched: a taker
/// holding the authorization secret could claim on-chain while nothing
/// reads the preimage or settles the held payment before it expires, and
/// the maker would lose the swap amount. (A build with no Lightning at all
/// already refuses such a wallet, as it does not know the record layouts.)
fn refuse_unserved_ln_swaps(swaps: usize, has_lightning: bool) -> Result<(), MakerError> {
    if swaps == 0 || has_lightning {
        return Ok(());
    }
    Err(WalletError::General(format!(
        "this wallet holds {swaps} Lightning swap(s) in flight, and this makerd was built \
         without the `lightning` feature, so it could not settle or refund them; rebuild with \
         `--features lightning` and start again (`lightning-core` is for takers only)"
    ))
    .into())
}

/// A maker without the full `lightning` feature must not start with
/// Lightning swaps in flight: it would leave their HTLCs unwatched.
#[cfg(test)]
#[test]
fn a_maker_without_lightning_refuses_swaps_it_cannot_serve() {
    assert!(refuse_unserved_ln_swaps(0, false).is_ok());
    assert!(refuse_unserved_ln_swaps(0, true).is_ok());
    assert!(refuse_unserved_ln_swaps(2, true).is_ok());
    let refusal = refuse_unserved_ln_swaps(2, false)
        .expect_err("swaps in flight without the node backend must be refused");
    let refusal = format!("{refusal:?}");
    assert!(refusal.contains("--features lightning"), "{}", refusal);
}

#[cfg(test)]
pub(crate) mod tests {
    #[cfg(feature = "integration-test")]
    use super::MakerBehavior;
    use super::{
        check_fees_can_price_a_swap, min_swap_amount, swap_cost_floor, BackendConnector,
        ConnectionState, MakerError, MakerServer, MakerServerConfig, MakerTrait, NegotiatedTerms,
        ShutdownSignal, SplitPlan, SwapPhase, SwapState, ThreadPool, WatchService,
        MIN_CONTRACT_REACTION_TIME, MIN_SWAP_STEP_SATS, REFUND_LOCKTIME_BASE, UNPRICEABLE_FEES,
    };
    use crate::{
        maker::legacy_handlers::handle_legacy_message,
        protocol::{
            common_messages::{PrivateKeyHandover, SwapPrivkey},
            contract::{
                calculate_pubkey_from_nonce, calculate_swap_fee, create_contract_redeemscript,
                create_multisig_redeemscript,
            },
            contract2::{create_hashlock_script, create_taproot_script, create_timelock_script},
            legacy_messages::{FundingTxInfo, LegacyTakerMessage, ProofOfFunding},
            Hash160, ProtocolVersion,
        },
        utill::{redeemscript_to_scriptpubkey, MIN_RELAY_FEE_RATE},
        wallet::{
            add_seed_coin,
            blockchain::mock_electrum,
            seed_cli::WalletInUse,
            swapcoin::{IncomingSwapCoin, OutgoingSwapCoin},
            test_wallet, BackendConfig, ElectrumConfig, FidelityError, WalletError, WalletStore,
            MIN_FIDELITY_BOND_AMOUNT_SATS,
        },
        watch_tower::{
            service::answering,
            watcher::{WatcherCommand, WatcherEvent},
        },
    };
    use bitcoin::{
        absolute::LockTime,
        consensus::encode::serialize_hex,
        hashes::Hash,
        secp256k1::{Secp256k1, SecretKey},
        transaction::Version,
        Address, Amount, Network, OutPoint, PublicKey, ScriptBuf, Transaction, TxIn, TxOut, Txid,
    };
    use serde_json::{json, Value};
    use std::{
        cell::Cell,
        collections::{HashMap, HashSet},
        path::Path,
        sync::{
            atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
            mpsc, Arc, Mutex, OnceLock, RwLock, TryLockError,
        },
        thread,
        time::{Duration, Instant},
    };

    type AdmissionHook = fn(&MakerServer, &str);
    type RaceHook = Box<dyn FnOnce()>;

    thread_local! {
        /// Runs once in this thread's next store, after an admission is planned
        /// and before it takes its locks: the gap a competing admission can use.
        pub(super) static AFTER_PLANNING: Cell<Option<AdmissionHook>> =
            const { Cell::new(None) };
        /// Runs once in this thread's next drain, just before it locks the swaps.
        pub(super) static BEFORE_DRAIN: Cell<Option<RaceHook>> = const { Cell::new(None) };
        /// Runs once in this thread's next batch save, after its ownership checks
        /// and before the wallet write.
        pub(super) static BEFORE_BATCH_WRITE: Cell<Option<RaceHook>> =
            const { Cell::new(None) };
        /// Runs once in this thread's next funding, after it claimed its coins
        /// and before it builds from them: no lock is held in between.
        pub(super) static BEFORE_BUILD: Cell<Option<RaceHook>> = const { Cell::new(None) };
    }

    /// A breach query the watcher cannot answer, or for a watch it no longer
    /// has, must not read as "not breached": the swap would carry on while
    /// the previous hop's contract is on chain.
    #[test]
    fn breach_query_without_an_answer_is_an_error() {
        let funding = bitcoin::OutPoint::new(bitcoin::Txid::all_zeros(), 0);
        for answer in [
            WatcherEvent::Error("not subscribed".to_string()),
            WatcherEvent::NoOutpoint,
        ] {
            let service = answering(answer.clone());
            assert!(
                super::funding_spender(&service, funding, "swap").is_err(),
                "{:?}",
                answer
            );
            service.shutdown();
        }

        let service = answering(WatcherEvent::UtxoSpent {
            outpoint: funding,
            spending_tx: None,
        });
        assert_eq!(
            super::funding_spender(&service, funding, "swap").unwrap(),
            None
        );
        service.shutdown();
    }

    #[test]
    fn maker_config_debug_hides_wallet_password() {
        let config = MakerServerConfig {
            password: Some("wallet-secret".to_string()),
            ..MakerServerConfig::default()
        };
        assert!(!format!("{config:?}").contains("wallet-secret"));
    }

    /// On Electrum a refund's height comes from a script history that is
    /// cached for a few seconds. A reorg that drops the refund and moves the
    /// tip to five blocks above it must not pair that cached height with the
    /// new tip, which would count a refund the chain no longer has as six
    /// blocks deep.
    #[cfg(feature = "lightning")]
    #[test]
    fn electrum_refund_depth_ignores_a_height_from_before_a_reorg() {
        use crate::wallet::{blockchain::mock_electrum, AnyBlockchain, Electrum, ElectrumConfig};
        use bitcoin::{consensus::encode::serialize_hex, TxIn, TxOut};
        use serde_json::{json, Value};

        let refund = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(40_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let refund_txid = refund.compute_txid();
        let reorged = Arc::new(AtomicBool::new(false));
        let server = mock_electrum({
            let reorged = reorged.clone();
            let refund_hex = serialize_hex(&refund);
            move |method, _| match method {
                "blockchain.transaction.get" => Ok(json!(refund_hex)),
                // Mined at 100, then gone from the chain that replaced it.
                "blockchain.scripthash.get_history" if reorged.load(Ordering::SeqCst) => {
                    Ok(json!([]))
                }
                "blockchain.scripthash.get_history" => Ok(json!([
                    { "tx_hash": refund_txid.to_string(), "height": 100 }
                ])),
                _ => Ok(Value::Null),
            }
        });
        let header = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        server.set_tip(100, &header);
        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        maker.wallet.write().unwrap().blockchain = AnyBlockchain::Electrum(
            Electrum::new(&ElectrumConfig {
                url: server.url.clone(),
                ..Default::default()
            })
            .expect("connect to mock electrum"),
        );
        assert_eq!(maker.tx_confirmations(&refund_txid).unwrap(), Some(1));

        // Within the history cache's lifetime, a reorg replaces block 100
        // and the new chain reaches 105.
        let mut replacement = header;
        replacement.nonce += 1;
        server.set_tip(105, &replacement);
        reorged.store(true, Ordering::SeqCst);
        assert_eq!(
            maker.tx_confirmations(&refund_txid).unwrap(),
            None,
            "a refund height read before the reorg was counted against the new tip"
        );
    }

    /// `is_tx_confirmed` shipped in v0.2.3 and is kept as a wrapper over
    /// `tx_confirmations`. It must keep its old answers: true once mined,
    /// false for a mempool or unknown transaction, and an error, not false,
    /// when the backend fails.
    #[cfg(feature = "lightning")]
    #[test]
    #[allow(deprecated)]
    fn is_tx_confirmed_keeps_its_v0_2_3_answers() {
        use crate::wallet::{blockchain::mock_electrum, AnyBlockchain, Electrum, ElectrumConfig};
        use bitcoin::{consensus::encode::serialize_hex, TxIn, TxOut};
        use serde_json::{json, Value};

        let tx = |sats| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let (mined, pending) = (tx(40_000), tx(41_000));
        let (unknown, failing) = (tx(42_000).compute_txid(), tx(43_000).compute_txid());
        let server = mock_electrum({
            let (mined, pending) = (mined.clone(), pending.clone());
            move |method, params| {
                let txid = params[0].as_str().unwrap_or_default();
                match method {
                    "blockchain.transaction.get" if txid == mined.compute_txid().to_string() => {
                        Ok(json!(serialize_hex(&mined)))
                    }
                    "blockchain.transaction.get" if txid == pending.compute_txid().to_string() => {
                        Ok(json!(serialize_hex(&pending)))
                    }
                    "blockchain.transaction.get" if txid == unknown.to_string() => Err(
                        json!({ "code": -32603, "message": "No such mempool or blockchain transaction" }),
                    ),
                    "blockchain.transaction.get" => {
                        Err(json!({ "code": 1, "message": "daemon error" }))
                    }
                    "blockchain.scripthash.get_history" => Ok(json!([
                        { "tx_hash": mined.compute_txid().to_string(), "height": 100 },
                        { "tx_hash": pending.compute_txid().to_string(), "height": 0 }
                    ])),
                    _ => Ok(Value::Null),
                }
            }
        });
        let header = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        server.set_tip(105, &header);
        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        maker.wallet.write().unwrap().blockchain = AnyBlockchain::Electrum(
            Electrum::new(&ElectrumConfig {
                url: server.url.clone(),
                ..Default::default()
            })
            .expect("connect to mock electrum"),
        );

        assert_eq!(
            maker.tx_confirmations(&mined.compute_txid()).unwrap(),
            Some(6)
        );
        assert!(maker.is_tx_confirmed(&mined.compute_txid()).unwrap());
        assert!(!maker.is_tx_confirmed(&pending.compute_txid()).unwrap());
        assert!(!maker.is_tx_confirmed(&unknown).unwrap());
        assert!(
            maker.is_tx_confirmed(&failing).is_err(),
            "a failed backend query read as unconfirmed"
        );
    }

    /// A stop during the liquidity wait is a clean stop, not a finished setup:
    /// `serve` must not go on to "Server setup complete".
    #[test]
    fn stopped_liquidity_wait_is_a_clean_stop() {
        use crate::wallet::{blockchain::mock_electrum, AnyBlockchain, Electrum, ElectrumConfig};
        use serde_json::Value;
        // The wait takes a fresh address first, which needs a backend.
        let server = mock_electrum(|_, _| Ok(Value::Null));
        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        maker.wallet.write().unwrap().blockchain = AnyBlockchain::Electrum(
            Electrum::new(&ElectrumConfig {
                url: server.url.clone(),
                ..Default::default()
            })
            .expect("connect to mock electrum"),
        );
        maker.shutdown.store(true, Ordering::SeqCst);
        let stopped = maker.check_swap_liquidity().unwrap_err();
        assert!(stopped.is_shutdown(), "not a clean stop: {:?}", stopped);
    }

    /// `maker-cli stop` during setup stops the maker at once: the serve loop
    /// that acts on a drain is not running yet.
    #[test]
    fn stop_during_setup_stops_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        crate::maker::rpc::server::MakerRpc::start_drain(&*maker);
        assert!(maker.is_shutdown());
    }

    /// After setup a `stop` only starts the drain; the serve loop decides.
    #[test]
    fn stop_after_setup_only_starts_the_drain() {
        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        maker.is_setup_complete.store(true, Ordering::SeqCst);
        crate::maker::rpc::server::MakerRpc::start_drain(&*maker);
        assert!(maker.is_draining());
        assert!(!maker.is_shutdown());
    }

    pub(crate) fn compat_test_maker(
        path: &Path,
        require_features: Vec<String>,
    ) -> Arc<MakerServer> {
        let config = MakerServerConfig {
            data_dir: path.to_path_buf(),
            require_features,
            ..MakerServerConfig::default()
        };
        let shutdown = ShutdownSignal::new();
        let (tx, rx) = mpsc::channel();
        let watch_service = WatchService::spawn(
            tx,
            shutdown.backend_flag(),
            Arc::new(AtomicU64::new(0)),
            move || {
                let _ = rx.recv();
                Ok(())
            },
        )
        .unwrap();
        let mut wallet = test_wallet(&path.join("wallet"));
        wallet._in_use = Some(WalletInUse::owner(&path.join("wallet")).unwrap());
        Arc::new(MakerServer {
            session_signer: crate::bip324_stream::SessionSigner::new(
                wallet.get_tweakable_keypair().unwrap().0,
            ),
            backend: BackendConnector::new(config.backend.clone(), shutdown.backend_flag()),
            wallet: Arc::new(RwLock::new(wallet)),
            shutdown,
            is_setup_complete: AtomicBool::new(false),
            setting_up: AtomicBool::new(false),
            highest_fidelity_proof: RwLock::new(None),
            ongoing_swaps: Mutex::new(HashMap::new()),
            drain_deadline: OnceLock::new(),
            settling_swaps: AtomicUsize::new(0),
            last_settled: Mutex::new(None),
            funding_in_progress: Mutex::new(HashSet::new()),
            recovering_swaps: Arc::new(Mutex::new(HashSet::new())),
            completed_handovers: Mutex::new(HashMap::new()),
            watch_service,
            thread_pool: Arc::new(ThreadPool::new(0)),
            data_dir: path.to_path_buf(),
            nostr_relays: Vec::new(),
            config,
            #[cfg(feature = "lightning")]
            lightning: None,
            #[cfg(feature = "lightning")]
            ln_router: None,
            #[cfg(feature = "lightning")]
            ln_offer_cache: Mutex::new(None),
            #[cfg(feature = "lightning")]
            ln_swaps: Mutex::new(HashMap::new()),
            #[cfg(feature = "lightning")]
            ln_watchdog_pass: Mutex::new(()),
            #[cfg(feature = "integration-test")]
            behavior: MakerBehavior::default(),
            #[cfg(feature = "integration-test")]
            reserved_network_listener: Mutex::new(None),
            #[cfg(feature = "integration-test")]
            reserved_rpc_listener: Mutex::new(None),
        })
    }

    /// A replacement stopped midway leaves its hold saved, and on restart
    /// nothing owns it. What it held leaves the wallet as a replaced output
    /// does, so no swap builds on it while it is unconfirmed.
    #[cfg(feature = "lightning")]
    #[test]
    fn an_orphan_replacement_hold_retires_what_it_held() {
        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        let held = OutPoint::new(Txid::all_zeros(), 2);
        maker
            .wallet
            .write()
            .unwrap()
            .reserve_swap_locks("ln-replace:stopped", &[held]);
        maker.release_orphan_reservations().unwrap();
        let wallet = maker.wallet.read().unwrap();
        assert!(!wallet.store.swap_locks.contains_key("ln-replace:stopped"));
        assert!(wallet.retired_outputs.contains(&held));
        assert!(wallet.store.retired_outputs.contains(&held));
    }

    #[test]
    fn compat_maker_reservations_and_readmission_use_saved_coins() {
        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        let mut coin = outgoing_coin("owned");
        coin.committed = true;
        coin.hash_preimage = Some([7; 32]);
        {
            let mut wallet = maker.wallet.write().unwrap();
            wallet.add_outgoing_swapcoin(&coin);
            wallet.reserve_swap_locks("owned", &[OutPoint::new(Txid::all_zeros(), 0)]);
            wallet.reserve_swap_locks("orphan", &[OutPoint::new(Txid::all_zeros(), 1)]);
        }
        maker.release_orphan_reservations().unwrap();
        let wallet = maker.wallet.read().unwrap();
        assert!(wallet.store.swap_locks.contains_key("owned"));
        assert!(!wallet.store.swap_locks.contains_key("orphan"));
        assert_eq!(wallet.store.swap_locks["owned"].outpoints.len(), 1);
        assert!(!dir.path().join("maker_swap_tracker.cbor").exists());
        assert_eq!(wallet.find_unfinished_swapcoins().1.len(), 1);
        drop(wallet);
        let error = maker
            .store_connection_state(
                "owned",
                &ConnectionState::new(ProtocolVersion::Legacy),
                true,
            )
            .unwrap_err();
        assert!(matches!(
            error,
            MakerError::General("Swap id belongs to an unfinished swap")
        ));
    }

    /// A maker holding one admitted swap, as the serve loop sees it.
    fn maker_with_a_live_swap(dir: &Path) -> (Arc<MakerServer>, ConnectionState) {
        let maker = compat_test_maker(dir, Vec::new());
        let state = ConnectionState::new(ProtocolVersion::Legacy);
        maker.ongoing_swaps.lock().unwrap().insert(
            "live".to_string(),
            SwapState {
                negotiated: NegotiatedTerms::from(&state),
                ..Default::default()
            },
        );
        (maker, state)
    }

    /// A maker with admitted swaps "a" and "b", neither funded yet.
    fn maker_with_two_swaps(dir: &Path) -> Arc<MakerServer> {
        let maker = compat_test_maker(dir, Vec::new());
        for id in ["a", "b"] {
            let state = SwapState::default();
            maker.ongoing_swaps.lock().unwrap().insert(id.into(), state);
        }
        maker
    }

    /// The start time a handler of the current admission of `id` carries.
    fn admitted_at(maker: &MakerServer, id: &str) -> Instant {
        maker.ongoing_swaps.lock().unwrap()[id].swap_start_time
    }

    fn claim_outpoints(
        maker: &MakerServer,
        id: &str,
        outpoints: &[OutPoint],
    ) -> Result<(), MakerError> {
        maker.claim_incoming_funding_outpoints(id, admitted_at(maker, id), outpoints)
    }

    fn claim_txids(maker: &MakerServer, id: &str, txids: &[Txid]) -> Result<(), MakerError> {
        maker.claim_admitted_contract_txids(id, admitted_at(maker, id), txids)
    }

    /// The incoming coin a swap builds over `funding`; `fee` stands in for the
    /// negotiated feerate, which moves the contract txid.
    fn incoming_coin(funding: OutPoint, fee: u64, swap_id: Option<&str>) -> IncomingSwapCoin {
        let secret = SecretKey::from_slice(&[2; 32]).unwrap();
        let mut coin = IncomingSwapCoin::new_legacy(
            secret,
            PublicKey::new(secret.public_key(&Secp256k1::new())),
            Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: funding,
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(50_000 - fee),
                    script_pubkey: ScriptBuf::new(),
                }],
            },
            ScriptBuf::new(),
            secret,
            Amount::from_sat(50_000),
            fee,
        );
        coin.swap_id = swap_id.map(String::from);
        coin
    }

    fn outgoing_coin(swap_id: &str) -> OutgoingSwapCoin {
        let secret = SecretKey::from_slice(&[2; 32]).unwrap();
        let mut coin = OutgoingSwapCoin::new_legacy(
            secret,
            PublicKey::new(secret.public_key(&Secp256k1::new())),
            Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: Vec::new(),
                output: Vec::new(),
            },
            ScriptBuf::new(),
            secret,
            Amount::from_sat(50_000),
            1,
        );
        coin.swap_id = Some(swap_id.into());
        coin
    }

    /// The wallet file of the maker at `dir`, as a restart reads it.
    fn saved_store(dir: &Path) -> WalletStore {
        WalletStore::read_from_disk(&dir.join("wallet"), Some("test-password".into()))
            .unwrap()
            .0
    }

    /// Memory and disk must agree that `coins` coins were saved each way.
    fn assert_batch_saved(maker: &MakerServer, dir: &Path, coins: usize) {
        let reopened_dir = tempfile::tempdir().unwrap();
        let mut reopened = test_wallet(&reopened_dir.path().join("wallet"));
        reopened.store = saved_store(dir);
        for wallet in [&*maker.wallet.read().unwrap(), &reopened] {
            assert_eq!(wallet.get_incoming_swapcoins_count(), coins);
            assert_eq!(wallet.get_outgoing_swapcoins_count(), coins);
        }
    }

    fn assert_refused(result: Result<(), MakerError>, reason: &str) {
        assert!(
            matches!(&result, Err(MakerError::General(e)) if *e == reason),
            "expected {:?}, got {:?}",
            reason,
            result
        );
    }

    #[test]
    fn funding_claim_refuses_a_repeated_outpoint() {
        let dir = tempfile::tempdir().unwrap();
        let maker = maker_with_two_swaps(dir.path());
        let funding = OutPoint::new(Txid::all_zeros(), 0);
        assert_refused(
            claim_outpoints(&maker, "a", &[funding, funding]),
            "Duplicate funding outpoint",
        );
        // The refused request must leave no claim behind.
        claim_outpoints(&maker, "b", &[funding]).unwrap();
    }

    /// The attack: one funding output under two feerates gives two contract
    /// txids, so the txid claim passes and only the outpoint claim refuses.
    #[test]
    fn funding_claim_refuses_another_live_swaps_outpoint_at_any_feerate() {
        let dir = tempfile::tempdir().unwrap();
        let maker = maker_with_two_swaps(dir.path());
        let funding = OutPoint::new(Txid::all_zeros(), 0);
        for (id, fee) in [("a", 1), ("b", 2)] {
            let txid = incoming_coin(funding, fee, None).contract_tx.compute_txid();
            claim_txids(&maker, id, &[txid]).unwrap();
        }
        claim_outpoints(&maker, "a", &[funding]).unwrap();
        let reuse = || claim_outpoints(&maker, "b", &[funding]);
        assert_refused(reuse(), "Funding outpoint already in use");

        // A live coin alone still holds the outpoint.
        {
            let mut swaps = maker.ongoing_swaps.lock().unwrap();
            let state = swaps.get_mut("a").unwrap();
            state.claimed_incoming_outpoints.clear();
            state.incoming_swapcoins = vec![incoming_coin(funding, 1, Some("a"))];
        }
        assert_refused(reuse(), "Funding outpoint already in use");

        // The claim leaves with the swap, so an unfunded one frees it.
        maker.remove_swap_state("a").unwrap();
        reuse().unwrap();
    }

    #[test]
    fn funding_claim_retry_must_repeat_the_same_outpoints() {
        let dir = tempfile::tempdir().unwrap();
        let maker = maker_with_two_swaps(dir.path());
        let [first, second] = [0, 1].map(|vout| OutPoint::new(Txid::all_zeros(), vout));
        for _ in 0..2 {
            claim_outpoints(&maker, "a", &[first]).unwrap();
        }
        assert_refused(
            claim_outpoints(&maker, "a", &[second]),
            "Funding outpoints differ from the claim",
        );
        // Another output of the same funding tx is different money.
        claim_outpoints(&maker, "b", &[second]).unwrap();
    }

    /// The race: the idle drain takes the swap after the handler's last liveness
    /// check. Its claim is free then, so saving and funding would back two swaps.
    #[test]
    fn funding_batch_save_refuses_a_drained_swap() {
        let dir = tempfile::tempdir().unwrap();
        let maker = maker_with_two_swaps(dir.path());
        // Written up front, so the file can show that nothing was added.
        maker.wallet.read().unwrap().save_to_disk().unwrap();
        let funding = OutPoint::new(Txid::all_zeros(), 0);
        let mut state = ConnectionState::new(ProtocolVersion::Legacy);
        state.incoming_swapcoins = vec![incoming_coin(funding, 1, Some("a"))];
        state.outgoing_swapcoins = vec![outgoing_coin("a")];
        let txid = state.incoming_swapcoins[0].contract_tx.compute_txid();
        let admit = |start: Instant| {
            let stored = SwapState {
                outgoing_swapcoins: state.outgoing_swapcoins.clone(),
                swap_start_time: start,
                ..Default::default()
            };
            let mut swaps = maker.ongoing_swaps.lock().unwrap();
            swaps.insert("a".into(), stored);
        };
        let claim = || {
            claim_outpoints(&maker, "a", &[funding]).unwrap();
            claim_txids(&maker, "a", &[txid]).unwrap();
        };
        let save = |state: &ConnectionState| {
            maker.save_funding_batch(
                "a",
                state.swap_start_time,
                &state.incoming_swapcoins,
                &state.outgoing_swapcoins,
            )
        };
        let assert_saved = |coins: usize| assert_batch_saved(&maker, dir.path(), coins);
        let expired = "Swap plan expired; the taker must send new SwapDetails";
        let unclaimed = "Swap no longer holds its incoming funding";

        admit(state.swap_start_time);
        claim();
        thread::sleep(Duration::from_millis(2));
        let drained = maker.drain_idle_swaps(Duration::from_millis(1)).unwrap();
        assert_eq!(drained.len(), 1);
        assert_refused(save(&state), expired);
        assert_saved(0);

        // Nor may a handover that arrived before the drain put the coins back.
        let mut late = state.clone();
        late.swap_id = Some("a".into());
        late.phase = SwapPhase::AwaitingPrivateKeyHandover;
        // With no script to watch, the handler skips its backend spend check.
        late.incoming_swapcoins[0].multisig_redeemscript = None;
        let message = LegacyTakerMessage::PrivateKeyHandover(PrivateKeyHandover {
            id: "a".into(),
            privkeys: vec![SwapPrivkey {
                identifier: ScriptBuf::new(),
                key: SecretKey::from_slice(&[2; 32]).unwrap(),
            }],
        });
        assert_refused(
            handle_legacy_message(&maker, &mut late, message).map(drop),
            expired,
        );
        assert_saved(0);

        // A new admission of the same id is not this handler's swap, and it
        // cannot save either before it claims the funding itself.
        let mut readmitted = state.clone();
        readmitted.swap_start_time += Duration::from_secs(1);
        admit(readmitted.swap_start_time);
        let stale = state.swap_start_time;
        assert_refused(
            maker.claim_incoming_funding_outpoints("a", stale, &[funding]),
            expired,
        );
        assert_refused(
            maker.claim_admitted_contract_txids("a", stale, &[txid]),
            expired,
        );
        {
            let swaps = maker.ongoing_swaps.lock().unwrap();
            assert!(swaps["a"].claimed_incoming_outpoints.is_empty());
            assert!(swaps["a"].claimed_incoming_txids.is_empty());
        }
        assert_refused(save(&state), expired);
        assert_refused(save(&readmitted), unclaimed);
        claim_txids(&maker, "a", &[txid]).unwrap();
        assert_refused(save(&readmitted), unclaimed);
        assert_saved(0);

        claim();
        save(&readmitted).unwrap();
        assert_saved(1);
    }

    /// The race: the drain is about to lock the swaps while a save sits between
    /// its ownership check and its write. The save must keep the drain out.
    #[test]
    fn drain_cannot_split_a_funding_batch_save() {
        let dir = tempfile::tempdir().unwrap();
        let maker = maker_with_two_swaps(dir.path());
        let funding = OutPoint::new(Txid::all_zeros(), 0);
        let incoming = incoming_coin(funding, 1, Some("a"));
        let outgoing = outgoing_coin("a");
        claim_outpoints(&maker, "a", &[funding]).unwrap();
        claim_txids(&maker, "a", &[incoming.contract_tx.compute_txid()]).unwrap();
        {
            // Idle for long enough that the drain takes it if it gets the lock.
            let mut swaps = maker.ongoing_swaps.lock().unwrap();
            let state = swaps.get_mut("a").unwrap();
            state.outgoing_swapcoins = vec![outgoing.clone()];
            state.last_activity = Instant::now() - Duration::from_secs(120);
        }

        let (at_gate_tx, at_gate_rx) = mpsc::channel();
        let (checked_tx, checked_rx) = mpsc::channel();
        let draining = maker.clone();
        let drain = thread::spawn(move || {
            BEFORE_DRAIN.set(Some(Box::new(move || {
                at_gate_tx.send(()).unwrap();
                checked_rx.recv().unwrap();
            })));
            draining.drain_idle_swaps(Duration::from_secs(60)).unwrap()
        });
        at_gate_rx.recv().unwrap();

        let saving = maker.clone();
        BEFORE_BATCH_WRITE.set(Some(Box::new(move || {
            checked_tx.send(()).unwrap();
            // Long enough for the drain to take the lock if the save let go of it.
            thread::sleep(Duration::from_millis(200));
            assert!(
                saving.ongoing_swaps.try_lock().is_err(),
                "the save released the swaps between its check and its write"
            );
        })));
        let start = admitted_at(&maker, "a");
        maker
            .save_funding_batch("a", start, &[incoming], &[outgoing])
            .unwrap();

        // The drain ran second, and the save had refreshed the swap.
        assert!(drain.join().unwrap().is_empty());
        assert!(maker.ongoing_swaps.lock().unwrap().contains_key("a"));
        assert_batch_saved(&maker, dir.path(), 1);
    }

    /// A handler that outlived its admission must not reserve coins, confirm a
    /// proof or release a claim under an id that a newer admission now holds.
    #[test]
    fn funding_claim_refuses_a_replaced_admission() {
        let dir = tempfile::tempdir().unwrap();
        let maker = maker_with_two_swaps(dir.path());
        let coin = OutPoint::new(Txid::all_zeros(), 0);
        let value = Amount::from_sat(1_000_000);
        add_seed_coin(&mut maker.wallet.write().unwrap(), coin, value);
        let plan = [SplitPlan {
            utxos: vec![coin],
            value: Amount::from_sat(500_000),
        }];
        // With no addresses the plan's coins are claimed and nothing is built.
        let fund = |start: Instant, addresses: &[Address]| {
            maker
                .execute_frozen_plan("a", start, &plan, plan[0].value, addresses, 1.0)
                .map(drop)
        };
        let reserved = || maker.wallet.read().unwrap().store.swap_locks.len();

        let current = admitted_at(&maker, "a");
        let other = current + Duration::from_secs(1);
        let expired = "Swap plan expired; the taker must send new SwapDetails";
        assert_refused(fund(other, &[]), expired);
        assert_eq!(reserved(), 0);
        assert!(maker.ongoing_swaps.lock().unwrap()["a"]
            .claimed_plan
            .is_empty());

        // The confirmation wait stops. With nothing to wait for, the check
        // after the wait refuses instead.
        let waited = maker.confirm_proof_of_funding("a", other, &[coin]);
        assert!(
            matches!(
                waited,
                Err(MakerError::Wallet(WalletError::Interrupted(
                    "Abort requested"
                )))
            ),
            "{:?}",
            waited
        );
        assert_refused(maker.confirm_proof_of_funding("a", other, &[]), expired);

        fund(current, &[]).unwrap();
        assert_eq!(reserved(), 1);

        // The id is admitted anew between this handler's claim and its build,
        // which then fails because its coin is gone.
        let newer_coin = OutPoint::new(Txid::all_zeros(), 1);
        let replaced = maker.clone();
        BEFORE_BUILD.set(Some(Box::new(move || {
            let mut wallet = replaced.wallet.write().unwrap();
            // Naming the coin also drops it from the wallet's cache.
            wallet.release_swap_locks("a", Some(&[coin]));
            wallet.reserve_swap_locks("a", &[newer_coin]);
            let newer = SwapState {
                swap_start_time: other,
                claimed_plan: vec![SplitPlan {
                    utxos: vec![newer_coin],
                    value,
                }],
                ..Default::default()
            };
            let mut swaps = replaced.ongoing_swaps.lock().unwrap();
            swaps.insert("a".into(), newer);
        })));
        let address = Address::p2wsh(&ScriptBuf::new(), Network::Regtest);
        let failed = fund(current, &[address]);
        assert!(
            matches!(&failed, Err(MakerError::Wallet(WalletError::General(e)))
                if e.contains("is no longer in the wallet")),
            "{:?}",
            failed
        );
        let wallet = maker.wallet.read().unwrap();
        assert!(wallet.store.swap_locks["a"].outpoints.contains(&newer_coin));
        let swaps = maker.ongoing_swaps.lock().unwrap();
        assert_eq!(swaps["a"].claimed_plan[0].utxos, [newer_coin]);
    }

    /// Taproot claims no outpoints, so its txid claim alone guards the save.
    #[test]
    fn taproot_batch_save_needs_its_txid_claim() {
        let dir = tempfile::tempdir().unwrap();
        let maker = maker_with_two_swaps(dir.path());
        let mut swaps = maker.ongoing_swaps.lock().unwrap();
        swaps.get_mut("a").unwrap().negotiated.protocol = ProtocolVersion::Taproot;
        drop(swaps);
        let secret = SecretKey::from_slice(&[2; 32]).unwrap();
        let (key, _) = secret.x_only_public_key(&Secp256k1::new());
        let value = Amount::from_sat(50_000);
        let hashlock = create_hashlock_script(&[7; 32], &key);
        // The maker's own hop refunds sooner than the one that pays it.
        let [(incoming_tx, incoming_timelock), (outgoing_tx, outgoing_timelock)] =
            [(0, 200), (1, 100)].map(|(vout, height)| {
                let locktime = LockTime::from_height(height).unwrap();
                let timelock = create_timelock_script(locktime, &key);
                let (script_pubkey, _) =
                    create_taproot_script(hashlock.clone(), timelock.clone(), key).unwrap();
                let funding = OutPoint::new(Txid::all_zeros(), vout);
                let mut tx = incoming_coin(funding, 0, None).contract_tx;
                tx.output = vec![TxOut {
                    value,
                    script_pubkey,
                }];
                (tx, timelock)
            });
        let txid = incoming_tx.compute_txid();
        let mut incoming = IncomingSwapCoin::new_taproot(
            secret,
            hashlock.clone(),
            incoming_timelock,
            incoming_tx,
            value,
            1,
        );
        let mut outgoing = OutgoingSwapCoin::new_taproot(
            secret,
            hashlock,
            outgoing_timelock,
            outgoing_tx,
            value,
            1,
        );
        incoming.swap_id = Some("a".into());
        outgoing.swap_id = Some("a".into());
        let (incoming, outgoing) = ([incoming], [outgoing]);
        let save = || {
            let start = admitted_at(&maker, "a");
            maker.save_funding_batch("a", start, &incoming, &outgoing)
        };
        assert_refused(save(), "Swap no longer holds its incoming funding");
        claim_txids(&maker, "a", &[txid]).unwrap();
        save().unwrap();
        assert_batch_saved(&maker, dir.path(), 1);
    }

    /// Methods v0.2.3 shipped name only the swap id. They must keep working, and
    /// act on the admission that holds the id.
    #[test]
    fn released_maker_methods_act_on_the_stored_admission() {
        let dir = tempfile::tempdir().unwrap();
        let maker = maker_with_two_swaps(dir.path());
        let txid = Txid::all_zeros();
        maker.claim_incoming_contract_txids("a", &[txid]).unwrap();
        assert_eq!(
            maker.ongoing_swaps.lock().unwrap()["a"].claimed_incoming_txids,
            [txid]
        );
        assert_refused(
            maker.claim_incoming_contract_txids("b", &[txid]),
            "Contract txid already in use",
        );
        assert_refused(
            maker.claim_incoming_contract_txids("gone", &[txid]),
            "No stored state for this swap",
        );
    }

    /// The attack: a proof that names someone's funding and then fails would
    /// block their swap for as long as keepalives hold the failed one open.
    #[test]
    fn refused_legacy_proof_frees_its_claims() {
        let dir = tempfile::tempdir().unwrap();
        let mut maker = maker_with_two_swaps(dir.path());
        let (watch_tx, watches) = mpsc::channel();
        Arc::get_mut(&mut maker).unwrap().watch_service = WatchService::spawn(
            watch_tx,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
            || Ok(()),
        )
        .unwrap();
        // What was registered and what was unwatched since the last call.
        let watch_commands = || {
            let (mut registered, mut unwatched) = (Vec::new(), Vec::new());
            for command in watches.try_iter() {
                match command {
                    WatcherCommand::RegisterWatchRequest {
                        outpoint,
                        script_pubkey,
                    } => registered.push((outpoint, script_pubkey)),
                    WatcherCommand::Unwatch {
                        outpoint,
                        script_pubkey,
                    } => unwatched.push((outpoint, script_pubkey)),
                    _ => {}
                }
            }
            (registered, unwatched)
        };
        let no_commands = (Vec::new(), Vec::new());
        let nonce = SecretKey::from_slice(&[3; 32]).unwrap();
        let tweakable = maker.get_tweakable_keypair().unwrap().1;
        let pubkey = calculate_pubkey_from_nonce(&tweakable, &nonce).unwrap();
        let multisig_redeemscript = create_multisig_redeemscript(&pubkey, &pubkey);
        let funding_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: Vec::new(),
            output: vec![TxOut {
                value: Amount::from_sat(500_000),
                script_pubkey: redeemscript_to_scriptpubkey(&multisig_redeemscript).unwrap(),
            }],
        };
        let funding = OutPoint::new(funding_tx.compute_txid(), 0);
        let funding_spk = funding_tx.output[0].script_pubkey.clone();
        // A chain where the funding is mined and unspent, and a fee no swap can
        // pay: a good proof passes, then its build fails after registering.
        let server = mock_electrum({
            let funding_hex = serialize_hex(&funding_tx);
            move |method, _| match method {
                "blockchain.transaction.get" => Ok(json!(funding_hex)),
                "blockchain.scripthash.get_history" => {
                    Ok(json!([{ "tx_hash": funding.txid, "height": 1 }]))
                }
                "blockchain.scripthash.listunspent" => Ok(json!([
                    { "tx_hash": funding.txid, "tx_pos": 0, "height": 1, "value": 500_000 }
                ])),
                _ => Ok(Value::Null),
            }
        });
        let inner = Arc::get_mut(&mut maker).unwrap();
        inner.config.base_fee = 1_000_000;
        inner.backend = BackendConnector::new(
            BackendConfig::Electrum(ElectrumConfig {
                url: server.url.clone(),
                ..Default::default()
            }),
            // Its own flag: the maker's would stop the connect before the wait.
            Arc::new(AtomicBool::new(false)),
        );
        inner.wallet.write().unwrap().blockchain = inner.backend.connect().unwrap();

        let mut state = ConnectionState::new(ProtocolVersion::Legacy);
        state.swap_id = Some("a".into());
        state.phase = SwapPhase::AwaitingContractData;
        state.swap_amount = Amount::from_sat(500_000);
        state.incoming_count = 1;
        state.swap_feerate = 1.0;
        state.timelock = 20;
        state.swap_start_time = admitted_at(&maker, "a");
        let contract = |locktime: u16| {
            create_contract_redeemscript(&pubkey, &pubkey, &Hash160::hash(&[7; 32]), &locktime)
        };
        let agreed = contract(20 + MIN_CONTRACT_REACTION_TIME);
        let binding = (funding, redeemscript_to_scriptpubkey(&agreed).unwrap());
        maker
            .wallet
            .write()
            .unwrap()
            .cache_prevout_to_contract(&[binding])
            .unwrap();
        let mut proof = ProofOfFunding {
            id: "a".into(),
            confirmed_funding_txes: vec![FundingTxInfo {
                funding_tx,
                multisig_redeemscript,
                multisig_nonce: nonce,
                // Both hops share one locktime, which is refused on sight.
                contract_redeemscript: contract(20),
                hashlock_nonce: nonce,
            }],
            next_openswap_info: Vec::new(),
            refund_locktime: 20,
        };
        let send = |state: &mut ConnectionState, proof: &ProofOfFunding| {
            let message = LegacyTakerMessage::ProofOfFunding(proof.clone());
            handle_legacy_message(&maker, state, message).map(drop)
        };

        // Refused before the claim: "b" holds the funding, yet the terms are
        // what the maker names.
        claim_outpoints(&maker, "b", &[funding]).unwrap();
        assert_refused(
            send(&mut state, &proof),
            "Next hop locktime too close to current hop locktime",
        );
        proof.confirmed_funding_txes[0].contract_redeemscript = agreed;
        assert_refused(send(&mut state, &proof), "Funding outpoint already in use");
        let start_b = admitted_at(&maker, "b");
        maker.release_unverified_claims("b", start_b).unwrap();
        // "b" may be watching that funding, so the refused proof left it alone.
        assert_eq!(watch_commands(), no_commands);

        // A build that fails after registering removes exactly what it registered.
        assert_refused(send(&mut state, &proof), "Swap fee exceeds incoming amount");
        let contract_tx = &state.incoming_swapcoins[0].contract_tx;
        let txid = contract_tx.compute_txid();
        let proof_watches = vec![
            (
                OutPoint::new(txid, 0),
                contract_tx.output[0].script_pubkey.clone(),
            ),
            (funding, funding_spk),
        ];
        let rolled_back = (proof_watches.clone(), proof_watches);
        assert_eq!(watch_commands(), rolled_back);

        // Good terms again, so this claims, then fails in the confirmation wait. The
        // shutdown flag ends that wait at once instead of after its full timeout.
        maker.shutdown.store(true, Ordering::SeqCst);
        let refuse = |state: &mut ConnectionState| {
            let result = send(state, &proof);
            assert!(
                matches!(result, Err(MakerError::Wallet(WalletError::Interrupted(_)))),
                "{:?}",
                result
            );
        };
        // A height an earlier failed proof recorded, and one a passed proof did.
        let set_height = || {
            let mut swaps = maker.ongoing_swaps.lock().unwrap();
            swaps.get_mut("a").unwrap().funding_confirmation_height = Some(90);
        };
        let height = || maker.ongoing_swaps.lock().unwrap()["a"].funding_confirmation_height;
        set_height();
        refuse(&mut state);
        // It failed before it registered any watch, so there is none to remove.
        assert_eq!(watch_commands(), no_commands);
        assert_eq!(height(), None);

        // An idle drain before the build fails removes them too, and no late one
        // can follow.
        let start_a = state.swap_start_time;
        let watch =
            |incoming: &[IncomingSwapCoin]| maker.register_proof_watches("a", start_a, incoming);
        watch(&state.incoming_swapcoins).unwrap();
        let admission = {
            let mut swaps = maker.ongoing_swaps.lock().unwrap();
            let stored = swaps.get_mut("a").unwrap();
            let admission = SwapState {
                proof_watches: Vec::new(),
                ..stored.clone()
            };
            stored.phase = SwapPhase::AwaitingContractData;
            stored.last_activity = Instant::now() - Duration::from_secs(120);
            admission
        };
        let drained = maker.drain_idle_swaps(Duration::from_secs(60)).unwrap();
        assert!(drained.is_empty());
        assert_eq!(watch_commands(), rolled_back);
        assert_refused(
            watch(&state.incoming_swapcoins),
            "Swap plan expired; the taker must send new SwapDetails",
        );
        let mut swaps = maker.ongoing_swaps.lock().unwrap();
        swaps.insert("a".into(), admission);
        drop(swaps);

        claim_outpoints(&maker, "b", &[funding]).unwrap();
        claim_txids(&maker, "b", &[txid]).unwrap();
        maker.remove_swap_state("b").unwrap();

        // Another admission's late failure must not free this one's claims.
        claim_outpoints(&maker, "a", &[funding]).unwrap();
        claim_txids(&maker, "a", &[txid]).unwrap();
        let assert_held = || {
            let swaps = maker.ongoing_swaps.lock().unwrap();
            assert_eq!(swaps["a"].claimed_incoming_outpoints, [funding]);
            assert_eq!(swaps["a"].claimed_incoming_txids, [txid]);
        };
        let other_admission = state.swap_start_time + Duration::from_secs(1);
        maker
            .release_unverified_claims("a", other_admission)
            .unwrap();
        assert_held();

        // Nor may a failed retry, once an earlier proof has passed.
        let mut swaps = maker.ongoing_swaps.lock().unwrap();
        swaps.get_mut("a").unwrap().incoming_swapcoins = state.incoming_swapcoins.clone();
        drop(swaps);
        set_height();
        refuse(&mut state);
        assert_held();
        assert_eq!(watch_commands(), no_commands);
        assert_eq!(height(), Some(90));
    }

    /// The race: while this admission plans, another one of the same id saves
    /// its funding and drains, so only the re-check under the locks sees it.
    #[test]
    fn admission_refuses_an_id_saved_while_it_planned() {
        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        add_seed_coin(
            &mut maker.wallet.write().unwrap(),
            OutPoint::new(Txid::all_zeros(), 0),
            Amount::from_sat(1_000_000),
        );
        let mut state = ConnectionState::new(ProtocolVersion::Legacy);
        state.swap_amount = Amount::from_sat(500_000);
        state.tx_count = 1;
        state.incoming_count = 1;
        state.max_input_budget = 2;
        state.swap_feerate = 1.0;

        AFTER_PLANNING.set(Some(|maker, swap_id| {
            maker
                .save_outgoing_swapcoin(&outgoing_coin(swap_id))
                .unwrap();
        }));
        assert_refused(
            maker.store_connection_state("raced", &state, true),
            "Swap id belongs to an unfinished swap",
        );
        assert!(
            AFTER_PLANNING.take().is_none(),
            "planning was never reached"
        );
        assert!(maker.ongoing_swaps.lock().unwrap().is_empty());

        // The same terms under an id nobody saved are admitted.
        maker.store_connection_state("free", &state, true).unwrap();
    }

    /// The race: a batch drained before its save leaves nothing on disk, yet its
    /// recovery deletes wallet records by swap id until it ends.
    #[test]
    fn admission_refuses_an_id_still_in_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let maker = maker_with_two_swaps(dir.path());
        add_seed_coin(
            &mut maker.wallet.write().unwrap(),
            OutPoint::new(Txid::all_zeros(), 0),
            Amount::from_sat(1_000_000),
        );
        {
            let mut swaps = maker.ongoing_swaps.lock().unwrap();
            let state = swaps.get_mut("a").unwrap();
            state.outgoing_swapcoins = vec![outgoing_coin("a")];
            state.last_activity = Instant::now() - Duration::from_secs(120);
        }
        let drained = maker
            .drain_idle_swaps_for_recovery(Duration::from_secs(60))
            .unwrap();
        assert_eq!(drained.len(), 1);

        let mut state = ConnectionState::new(ProtocolVersion::Legacy);
        state.swap_amount = Amount::from_sat(500_000);
        state.tx_count = 1;
        state.incoming_count = 1;
        state.max_input_budget = 2;
        state.swap_feerate = 1.0;
        let admit = || maker.store_connection_state("a", &state, true);
        // Refused from the drain on, before the recovery thread has even started.
        assert_refused(admit(), "Swap id is still in recovery");
        // The guard alone holds the id, so a dispatch that drops it, as a
        // failed thread spawn does, frees the id.
        drop(drained);
        admit().unwrap();
    }

    /// The race: a drain that drops the entry first and its reservation later can
    /// free what a new admission of the id reserved in between.
    #[test]
    fn drain_drops_an_entry_and_its_reservation_together() {
        let dir = tempfile::tempdir().unwrap();
        let maker = maker_with_two_swaps(dir.path());
        maker
            .wallet
            .write()
            .unwrap()
            .reserve_swap_locks("a", &[OutPoint::new(Txid::all_zeros(), 0)]);
        {
            let mut swaps = maker.ongoing_swaps.lock().unwrap();
            let state = swaps.get_mut("a").unwrap();
            state.phase = SwapPhase::AwaitingContractData;
            state.last_activity = Instant::now() - Duration::from_secs(120);
        }

        let (at_gate_tx, at_gate_rx) = mpsc::channel();
        let (go_tx, go_rx) = mpsc::channel();
        let draining = maker.clone();
        let drain = thread::spawn(move || {
            BEFORE_DRAIN.set(Some(Box::new(move || {
                at_gate_tx.send(()).unwrap();
                go_rx.recv().unwrap();
            })));
            draining.drain_idle_swaps(Duration::from_secs(60)).unwrap()
        });
        at_gate_rx.recv().unwrap();
        // While the reservation cannot be released, the entry must stay too.
        let wallet = maker.wallet.read().unwrap();
        go_tx.send(()).unwrap();
        thread::sleep(Duration::from_millis(200));
        // Never waits: a drain holding the swaps first would be waiting for us.
        assert!(
            maker
                .ongoing_swaps
                .try_lock()
                .is_ok_and(|swaps| swaps.contains_key("a")),
            "the drain took the swaps before the wallet"
        );
        assert!(wallet.store.swap_locks.contains_key("a"));
        drop(wallet);

        assert!(drain.join().unwrap().is_empty());
        assert!(!maker.ongoing_swaps.lock().unwrap().contains_key("a"));
        assert!(maker.wallet.read().unwrap().store.swap_locks.is_empty());
    }

    /// After a restart only the wallet knows the outpoint is taken. A saved
    /// coin with no swap id has no provable owner, so it refuses everyone.
    #[test]
    fn funding_claim_refuses_a_saved_coins_outpoint_after_restart() {
        let funding = OutPoint::new(Txid::all_zeros(), 0);
        for (owner, refused) in [(Some("gone"), true), (None, true), (Some("a"), false)] {
            let dir = tempfile::tempdir().unwrap();
            let maker = maker_with_two_swaps(dir.path());
            maker
                .save_incoming_swapcoin(&incoming_coin(funding, 1, owner))
                .unwrap();
            drop(maker);

            // The restarted maker knows only what the wallet file holds.
            let saved = saved_store(dir.path());
            let restarted_dir = tempfile::tempdir().unwrap();
            let maker = maker_with_two_swaps(restarted_dir.path());
            maker.wallet.write().unwrap().store = saved;
            let result = claim_outpoints(&maker, "a", &[funding]);
            if refused {
                assert_refused(result, "Funding outpoint already in use");
            } else {
                result.unwrap();
            }
        }
    }

    /// Without a drain the serve loop's check does nothing. With one and no
    /// swap in progress, the maker stops at once.
    #[test]
    fn drain_with_no_swaps_stops_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        maker.stop_if_drained().unwrap();
        assert!(!maker.shutdown.load(Ordering::SeqCst));

        maker.start_drain();
        assert!(maker.is_draining());
        maker.stop_if_drained().unwrap();
        assert!(maker.shutdown.load(Ordering::SeqCst));
    }

    /// A drain refuses a new swap id and lets a known one resume, as a taker
    /// reconnecting after a dropped connection does.
    #[test]
    fn drain_refuses_new_swaps_and_lets_known_ones_resume() {
        let dir = tempfile::tempdir().unwrap();
        let (maker, state) = maker_with_a_live_swap(dir.path());
        maker.start_drain();

        let error = maker
            .store_connection_state("new", &state, true)
            .unwrap_err();
        assert!(matches!(
            error,
            MakerError::General("Maker is stopping and takes no new swaps")
        ));
        assert!(!maker.ongoing_swaps.lock().unwrap().contains_key("new"));

        // The resend gets the live admission's start time, not its own.
        let (start, _) = maker.store_admission_state("live", &state, true).unwrap();
        assert_eq!(start, admitted_at(&maker, "live"));
        assert_ne!(start, state.swap_start_time);
        assert!(!maker.shutdown.load(Ordering::SeqCst));
    }

    /// The drain waits for the swap, and for the sweep after the swap has left
    /// `ongoing_swaps`: shutdown must not fire in between. A failed sweep puts
    /// the swap back before the guard drops, and the drain keeps waiting.
    #[test]
    fn drain_waits_through_settling_and_a_failed_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let (maker, state) = maker_with_a_live_swap(dir.path());
        maker.start_drain();
        maker.stop_if_drained().unwrap();
        assert!(!maker.shutdown.load(Ordering::SeqCst), "a swap is live");

        // The swap completes: out of the map, into settling, in one step.
        let settling = maker.begin_settling("live").unwrap();
        assert!(maker.ongoing_swaps.lock().unwrap().is_empty());
        maker.stop_if_drained().unwrap();
        assert!(
            !maker.shutdown.load(Ordering::SeqCst),
            "settling holds the drain"
        );

        // The sweep fails: the swap goes back while the guard is alive.
        let mut completed = state.clone();
        completed.phase = SwapPhase::Completed;
        maker
            .store_connection_state("live", &completed, false)
            .unwrap();
        drop(settling);
        maker.stop_if_drained().unwrap();
        assert!(
            !maker.shutdown.load(Ordering::SeqCst),
            "the reinserted swap holds the drain"
        );

        // Recovery or a later completion ends it; now nothing is left. The
        // guard dropped just now, so the replay grace still holds the drain.
        maker.remove_swap_state("live").unwrap();
        maker.stop_if_drained().unwrap();
        assert!(!maker.shutdown.load(Ordering::SeqCst), "replay grace");
        maker
            .stop_if_drained_at(Instant::now() + super::HANDOVER_REPLAY_GRACE)
            .unwrap();
        assert!(maker.shutdown.load(Ordering::SeqCst));
    }

    /// A failed attempt before the last retry may leave the maker's
    /// settlement timestamp untouched.
    #[test]
    fn replay_grace_covers_the_takers_retry_path() {
        use crate::taker::api::{
            FINALIZE_RETRY_DELAY, HANDOVER_HELLO_TIMEOUT, HANDOVER_RESPONSE_TIMEOUT,
            MAX_FINALIZE_ATTEMPTS,
        };

        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        maker.start_drain();
        let settled = Instant::now();
        *maker.last_settled.lock().unwrap() = Some(settled);

        #[cfg(not(feature = "integration-test"))]
        let (connect, admission) = (
            Duration::from_secs(crate::taker::api::CONNECT_TIMEOUT_SECS),
            crate::maker::server::PENDING_CONNECTION_TIMEOUT,
        );
        #[cfg(feature = "integration-test")]
        let (connect, admission) = (Duration::ZERO, Duration::ZERO);

        let reconnect = FINALIZE_RETRY_DELAY + connect + HANDOVER_HELLO_TIMEOUT;
        // The first attempt loses its reply. Any intermediate attempt times
        // out at Hello; it sends no handover and cannot refresh the cache.
        let last_hello = HANDOVER_RESPONSE_TIMEOUT + reconnect * (MAX_FINALIZE_ATTEMPTS - 1);
        maker
            .stop_if_drained_at(settled + last_hello + admission)
            .unwrap();
        assert!(!maker.shutdown.load(Ordering::SeqCst));

        // An intermediate stream can also lose the request after Hello,
        // costing the full reply wait without reaching the replay cache.
        let missed_replies = HANDOVER_RESPONSE_TIMEOUT * (MAX_FINALIZE_ATTEMPTS - 2);
        maker
            .stop_if_drained_at(settled + last_hello + missed_replies + admission)
            .unwrap();
        assert!(!maker.shutdown.load(Ordering::SeqCst));
    }

    /// Serving a replay keeps the drain up for a further retry.
    #[test]
    fn serving_a_replay_restarts_the_grace_window() {
        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        *maker.last_settled.lock().unwrap() = Some(Instant::now() - super::HANDOVER_REPLAY_GRACE);
        let request = crate::protocol::common_messages::PrivateKeyHandover {
            id: "replayed".into(),
            privkeys: vec![],
        };
        let protocol = crate::protocol::common_messages::ProtocolVersion::Taproot;
        let response =
            crate::protocol::common_messages::MakerToTakerMessage::TaprootPrivateKeyHandover(
                request.clone(),
            );
        maker
            .cache_completed_handover(protocol, request.clone(), &response)
            .unwrap();
        assert!(maker
            .replay_completed_handover(protocol, &request)
            .unwrap()
            .is_some());
        maker.start_drain();
        maker.stop_if_drained().unwrap();
        assert!(!maker.shutdown.load(Ordering::SeqCst));
    }

    /// The replay window never outlasts the drain limit, however recent the
    /// last settled swap or replay is.
    #[test]
    fn replay_grace_does_not_outlast_the_drain_deadline() {
        // The limit is shorter than the grace in every build, so the replay
        // window is still open when the limit passes.
        assert!(super::HANDOVER_REPLAY_GRACE > Duration::from_secs(3));
        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        maker.start_drain_within(Duration::from_secs(2));
        *maker.last_settled.lock().unwrap() = Some(Instant::now());
        maker.stop_if_drained().unwrap();
        assert!(!maker.shutdown.load(Ordering::SeqCst), "inside the limit");
        maker
            .stop_if_drained_at(Instant::now() + Duration::from_secs(3))
            .unwrap();
        assert!(
            maker.shutdown.load(Ordering::SeqCst),
            "past the limit, with the replay grace still open"
        );
    }

    /// A taker that lost its handover reply retries after a settled swap. The
    /// drain stays up for that retry, and the deadline still ends it.
    #[test]
    fn drain_keeps_a_replay_window_after_the_last_swap_settles() {
        let dir = tempfile::tempdir().unwrap();
        let (maker, _state) = maker_with_a_live_swap(dir.path());
        maker.start_drain();
        drop(maker.begin_settling("live").unwrap());
        maker.stop_if_drained().unwrap();
        assert!(!maker.shutdown.load(Ordering::SeqCst));
        let later = Instant::now() + super::HANDOVER_REPLAY_GRACE;
        maker.stop_if_drained_at(later).unwrap();
        assert!(maker.shutdown.load(Ordering::SeqCst));
    }

    /// A swap that never ends cannot hold the drain for ever. Asking again does
    /// not move the deadline.
    #[test]
    fn drain_gives_up_at_the_deadline_and_asking_again_does_not_extend_it() {
        let dir = tempfile::tempdir().unwrap();
        let (maker, _) = maker_with_a_live_swap(dir.path());
        let limit = Duration::from_secs(600);
        maker.start_drain_within(limit);
        let deadline = *maker.drain_deadline.get().unwrap();
        maker.start_drain_within(Duration::from_secs(86_400));
        maker.start_drain();
        assert_eq!(*maker.drain_deadline.get().unwrap(), deadline);

        maker
            .stop_if_drained_at(deadline - Duration::from_secs(5))
            .unwrap();
        assert!(!maker.shutdown.load(Ordering::SeqCst), "inside the limit");
        maker
            .stop_if_drained_at(deadline + Duration::from_secs(5))
            .unwrap();
        assert!(maker.shutdown.load(Ordering::SeqCst), "past the limit");
    }

    /// Non-finite or below-minimum fidelity feerates clamp to the relay
    /// minimum; a valid value is kept. A plain `<` comparison would let
    /// `nan` through into the bond fee math. A name or fee percentage takers
    /// would refuse stops startup.
    /// A bond below the shared discovery floor must stop startup, not fund a
    /// bond no taker can find. The floor itself is exactly accepted.
    #[test]
    fn maker_config_rejects_fidelity_amount_below_the_discovery_floor() {
        let timelock = if cfg!(feature = "integration-test") {
            950
        } else {
            15_000
        };
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let resolve = |amount: u64| {
            std::fs::write(
                &path,
                format!("fidelity_timelock = {timelock}\nfidelity_amount = {amount}\n"),
            )
            .unwrap();
            MakerServerConfig::new(Some(&path))
        };

        // The value that silently stranded makers before this check.
        let err = resolve(1_000).unwrap_err();
        assert!(
            matches!(
                err,
                WalletError::Fidelity(FidelityError::BondAmountTooLow {
                    configured: 1_000,
                    minimum: MIN_FIDELITY_BOND_AMOUNT_SATS,
                })
            ),
            "{:?}",
            err
        );

        // Just under the floor is still refused; the floor itself is kept.
        assert!(resolve(MIN_FIDELITY_BOND_AMOUNT_SATS - 1).is_err());
        assert_eq!(
            resolve(MIN_FIDELITY_BOND_AMOUNT_SATS)
                .unwrap()
                .fidelity_amount,
            MIN_FIDELITY_BOND_AMOUNT_SATS
        );
        assert_eq!(
            resolve(MIN_FIDELITY_BOND_AMOUNT_SATS * 50)
                .unwrap()
                .fidelity_amount,
            MIN_FIDELITY_BOND_AMOUNT_SATS * 50
        );
    }

    /// A value the parser cannot read stops startup. It must not become the
    /// default, which would silently change a fee or safety setting.
    #[test]
    fn maker_config_refuses_values_it_cannot_read() {
        let timelock = if cfg!(feature = "integration-test") {
            950
        } else {
            15_000
        };
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let load = |line: &str| {
            std::fs::write(&path, format!("fidelity_timelock = {timelock}\n{line}\n")).unwrap();
            MakerServerConfig::new(Some(&path))
        };

        for line in [
            "network_port = 6102 # tor",
            "rpc_port = 70000",
            "socks_port = 9150 # tor browser",
            "control_port = nine",
            "base_fee = 1000 # sats",
            "base_fee = 1_000",
            "required_confirms = 3 # safer",
            "check_blocklist = True",
            "fidelity_amount = 1_000_000",
            "fidelity_timelock = 20_000",
            "fidelity_feerate = 5 sat",
            "amount_relative_fee_pct = 0,5",
            "time_relative_fee_pct = 0.1 # per block",
        ] {
            let key = line.split(' ').next().unwrap();
            let error = load(line).unwrap_err().to_string();
            assert!(error.contains(key), "{}: {}", line, error);
        }

        // The same keys with readable values load as written.
        let config = load(
            "network_port = 6200\nrpc_port = 6201\nsocks_port = 9150\ncontrol_port = 9151\n\
             base_fee = 1000\nrequired_confirms = 3\ncheck_blocklist = true\n\
             fidelity_amount = 1000000\nfidelity_feerate = 5\n\
             amount_relative_fee_pct = 0.5\ntime_relative_fee_pct = 0.1\nname = \"My Maker\"",
        )
        .unwrap();
        assert_eq!((config.network_port, config.rpc_port), (6200, 6201));
        assert_eq!((config.socks_port, config.control_port), (9150, 9151));
        assert_eq!((config.base_fee, config.required_confirms), (1000, 3));
        assert!(config.check_blocklist);
        assert_eq!(config.fidelity_amount, 1_000_000);
        assert_eq!(config.fidelity_feerate, 5.0);
        assert_eq!(config.amount_relative_fee_pct, 0.5);
        assert_eq!(config.time_relative_fee_pct, 0.1);
        assert_eq!(config.name, "My Maker");
    }

    /// The config that `docker-compose.yml` writes from its defaults.
    #[test]
    fn maker_config_reads_the_docker_compose_config() {
        let timelock = if cfg!(feature = "integration-test") {
            950
        } else {
            13_104
        };
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            format!(
                "network_port = 6102\nrpc_port = 6103\nsocks_port = 9050\n\
                 control_port = 9051\ntor_auth_password = \"\"\n\
                 fidelity_amount = 50000\nfidelity_timelock = {timelock}\n\
                 base_fee = 500\namount_relative_fee_pct = 0.0025\n\
                 time_relative_fee_pct = 0.0001\n"
            ),
        )
        .unwrap();
        let config = MakerServerConfig::new(Some(&path)).unwrap();
        assert_eq!(config.fidelity_amount, 50_000);
        assert_eq!(config.base_fee, 500);
    }

    #[test]
    fn maker_config_checks_file_values() {
        // The accepted timelock range depends on the integration-test
        // feature, so write one that is valid for this build instead of
        // inheriting the 15,000-block default (invalid under the feature).
        let timelock = if cfg!(feature = "integration-test") {
            950
        } else {
            15_000
        };
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let resolve = |feerate: &str| {
            let path = dir.path().join("config.toml");
            std::fs::write(
                &path,
                format!("fidelity_timelock = {timelock}\nfidelity_feerate = {feerate}\n"),
            )
            .unwrap();
            MakerServerConfig::new(Some(&path))
                .unwrap()
                .fidelity_feerate
        };

        assert_eq!(resolve("nan"), MIN_RELAY_FEE_RATE);
        assert_eq!(resolve("inf"), MIN_RELAY_FEE_RATE);
        assert_eq!(resolve("0.5"), MIN_RELAY_FEE_RATE);
        assert_eq!(resolve("3.0"), 3.0);

        let path = dir.path().join("config.toml");
        for (name, accepted) in [
            ("é".repeat(32), true),
            ("x".repeat(33), false),
            (String::new(), false),
        ] {
            std::fs::write(
                &path,
                format!("fidelity_timelock = {timelock}\nname = \"{name}\"\n"),
            )
            .unwrap();
            assert_eq!(MakerServerConfig::new(Some(&path)).is_ok(), accepted);
        }

        // Fee percentages follow the rule takers apply to offers.
        for field in ["amount_relative_fee_pct", "time_relative_fee_pct"] {
            for (pct, accepted) in [
                ("0.0", true),
                ("99.9", true),
                ("-0.01", false),
                ("100.0", false),
                ("nan", false),
                ("inf", false),
            ] {
                std::fs::write(
                    &path,
                    format!("fidelity_timelock = {timelock}\n{field} = {pct}\n"),
                )
                .unwrap();
                assert_eq!(
                    MakerServerConfig::new(Some(&path)).is_ok(),
                    accepted,
                    "{field} = {pct}"
                );
            }
        }
        // A negative component is refused even when the sum stays positive.
        std::fs::write(
            &path,
            format!(
                "fidelity_timelock = {timelock}\n\
                 amount_relative_fee_pct = 1.0\n\
                 time_relative_fee_pct = -0.01\n"
            ),
        )
        .unwrap();
        assert!(MakerServerConfig::new(Some(&path)).is_err());
    }

    /// A UI that lists makers on disk reads the network from `config.toml`,
    /// since the wallet is encrypted. A missing key means unknown, and
    /// rewriting such a config must not invent the regtest default.
    #[test]
    fn maker_config_network_round_trips_only_once_confirmed() {
        let timelock = if cfg!(feature = "integration-test") {
            950
        } else {
            15_000
        };
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let rewritten = dir.path().join("rewritten.toml");
        let has_network_key = |p: &std::path::Path| {
            std::fs::read_to_string(p)
                .unwrap()
                .lines()
                .any(|l| l.starts_with("network ="))
        };

        std::fs::write(&path, format!("fidelity_timelock = {timelock}\n")).unwrap();
        let unknown = MakerServerConfig::new(Some(&path)).unwrap();
        assert!(!unknown.network_confirmed);
        unknown.write_to_file(&rewritten).unwrap();
        assert!(!has_network_key(&rewritten));

        std::fs::write(
            &path,
            format!("fidelity_timelock = {timelock}\nnetwork = \"signet\"\n"),
        )
        .unwrap();
        let signet = MakerServerConfig::new(Some(&path)).unwrap();
        assert_eq!(signet.network, bitcoin::Network::Signet);
        assert!(signet.network_confirmed);
        signet.write_to_file(&rewritten).unwrap();
        let reloaded = MakerServerConfig::new(Some(&rewritten)).unwrap();
        assert_eq!(reloaded.network, bitcoin::Network::Signet);
        assert!(reloaded.network_confirmed);
    }

    /// A config built in code never goes through `MakerServerConfig::new`,
    /// so `init` must refuse a bad fee percentage before touching the backend.
    #[test]
    fn maker_init_refuses_bad_fee_pcts() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        for (amount_pct, time_pct) in [(1.0, -0.01), (-1.0, 0.0), (f64::NAN, 0.0), (0.0, 100.0)] {
            let config = MakerServerConfig {
                data_dir: dir.path().join("maker"),
                amount_relative_fee_pct: amount_pct,
                time_relative_fee_pct: time_pct,
                ..Default::default()
            };
            assert!(
                matches!(
                    MakerServer::init(config),
                    Err(MakerError::Wallet(WalletError::General(_)))
                ),
                "{}, {}",
                amount_pct,
                time_pct
            );
        }
        assert!(!dir.path().join("maker").exists());
    }

    #[test]
    fn advertised_min_swap_is_the_smallest_passing_round_amount() {
        assert_eq!(min_swap_amount(&MakerServerConfig::default()), 1_500);
        // Legacy costs more than taproot, so it sets the advertised minimum.
        let cost = swap_cost_floor(ProtocolVersion::Legacy, MIN_RELAY_FEE_RATE, 1, 1).unwrap();
        for (base_fee, amount_pct, time_pct) in [
            (500, 0.0025, 0.0001),
            (0, 0.0, 0.0),
            (900, 1.5, 0.01),
            (500, 0.0025, 0.3),
        ] {
            let config = MakerServerConfig {
                base_fee,
                amount_relative_fee_pct: amount_pct,
                time_relative_fee_pct: time_pct,
                ..Default::default()
            };
            let kept = |amount| {
                amount
                    - calculate_swap_fee(
                        amount,
                        REFUND_LOCKTIME_BASE,
                        base_fee,
                        amount_pct,
                        time_pct,
                    )
            };
            let min = min_swap_amount(&config);
            assert_eq!(min % MIN_SWAP_STEP_SATS, 0);
            let fees = (base_fee, amount_pct, time_pct);
            assert!(kept(min) >= cost, "{:?}", fees);
            assert!(kept(min - MIN_SWAP_STEP_SATS) < cost, "{:?}", fees);
        }
        // Fees the formula cannot price leave no minimum; startup refuses these.
        for amount_pct in [f64::NAN, 100.0, -1000.0] {
            let config = MakerServerConfig {
                amount_relative_fee_pct: amount_pct,
                ..Default::default()
            };
            assert_eq!(min_swap_amount(&config), u64::MAX);
        }
    }

    /// A 0-conf maker would fund the next hop on replaceable funding. The
    /// config is refused before init touches disk or the backend.
    #[test]
    fn init_rejects_zero_required_confirms() {
        let config = MakerServerConfig {
            required_confirms: 0,
            ..Default::default()
        };
        assert!(matches!(
            MakerServer::init(config),
            Err(MakerError::General("required_confirms must be at least 1"))
        ));
    }

    /// Fees no swap can pay are refused before serve creates a fidelity bond.
    #[test]
    fn unpriceable_fees_are_refused_before_the_bond() {
        // Each pct passes `check_fee_pcts`, but amount fee plus the time fee
        // over the base lock is at least 100% with either base (20 or 150).
        let config = MakerServerConfig {
            amount_relative_fee_pct: 50.0,
            time_relative_fee_pct: 5.0,
            ..Default::default()
        };
        assert!(matches!(
            check_fees_can_price_a_swap(&config),
            Err(MakerError::General(UNPRICEABLE_FEES))
        ));
        assert!(check_fees_can_price_a_swap(&MakerServerConfig::default()).is_ok());
    }

    /// What the backend says about a bond's funding transaction.
    #[derive(Clone, Copy)]
    enum Funding {
        Unconfirmed,
        /// Unknown, and refused when sent again.
        Refused,
    }

    /// A maker with one unconfirmed bond on record per entry of `bonds`, each
    /// a lock height and the state of its funding. Each tip read gives the
    /// next of `tips`, then the last one again, or fails when there are none.
    /// Also gives the methods the backend was asked.
    fn maker_with_pending_bonds(
        path: &Path,
        bonds: &[(u32, Funding)],
        tips: &'static [u64],
    ) -> (Arc<MakerServer>, Arc<Mutex<Vec<String>>>) {
        use crate::{
            wallet::{BackendConfig, CoreRpcConfig, FidelityBond},
            watch_tower::watcher::tests::{mock_core_rpc, Node},
        };
        use serde_json::json;

        let secret = SecretKey::from_slice(&[6; 32]).unwrap();
        let mut states = HashMap::new();
        let mut fundings = Vec::new();
        let mut records = Vec::new();
        for (index, (lock_height, state)) in (0..).zip(bonds) {
            let mut bond = FidelityBond {
                outpoint: OutPoint::null(),
                amount: Amount::from_sat(50_000),
                lock_time: LockTime::from_height(*lock_height).unwrap(),
                pubkey: PublicKey::new(secret.public_key(&Secp256k1::new())),
                conf_height: None,
                is_spent: false,
                bond_index: index,
                tx: None,
                extra: Default::default(),
            };
            let funding = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![bitcoin::TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([8; 32]), index),
                    ..Default::default()
                }],
                output: vec![bitcoin::TxOut {
                    value: bond.amount,
                    script_pubkey: bond.script_pub_key(),
                }],
            };
            bond.outpoint = OutPoint::new(funding.compute_txid(), 0);
            bond.tx = Some(funding.clone());
            states.insert(json!(funding.compute_txid()).to_string(), *state);
            fundings.push(funding);
            records.push(bond);
        }

        let mut node = Node::default();
        node.mine(vec![]);
        node.mine(fundings);
        let reads = AtomicUsize::new(0);
        let (url, calls) = mock_core_rpc(move |method, params| match method {
            "getblockcount" => {
                let read = reads.fetch_add(1, Ordering::Relaxed);
                tips.get(read)
                    .or(tips.last())
                    .map(|tip| json!(tip))
                    .ok_or_else(|| json!({"code": -1, "message": "backend failed"}))
            }
            "getrawtransaction" => match states[&params[0].to_string()] {
                // The transaction as Core gives it before it is mined.
                Funding::Unconfirmed => node.answer(method, params).map(|mut info| {
                    let fields = info.as_object_mut().unwrap();
                    fields.remove("blockhash");
                    fields.remove("confirmations");
                    info
                }),
                Funding::Refused => Err(json!({
                    "code": -5,
                    "message": "No such mempool or blockchain transaction",
                })),
            },
            "getmempoolentry" => Ok(json!({})),
            "abandontransaction" => Ok(json!(null)),
            "sendrawtransaction" => Err(json!({"code": -26, "message": "min relay fee not met"})),
            _ => node.answer(method, params),
        });
        let mut maker = compat_test_maker(path, Vec::new());
        let inner = Arc::get_mut(&mut maker).unwrap();
        inner.backend = BackendConnector::new(
            BackendConfig::CoreRpc(CoreRpcConfig {
                url,
                ..Default::default()
            }),
            Arc::new(AtomicBool::new(false)),
        );
        inner.wallet.write().unwrap().store.fidelity_bond = records;
        (maker, calls)
    }

    /// Setup waits for an unconfirmed bond while it is locked, at tip 699, and
    /// when the tip cannot be read, but not at its lock height, 700. A refused
    /// bond is sent again and reported for replacement only while locked. An
    /// expired one is abandoned, and does not end the wait for another bond.
    /// The maker is already shutting down, so a wait returns `Shutdown` instead
    /// of blocking.
    #[test]
    fn setup_does_not_wait_for_an_expired_unconfirmed_bond() {
        use Funding::{Refused, Unconfirmed};
        // The bonds, the tips, the refused bonds or `None` for a wait, and
        // whether a bond is sent again and abandoned.
        type Case = (
            &'static [(u32, Funding)],
            &'static [u64],
            Option<&'static [u32]>,
            (bool, bool),
        );
        let cases: [Case; 6] = [
            (&[(700, Unconfirmed)], &[699], None, (false, false)),
            (&[(700, Unconfirmed)], &[], None, (false, false)),
            (&[(700, Unconfirmed)], &[700], Some(&[]), (false, true)),
            (&[(700, Refused)], &[699], Some(&[0]), (true, false)),
            (&[(700, Refused)], &[700], Some(&[]), (false, true)),
            (
                &[(700, Refused), (800, Unconfirmed)],
                &[700],
                None,
                (false, true),
            ),
        ];
        for (case, (bonds, tips, refused, asked)) in cases.iter().enumerate() {
            let dir = tempfile::tempdir().unwrap();
            let (maker, calls) = maker_with_pending_bonds(dir.path(), bonds, tips);
            maker.shutdown.store(true, Ordering::Relaxed);
            let result = maker.finalize_pending_fidelity_bonds(false);
            match refused {
                Some(refused) => assert_eq!(result.unwrap(), *refused, "case {}", case),
                None => assert!(
                    matches!(result, Err(MakerError::Shutdown)),
                    "case {}: {:?}",
                    case,
                    result
                ),
            }
            let calls = calls.lock().unwrap();
            let called = |name: &str| calls.iter().any(|method| method == name);
            assert_eq!(
                (called("sendrawtransaction"), called("abandontransaction")),
                *asked,
                "case {}",
                case
            );
            for bond in &maker.wallet.read().unwrap().store.fidelity_bond {
                assert_eq!((bond.is_spent, bond.conf_height), (false, None));
            }
            maker.watch_service.shutdown();
        }
    }

    /// A bond that expires while setup waits for it, here between the first
    /// tip read and the next one 10 s later, ends the wait. Setup is shut down
    /// after 60 s, so a wait that goes on fails the test.
    #[test]
    fn a_bond_expiring_during_the_setup_wait_ends_it() {
        let dir = tempfile::tempdir().unwrap();
        let (maker, _) =
            maker_with_pending_bonds(dir.path(), &[(700, Funding::Unconfirmed)], &[699, 700]);
        let waiting = maker.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(60));
            waiting.shutdown.store(true, Ordering::Relaxed);
        });
        assert_eq!(
            maker.finalize_pending_fidelity_bonds(false).unwrap(),
            Vec::<u32>::new()
        );
        maker.watch_service.shutdown();
    }

    /// Keeps wallet inspection usable without clearing the terminal server latch.
    #[test]
    fn shutdown_signal_latches_request_and_rearms_backend_after_joins() {
        let signal = ShutdownSignal::new();
        let backend = signal.backend_flag();

        signal.store(true, Ordering::Relaxed);
        assert!(signal.load(Ordering::Relaxed));
        assert!(backend.load(Ordering::Relaxed));

        signal.reset_backend();
        assert!(signal.load(Ordering::Relaxed));
        assert!(!backend.load(Ordering::Relaxed));
    }

    /// Proves a joined parent can register a child without deadlocking the pool.
    #[test]
    fn shutdown_join_releases_pool_lock_and_drains_late_child() {
        let pool = Arc::new(ThreadPool::new(0));
        let (parent_started_tx, parent_started_rx) = mpsc::channel();
        let (release_parent_tx, release_parent_rx) = mpsc::channel();
        let (child_done_tx, child_done_rx) = mpsc::channel();
        let parent_pool = Arc::clone(&pool);
        let parent = thread::Builder::new()
            .name("pool-parent".into())
            .spawn(move || {
                parent_started_tx.send(()).unwrap();
                release_parent_rx.recv().unwrap();
                let child = thread::Builder::new()
                    .name("pool-child".into())
                    .spawn(move || child_done_tx.send(()).unwrap())
                    .unwrap();
                parent_pool.add_thread(child).unwrap();
            })
            .unwrap();
        pool.add_thread(parent).unwrap();
        parent_started_rx.recv().unwrap();

        let join_pool = Arc::clone(&pool);
        let (join_started_tx, join_started_rx) = mpsc::channel();
        let (joined_tx, joined_rx) = mpsc::channel();
        let joiner = thread::Builder::new()
            .name("pool-joiner".into())
            .spawn(move || {
                join_started_tx.send(()).unwrap();
                let result = join_pool.join_all_threads();
                joined_tx.send(result).unwrap();
            })
            .unwrap();
        join_started_rx.recv().unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match pool.threads.try_lock() {
                Ok(threads) if threads.is_empty() => break,
                Ok(_) | Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Poisoned(_)) => panic!("thread pool lock poisoned"),
            }
            assert!(Instant::now() < deadline, "join held the thread pool lock");
            thread::yield_now();
        }

        release_parent_tx.send(()).unwrap();
        child_done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        joined_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap();
        joiner.join().unwrap();
    }
}

#[cfg(test)]
mod admission_cap_tests {
    use super::{
        LiveSwapCounts, SwapPhase, SwapState, MAX_CONCURRENT_SWAPS, MAX_UNFUNDED_ADMISSIONS,
    };
    use bitcoin::{hashes::Hash, Txid};
    use std::collections::HashMap;

    fn admitted() -> SwapState {
        SwapState {
            phase: SwapPhase::AwaitingContractData,
            ..Default::default()
        }
    }

    fn funded() -> SwapState {
        SwapState {
            funding_broadcast_txids: vec![Txid::all_zeros()],
            ..admitted()
        }
    }

    fn swaps(states: impl IntoIterator<Item = SwapState>) -> HashMap<String, SwapState> {
        states
            .into_iter()
            .enumerate()
            .map(|(i, state)| (i.to_string(), state))
            .collect()
    }

    /// The attack: a peer keeps unfunded admissions alive with keepalives.
    /// Filling the funded cap that way must leave room for a real taker.
    #[test]
    fn unfunded_admissions_do_not_fill_the_funded_cap() {
        let counts = LiveSwapCounts::of(&swaps((0..MAX_CONCURRENT_SWAPS).map(|_| admitted())));
        assert_eq!(counts.unfunded, MAX_CONCURRENT_SWAPS);
        assert_eq!(counts.funded, 0);
        assert!(!counts.at_cap());
    }

    #[test]
    fn funded_swaps_fill_the_funded_cap() {
        let counts = LiveSwapCounts::of(&swaps((0..MAX_CONCURRENT_SWAPS).map(|_| funded())));
        assert!(counts.at_cap());
        let counts = LiveSwapCounts::of(&swaps((0..MAX_CONCURRENT_SWAPS - 1).map(|_| funded())));
        assert!(!counts.at_cap());
    }

    #[test]
    fn unfunded_admissions_have_their_own_cap() {
        let counts = LiveSwapCounts::of(&swaps((0..MAX_UNFUNDED_ADMISSIONS).map(|_| admitted())));
        assert!(counts.at_cap());
    }

    /// Claimed txids are named before the confirmation wait and cost nothing
    /// until they confirm, so they must not move a swap into the funded count.
    /// A completed swap counts toward neither cap.
    #[test]
    fn claimed_txids_stay_unfunded_and_completed_swaps_are_not_counted() {
        let claimed = SwapState {
            claimed_incoming_txids: vec![Txid::all_zeros()],
            ..admitted()
        };
        let completed = SwapState {
            phase: SwapPhase::Completed,
            ..funded()
        };
        let counts = LiveSwapCounts::of(&swaps([claimed, completed]));
        assert_eq!(counts.unfunded, 1);
        assert_eq!(counts.funded, 0);
    }
}

#[cfg(test)]
mod lightning_config_tests {
    use super::MakerServerConfig;
    use std::io::Write as _;

    /// The Lightning settings must survive a load, and must survive the
    /// rewrite `makerd` performs on every start. A field missing from
    /// `write_to_file` would be silently dropped on the next launch, leaving
    /// a configured maker with Lightning disabled and no error.
    #[test]
    fn lightning_settings_round_trip_through_the_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let timelock = if cfg!(feature = "integration-test") {
            950
        } else {
            15_000
        };
        let mut file = std::fs::File::create(&path).unwrap();
        write!(
            file,
            "fidelity_timelock = {timelock}\n\
             ldk_server_url = 127.0.0.1:3536\n\
             ldk_api_key_path = /tmp/ldk/api_key\n\
             ldk_tls_cert_path = /tmp/ldk/tls.crt\n"
        )
        .unwrap();
        drop(file);

        let loaded = MakerServerConfig::new(Some(&path)).unwrap();
        assert_eq!(loaded.ldk_server_url.as_deref(), Some("127.0.0.1:3536"));
        assert_eq!(loaded.ldk_api_key_path.as_deref(), Some("/tmp/ldk/api_key"));
        assert_eq!(
            loaded.ldk_tls_cert_path.as_deref(),
            Some("/tmp/ldk/tls.crt")
        );

        // Rewrite and reload: this is what a restart does.
        let rewritten = dir.path().join("rewritten.toml");
        loaded.write_to_file(&rewritten).unwrap();
        let reloaded = MakerServerConfig::new(Some(&rewritten)).unwrap();
        assert_eq!(reloaded.ldk_server_url, loaded.ldk_server_url);
        assert_eq!(reloaded.ldk_api_key_path, loaded.ldk_api_key_path);
        assert_eq!(reloaded.ldk_tls_cert_path, loaded.ldk_tls_cert_path);
    }

    /// A config without the Lightning keys leaves them unset rather than
    /// inventing defaults that would point at a nonexistent sidecar.
    #[test]
    fn lightning_settings_absent_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let timelock = if cfg!(feature = "integration-test") {
            950
        } else {
            15_000
        };
        std::fs::write(&path, format!("fidelity_timelock = {timelock}\n")).unwrap();
        let loaded = MakerServerConfig::new(Some(&path)).unwrap();
        assert!(loaded.ldk_server_url.is_none());
        assert!(loaded.ldk_api_key_path.is_none());
        assert!(loaded.ldk_tls_cert_path.is_none());
    }
}
