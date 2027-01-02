//! OpenSwap Maker Server.

use std::{
    collections::HashSet,
    io::ErrorKind,
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::{
        atomic::{
            AtomicUsize,
            Ordering::{self, Relaxed},
        },
        Arc, Mutex, MutexGuard,
    },
    thread::{self, sleep},
    time::{Duration, Instant},
};

use bitcoin::{hashes::Hash, BlockHash, OutPoint, Txid};

#[cfg(not(feature = "integration-test"))]
use crate::maker::rpc::server::MakerRpc;
use crate::{
    bip324_stream::{Bip324Error, PeerStream, PlaintextStream},
    error::NetError,
    lock_debug,
    maker::nostr::broadcast_bond_on_nostr,
    protocol::{
        common_messages::{
            message_name, MakerToTakerMessage, ProtocolVersion, TakerToMakerMessage,
            UnsupportedMessage,
        },
        contract::{read_hashvalue_from_contract, Hash160},
    },
    utill::{now_secs, HEART_BEAT_INTERVAL, MIN_RELAY_FEE_RATE, UNBROADCAST_DISCARD_GRACE},
    wallet::{
        AnyBlockchain, Blockchain, RecoveryOutcome, RecoveryReport, ReportUtxo, SwapRole, Wallet,
        WalletError,
    },
    watch_tower::{service::WatchService, watcher::WatcherEvent},
};

use super::{
    api::MakerServer,
    error::MakerError,
    handlers::{
        emit_maker_success_report, funding_input_utxos, handle_message_in_session, ConnectionState,
        Maker, MAX_CONCURRENT_SWAPS,
    },
};

/// The chain tip as (height, block hash), or `None` if it cannot be read.
/// Recovery reads it before and after checking settling spends, so spends seen
/// on different tips, as after a reorg, never settle a swap.
///
/// Height and hash come from one `getblockchaininfo` answer. Reading them
/// separately could pair the old height with the hash of a same-height reorg,
/// or the reverse, and hide the reorg.
pub(super) fn chain_tip(chain: &AnyBlockchain) -> Option<(u64, bitcoin::BlockHash)> {
    let info = chain.get_blockchain_info().ok()?;
    Some((info.blocks, info.best_block_hash))
}

/// Whether the tip read before checking settling spends and the tip read after
/// name the same block. A failed read on either side counts as changed, so the
/// spends are not trusted and recovery retries.
pub(super) fn tip_unchanged(
    before: Option<(u64, bitcoin::BlockHash)>,
    after: impl FnOnce() -> Option<(u64, bitcoin::BlockHash)>,
) -> bool {
    match before {
        // A failed first read already means retry; skip the second request.
        None => false,
        Some(before) => after() == Some(before),
    }
}

/// A live swap normally owns a route-heartbeat connection and one protocol
/// connection. The third slot allows a replacement connection to arrive before
/// the dead one has noticed the disconnect.
const MAX_INBOUND_CONNECTIONS: usize = MAX_CONCURRENT_SWAPS * 3;
/// Unidentified peers may consume only one third of the handler budget. The
/// other two thirds cover the steady heartbeat and protocol connections.
const MAX_PENDING_CONNECTIONS: usize = MAX_CONCURRENT_SWAPS;
/// A burst lets all 30 swaps reconnect together; sustained churn stays bounded.
const CONNECTIONS_PER_SECOND: f64 = 4.0;
const CONNECTION_BURST: f64 = MAX_CONCURRENT_SWAPS as f64;
// Keeping the unfunded cap full must cost a peer the whole connection rate
// budget; below that, it refuses every taker more cheaply than a flood.
#[cfg(not(feature = "integration-test"))]
const _: () = assert!(
    super::handlers::MAX_UNFUNDED_ADMISSIONS as f64
        >= IDLE_CONNECTION_TIMEOUT.as_secs() as f64 * CONNECTIONS_PER_SECOND
);
/// Tor has already established the TCP stream, so protocol identification
/// should finish well inside this deadline.
pub(crate) const PENDING_CONNECTION_TIMEOUT: Duration = Duration::from_secs(20);

/// Second handles on the connections that
/// [`MakerBehavior::StallHandoverResponse`](super::handlers::MakerBehavior::StallHandoverResponse)
/// stalls. They keep each socket open after its connection ends, and the
/// pool's shutdown never sees them, so the taker gets no close.
#[cfg(feature = "integration-test")]
static STALLED_STREAMS: Mutex<Vec<TcpStream>> = Mutex::new(Vec::new());

const CONNECTION_WRITE_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(not(feature = "integration-test"))]
const MIN_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
#[cfg(feature = "integration-test")]
const MIN_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);

struct LimiterState {
    active: usize,
    pending: usize,
    tokens: f64,
    last_refill: Instant,
}

struct ConnectionLimiter {
    state: Mutex<LimiterState>,
}

impl ConnectionLimiter {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(LimiterState {
                active: 0,
                pending: 0,
                tokens: CONNECTION_BURST,
                last_refill: Instant::now(),
            }),
        })
    }

    /// A poisoned limiter lock carries no invariant worth aborting for: the
    /// counts are rebuilt from live permits either way.
    fn lock(&self) -> MutexGuard<'_, LimiterState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn try_acquire(self: &Arc<Self>) -> Option<ConnectionPermit> {
        let mut state = self.lock();
        let now = Instant::now();
        state.tokens = (state.tokens
            + now.duration_since(state.last_refill).as_secs_f64() * CONNECTIONS_PER_SECOND)
            .min(CONNECTION_BURST);
        state.last_refill = now;
        if state.tokens < 1.0 {
            return None;
        }
        state.tokens -= 1.0;

        // Consume the rate token even at capacity. Under a continuous flood,
        // this prevents a full burst from accumulating while pending sockets
        // wait for their deadline.
        if state.active >= MAX_INBOUND_CONNECTIONS || state.pending >= MAX_PENDING_CONNECTIONS {
            return None;
        }
        state.active += 1;
        state.pending += 1;

        Some(ConnectionPermit {
            limiter: Arc::clone(self),
            pending: true,
        })
    }
}

/// Releases both counters on every exit path, including handler panics.
struct ConnectionPermit {
    limiter: Arc<ConnectionLimiter>,
    pending: bool,
}

impl ConnectionPermit {
    fn mark_established(&mut self) {
        if std::mem::replace(&mut self.pending, false) {
            self.limiter.lock().pending -= 1;
        }
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let mut state = self.limiter.lock();
        if self.pending {
            state.pending -= 1;
        }
        state.active -= 1;
    }
}

enum HeartbeatAction {
    Accept,
    Reject,
    Throttle,
}

/// Admits a keepalive for `id`. A socket is bound to the first swap id it
/// keeps alive, so one persistent connection cannot rotate through many ids
/// and hold that many unfunded admissions open.
fn admit_heartbeat(
    id: &str,
    known_swap: bool,
    heartbeat_swap: &mut Option<String>,
    last_keepalive: &mut Option<Instant>,
    permit: &mut ConnectionPermit,
) -> HeartbeatAction {
    if !known_swap || heartbeat_swap.as_deref().is_some_and(|bound| bound != id) {
        HeartbeatAction::Reject
    } else if last_keepalive.is_some_and(|last| last.elapsed() < MIN_KEEPALIVE_INTERVAL) {
        HeartbeatAction::Throttle
    } else {
        heartbeat_swap.get_or_insert_with(|| id.to_owned());
        *last_keepalive = Some(Instant::now());
        permit.mark_established();
        HeartbeatAction::Accept
    }
}

/// Idle connection timeout (production).
#[cfg(not(feature = "integration-test"))]
pub const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(900);

/// Idle connection timeout (testing). Must sit above a single slow electrum
/// call (~10s over Tor) since keepalives can only land between RPCs; the slow
/// test miner keeps the refund locktime margin regardless of wall clock.
#[cfg(feature = "integration-test")]
pub const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Socket read timeout for swap connections, kept separate from
/// `IDLE_CONNECTION_TIMEOUT`. Sized for the quiet phases of a healthy swap —
/// contract confirmation waits are block-bound, not message-bound.
#[cfg(not(feature = "integration-test"))]
const CONNECTION_READ_TIMEOUT: Duration = Duration::from_secs(1800);
#[cfg(feature = "integration-test")]
const CONNECTION_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Fidelity bond update interval (testing): 30 seconds.
#[cfg(feature = "integration-test")]
const FIDELITY_BOND_UPDATE_INTERVAL: Duration = Duration::from_secs(30);

/// Fidelity bond update interval (production): 600 seconds (~1 block).
#[cfg(not(feature = "integration-test"))]
const FIDELITY_BOND_UPDATE_INTERVAL: Duration = Duration::from_secs(600);

/// Nostr bond re-broadcast interval (testing): 30 seconds.
#[cfg(feature = "integration-test")]
const NOSTR_BROADCAST_INTERVAL: Duration = Duration::from_secs(30);

/// Nostr bond re-broadcast interval (production): 30 minutes.
#[cfg(not(feature = "integration-test"))]
const NOSTR_BROADCAST_INTERVAL: Duration = Duration::from_secs(30 * 60);

/// Start the maker server. Returns `Ok` when the stop flag ends it, and always
/// joins the threads it started and saves the wallet on the way out.
pub fn start_server(maker: Arc<MakerServer>) -> Result<(), MakerError> {
    let served = serve(Arc::clone(&maker));
    if let Err(e) = &served {
        if !e.is_shutdown() {
            log::error!("[{}] Server failed: {:?}", maker.config.network_port, e);
        }
        // Threads started before the failure would otherwise run on.
        maker.shutdown.store(true, Relaxed);
    }
    let stopped = shutdown_server(&maker);
    match served {
        Err(e) if !e.is_shutdown() => Err(e),
        _ => stopped,
    }
}

fn serve(maker: Arc<MakerServer>) -> Result<(), MakerError> {
    log::info!("[{}] Starting maker server", maker.config.network_port);

    #[cfg(feature = "integration-test")]
    if maker.behavior == super::handlers::MakerBehavior::StopWatcherOnStartup {
        maker.watch_service.stop_watcher_for_test();
    }
    // Fees no swap can pay leave nothing to serve, but contracts from a
    // previous run still need recovering, so start recovery-only instead of
    // failing: an error here would shut down the recovery started below. The
    // error is kept and reported once recovery is done, as a failed bond or
    // liquidity setup is.
    let fee_error = super::api::check_fees_can_price_a_swap(&maker.config).err();
    if let Some(e) = &fee_error {
        log::error!(
            "[{}] {:?}; recovery-only mode: no fidelity bond and no new swaps until the fee settings are fixed",
            maker.config.network_port,
            e
        );
    }
    let listener = if fee_error.is_some() {
        None
    } else if maker.watch_service.is_alive() {
        // Tests reserve the port at allocation and hand the socket over, so a
        // parallel test cannot take it between allocation and start.
        #[cfg(feature = "integration-test")]
        let reserved = maker.reserved_network_listener.lock().unwrap().take();
        #[cfg(not(feature = "integration-test"))]
        let reserved: Option<TcpListener> = None;
        let listener = match reserved {
            Some(listener) => listener,
            None => TcpListener::bind(("127.0.0.1", maker.config.network_port)).map_err(|e| {
                log::warn!(
                    "Failed to bind network port {}: {}. Fidelity bond funds may be locked to this port.",
                    maker.config.network_port,
                    e
                );
                MakerError::IO(e)
            })?,
        };
        listener.set_nonblocking(true).map_err(MakerError::IO)?;
        Some(listener)
    } else {
        log::error!(
            "[{}] Watchtower down; recovery-only mode",
            maker.config.network_port
        );
        None
    };

    maker.release_orphan_reservations()?;

    // Before the fidelity and liquidity waits, not after: both loop until the
    // wallet has funds, and a maker whose coins are locked in a Lightning
    // HTLC needs the watchdog to refund them before it can ever satisfy
    // those waits. Recovery must not depend on being ready for new swaps.
    #[cfg(feature = "lightning")]
    spawn_lightning_threads(&maker)?;

    // Reboot recoveries still running. A maker that runs recovery-only
    // because its setup failed stops once they are done; see the accept loop.
    let reboot_recoveries_left = Arc::new(AtomicUsize::new(0));
    // Check for unfinished swapcoins from a previous run and start recovery.
    {
        let (inc, out) = lock_debug!(maker.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .find_unfinished_swapcoins();
        if !inc.is_empty() || !out.is_empty() {
            log::info!(
                "[{}] Incomplete swaps detected on startup: {} incoming, {} outgoing. Starting recovery.",
                maker.config.network_port,
                inc.len(),
                out.len()
            );

            // QA: Reboot recovery could discard funded swapcoins after treating
            // the swap as "funding was never broadcast". Group unfinished coins
            // by swap id before recovery so each discard/recovery decision is
            // scoped to the swap being evaluated, preserving funded recovery
            // material across restarts.
            // Regression coverage: `tests/integration/restart/reboot.rs`.
            let mut groups = std::collections::HashMap::new();
            for incoming in inc {
                let swap_id = incoming.swap_id.clone().ok_or(MakerError::General(
                    "Persisted incoming swapcoin missing swap id",
                ))?;
                groups
                    .entry(swap_id)
                    .or_insert_with(|| (Vec::new(), Vec::new()))
                    .0
                    .push(incoming);
            }
            for outgoing in out {
                let swap_id = outgoing.swap_id.clone().ok_or(MakerError::General(
                    "Persisted outgoing swapcoin missing swap id",
                ))?;
                groups
                    .entry(swap_id)
                    .or_insert_with(|| (Vec::new(), Vec::new()))
                    .1
                    .push(outgoing);
            }

            for (swap_id, (inc, out)) in groups {
                let maker_clone = Arc::clone(&maker);
                let left = Arc::clone(&reboot_recoveries_left);
                left.fetch_add(1, Relaxed);
                let handle = thread::Builder::new()
                    .name(format!("reboot-recovery-{}", maker.config.network_port))
                    .spawn(move || {
                        if let Err(e) = recover_from_swap(maker_clone, swap_id.clone(), inc, out) {
                            log::error!("Reboot recovery failed for {}: {:?}", swap_id, e);
                        }
                        // Not on a panic: a recovery that never finished
                        // keeps the maker up rather than ending it early.
                        left.fetch_sub(1, Relaxed);
                    })
                    .map_err(MakerError::IO)?;
                maker.thread_pool.add_thread(handle)?;
            }
        }
    }

    // Only after recovery has started, and never fatal: a failed `serve` shuts
    // down every thread it started, recovery included, so a Tor that is down
    // or refuses the onion service must not fail it. Without an address the
    // maker cannot be reached or advertised, so it runs recovery-only, as it
    // does when the watchtower is down.
    #[cfg(feature = "integration-test")]
    let maker_address = listener
        .is_some()
        .then(|| format!("127.0.0.1:{}", maker.config.network_port));
    #[cfg(not(feature = "integration-test"))]
    let maker_address = match listener.as_ref().map(|_| maker.get_tor_hostname()) {
        None => None,
        Some(Ok(hostname)) => Some(hostname),
        Some(Err(e)) => {
            log::error!(
                "[{}] Tor onion service unavailable: {:?}; recovery-only mode, restart makerd once Tor is reachable to take swaps again",
                maker.config.network_port,
                e
            );
            None
        }
    };
    let listener = listener.filter(|_| maker_address.is_some());

    // Spawn RPC server thread for maker-cli operations. Before the bond and
    // liquidity waits, which have no deadline: maker-cli, `stop` included, must
    // reach the maker during them. After the bounded Tor step, so a
    // `show-tor-address` cannot race it for the onion service. The bond setup
    // flag is set first, so no spend gets in before the bond setup starts.
    maker.setting_up.store(maker_address.is_some(), Relaxed);
    let maker_rpc = Arc::clone(&maker);
    let rpc_handle = thread::Builder::new()
        .name("rpc-server".to_string())
        .spawn(move || {
            if let Err(e) = crate::maker::rpc::server::start_rpc_server(maker_rpc) {
                log::error!("RPC server error: {:?}", e);
            }
        })
        .map_err(MakerError::IO)?;
    maker.thread_pool.add_thread(rpc_handle)?;

    // Only after recovery has started: the bond wait has no deadline, and
    // contracts left from a previous run must not wait on it. Never fatal
    // either, for the same reason as Tor above: a bond setting the wallet
    // cannot use, or a backend error that outlasts its retries, would shut
    // down the recovery already running. The maker runs recovery-only.
    let (maker_address, setup_error) = match maker_address {
        Some(maker_address) => match prepare_for_swaps(&maker, &maker_address) {
            Ok(()) => (Some(maker_address), None),
            Err(e) if e.is_shutdown() => return Err(e),
            Err(e) => (None, Some(e)),
        },
        None => (None, fee_error),
    };
    // Close the port before saying so: once this line is out, the maker must
    // already refuse connections.
    let listener = listener.filter(|_| maker_address.is_some());
    if let Some(e) = &setup_error {
        log::error!(
            "[{}] {:?}; recovery-only mode: not ready for new swaps, fix the cause and restart makerd to take swaps again",
            maker.config.network_port,
            e
        );
    }

    {
        let wallet = lock_debug!(maker.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        log::info!(
            "[{}] Bitcoin Network: {}",
            maker.config.network_port,
            wallet.store.network
        );
        log::info!(
            "[{}] Spendable Wallet Balance: {}",
            maker.config.network_port,
            wallet.get_balances().map_err(MakerError::Wallet)?.spendable
        );
    }

    if listener.is_some() {
        maker.is_setup_complete.store(true, Relaxed);
        log::info!(
            "[{}] Server setup complete! Listening on port {}",
            maker.config.network_port,
            maker.config.network_port
        );
    }

    // Spawn idle state checker thread for recovery
    let maker_clone = Arc::clone(&maker);
    let idle_handle = thread::Builder::new()
        .name("idle-checker".to_string())
        .spawn(move || {
            if let Err(e) = check_for_idle_states(maker_clone) {
                log::error!("Idle state checker error: {:?}", e);
            }
        })
        .map_err(MakerError::IO)?;
    maker.thread_pool.add_thread(idle_handle)?;

    if let Some(maker_address) = maker_address {
        let maker_fidelity = Arc::clone(&maker);
        let fidelity_handle = thread::Builder::new()
            .name("fidelity-renewal".to_string())
            .spawn(move || {
                if let Err(e) = fidelity_renewal_loop(maker_fidelity, &maker_address) {
                    log::error!("Fidelity renewal loop error: {:?}", e);
                }
            })
            .map_err(MakerError::IO)?;
        maker.thread_pool.add_thread(fidelity_handle)?;
    }

    let connection_limiter = ConnectionLimiter::new();
    // Set only when this maker stops itself because recovery is done, the
    // one exit that reports the setup error.
    let mut stopped_on_recovery = false;
    while !maker.is_shutdown() {
        // `maker-cli stop` drains: stop once the swaps in progress are done.
        maker.stop_if_drained()?;
        let Some(listener) = listener.as_ref() else {
            // A setup error needs the operator, so once nothing is left to
            // recover, stop and report it rather than idle unnoticed.
            // The drain check above can set the shutdown flag, so recheck it:
            // an operator stop ends cleanly even when recovery finished meanwhile.
            if setup_error.is_some()
                && recovery_finished(&maker, &reboot_recoveries_left)
                && !maker.is_shutdown()
            {
                log::info!(
                    "[{}] Recovery finished; stopping on the setup error",
                    maker.config.network_port
                );
                stopped_on_recovery = true;
                break;
            }
            sleep(Duration::from_millis(100));
            continue;
        };
        match listener.accept() {
            Ok((stream, addr)) => {
                let Some(permit) = connection_limiter.try_acquire() else {
                    // Refuse silently: logging attacker-controlled connection
                    // volume would turn the limiter into a disk-amplification path.
                    drop(stream);
                    continue;
                };

                log::debug!(
                    "[{}] New connection from {}",
                    maker.config.network_port,
                    addr
                );

                let maker_clone = Arc::clone(&maker);
                // Shared so shutdown can close the socket under a parked read. The
                // handler owns the only strong reference, so it still closes
                // normally the moment the handler returns.
                let stream = Arc::new(stream);
                let watched = Arc::clone(&stream);
                let conn_handle = thread::Builder::new()
                    .name(format!("connection-{}", addr))
                    .spawn(move || {
                        if let Err(e) = handle_connection(maker_clone, stream, permit) {
                            log::debug!("Connection closed: {:?}", e);
                        }
                    })
                    .map_err(MakerError::IO)?;
                maker.thread_pool.add_connection(conn_handle, &watched)?;
                drop(watched);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                // No connection waiting, sleep briefly
                sleep(Duration::from_millis(100));
            }
            Err(e) => {
                log::error!("[{}] Accept error: {}", maker.config.network_port, e);
            }
        }
    }

    // A maker that could not set up for swaps reports why only when it
    // stopped itself because recovery is done. An operator stop (SIGTERM,
    // SIGINT or `maker-cli stop`) ends it cleanly, as `start_server`
    // documents, so the result is the cleanup's.
    match setup_error {
        Some(e) if stopped_on_recovery => Err(e),
        _ => Ok(()),
    }
}

/// Test builds stop a maker once a reboot recovery completes, so a test can
/// join it. A maker whose setup failed must instead reach the stop in
/// `serve` that reports the error, so the tests for it can tell that stop
/// apart from this one.
#[cfg(feature = "integration-test")]
fn stays_up_after_recovery(maker: &MakerServer) -> bool {
    matches!(
        maker.behavior,
        super::handlers::MakerBehavior::FailFidelitySetup
            | super::handlers::MakerBehavior::FailSwapLiquidityCheck
    ) || super::api::check_fees_can_price_a_swap(&maker.config).is_err()
}

/// Whether a recovery-only maker has nothing left to recover: no reboot
/// recovery is running and, with Lightning, no swap is left for the watchdog.
///
/// Without a Lightning backend no watchdog runs, so swaps restored from the
/// wallet would never clear. They stay persisted for a restart that has a
/// backend, and the maker stops rather than wait on them.
fn recovery_finished(maker: &MakerServer, reboot_recoveries_left: &AtomicUsize) -> bool {
    if reboot_recoveries_left.load(Relaxed) > 0 {
        return false;
    }
    #[cfg(feature = "lightning")]
    if maker.ln_router.is_some()
        && maker
            .ln_swaps
            .lock()
            .map_or(true, |swaps| !swaps.is_empty())
    {
        return false;
    }
    #[cfg(not(feature = "lightning"))]
    let _ = maker;
    true
}

/// Sets up the fidelity bond and waits for swap liquidity, then announces the
/// bond. Announced only once both are done: until then `serve` has not reached
/// its accept loop, and a maker that fails here runs recovery-only and must
/// not be advertised.
fn prepare_for_swaps(maker: &Arc<MakerServer>, maker_address: &str) -> Result<(), MakerError> {
    log::info!(
        "[{}] Setting up fidelity bond...",
        maker.config.network_port
    );
    let bond = maker.setup_fidelity_bond(maker_address);
    // Done with the bond, whether set up or not: a maker left recovery-only
    // by a failed setup must not refuse spends for the rest of its run.
    maker.setting_up.store(false, Relaxed);
    bond?;
    log::info!("[{}] Checking swap liquidity...", maker.config.network_port);
    maker.check_swap_liquidity()?;
    spawn_nostr_broadcast_thread(maker)
}

/// Stops the watcher, joins every thread that can touch the wallet, then saves it.
fn shutdown_server(maker: &MakerServer) -> Result<(), MakerError> {
    log::info!("[{}] Server shutting down...", maker.config.network_port);

    maker.watch_service.shutdown();
    maker.thread_pool.join_all_threads()?;
    maker.shutdown.reset_backend();

    log::info!(
        "shutdown_phase_start pid={} component=maker:{} phase=wallet_save",
        std::process::id(),
        maker.config.network_port
    );
    let save_result = lock_debug!(maker.wallet.write())
        .map_err(|_| MakerError::General("Failed to lock wallet"))
        .and_then(|wallet| wallet.save_to_disk().map_err(MakerError::Wallet));
    log::info!(
        "shutdown_phase_done pid={} component=maker:{} phase=wallet_save outcome={}",
        std::process::id(),
        maker.config.network_port,
        if save_result.is_ok() { "ok" } else { "error" }
    );
    save_result?;
    // Idle, these poll the flag every second; a blocked relay call is abandoned.
    maker
        .thread_pool
        .join_wallet_free_threads(Duration::from_secs(2));

    log::info!("[{}] Server shutdown complete", maker.config.network_port);

    Ok(())
}

/// Spawn a background thread for nostr bond announcements.
///
/// The thread re-reads `highest_fidelity_proof` on every broadcast cycle so
/// that bond renewals are picked up.
/// Spawns the Lightning event pump (routes node events to per-swap
/// mailboxes) and the swap watchdog (settles/refunds swaps whose final
/// message never arrived). No-ops when no Lightning backend is configured.
#[cfg(feature = "lightning")]
fn spawn_lightning_threads(maker: &Arc<MakerServer>) -> Result<(), MakerError> {
    let Some(router) = maker.ln_router.clone() else {
        return Ok(());
    };

    let pump_maker = maker.clone();
    let pump = std::thread::Builder::new()
        .name("ln-event-pump".to_string())
        .spawn(move || {
            log::info!("Lightning event pump started");
            while !pump_maker.is_shutdown() {
                if router.pump_once() == 0 {
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
            log::info!("Lightning event pump stopped");
        })
        .map_err(MakerError::IO)?;
    maker.thread_pool.add_thread(pump)?;

    let watchdog_maker = maker.clone();
    let watchdog = std::thread::Builder::new()
        .name("ln-watchdog".to_string())
        .spawn(move || {
            log::info!("Lightning swap watchdog started");
            while watchdog_maker.wait_for_shutdown(Duration::from_secs(30)) {
                super::lightning_handlers::ln_watchdog_tick(&watchdog_maker);
            }
            log::info!("Lightning swap watchdog stopped");
        });
    // The pump is already running and holds a MakerServer handle. If the
    // watchdog cannot start, signal shutdown so the pump exits instead of
    // spinning for the life of the process.
    let watchdog = match watchdog {
        Ok(handle) => handle,
        Err(e) => {
            maker.shutdown.store(true, Ordering::Relaxed);
            return Err(MakerError::IO(e));
        }
    };
    maker.thread_pool.add_thread(watchdog)?;
    Ok(())
}

fn spawn_nostr_broadcast_thread(maker: &Arc<MakerServer>) -> Result<(), MakerError> {
    log::info!(
        "[{}] Spawning nostr background task",
        maker.config.network_port
    );

    let maker_clone = Arc::clone(maker);
    let relays = maker.nostr_relays.clone();
    let handle = thread::Builder::new()
        .name("nostr-thread".to_string())
        .spawn(move || {
            let tick = Duration::from_secs(2);
            // Start saturated so the first iteration broadcasts immediately.
            let mut elapsed = NOSTR_BROADCAST_INTERVAL;

            while !maker_clone.shutdown.load(Ordering::Relaxed) {
                if elapsed >= NOSTR_BROADCAST_INTERVAL {
                    elapsed = Duration::ZERO;

                    let fidelity = match lock_debug!(maker_clone.highest_fidelity_proof.read()) {
                        Ok(guard) => guard.clone(),
                        Err(e) => {
                            log::error!("Failed to read highest_fidelity_proof: {:?}", e);
                            return;
                        }
                    };

                    match fidelity {
                        Some(proof) => {
                            log::debug!("Pinging nostr relays with bond announcement");
                            if let Err(e) = broadcast_bond_on_nostr(
                                proof,
                                &relays,
                                &maker_clone.config,
                                &maker_clone.shutdown,
                            ) {
                                log::warn!("Nostr broadcast failed: {:?}", e);
                            }
                        }
                        None => {
                            log::warn!("No fidelity proof available for nostr broadcast");
                        }
                    }
                }

                if !maker_clone.wait_for_shutdown(tick) {
                    break;
                }
                elapsed += tick;
            }

            log::info!("Nostr background task stopped");
        })
        .map_err(MakerError::IO)?;

    // Reads only the fidelity proof and config, never the wallet.
    maker.thread_pool.add_wallet_free_thread(handle)?;

    Ok(())
}

/// Handle a single connection.
fn handle_connection(
    maker: Arc<MakerServer>,
    stream: Arc<TcpStream>,
    mut permit: ConnectionPermit,
) -> Result<(), MakerError> {
    stream.set_nonblocking(false).map_err(MakerError::IO)?;
    stream
        .set_read_timeout(Some(CONNECTION_READ_TIMEOUT))
        .map_err(MakerError::IO)?;
    stream
        .set_write_timeout(Some(CONNECTION_WRITE_TIMEOUT))
        .map_err(MakerError::IO)?;

    let mut state = ConnectionState::default();
    let mut pending_deadline = Instant::now() + PENDING_CONNECTION_TIMEOUT;
    let mut last_keepalive = None;
    let mut heartbeat_swap = None;

    log::debug!(
        "[{}] Starting connection handler",
        maker.config.network_port
    );

    // Choosing the framing and any handshake count against the admission
    // deadline like any other read.
    let socket = stream.as_ref().try_clone().map_err(MakerError::IO)?;
    #[cfg(feature = "integration-test")]
    let plaintext_only = matches!(
        maker.behavior,
        super::handlers::MakerBehavior::PlaintextOnly | super::handlers::MakerBehavior::StripBip324
    );
    #[cfg(not(feature = "integration-test"))]
    let plaintext_only = false;
    let mut peer = if plaintext_only {
        PeerStream::Plaintext(PlaintextStream::new(socket)?)
    } else {
        PeerStream::accept(socket, maker.network(), pending_deadline)?
    };
    let session_id = peer.session_id().copied();

    loop {
        // Check for shutdown
        if maker.is_shutdown() {
            log::info!(
                "[{}] Shutdown requested, closing connection",
                maker.config.network_port
            );
            break;
        }

        if state.is_timed_out(IDLE_CONNECTION_TIMEOUT.as_secs()) {
            log::info!("[{}] Connection timed out", maker.config.network_port);
            break;
        }

        let frame = match peer.read_frame(permit.pending.then_some(pending_deadline)) {
            Ok(frame) => frame,
            Err(NetError::Bip324Error(Bip324Error::ConnectionClosed)) => {
                log::debug!("[{}] Client disconnected", maker.config.network_port);
                break;
            }
            Err(e) => {
                // A read timeout is only a wakeup: keepalives arrive on separate
                // connections and refresh the shared swap activity. Break only
                // when the swap has gone quiet everywhere, not just this socket.
                if matches!(&e, NetError::IO(io) if matches!(io.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut))
                    && !swap_is_quiet(&maker, &state)
                {
                    continue;
                }
                log::debug!(
                    "[{}] Read error (may be normal disconnect): {:?}",
                    maker.config.network_port,
                    e
                );
                break;
            }
        };
        let message = match serde_cbor::from_slice::<TakerToMakerMessage>(&frame) {
            Ok(message) => message,
            Err(e) => {
                // Name what we can't read, so the taker can tell "unsupported"
                // from "down". A refusal is never answered, or two peers loop.
                let what = message_name(&frame).filter(|name| name != "Unsupported");
                log::info!(
                    "[{}] Cannot decode {:?}: {}",
                    maker.config.network_port,
                    what,
                    e
                );
                if let Some(what) = what {
                    let refusal = MakerToTakerMessage::Unsupported(UnsupportedMessage {
                        what,
                        reason: "cannot decode".to_string(),
                    });
                    let _ = peer.send_message(&refusal);
                }
                break;
            }
        };

        // Every connection opens with Hello, so a reconnect or keepalive can't
        // skip the requirement check that Hello runs.
        if state.phase == super::handlers::SwapPhase::AwaitingHello
            && !matches!(message, TakerToMakerMessage::Hello(_))
        {
            log::debug!(
                "[{}] First message was not Hello; closing",
                maker.config.network_port
            );
            break;
        }

        // Heartbeat connections carry a known swap id but intentionally keep a
        // lightweight local state. Recognize them without changing the protocol.
        if let TakerToMakerMessage::WaitingFundingConfirmation(id) = &message {
            let known_swap = maker.get_connection_state(id)?.is_some();
            match admit_heartbeat(
                id,
                known_swap,
                &mut heartbeat_swap,
                &mut last_keepalive,
                &mut permit,
            ) {
                HeartbeatAction::Reject => {
                    log::warn!(
                        "[{}] Refusing keepalive for swap {}: unknown or not this connection's swap",
                        maker.config.network_port,
                        id
                    );
                    break;
                }
                HeartbeatAction::Throttle => break,
                HeartbeatAction::Accept => {}
            }
        }

        log::debug!(
            "[{}] Received message: {:?}",
            maker.config.network_port,
            message
        );

        let handover = match &message {
            TakerToMakerMessage::LegacyPrivateKeyHandover(request) => {
                Some((ProtocolVersion::Legacy, request.clone()))
            }
            TakerToMakerMessage::TaprootPrivateKeyHandover(request) => {
                Some((ProtocolVersion::Taproot, request.clone()))
            }
            _ => None,
        };
        let cached_response = match &handover {
            Some((protocol, request)) => maker.replay_completed_handover(*protocol, request)?,
            None => None,
        };
        let should_cache = cached_response.is_none();
        let handling_started = Instant::now();
        let response = if let Some(response) = cached_response {
            Some(response)
        } else {
            let mut handled =
                handle_message_in_session(&maker, &mut state, message, session_id.as_ref())
                    .inspect_err(|e| {
                        log::error!("[{}] Handler error: {:?}", maker.config.network_port, e)
                    });
            // Our Legacy keys go out only after a fresh check of the saved handover:
            // the save takes time, and an overlapping connection may have won it.
            if let Some((ProtocolVersion::Legacy, request)) = &handover {
                match maker.replay_completed_handover(ProtocolVersion::Legacy, request)? {
                    Some(reply) => handled = Ok(Some(reply)),
                    None if matches!(
                        handled,
                        Ok(Some(MakerToTakerMessage::LegacyPrivateKeyHandover(_)))
                    ) =>
                    {
                        return Err(MakerError::General("Handover is no longer saved"));
                    }
                    None => {}
                }
            }
            match handled {
                Ok(resp) => resp,
                Err(_) => break,
            }
        };
        // After a failed save the handler leaves the swap open, and a saved reply
        // skips the handler. Complete it here, or its coins wait for idle recovery.
        if let (
            Some((ProtocolVersion::Legacy, request)),
            Some(MakerToTakerMessage::LegacyPrivateKeyHandover(_)),
        ) = (&handover, &response)
        {
            if let Some(stored) = maker.get_connection_state(&request.id)?.filter(|stored| {
                stored.phase == super::handlers::SwapPhase::AwaitingPrivateKeyHandover
            }) {
                state = stored;
                state.phase = super::handlers::SwapPhase::Completed;
            }
        }
        if should_cache {
            if let (Some((protocol @ ProtocolVersion::Taproot, request)), Some(response)) =
                (handover, response.as_ref())
            {
                maker.cache_completed_handover(protocol, request, response)?;
            }
        }
        // Maker-side processing does not spend the peer's admission budget.
        if permit.pending {
            pending_deadline += handling_started.elapsed();
        }

        if state.swap_id.is_some() {
            permit.mark_established();
        }

        // Handling can block for minutes on contract confirmation waits.
        // Count the work itself as activity, or the loop-top idle check kills
        // the connection right after a long productive call.
        state.touch();

        #[cfg(feature = "integration-test")]
        let send_response = !matches!(
            maker.behavior,
            super::handlers::MakerBehavior::DropHandoverResponse
                | super::handlers::MakerBehavior::StallHandoverResponse
        ) || state.phase != super::handlers::SwapPhase::Completed;
        #[cfg(not(feature = "integration-test"))]
        let send_response = true;
        if !send_response {
            log::warn!(
                "[{}] Test behavior: dropping completed handover response",
                maker.config.network_port
            );
            #[cfg(feature = "integration-test")]
            if maker.behavior == super::handlers::MakerBehavior::StallHandoverResponse {
                if let Ok(held) = stream.try_clone() {
                    lock_debug!(STALLED_STREAMS.lock())
                        .map_err(|_| MakerError::MutexPossion)?
                        .push(held);
                }
            }
        }
        // We close after a refusal, so the taker never has to count them.
        let refused = matches!(response, Some(MakerToTakerMessage::Unsupported(_)));
        if let Some(response) = response.filter(|_| send_response) {
            log::debug!(
                "[{}] Sending response: {:?}",
                maker.config.network_port,
                response
            );

            if let Err(e) = peer.send_message(&response) {
                log::error!(
                    "[{}] Failed to send response: {:?}",
                    maker.config.network_port,
                    e
                );
                if state.phase != super::handlers::SwapPhase::Completed {
                    break;
                }
            }
        }
        if refused {
            break;
        }

        #[cfg(feature = "integration-test")]
        if state.phase == super::handlers::SwapPhase::Completed
            && maker.behavior() == super::handlers::MakerBehavior::CloseAfterHandoverResponse
        {
            log::warn!(
                "[{}] Test behavior: closing after handover response",
                maker.config.network_port
            );
            break;
        }

        if state.phase == super::handlers::SwapPhase::Completed {
            // Remove the completed in-memory state before slow wallet sweeping/syncing.
            // Otherwise the idle checker can race the sweep and launch recovery for
            // a swap that has already completed successfully. The swap counts as
            // settling until this block ends, so a drain waits for the sweep, the
            // finalization and a failed sweep's re-insert.
            let settling = match state.swap_id {
                Some(ref swap_id) => Some(maker.begin_settling(swap_id)?),
                None => None,
            };
            // Two connections can send the same saved reply; only one settles.
            if state.protocol == ProtocolVersion::Legacy
                && settling.as_ref().is_some_and(|s| !s.removed)
            {
                break;
            }

            log::info!(
                "[{}] Swap completed, sweeping incoming swapcoins",
                maker.config.network_port
            );
            let sweep_outcome = match maker.sweep_incoming_swapcoins(&state.incoming_swapcoins) {
                Ok(outcome) => Some(outcome),
                Err(e) => {
                    log::error!(
                        "[{}] Failed to sweep incoming swapcoins: {:?}",
                        maker.config.network_port,
                        e
                    );
                    None
                }
            };

            // Sync wallet after sweep to update UTXO cache.
            if let Err(e) = maker.sync_and_save_wallet() {
                log::error!(
                    "[{}] Failed to sync wallet after sweep: {:?}",
                    maker.config.network_port,
                    e
                );
            }

            let completed_settlement = if let (Some(swap_id), Some(sweep_outcome)) =
                (state.swap_id.as_ref(), sweep_outcome.as_ref())
            {
                let fully_swept = !state.incoming_swapcoins.is_empty()
                    && state.incoming_swapcoins.iter().all(|swapcoin| {
                        let contract_txid = swapcoin.contract_tx.compute_txid();
                        sweep_outcome
                            .resolved
                            .iter()
                            .any(|(resolved_txid, _)| *resolved_txid == contract_txid)
                    });
                if !fully_swept {
                    log::error!(
                        "[{}] Not writing success report for {}: only {}/{} incoming swapcoins were swept",
                        maker.config.network_port,
                        swap_id,
                        sweep_outcome.resolved.len(),
                        state.incoming_swapcoins.len()
                    );
                }
                fully_swept.then_some((swap_id.as_str(), sweep_outcome))
            } else {
                None
            };

            if let Some((swap_id, sweep_outcome)) = completed_settlement {
                #[cfg(feature = "integration-test")]
                if maker.behavior() == super::handlers::MakerBehavior::CloseBeforeSwapFinalization {
                    log::warn!(
                        "[{}] Test behavior: closing before swap finalization",
                        maker.config.network_port
                    );
                    break;
                }

                // Even a sent reply may never have reached the taker. Recovery keeps
                // it and the outgoing coins until the next hop has those coins.
                if state.protocol == ProtocolVersion::Legacy {
                    settle_legacy_swap(&maker, swap_id, &state)?;
                    break;
                }

                // Make the terminal state durable before reporting success. The
                // in-memory state still owns everything needed by the report.
                if let Err(error) =
                    maker.finalize_successful_swap(swap_id, state.outgoing_swapcoins.len())
                {
                    maker.store_connection_state(swap_id, &state, false)?;
                    return Err(error);
                }
                emit_maker_success_report(&maker, &state, swap_id, sweep_outcome);

                // The swap is settled; its contract watches are no longer needed.
                let incoming = state.incoming_swapcoins.iter().map(|s| &s.contract_tx);
                let outgoing = state.outgoing_swapcoins.iter().map(|s| &s.contract_tx);
                for contract_tx in incoming.chain(outgoing) {
                    let txid = contract_tx.compute_txid();
                    for (vout, txout) in contract_tx.output.iter().enumerate() {
                        maker.unwatch_outpoint(
                            bitcoin::OutPoint {
                                txid,
                                vout: vout as u32,
                            },
                            txout.script_pubkey.clone(),
                        );
                    }
                }
            } else if let Some(ref swap_id) = state.swap_id {
                maker.store_connection_state(swap_id, &state, false)?;
            }

            break;
        }
    }

    log::debug!(
        "[{}] Connection handler finished",
        maker.config.network_port
    );

    Ok(())
}

/// True when the error is the socket read timeout firing, not a real IO failure.
/// A swap is quiet when neither this connection nor any keepalive connection
/// has shown activity within the idle timeout.
fn swap_is_quiet(maker: &Arc<MakerServer>, state: &ConnectionState) -> bool {
    let timeout = IDLE_CONNECTION_TIMEOUT.as_secs();
    match state.swap_id {
        Some(ref id) => match maker.get_connection_state(id) {
            Ok(Some(stored)) => stored.is_timed_out(timeout),
            _ => state.is_timed_out(timeout),
        },
        None => state.is_timed_out(timeout),
    }
}

/// Watches a fully swept Legacy swap on its own thread until its outgoing coins
/// are spent. Without that thread the swap goes back to the idle recovery queue.
fn settle_legacy_swap(
    maker: &Arc<MakerServer>,
    swap_id: &str,
    state: &ConnectionState,
) -> Result<(), MakerError> {
    let settling = Arc::clone(maker);
    let id = swap_id.to_owned();
    let incoming = state.incoming_swapcoins.clone();
    let outgoing = state.outgoing_swapcoins.clone();
    let spawned = thread::Builder::new()
        .name(format!("swap-settlement-{}", swap_id))
        .spawn(move || {
            if let Err(e) = recover_from_swap(settling, id.clone(), incoming, outgoing) {
                log::error!("Failed to settle swap {}: {:?}", id, e);
            }
        });
    match spawned {
        Ok(handle) => maker.thread_pool.add_thread(handle),
        Err(e) => {
            maker.store_connection_state(swap_id, state, false)?;
            Err(MakerError::IO(e))
        }
    }
}

/// Background thread that checks for idle swap states and spawns recovery.
fn check_for_idle_states(maker: Arc<MakerServer>) -> Result<(), MakerError> {
    // Drained swaps whose recovery thread has not started yet.
    let mut waiting = Vec::new();
    loop {
        if maker.is_shutdown() {
            break;
        }

        waiting.extend(maker.drain_idle_swaps(IDLE_CONNECTION_TIMEOUT)?);

        for idle in std::mem::take(&mut waiting) {
            log::error!(
                "[{}] Potential dropped connection from taker. Swap {} idle. Recovering from swap",
                maker.config.network_port,
                idle.swap_id
            );

            // A crashed process never reaches its idle recovery, so the contracts
            // stay unclaimed until a restart picks them up.
            #[cfg(feature = "integration-test")]
            if maker.behavior == super::handlers::MakerBehavior::CrashBeforeRecovery {
                log::warn!(
                    "[{}] Test behavior: crashing instead of recovering",
                    maker.config.network_port
                );
                continue;
            }

            let swap_id = idle.swap_id.clone();
            let maker_clone = Arc::clone(&maker);
            let incoming = idle.incoming_swapcoins.clone();
            let outgoing = idle.outgoing_swapcoins.clone();
            let spawned = thread::Builder::new()
                .name(format!("swap-recovery-{}", swap_id))
                .spawn(move || {
                    if let Err(e) =
                        recover_from_swap(maker_clone, swap_id.clone(), incoming, outgoing)
                    {
                        log::error!("Failed to recover from swap {}: {:?}", swap_id, e);
                    }
                });
            match spawned {
                Ok(handle) => maker.thread_pool.add_thread(handle)?,
                Err(e) => {
                    log::error!(
                        "[{}] Could not start recovery of swap {}: {:?}; retrying",
                        maker.config.network_port,
                        idle.swap_id,
                        e
                    );
                    waiting.push(idle);
                }
            }
        }

        if !maker.wait_for_shutdown(HEART_BEAT_INTERVAL) {
            break;
        }
    }

    Ok(())
}

/// Periodically check for expired fidelity bonds and renew them.
fn fidelity_renewal_loop(maker: Arc<MakerServer>, maker_address: &str) -> Result<(), MakerError> {
    use crate::wallet::AddressType;

    log::info!(
        "[{}] Fidelity bond renewal loop started",
        maker.config.network_port
    );

    let tick = Duration::from_secs(2);
    let mut elapsed = Duration::ZERO;

    while !maker.is_shutdown() {
        if !maker.wait_for_shutdown(tick) {
            break;
        }
        elapsed += tick;

        if elapsed < FIDELITY_BOND_UPDATE_INTERVAL {
            continue;
        }
        elapsed = Duration::ZERO;

        // Runs ahead of the swap gate: a long swap must not leave us advertising
        // a height our own chain has already moved.
        if let Err(e) = refresh_fidelity_conf_heights(&maker) {
            log::warn!(
                "[{}] Could not refresh fidelity bond heights: {:?}",
                maker.config.network_port,
                e
            );
        }

        // Skip renewal check if a swap is in progress
        if maker.has_ongoing_swaps()? {
            continue;
        }

        log::debug!(
            "[{}] Checking fidelity bond status...",
            maker.config.network_port
        );

        // Redeem any expired bonds
        if let Err(e) = lock_debug!(maker.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .redeem_expired_fidelity_bonds(MIN_RELAY_FEE_RATE, AddressType::P2TR)
        {
            log::warn!(
                "[{}] Failed to redeem expired fidelity bonds: {:?}",
                maker.config.network_port,
                e
            );
            continue;
        }

        // Re-run setup to create new bond if needed
        if let Err(e) = maker.setup_fidelity_bond(maker_address) {
            log::warn!(
                "[{}] Fidelity bond renewal failed: {:?}",
                maker.config.network_port,
                e
            );
        }
    }

    Ok(())
}

/// Corrects the advertised confirmation height of every unspent bond after a
/// reorg remines it. The height is not covered by the bond certificate, so
/// nothing else would ever notice it had gone stale.
fn refresh_fidelity_conf_heights(maker: &Arc<MakerServer>) -> Result<(), MakerError> {
    let bonds: Vec<(u32, bitcoin::Txid, u32)> = lock_debug!(maker.wallet.read())
        .map_err(|_| MakerError::General("Failed to lock wallet"))?
        .store
        .fidelity_bond
        .iter()
        .filter(|bond| !bond.is_spent)
        .filter_map(|bond| {
            bond.conf_height
                .map(|height| (bond.bond_index, bond.outpoint.txid, height))
        })
        .collect();
    if bonds.is_empty() {
        return Ok(());
    }

    // A fresh connection keeps the wallet lock off the backend round trips.
    let chain = maker.backend.connect()?;

    for (index, txid, stored) in bonds {
        // No height at all means a reorg deeper than this network allows, which
        // this cannot repair; leave the bond alone and say so.
        let Some(observed) = chain.tx_block_height(&txid)? else {
            log::warn!(
                "[{}] Fidelity bond {} is not on our chain; keeping height {}",
                maker.config.network_port,
                txid,
                stored
            );
            continue;
        };
        let observed = observed as u32;
        if observed == stored {
            continue;
        }

        log::info!(
            "[{}] Fidelity bond {} moved from height {} to {}; correcting the advertisement",
            maker.config.network_port,
            txid,
            stored,
            observed
        );
        lock_debug!(maker.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .update_fidelity_bond_conf_details(index, observed)?;
    }

    Ok(())
}

/// Minimum witness items for a hashlock spend (signature + preimage).
const MIN_WITNESS_ITEM_FOR_HASHLOCK: usize = 2;

/// Preimage length in bytes.
const PREIMAGE_LEN: usize = crate::protocol::contract2::PREIMAGE_LEN;

/// The spend the watcher holds for `outpoint`. An answer the watcher could
/// not give is an error, never "unspent", and so is a watch it does not
/// have: every contract output is watched until its swap is finished.
fn watched_spend(
    watch_service: &WatchService,
    outpoint: OutPoint,
) -> Result<Option<bitcoin::Transaction>, MakerError> {
    match watch_service.watch_request(outpoint).map_err(|e| {
        log::warn!("watch request for {outpoint} failed: {e}");
        MakerError::General("watchtower query failed")
    })? {
        WatcherEvent::UtxoSpent { spending_tx, .. } => Ok(spending_tx),
        other => {
            log::warn!("watch request for {outpoint} has no answer: {other:?}");
            Err(MakerError::General(
                "watchtower has no watch for the contract",
            ))
        }
    }
}

/// Read spends through the watcher, or directly through the wallet backend
/// after the watcher exits, then persist any revealed hashlock preimages.
/// Returns whether a spend showed one.
fn check_for_preimage(
    maker: &MakerServer,
    outgoing_swapcoins: &[crate::wallet::swapcoin::OutgoingSwapCoin],
    incoming_swapcoins: &[crate::wallet::swapcoin::IncomingSwapCoin],
) -> Result<bool, MakerError> {
    use bitcoin::hashes::Hash;
    use std::{collections::HashSet, convert::TryFrom};

    let mut seen_outpoints = HashSet::new();
    let mut preimages: Vec<[u8; 32]> = Vec::new();
    let direct_chain = (!maker.watch_service.is_alive())
        .then(|| maker.backend.connect())
        .transpose()
        .map_err(MakerError::Wallet)?;

    // Query the watch tower for spends on each outgoing contract output.
    for outgoing in outgoing_swapcoins {
        // Only the contract output is watched; a Taproot contract can also
        // carry change, which no preimage spend touches.
        let contract_txid = outgoing.contract_tx.compute_txid();
        let vout = outgoing.get_contract_output_vout() as usize;
        let outpoint = bitcoin::OutPoint {
            txid: contract_txid,
            vout: vout as u32,
        };
        // Blocking on purpose: we need this pass's fresh answer before
        // choosing timelock over hashlock — a stale miss refunds while a
        // preimage spend already exists. A failed query aborts this pass;
        // the recovery loop retries instead of refunding blind.
        let spending_tx = match direct_chain.as_ref() {
            Some(chain) => chain
                .spending_transaction(
                    &outpoint,
                    outgoing.contract_tx.output[vout].script_pubkey.as_script(),
                    None,
                )
                .map_err(MakerError::Wallet)?,
            None => watched_spend(&maker.watch_service, outpoint)?,
        };

        if let Some(spending_tx) = spending_tx {
            // Extract preimages from the spending transaction's witnesses.
            for input in &spending_tx.input {
                let op = (input.previous_output.txid, input.previous_output.vout);
                if seen_outpoints.insert(op)
                    && input.witness.len() >= MIN_WITNESS_ITEM_FOR_HASHLOCK
                    && input.witness[1].len() == PREIMAGE_LEN
                {
                    if let Ok(preimage) = <[u8; 32]>::try_from(&input.witness[1][..]) {
                        preimages.push(preimage);
                    }
                }
            }
        }
    }

    if preimages.is_empty() {
        return Ok(false);
    }

    log::info!(
        "[{}] Extracted {} preimage(s) from on-chain hashlock spends",
        maker.config.network_port,
        preimages.len()
    );

    // Apply extracted preimages to incoming swapcoins in the wallet.
    let mut wallet = lock_debug!(maker.wallet.write())
        .map_err(|_| MakerError::General("Failed to lock wallet"))?;

    for incoming in incoming_swapcoins {
        // The wallet stores incoming swapcoins keyed by contract txid, not swap_id.
        let wallet_key = incoming.contract_tx.compute_txid().to_string();

        for preimage in &preimages {
            // Verify the preimage matches the incoming swapcoin's hashlock.
            let matches = if let Some(redeemscript) = incoming.contract_redeemscript() {
                // Legacy: uses OP_HASH160 with 20-byte hash
                let hash: bitcoin::hashes::hash160::Hash = bitcoin::hashes::Hash::hash(preimage);
                crate::protocol::contract::read_hashvalue_from_contract(redeemscript)
                    .map(|h| h == hash)
                    .unwrap_or(false)
            } else {
                // Taproot: uses OP_SHA256 with 32-byte hash. Stored swaps may
                // still carry the unsized leaf of earlier releases.
                let sha256_hash: [u8; 32] =
                    bitcoin::hashes::sha256::Hash::hash(preimage).to_byte_array();
                incoming
                    .hashlock_script()
                    .and_then(|script| {
                        crate::protocol::contract2::parse_stored_hashlock_script(script).ok()
                    })
                    .is_some_and(|(hash, _)| hash == sha256_hash)
            };

            if matches {
                if let Some(swapcoin) = wallet.find_incoming_swapcoin_mut(&wallet_key) {
                    if swapcoin.hash_preimage.is_none() {
                        swapcoin.set_preimage(*preimage);
                        log::info!(
                            "[{}] Applied extracted preimage to incoming swapcoin {}",
                            maker.config.network_port,
                            wallet_key
                        );
                    }
                }
                break;
            }
        }
    }

    wallet.save_to_disk().map_err(MakerError::Wallet)?;

    Ok(true)
}

/// The confirmed spend that settles an incoming coin, and whether it is our own
/// hashlock sweep. `None` while there is none or it cannot be read. A Legacy
/// cooperative sweep spends the funding output, so the contract never appears.
/// There is no transaction when a confirmed conflict ended a handed-over coin's
/// funding: nothing can ever spend that coin.
fn settling_spend(
    maker: &MakerServer,
    chain: &AnyBlockchain,
    incoming: &crate::wallet::swapcoin::IncomingSwapCoin,
) -> Option<(Option<bitcoin::Transaction>, bool)> {
    let confirmed_spend = |outpoint: &OutPoint, script: &bitcoin::Script| {
        chain
            .confirmed_spending_transaction(outpoint, script)
            .inspect_err(|e| {
                log::warn!(
                    "[{}] Could not check {} for a settling spend: {:?}",
                    maker.config.network_port,
                    outpoint,
                    e
                )
            })
            .ok()
            .flatten()
    };
    let contract_txid = incoming.contract_tx.compute_txid();
    let outpoint = OutPoint::new(contract_txid, incoming.get_contract_output_vout());
    let contract_spend = incoming
        .contract_tx
        .output
        .get(outpoint.vout as usize)
        .and_then(|output| confirmed_spend(&outpoint, &output.script_pubkey));
    if let Some(tx) = contract_spend {
        let ours = !incoming.is_timelock_spend(&tx);
        return Some((Some(tx), ours));
    }
    if incoming.protocol != ProtocolVersion::Legacy || incoming.other_privkey.is_none() {
        return None;
    }
    let funding_outpoint = incoming.contract_tx.input.first()?.previous_output;
    let funding_dead = incoming.funding_tx.as_ref().is_some_and(|funding| {
        Wallet::inputs_spent_elsewhere(chain, funding).unwrap_or_else(|e| {
            log::warn!(
                "[{}] Could not check funding {} for a conflict: {:?}",
                maker.config.network_port,
                funding_outpoint.txid,
                e
            );
            false
        })
    });
    if funding_dead {
        return Some((None, false));
    }
    let funding_script = match incoming.multisig_redeemscript.as_ref() {
        Some(redeemscript) => bitcoin::ScriptBuf::new_p2wsh(&redeemscript.wscript_hash()),
        None => chain
            .get_raw_transaction(&funding_outpoint.txid, None)
            .ok()?
            .output
            .get(funding_outpoint.vout as usize)?
            .script_pubkey
            .clone(),
    };
    confirmed_spend(&funding_outpoint, &funding_script)
        .filter(|tx| tx.compute_txid() != contract_txid)
        // A cooperative sweep is not a hashlock recovery.
        .map(|tx| (Some(tx), false))
}

/// Recover maker funds after taker drops.
///
/// Two recovery paths are tried in a loop:
/// 1. **Hashlock** (incoming swapcoins): If the taker (or another party) spends
///    our outgoing contract output via hashlock, the preimage is revealed on-chain.
///    We extract it via the watch tower and sweep our incoming swapcoins.
/// 2. **Timelock** (outgoing swapcoins): After the timelock expires, we reclaim
///    our outgoing funds via the timelock spending path.
fn recover_from_swap(
    maker: Arc<MakerServer>,
    swap_id: String,
    mut incoming_swapcoins: Vec<crate::wallet::swapcoin::IncomingSwapCoin>,
    outgoing_swapcoins: Vec<crate::wallet::swapcoin::OutgoingSwapCoin>,
) -> Result<(), MakerError> {
    // Coins swept before a restart are only kept with the saved reply. They still
    // belong to the swap: a reorg can undo a sweep. A handover may also have been
    // saved since the caller copied its coins, so take the saved ones.
    let reply = {
        let wallet = lock_debug!(maker.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        for coin in &mut incoming_swapcoins {
            let key = coin.contract_tx.compute_txid().to_string();
            if let Some(saved) = wallet.find_incoming_swapcoin(&key) {
                *coin = saved.clone();
            }
        }
        wallet.store.handover_replies.get(&swap_id).cloned()
    };
    let reply_saved = reply.is_some();
    for coin in reply.into_iter().flat_map(|(_, _, swept)| swept) {
        let txid = coin.contract_tx.compute_txid();
        if !incoming_swapcoins
            .iter()
            .any(|known| known.contract_tx.compute_txid() == txid)
        {
            incoming_swapcoins.push(coin);
        }
    }
    let contract_txids: HashSet<Txid> = incoming_swapcoins
        .iter()
        .map(|coin| &coin.contract_tx)
        .chain(outgoing_swapcoins.iter().map(|coin| &coin.contract_tx))
        .map(|tx| tx.compute_txid())
        .collect();
    // A swap ID can be reused once every coin under it is gone, as after another
    // worker finished this swap. What is saved under the ID is then not ours.
    let superseded = |wallet: &Wallet| -> Result<bool, MakerError> {
        let mut saved = wallet.incoming_keys_for_swap(&swap_id);
        saved.extend(wallet.outgoing_keys_for_swap(&swap_id));
        if saved.is_empty() {
            return Ok(maker.get_connection_state(&swap_id)?.is_some());
        }
        Ok(!contract_txids
            .iter()
            .any(|txid| saved.contains(&txid.to_string())))
    };
    let superseded_now = || -> Result<bool, MakerError> {
        let wallet = lock_debug!(maker.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        superseded(&wallet)
    };
    // Waiting for the next hop after a full sweep is not a recovery, so its end
    // must not stop a maker that is still serving swaps.
    #[cfg(feature = "integration-test")]
    let already_swept = reply_saved
        && lock_debug!(maker.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .incoming_keys_for_swap(&swap_id)
            .is_empty();

    // The watcher hears each new block, so asking the server every pass is waste.
    // The fallback uses its own connection, kept while the watcher is down and dropped on error:
    // a slow server must not hold the wallet lock.
    // After a failed fallback on Electrum, a live watcher is already retrying the same server
    // and publishes a height once it answers; asking it every pass only extends a rate limit.
    let mut fallback: Option<AnyBlockchain> = None;
    let mut deferring = false;
    // The hash comes along, since a reorg can leave the height as it was.
    let mut tip = || -> Result<(u32, Option<BlockHash>), MakerError> {
        if let Some(height) = maker.watch_service.tip() {
            fallback = None;
            deferring = false;
            return Ok((height as u32, maker.watch_service.tip_hash()));
        }
        if deferring && maker.watch_service.is_alive() {
            return Err(MakerError::General(
                "Block height unknown; waiting for the watcher to reach the server",
            ));
        }
        let info = fallback
            .take()
            .map_or_else(|| maker.backend.connect(), Ok)
            .and_then(|chain| {
                let info = chain.get_blockchain_info()?;
                fallback = Some(chain);
                Ok(info)
            })
            .map_err(MakerError::Wallet);
        deferring = info.is_err() && maker.backend.is_electrum();
        let info = info?;
        Ok((info.blocks as u32, Some(info.best_block_hash)))
    };

    // Timelock recovery may already have removed every outgoing coin before a
    // crash. Any claim-ready incoming coins still need an idempotent sweep, but
    // there is no outgoing timelock left to monitor.
    if outgoing_swapcoins.is_empty() {
        // Nothing respawns this thread, so a failed sweep retries on the next block.
        let mut tried_at = None;
        while !maker.is_shutdown() {
            if superseded_now()? {
                return Ok(());
            }
            let block = tip()
                .inspect_err(|e| {
                    log::warn!(
                        "[{}] Could not read the block height: {:?}",
                        maker.config.network_port,
                        e
                    )
                })
                .ok();
            if block.is_some() && tried_at != block {
                tried_at = block;
                match maker.sweep_incoming_swapcoins(&incoming_swapcoins) {
                    Ok(_) => {
                        let mut wallet = lock_debug!(maker.wallet.write())
                            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
                        if superseded(&wallet)? {
                            return Ok(());
                        }
                        let incoming = wallet.incoming_keys_for_swap(&swap_id);
                        let refunded = wallet.swap_reports().recovery.iter().any(|report| {
                            report.swap_id == swap_id
                                && matches!(report.role, SwapRole::Maker)
                                && report.recovery_type == "timelock"
                                && !report.recovery_txids.is_empty()
                        });
                        let settled = incoming.is_empty()
                            || (refunded
                                && incoming.iter().all(|key| {
                                    wallet.find_incoming_swapcoin(key).is_none_or(|coin| {
                                        coin.other_privkey.is_none() && !coin.is_preimage_known()
                                    })
                                }));
                        // An unsettled swap is not done: a claimable coin whose
                        // contract is still in the mempool is swept on a later
                        // pass, so keep retrying on the next block instead of
                        // ending this recovery with the coin still on record.
                        if settled {
                            let saved =
                                wallet.remove_swap_coins_and_save(&swap_id, true, true, None);
                            drop(wallet);
                            match saved {
                                Ok(()) => return Ok(()),
                                Err(error) => {
                                    log::warn!(
                                        "Cannot save cleanup for swap {swap_id}: {error:?}; retrying"
                                    );
                                    tried_at = None;
                                }
                            }
                        } else {
                            drop(wallet);
                            // The sender may already have refunded a retained
                            // incoming contract by timelock. The sweep skips that
                            // spent output and no maker timelock report exists, so
                            // the checks above never settle it. A confirmed spend
                            // of every remaining incoming contract is terminal:
                            // the contract pays only our hashlock or the sender's
                            // timelock. Unconfirmed contracts and spends keep retrying.
                            let remaining: Vec<_> = {
                                let wallet = lock_debug!(maker.wallet.read())
                                    .map_err(|_| MakerError::General("Failed to lock wallet"))?;
                                incoming_swapcoins
                                    .iter()
                                    .filter(|incoming| {
                                        let key = incoming.contract_tx.compute_txid().to_string();
                                        wallet.find_incoming_swapcoin(&key).is_some()
                                    })
                                    .cloned()
                                    .collect()
                            };
                            // Each remaining coin's confirmed settling spend, or `None`
                            // while one is unspent or cannot be read. The contract
                            // output pays only our hashlock or the sender's timelock.
                            // A Legacy cooperative sweep spends the funding output
                            // instead, so a confirmed funding spend other than the
                            // contract tx settles that coin too.
                            let settling_spends: Option<Vec<_>> = (!remaining.is_empty())
                                .then(|| maker.backend.connect())
                                .and_then(|connected| {
                                    connected
                                        .inspect_err(|e| {
                                            log::warn!(
                                                "[{}] Could not connect to check swap {swap_id} for settling spends: {:?}",
                                                maker.config.network_port,
                                                e
                                            )
                                        })
                                        .ok()
                                })
                                .and_then(|chain| {
                                    // Spends are read one coin at a time. A reorg
                                    // between two reads can orphan an earlier
                                    // spend, so the tip must be the same before
                                    // and after all reads; otherwise keep the
                                    // coins and retry on the next block.
                                    let tip_before = chain_tip(&chain);
                                    let spends: Option<Vec<_>> = remaining
                                        .iter()
                                        .map(|incoming| settling_spend(&maker, &chain, incoming))
                                        .collect();
                                    spends.filter(|_| {
                                        // Nothing was read for an empty list.
                                        if remaining.is_empty() {
                                            return true;
                                        }
                                        let unchanged = tip_unchanged(tip_before, || chain_tip(&chain));
                                        if !unchanged {
                                            log::warn!(
                                                "[{}] Chain tip changed or could not be read while checking swap {swap_id} for settling spends; retrying on the next block",
                                                maker.config.network_port
                                            );
                                        }
                                        unchanged
                                    })
                                });
                            // A spend that is not the sender's refund is an earlier
                            // sweep of ours. Record it with the cleanup, as the
                            // hashlock path does, so the coins cannot go without it.
                            if let Some(spends) = settling_spends {
                                let saved = {
                                    let mut wallet =
                                        lock_debug!(maker.wallet.write()).map_err(|_| {
                                            MakerError::General("Failed to lock wallet")
                                        })?;
                                    if superseded(&wallet)? {
                                        return Ok(());
                                    }
                                    let mut recorded: HashSet<_> = wallet
                                        .swap_reports()
                                        .recovery
                                        .into_iter()
                                        .filter(|report| {
                                            report.swap_id == swap_id
                                                && report.role == SwapRole::Maker
                                                && report.recovery_type == "hashlock"
                                        })
                                        .flat_map(|report| report.recovery_txids)
                                        .collect();
                                    let mut earlier_sweeps = Vec::new();
                                    for (tx, ours) in &spends {
                                        let Some(tx) = tx.as_ref().filter(|_| *ours) else {
                                            continue;
                                        };
                                        let txid = tx.compute_txid().to_string();
                                        if recorded.insert(txid.clone()) {
                                            earlier_sweeps.push(txid);
                                        }
                                    }
                                    let previous_reports = wallet.store.reports.clone();
                                    let saved = (|| {
                                        if !earlier_sweeps.is_empty() {
                                            RecoveryReport {
                                                swap_id: swap_id.clone(),
                                                role: SwapRole::Maker,
                                                node: maker
                                                    .data_dir
                                                    .file_name()
                                                    .and_then(|name| name.to_str())
                                                    .map(str::to_owned),
                                                recovery_type: "hashlock".to_string(),
                                                recovery_txids: earlier_sweeps,
                                                network: wallet.store.network.to_string(),
                                                timestamp: crate::utill::now_secs(),
                                            }
                                            .store_in_wallet(&mut wallet)?;
                                        }
                                        wallet
                                            .remove_swap_coins_and_save(&swap_id, true, true, None)
                                    })();
                                    if saved.is_err() {
                                        wallet.store.reports = previous_reports;
                                    }
                                    saved
                                };
                                match saved {
                                    Ok(()) => return Ok(()),
                                    Err(error) => {
                                        log::warn!(
                                            "Cannot save cleanup for swap {swap_id}: {error:?}; retrying"
                                        );
                                        tried_at = None;
                                    }
                                }
                            } else {
                                log::info!(
                                    "[{}] Swap {swap_id} is not settled yet; retrying on the next block",
                                    maker.config.network_port
                                );
                            }
                        }
                    }
                    Err(e) => log::warn!(
                        "[{}] Incoming sweep failed: {:?}; retrying on the next block",
                        maker.config.network_port,
                        e
                    ),
                }
            }
            if !maker.wait_for_shutdown(HEART_BEAT_INTERVAL) {
                break;
            }
        }
        return Ok(());
    }

    // For Taproot, get_timelock() returns an absolute CLTV height.
    // For Legacy, it returns a relative CSV offset — but Legacy recovery
    // uses wallet-level methods that handle CSV internally, so we only
    // need the absolute value here for the monitoring loop.
    let timelock_expiry = outgoing_swapcoins
        .first()
        .and_then(|o| o.get_timelock())
        .ok_or(MakerError::General("missing timelock on outgoing swapcoin"))?;

    log::info!(
        "[{}] recover_from_swap started | timelock_expiry={} | incoming={} outgoing={}",
        maker.config.network_port,
        timelock_expiry,
        incoming_swapcoins.len(),
        outgoing_swapcoins.len()
    );

    // The next hop claimed an outgoing contract: it has a confirmed spend other
    // than our own timelock refund. That claim puts the preimage on chain.
    let claimed_downstream = |chain: &AnyBlockchain| -> Result<bool, MakerError> {
        for outgoing in &outgoing_swapcoins {
            let outpoint = bitcoin::OutPoint::new(
                outgoing.contract_tx.compute_txid(),
                outgoing.get_contract_output_vout(),
            );
            let Some(output) = outgoing.contract_tx.output.get(outpoint.vout as usize) else {
                continue;
            };
            if chain
                .confirmed_spending_transaction(&outpoint, &output.script_pubkey)
                .map_err(MakerError::Wallet)?
                .is_some_and(|tx| !outgoing.is_own_timelock_spend(&tx))
            {
                return Ok(true);
            }
        }
        Ok(false)
    };
    let all_outgoing_confirmed_settled = |chain: &AnyBlockchain| -> Result<bool, MakerError> {
        if outgoing_swapcoins.is_empty() {
            return Ok(false);
        }

        for outgoing in &outgoing_swapcoins {
            let (outpoint, output) = match outgoing.protocol {
                ProtocolVersion::Legacy => {
                    let Some(input) = outgoing.contract_tx.input.first() else {
                        return Ok(false);
                    };
                    let Some(output) = outgoing
                        .funding_tx
                        .as_ref()
                        .filter(|tx| tx.compute_txid() == input.previous_output.txid)
                        .and_then(|tx| tx.output.get(input.previous_output.vout as usize))
                    else {
                        return Ok(false);
                    };
                    (input.previous_output, output)
                }
                ProtocolVersion::Taproot => {
                    let txid = outgoing.contract_tx.compute_txid();
                    let vout = outgoing.get_contract_output_vout();
                    let Some(output) = outgoing.contract_tx.output.get(vout as usize) else {
                        return Ok(false);
                    };
                    (bitcoin::OutPoint::new(txid, vout), output)
                }
            };
            if !chain
                .is_confirmed_spend(&outpoint, &output.script_pubkey)
                .map_err(MakerError::Wallet)?
            {
                return Ok(false);
            }
            let Some(spending_tx) = chain
                .spending_transaction(&outpoint, output.script_pubkey.as_script(), None)
                .map_err(MakerError::Wallet)?
            else {
                return Ok(false);
            };
            let settlement_spend = spending_tx.input.iter().any(|input| {
                input.previous_output == outpoint
                    && match outgoing.protocol {
                        ProtocolVersion::Legacy => {
                            spending_tx.compute_txid() != outgoing.contract_tx.compute_txid()
                        }
                        ProtocolVersion::Taproot => {
                            input.witness.len() == 1
                                || input
                                    .witness
                                    .iter()
                                    .nth(1)
                                    .is_some_and(|item| item.len() == PREIMAGE_LEN)
                        }
                    }
            });
            if !settlement_spend {
                return Ok(false);
            }
        }
        Ok(true)
    };
    // The next hop swept this outgoing coin's funding with the handed-over key.
    let swept_with_our_key = |chain: &AnyBlockchain, contract: &Txid| -> Result<bool, MakerError> {
        outgoing_swapcoins
            .iter()
            .find(|coin| coin.contract_tx.compute_txid() == *contract)
            .map_or(Ok(false), |coin| {
                Wallet::inputs_spent_elsewhere(chain, &coin.contract_tx)
            })
            .map_err(MakerError::Wallet)
    };
    // The next hop took an outgoing coin. A hashlock claim counts from the
    // mempool on: it already shows the preimage.
    let taken_downstream = |chain: &AnyBlockchain| -> Result<bool, MakerError> {
        if claimed_downstream(chain)? {
            return Ok(true);
        }
        for outgoing in &outgoing_swapcoins {
            let txid = outgoing.contract_tx.compute_txid();
            if swept_with_our_key(chain, &txid)? {
                return Ok(true);
            }
            let outpoint = OutPoint::new(txid, outgoing.get_contract_output_vout());
            let (Some(output), Some(redeemscript)) = (
                outgoing.contract_tx.output.get(outpoint.vout as usize),
                outgoing.contract_redeemscript.as_ref(),
            ) else {
                continue;
            };
            let hash = read_hashvalue_from_contract(redeemscript)?;
            if chain
                .spending_transaction(&outpoint, &output.script_pubkey, None)
                .map_err(MakerError::Wallet)?
                .is_some_and(|tx| {
                    tx.input.iter().any(|input| {
                        input.previous_output == outpoint
                            && input.witness.nth(1).is_some_and(|item| {
                                item.len() == PREIMAGE_LEN && Hash160::hash(item) == hash
                            })
                    })
                })
            {
                return Ok(true);
            }
        }
        Ok(false)
    };
    let swap_scope = HashSet::from([swap_id.clone()]);
    let handover_persisted = !incoming_swapcoins.is_empty()
        && incoming_swapcoins
            .iter()
            .all(|incoming| incoming.other_privkey.is_some());
    // The saved reply still shows the handover once every incoming coin is swept.
    let legacy_handover = reply_saved
        || (handover_persisted
            && incoming_swapcoins
                .iter()
                .all(|incoming| incoming.protocol == ProtocolVersion::Legacy));
    let refund_outgoing = |chain: &AnyBlockchain| {
        let recovered = Wallet::refund_outgoing_swapcoins(
            &maker.wallet,
            chain,
            &maker.shutdown,
            Some(&swap_scope),
            // After a handover the next hop can still claim a sibling coin, so
            // keep checking for that instead of waiting for the refund.
            !legacy_handover,
        )
        // Nothing respawns this thread: a failed wait retries on the next pass.
        .unwrap_or_else(|e| {
            log::warn!(
                "[{}] Timelock recovery pass failed: {:?}",
                maker.config.network_port,
                e
            );
            RecoveryOutcome::default()
        });
        if !recovered.is_empty() {
            log::info!(
                "[{}] Recovered {} outgoing swapcoins via timelock",
                maker.config.network_port,
                recovered.len()
            );
        }
    };
    // After a handover a sibling coin may need its refund now, so don't wait for a
    // sweep to be mined: a later pass records it.
    let sweep_incoming = |chain: &AnyBlockchain| {
        Wallet::sweep_incoming_swapcoins_for_role(
            &maker.wallet,
            chain,
            &maker.shutdown,
            Some(&contract_txids),
            SwapRole::Maker,
            !legacy_handover,
        )
    };
    // Every outgoing coin has a confirmed spend: of its contract, of its funding by
    // the next hop with the handed-over key, or of an input that its funding needs
    // and now can never spend. `Some` once all do, with whether the next hop took
    // them all: only then did we earn the fee.
    let outgoing_settled = |chain: &AnyBlockchain| -> Result<Option<bool>, MakerError> {
        let mut all_taken = true;
        for coin in &outgoing_swapcoins {
            let txid = coin.contract_tx.compute_txid();
            let outpoint = OutPoint::new(txid, coin.get_contract_output_vout());
            let Some(output) = coin.contract_tx.output.get(outpoint.vout as usize) else {
                return Ok(None);
            };
            let spend = chain
                .confirmed_spending_transaction(&outpoint, &output.script_pubkey)
                .map_err(MakerError::Wallet)?;
            if let Some(tx) = spend {
                all_taken &= !coin.is_own_timelock_spend(&tx);
            } else if !swept_with_our_key(chain, &txid)? {
                let funding_dead = match coin.funding_tx.as_ref() {
                    Some(funding) => Wallet::inputs_spent_elsewhere(chain, funding)
                        .map_err(MakerError::Wallet)?,
                    None => false,
                };
                if !funding_dead {
                    return Ok(None);
                }
                all_taken = false;
            }
        }
        Ok(Some(all_taken))
    };
    // The report saved with the handover, now with the swap's UTXOs and end time.
    // The incoming ones come from the sweeps just verified: a reorg can replace an
    // earlier one. The lookups are slow, so check the chain tip after them.
    let finished_report = |spends: &[(Option<bitcoin::Transaction>, bool)]| {
        let (report, swept) = {
            let wallet = lock_debug!(maker.wallet.read())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?;
            let swept = wallet.store.handover_replies.get(&swap_id);
            (
                wallet.store.pending_maker_reports.get(&swap_id).cloned(),
                swept.map(|(_, _, swept)| swept.clone()).unwrap_or_default(),
            )
        };
        Ok::<_, MakerError>(report.map(|mut report| {
            report.incoming_utxos = swept
                .iter()
                .filter_map(|coin| coin.spending_tx.as_ref())
                .chain(spends.iter().filter_map(|(tx, _)| tx.as_ref()))
                .flat_map(|tx| &tx.output)
                .filter_map(|output| ReportUtxo::from_txout(output, maker.network()))
                .collect();
            report.outgoing_utxos = funding_input_utxos(&maker, &outgoing_swapcoins);
            report.end_timestamp = now_secs();
            report.swap_duration_seconds =
                report.end_timestamp.saturating_sub(report.start_timestamp) as f64;
            report
        }))
    };
    // The swap is over; its contract and funding watches are no longer needed.
    let unwatch_swap = || {
        let incoming = incoming_swapcoins.iter().map(|s| &s.contract_tx);
        let outgoing = outgoing_swapcoins.iter().map(|s| &s.contract_tx);
        for contract_tx in incoming.chain(outgoing) {
            let txid = contract_tx.compute_txid();
            for (vout, txout) in contract_tx.output.iter().enumerate() {
                maker.unwatch_outpoint(
                    bitcoin::OutPoint {
                        txid,
                        vout: vout as u32,
                    },
                    txout.script_pubkey.clone(),
                );
            }
        }
        for (outpoint, spk) in incoming_swapcoins
            .iter()
            .filter_map(super::legacy_handlers::funding_watch)
        {
            maker.unwatch_outpoint(outpoint, spk);
        }
    };
    // Every incoming coin swept so far still has its sweep in a block. One that a
    // reorg undid goes back to the wallet, so a later pass claims it again.
    let sweeps_hold = |chain: &AnyBlockchain| -> Result<bool, MakerError> {
        let swept = lock_debug!(maker.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .store
            .handover_replies
            .get(&swap_id)
            .map(|(_, _, swept)| swept.clone())
            .unwrap_or_default();
        let mut reopened = Vec::new();
        for coin in swept {
            let mined = match &coin.spending_tx {
                Some(tx) => chain
                    .tx_block_height(&tx.compute_txid())
                    .map_err(MakerError::Wallet)?
                    .is_some(),
                None => false,
            };
            if !mined {
                reopened.push(coin);
            }
        }
        if reopened.is_empty() {
            return Ok(true);
        }
        log::warn!(
            "[{}] {} incoming sweep(s) of swap {swap_id} are no longer mined; claiming again",
            maker.config.network_port,
            reopened.len()
        );
        lock_debug!(maker.wallet.write())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .reopen_swept_incoming(&swap_id, &reopened)
            .map_err(MakerError::Wallet)?;
        Ok(false)
    };
    // The sender took back every incoming coin, all read on one chain tip.
    let sender_refunded_all = |chain: &AnyBlockchain| -> Result<bool, MakerError> {
        let tip_before = chain_tip(chain);
        for incoming in &incoming_swapcoins {
            let outpoint = OutPoint::new(
                incoming.contract_tx.compute_txid(),
                incoming.get_contract_output_vout(),
            );
            let Some(output) = incoming.contract_tx.output.get(outpoint.vout as usize) else {
                return Ok(false);
            };
            if !chain
                .confirmed_spending_transaction(&outpoint, &output.script_pubkey)
                .map_err(MakerError::Wallet)?
                .is_some_and(|tx| incoming.is_timelock_spend(&tx))
            {
                return Ok(false);
            }
        }
        Ok(tip_unchanged(tip_before, || chain_tip(chain)))
    };
    // Our timelock refund of an outgoing coin is out, in the mempool or mined.
    // Read from the chain, not our reports: a reorg can undo a reported refund.
    let own_refund_out = |chain: &AnyBlockchain| -> Result<bool, MakerError> {
        for outgoing in &outgoing_swapcoins {
            let outpoint = OutPoint::new(
                outgoing.contract_tx.compute_txid(),
                outgoing.get_contract_output_vout(),
            );
            let Some(output) = outgoing.contract_tx.output.get(outpoint.vout as usize) else {
                continue;
            };
            if chain
                .spending_transaction(&outpoint, &output.script_pubkey, None)
                .map_err(MakerError::Wallet)?
                .is_some_and(|tx| outgoing.is_own_timelock_spend(&tx))
            {
                return Ok(true);
            }
        }
        Ok(false)
    };
    // The grace runs from the funding claim, so a restart does not reset it.
    // With no claim left there is nothing to release, only coins to watch.
    let grace_from = lock_debug!(maker.wallet.read())
        .map_err(|_| MakerError::General("Failed to lock wallet"))?
        .store
        .swap_locks
        .get(&swap_id)
        .map_or_else(now_secs, |locks| locks.reserved_at);
    let mut grace_logged = false;
    let mut watchtower_down_logged = false;
    let mut last_block = None;
    let mut last_preimages_known = None;
    // Our refund held back the incoming sweep on the last pass.
    let mut refund_holds_sweep = false;
    // Kept across passes, so each new block does not cost a fresh handshake.
    let mut held: Option<AnyBlockchain> = None;
    while !maker.is_shutdown() {
        if superseded_now()? {
            return Ok(());
        }
        let block = match tip() {
            Ok(block) => block,
            Err(e) => {
                log::warn!(
                    "[{}] Could not read the block height: {:?}; retrying recovery",
                    maker.config.network_port,
                    e
                );
                if !maker.wait_for_shutdown(HEART_BEAT_INTERVAL) {
                    break;
                }
                continue;
            }
        };
        // The chain only moves with a block, so server work waits for one. A failed
        // pass therefore retries on the next block, not every heartbeat.
        let current_height = block.0;
        let new_block = last_block.replace(block) != Some(block);
        let completed_candidate = incoming_swapcoins.is_empty() || handover_persisted;
        // Whether `held` has read this block's tip, so its caches answer for it.
        let mut tip_refreshed = false;
        // A confirmed cooperative or hashlock spend proves the taker claimed the
        // contract. A timelock refund is recovery, not successful settlement.
        let outgoing_spent = if completed_candidate && new_block {
            let result = held
                .take()
                .map_or_else(|| maker.backend.connect(), Ok)
                .map_err(MakerError::Wallet)
                .and_then(|chain| {
                    // The watcher reported a new block on a different
                    // connection. Refresh this backend's tip so its
                    // script and header caches cannot answer for the old one.
                    let spent = chain
                        .get_block_count()
                        .map_err(MakerError::Wallet)
                        .and_then(|_| {
                            tip_refreshed = true;
                            sweeps_hold(&chain)?;
                            all_outgoing_confirmed_settled(&chain)
                        });
                    held = Some(chain);
                    spent
                });
            match result {
                Ok(spent) => spent,
                Err(error) => {
                    log::warn!(
                        "[{}] Could not classify stale outgoing swapcoins for {}: {:?}; continuing normal recovery",
                        maker.config.network_port,
                        swap_id,
                        error
                    );
                    false
                }
            }
        } else {
            false
        };
        let mut completed = outgoing_spent;
        // Only a Legacy handover leaves a report to finish.
        let mut report = None;
        // The tip on which a Legacy handover's spends were verified.
        let mut settled_tip = None;
        if outgoing_spent && handover_persisted {
            let swept = match held.as_ref().filter(|_| legacy_handover) {
                Some(chain) => sweep_incoming(chain).map_err(MakerError::Wallet),
                None => maker.sweep_incoming_swapcoins(&incoming_swapcoins),
            };
            if let Err(e) = swept {
                log::warn!(
                    "[{}] Completed swap sweep failed: {:?}; retrying on the next block",
                    maker.config.network_port,
                    e
                );
            }
            completed = {
                let wallet = lock_debug!(maker.wallet.read())
                    .map_err(|_| MakerError::General("Failed to lock wallet"))?;
                incoming_swapcoins.iter().all(|incoming| {
                    let key = incoming.contract_tx.compute_txid().to_string();
                    wallet.find_incoming_swapcoin(&key).is_none()
                })
            };
            // A reorg can undo an earlier spend, so read both sides again on one
            // tip. The cleanup checks that tip under the wallet lock.
            if completed && legacy_handover {
                completed = false;
                if let Some(chain) = held.as_ref() {
                    let tip_before = chain_tip(chain);
                    if matches!(sweeps_hold(chain), Ok(true))
                        && matches!(all_outgoing_confirmed_settled(chain), Ok(true))
                    {
                        report = finished_report(&[])?;
                        settled_tip = Some(tip_before);
                        completed = true;
                    }
                }
            }
            // A Legacy coin its sender already refunded can never be swept. Only
            // the confirmed-spend checks below can settle it.
            if !completed && !legacy_handover {
                if !maker.wait_for_shutdown(HEART_BEAT_INTERVAL) {
                    break;
                }
                continue;
            }
        }
        if completed {
            // Every incoming coin is swept and the next hop has every outgoing one.
            let saved = {
                let mut wallet = lock_debug!(maker.wallet.write())
                    .map_err(|_| MakerError::General("Failed to lock wallet"))?;
                if superseded(&wallet)? {
                    return Ok(());
                }
                // A sync can hold this lock for long, and a reorg in that time can
                // undo a verified spend.
                let holds = settled_tip.is_none_or(|before| {
                    held.as_ref()
                        .is_some_and(|chain| tip_unchanged(before, || chain_tip(chain)))
                });
                if holds {
                    wallet.remove_swap_coins_and_save(&swap_id, false, true, report.as_ref())
                } else {
                    Err(WalletError::General("the chain tip changed".to_string()))
                }
            };
            if let Err(error) = saved {
                log::warn!("Cannot save cleanup for swap {swap_id}: {error:?}; retrying");
                last_block = None;
                if !maker.wait_for_shutdown(HEART_BEAT_INTERVAL) {
                    break;
                }
                continue;
            }

            unwatch_swap();

            log::info!(
                "[{}] Finalized completed swap {} from persisted state and removed {} outgoing swapcoin(s)",
                maker.config.network_port,
                swap_id,
                outgoing_swapcoins.len()
            );
            return Ok(());
        }

        // Uncommitted coins: funding never sent, or its send failed. Their keys
        // stay, since that funding may still confirm; past the grace only their
        // inputs go back to the wallet. Once per block, and nothing is sent.
        let has_unsent = lock_debug!(maker.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?
            .has_unsent_funding(&swap_id);
        if new_block && has_unsent {
            let age = now_secs().saturating_sub(grace_from);
            let grace_over = age >= UNBROADCAST_DISCARD_GRACE.as_secs();
            let pass = held
                .take()
                .map_or_else(|| maker.backend.connect(), Ok)
                .and_then(|chain| {
                    let pass = if tip_refreshed {
                        Ok(())
                    } else {
                        chain.get_block_count().map(|_| tip_refreshed = true)
                    }
                    .and_then(|()| {
                        Wallet::settle_unsent_funding(&maker.wallet, &chain, &swap_id, grace_over)
                    });
                    held = Some(chain);
                    pass
                });
            match pass {
                Ok(pass) if pass.finished => {
                    log::info!(
                        "[{}] Swap {} is settled: its unsent funding can never confirm",
                        maker.config.network_port,
                        swap_id
                    );
                    #[cfg(feature = "integration-test")]
                    if !stays_up_after_recovery(&maker) {
                        maker.shutdown.store(true, Relaxed);
                    }
                    return Ok(());
                }
                Ok(pass) => {
                    log::info!(
                        "[{}] Swap {} checked its unsent funding at height {}",
                        maker.config.network_port,
                        swap_id,
                        current_height
                    );
                    if pass.waiting && !grace_logged {
                        grace_logged = true;
                        log::info!(
                            "[{}] Swap {} shows no funding broadcast after {}s; keeping it until {}s",
                            maker.config.network_port,
                            swap_id,
                            age,
                            UNBROADCAST_DISCARD_GRACE.as_secs()
                        );
                    }
                    if pass.released {
                        log::info!(
                            "[{}] Funding was never broadcast for swap {} — released its inputs, keeping swap data until they are spent elsewhere",
                            maker.config.network_port,
                            swap_id
                        );
                    }
                }
                Err(e) => log::warn!(
                    "[{}] Could not check unsent funding for swap {}: {:?}; keeping it",
                    maker.config.network_port,
                    swap_id,
                    e
                ),
            }
        }

        // --- Hashlock path: check if preimages are available ---
        // Asking the watcher is local. Without it the check is a server round trip,
        // made between blocks only while our refund holds back the sweep.
        let preimage_check = (maker.watch_service.is_alive() || new_block || refund_holds_sweep)
            .then(|| check_for_preimage(&maker, &outgoing_swapcoins, &incoming_swapcoins));
        if maker.is_shutdown() {
            break;
        }
        if !maker.watch_service.is_alive() && !watchtower_down_logged {
            log::error!(
                "[{}] Watchtower is down; directly polling swap {} for recovery",
                maker.config.network_port,
                swap_id
            );
            watchtower_down_logged = true;
        }

        // Check if all incoming swapcoins now have preimages. One already
        // gone from the wallet was swept on an earlier pass.
        let all_preimages_known = {
            let wallet = lock_debug!(maker.wallet.read())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?;
            incoming_swapcoins.iter().all(|incoming| {
                // Wallet stores incoming swapcoins keyed by contract txid.
                let key = incoming.contract_tx.compute_txid().to_string();
                wallet
                    .find_incoming_swapcoin(&key)
                    .is_none_or(|s| s.is_preimage_known())
            })
        };
        // The next hop's claim ends that hold, and it can come between blocks.
        let claim_ends_hold = refund_holds_sweep && matches!(preimage_check, Some(Ok(true)));
        // With a preimage missing, a failed check may hide the claim that shows
        // it, so refund nothing. With all of them saved, go on without it.
        if let Some(Err(e)) = preimage_check {
            log::warn!(
                "[{}] Could not refresh contract spends: {:?}",
                maker.config.network_port,
                e
            );
            if !all_preimages_known {
                if !maker.wait_for_shutdown(HEART_BEAT_INTERVAL) {
                    break;
                }
                continue;
            }
        }

        let preimages_changed =
            last_preimages_known.replace(all_preimages_known) != Some(all_preimages_known);
        if !new_block && !preimages_changed && !claim_ends_hold {
            if !maker.wait_for_shutdown(HEART_BEAT_INTERVAL) {
                break;
            }
            continue;
        }

        // One connection, shared by both recovery paths below and kept for later
        // passes: on Tor Electrum each fresh connection costs a circuit handshake.
        // Idle passes that only poll the watchtower open none.
        let chain: Option<&AnyBlockchain> =
            if all_preimages_known || current_height >= timelock_expiry {
                // Nothing respawns this thread, so a failed connection retries.
                // A held connection may not have seen this block yet. Read its
                // tip once so its script and header caches answer for it.
                let connected = held
                    .take()
                    .map_or_else(|| maker.backend.connect(), Ok)
                    .and_then(|chain| {
                        let refresh = if new_block && !tip_refreshed {
                            chain.get_block_count().map(|_| ())
                        } else {
                            Ok(())
                        };
                        held = Some(chain);
                        refresh
                    });
                match connected {
                    Ok(()) => held.as_ref(),
                    Err(e) => {
                        log::warn!(
                            "[{}] Could not connect for recovery: {:?}; retrying recovery",
                            maker.config.network_port,
                            e
                        );
                        if !maker.wait_for_shutdown(HEART_BEAT_INTERVAL) {
                            break;
                        }
                        continue;
                    }
                }
            } else {
                None
            };

        // A crash between the hashlock sweep and its cleanup leaves no incoming
        // coin to show the preimage, but the next hop's claim on chain still does.
        let settled_downstream = match chain.as_ref().filter(|_| incoming_swapcoins.is_empty()) {
            Some(chain) => match claimed_downstream(chain) {
                Ok(claimed) => claimed,
                Err(e) => {
                    log::warn!(
                        "[{}] Could not check outgoing contract spends: {:?}; retrying recovery",
                        maker.config.network_port,
                        e
                    );
                    if !maker.wait_for_shutdown(HEART_BEAT_INTERVAL) {
                        break;
                    }
                    continue;
                }
            },
            None => false,
        };

        if all_preimages_known && (!incoming_swapcoins.is_empty() || settled_downstream) {
            log::info!(
                "[{}] All preimages known, recovering via hashlock path",
                maker.config.network_port
            );

            let chain = chain.as_ref().expect("connection created for this branch");

            // A handed-over preimage stays saved until the whole swap settles, even
            // past our mined refund. While that refund is out, finish it: claiming
            // too would take both sides. Once the next hop took any coin, sweep:
            // that coin is lost to us.
            let refunding = if legacy_handover {
                match own_refund_out(chain)
                    .and_then(|refunded| Ok(refunded && !taken_downstream(chain)?))
                {
                    Ok(refunding) => refunding,
                    Err(e) => {
                        log::warn!(
                            "Cannot check our refund of {swap_id}: {e:?}; retrying on the next block"
                        );
                        if !maker.wait_for_shutdown(HEART_BEAT_INTERVAL) {
                            break;
                        }
                        continue;
                    }
                }
            } else {
                false
            };
            refund_holds_sweep = refunding;
            let swept = if refunding {
                refund_outgoing(chain);
                RecoveryOutcome::default()
            } else {
                // Retry next pass, without a timelock refund: a hashlock claim and a
                // refund must not both happen.
                sweep_incoming(chain).unwrap_or_else(|e| {
                    log::warn!(
                        "[{}] Hashlock sweep failed: {:?}",
                        maker.config.network_port,
                        e
                    );
                    RecoveryOutcome::default()
                })
            };

            if !swept.is_empty() {
                log::info!(
                    "[{}] Recovered {} incoming swapcoins via hashlock",
                    maker.config.network_port,
                    swept.resolved.len()
                );
            }

            // A contract still in the mempool is swept on a later pass. A contract
            // the sender took back by timelock never will be, so it is settled too,
            // and so is one an earlier hashlock sweep of ours already spent: a
            // crash between that sweep and its cleanup leaves the coin on record
            // with nothing left to sweep.
            let remaining: Vec<_> = {
                let wallet = lock_debug!(maker.wallet.read())
                    .map_err(|_| MakerError::General("Failed to lock wallet"))?;
                incoming_swapcoins
                    .iter()
                    .filter(|incoming| {
                        let key = incoming.contract_tx.compute_txid().to_string();
                        wallet.find_incoming_swapcoin(&key).is_some()
                    })
                    .collect()
            };
            // Each remaining coin's confirmed contract spend, or `None` while one
            // is unspent or cannot be read. The contract pays only our hashlock or
            // the sender's timelock, so any confirmed spend settles it. So does an
            // earlier cooperative sweep that a reorg confirmed after all, and a
            // confirmed conflict that ended the coin's funding.
            // Spends are read one coin at a time, so the tip must be the same
            // before and after all reads: a reorg in between can orphan an
            // earlier spend. Otherwise keep the coins and retry.
            let tip_before = chain_tip(chain);
            let spends: Vec<_> = remaining
                .iter()
                .map(|incoming| settling_spend(&maker, chain, incoming))
                .collect();
            // With no spend found there is nothing a reorg could undo.
            let one_tip = spends.iter().all(Option::is_none)
                || tip_unchanged(tip_before, || chain_tip(chain));
            if !one_tip {
                log::warn!(
                    "[{}] Chain tip changed or could not be read while checking swap {swap_id} for settling spends; retrying recovery",
                    maker.config.network_port
                );
            }
            // The handover saves the preimage, so knowing it does not show that the
            // next hop claimed. Once any incoming coin is lost, to the sender's refund
            // or to dead funding, our reply is never sent again. So refund each
            // outgoing coin that the next hop has not taken, without waiting for the
            // other incoming coins. Otherwise nobody may ever spend it.
            let incoming_lost = legacy_handover
                && one_tip
                && remaining.iter().zip(&spends).any(|(incoming, spend)| {
                    spend.as_ref().is_some_and(|(tx, _)| {
                        tx.as_ref().is_none_or(|tx| incoming.is_timelock_spend(tx))
                    })
                });
            let tip_before = if incoming_lost {
                refund_outgoing(chain);
                // A reorg during that pass can reopen an incoming contract, so
                // read both sides again on one tip.
                chain_tip(chain)
            } else {
                tip_before
            };
            let settling_spends = spends
                .into_iter()
                .collect::<Option<Vec<_>>>()
                .filter(|_| one_tip);
            // Our reply may never have reached the next hop. After a handover keep
            // the outgoing coins and the saved reply until those coins are spent.
            let mut earned = None;
            if let Some(spends) = settling_spends.as_ref().filter(|_| legacy_handover) {
                let settled = outgoing_settled(chain)
                    .and_then(|settled| {
                        let incoming_holds = sweeps_hold(chain)?
                            && (!incoming_lost
                                || remaining.iter().zip(spends).all(|(incoming, spend)| {
                                    settling_spend(&maker, chain, incoming).as_ref() == Some(spend)
                                }));
                        match settled.filter(|_| incoming_holds) {
                            // A coin lost on either side means the swap earned no fee.
                            Some(all_taken) if all_taken && !incoming_lost => {
                                finished_report(spends).map(Some)
                            }
                            settled => Ok(settled.map(|_| None)),
                        }
                    })
                    .unwrap_or_else(|e| {
                        log::warn!("Cannot check contract spends of {swap_id}: {e:?}");
                        None
                    });
                let Some(report) = settled else {
                    if !maker.wait_for_shutdown(HEART_BEAT_INTERVAL) {
                        break;
                    }
                    continue;
                };
                earned = report;
            }
            // A contract spend that is not the sender's refund is an earlier sweep of
            // ours. Record it in the wallet's reports with the cleanup, so a crash cannot
            // leave the coins gone without the report. Already recorded sweeps
            // must not be added twice.
            if let Some(spends) = settling_spends {
                let saved = {
                    let mut wallet = lock_debug!(maker.wallet.write())
                        .map_err(|_| MakerError::General("Failed to lock wallet"))?;
                    if superseded(&wallet)? {
                        return Ok(());
                    }
                    let mut recorded: HashSet<_> = wallet
                        .swap_reports()
                        .recovery
                        .into_iter()
                        .filter(|report| {
                            report.swap_id == swap_id
                                && report.role == SwapRole::Maker
                                && report.recovery_type == "hashlock"
                        })
                        .flat_map(|report| report.recovery_txids)
                        .collect();
                    let mut earlier_sweeps = Vec::new();
                    for (tx, ours) in &spends {
                        let Some(tx) = tx.as_ref().filter(|_| *ours) else {
                            continue;
                        };
                        let txid = tx.compute_txid().to_string();
                        if recorded.insert(txid.clone()) {
                            earlier_sweeps.push(txid);
                        }
                    }
                    let previous_reports = wallet.store.reports.clone();
                    let saved = (|| {
                        // As above: the spends must still hold once we have the lock.
                        if legacy_handover && !tip_unchanged(tip_before, || chain_tip(chain)) {
                            return Err(WalletError::General("the chain tip changed".to_string()));
                        }
                        // A sender's refund is a loss, not our hashlock recovery.
                        if !earlier_sweeps.is_empty() {
                            RecoveryReport {
                                swap_id: swap_id.clone(),
                                role: SwapRole::Maker,
                                node: maker
                                    .data_dir
                                    .file_name()
                                    .and_then(|name| name.to_str())
                                    .map(str::to_owned),
                                recovery_type: "hashlock".to_string(),
                                recovery_txids: earlier_sweeps,
                                network: wallet.store.network.to_string(),
                                timestamp: crate::utill::now_secs(),
                            }
                            .store_in_wallet(&mut wallet)?;
                        }
                        // After a Legacy handover every outgoing coin still here is
                        // spent, by the next hop or by our refund, or a confirmed
                        // conflict ended its funding. In any other swap it is the next
                        // hop's, not ours to refund. Cleanup releases the swap's
                        // remaining funding locks as well.
                        wallet.remove_swap_coins_and_save(&swap_id, true, true, earned.as_ref())
                    })();
                    if saved.is_err() {
                        wallet.store.reports = previous_reports;
                    }
                    saved
                };
                if let Err(error) = saved {
                    log::warn!("Cannot save cleanup for swap {swap_id}: {error:?}; retrying");
                    last_block = None;
                    if !maker.wait_for_shutdown(HEART_BEAT_INTERVAL) {
                        break;
                    }
                    continue;
                }
                unwatch_swap();
                #[cfg(feature = "integration-test")]
                if !already_swept && !stays_up_after_recovery(&maker) {
                    maker.shutdown.store(true, Relaxed);
                }
                return Ok(());
            }
        } else if current_height >= timelock_expiry && !incoming_swapcoins.is_empty() {
            // Refund only while incoming coins are left. They are saved before
            // outgoing ones, so a funded swap with none left had its incoming
            // claimed before a restart, and a refund would take both sides.
            // --- Timelock path: reclaim outgoing after timelock expires ---
            log::info!(
                "[{}] Timelock expired at {} (expiry={}), recovering via timelock path",
                maker.config.network_port,
                current_height,
                timelock_expiry
            );

            let chain = chain.as_ref().expect("connection created for this branch");

            refund_outgoing(chain);

            // The wallet keeps an outgoing coin the next hop claimed, so with none
            // left no hashlock spend can reveal the preimage: an incoming without
            // the handed-over key, or a Legacy one already refunded, is the sender's.
            let outgoing_done = lock_debug!(maker.wallet.read())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?
                .outgoing_keys_for_swap(&swap_id)
                .is_empty();
            let incoming_unclaimable = incoming_swapcoins
                .iter()
                .all(|incoming| incoming.other_privkey.is_none());
            if outgoing_done
                && (incoming_unclaimable
                    || (legacy_handover
                        && sender_refunded_all(chain).unwrap_or_else(|e| {
                            log::warn!("Cannot check the sender's refund of {swap_id}: {e:?}");
                            false
                        })))
            {
                let saved = {
                    let mut wallet = lock_debug!(maker.wallet.write())
                        .map_err(|_| MakerError::General("Failed to lock wallet"))?;
                    if superseded(&wallet)? {
                        return Ok(());
                    }
                    wallet.remove_swap_coins_and_save(&swap_id, true, true, None)
                };
                if let Err(error) = saved {
                    log::warn!("Cannot save cleanup for swap {swap_id}: {error:?}; retrying");
                    last_block = None;
                    if !maker.wait_for_shutdown(HEART_BEAT_INTERVAL) {
                        break;
                    }
                    continue;
                }
                #[cfg(feature = "integration-test")]
                if !stays_up_after_recovery(&maker) {
                    maker.shutdown.store(true, Relaxed);
                }
                return Ok(());
            }
        }

        sleep(HEART_BEAT_INTERVAL);
    }

    Ok(())
}

/// Binds `port`, or the first free port above it in steps of 2.
///
/// `port` itself is always tried. The search above it stops below 62000.
pub fn bind_port_retry(port: u16) -> Result<(TcpListener, u16), MakerError> {
    let mut current_port = port;
    const MAX_PORT: u16 = 62000;

    loop {
        match TcpListener::bind((Ipv4Addr::LOCALHOST, current_port)) {
            Ok(l) => {
                let bound_port = l.local_addr().map_err(MakerError::IO)?.port();
                return Ok((l, bound_port));
            }
            Err(e) if e.kind() == ErrorKind::AddrInUse => {
                let Some(next_port) = current_port.checked_add(2).filter(|&p| p < MAX_PORT) else {
                    break;
                };
                log::info!("Port {} in use, trying {}", current_port, next_port);
                current_port = next_port;
            }
            Err(e) => {
                log::error!("Failed to bind port {}: {}", current_port, e);
                return Err(MakerError::IO(e));
            }
        }
    }
    Err(MakerError::General(
        "No available ports found in valid range",
    ))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{
        bip324_stream::Bip324Stream,
        maker::{api::tests::compat_test_maker, handlers::maker_success_report},
        protocol::{
            common_messages::{Hello, PrivateKeyHandover},
            features::BIP324,
        },
        wallet::{
            blockchain::BackendConnector,
            mempool_deferral_tests::{
                contract_spend, handed_over_coin, outgoing_coin, start_electrum_stub, StubChain,
                SWAP,
            },
            BackendConfig, ElectrumConfig, WalletStore,
        },
        watch_tower::service::answering,
    };
    use bitcoin::{hashes::Hash, Network, Txid};
    use serde::{Deserialize, Serialize};
    use serde_cbor::{value::to_value, Value};
    use std::{collections::BTreeMap, net::Shutdown};

    // The handshake variants and fields from v0.2.3 stay independent of
    // the new enums so removing the deliberate refusal breaks this test.
    #[derive(Debug, Serialize, Deserialize)]
    enum CompatV023TakerMessage {
        TakerHello(()),
        Unsupported { what: String, reason: String },
    }

    #[derive(Debug, Serialize, Deserialize)]
    enum CompatV023MakerMessage {
        MakerHello {
            supported_protocols: Vec<ProtocolVersion>,
        },
        Unsupported {
            what: String,
            reason: String,
        },
    }

    /// How a test taker frames its connection.
    #[derive(Clone, Copy)]
    enum Wire {
        /// A release before BIP324.
        Plaintext,
        Bip324,
    }

    /// Sends `frames` to a maker connection over BIP324, the way a current
    /// taker does, and collects every reply until the maker closes.
    pub(in crate::maker) fn compat_connection_replies(
        maker: &Arc<MakerServer>,
        frames: &[Vec<u8>],
        close_input: bool,
    ) -> Vec<MakerToTakerMessage> {
        connection_replies(maker, frames, close_input, Wire::Bip324)
    }

    /// Sends `frames` to a maker connection over `wire` and collects every
    /// reply until the maker closes.
    fn connection_replies(
        maker: &Arc<MakerServer>,
        frames: &[Vec<u8>],
        close_input: bool,
        wire: Wire,
    ) -> Vec<MakerToTakerMessage> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (server, _) = listener.accept().unwrap();
        let network = maker.network();
        let maker = maker.clone();
        let permit = ConnectionLimiter::new().try_acquire().unwrap();
        let handler = thread::spawn(move || handle_connection(maker, Arc::new(server), permit));
        let mut client = match wire {
            Wire::Plaintext => {
                PeerStream::Plaintext(PlaintextStream::new(socket.try_clone().unwrap()).unwrap())
            }
            Wire::Bip324 => Bip324Stream::new(
                socket.try_clone().unwrap(),
                network,
                bip324::Role::Initiator,
                None,
            )
            .unwrap()
            .into(),
        };
        for frame in frames {
            client.send_frame(frame).unwrap();
        }
        if close_input {
            socket.shutdown(Shutdown::Write).unwrap();
        }
        let mut replies = Vec::new();
        loop {
            match client.read_frame(None) {
                Ok(body) => replies.push(serde_cbor::from_slice(&body).unwrap()),
                Err(NetError::Bip324Error(Bip324Error::ConnectionClosed)) => break,
                Err(NetError::IO(e)) if e.kind() == ErrorKind::ConnectionReset => break,
                Err(e) => panic!("maker did not close after the frames: {:?}", e),
            }
        }
        handler.join().unwrap().unwrap();
        replies
    }

    /// One port serves both: a taker from before BIP324 gets a plaintext Hello
    /// with no session signature, and a current taker gets one over BIP324
    /// that is signed by the offer's tweakable key. Both list BIP324, so a
    /// current taker that somehow ended up on plaintext refuses it.
    #[test]
    fn maker_serves_plaintext_and_bip324_takers_on_one_port() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), vec![]);
        let hello = serde_cbor::to_vec(&TakerToMakerMessage::Hello(Hello::default())).unwrap();
        for wire in [Wire::Plaintext, Wire::Bip324] {
            let replies = connection_replies(&maker, std::slice::from_ref(&hello), true, wire);
            let [MakerToTakerMessage::Hello(reply)] = replies.as_slice() else {
                panic!("expected one Hello: {:?}", replies)
            };
            assert!(reply.features.iter().any(|f| f == BIP324));
            assert_eq!(reply.session_id_sig.is_some(), matches!(wire, Wire::Bip324));
        }
        maker.watch_service.shutdown();
    }

    #[test]
    fn compat_v023_taker_gets_readable_refusal_and_connection_close() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), vec![]);
        let old_hello = serde_cbor::to_vec(&CompatV023TakerMessage::TakerHello(())).unwrap();
        let replies = connection_replies(&maker, &[old_hello], false, Wire::Plaintext);
        let [refusal] = replies.as_slice() else {
            panic!("expected one refusal: {:?}", replies)
        };
        let old_refusal: CompatV023MakerMessage =
            serde_cbor::from_slice(&serde_cbor::to_vec(refusal).unwrap()).unwrap();
        assert!(matches!(
            old_refusal,
            CompatV023MakerMessage::Unsupported { what, reason }
                if what == "TakerHello" && reason == "cannot decode"
        ));
        let hello = Hello::default();
        for bytes in [
            serde_cbor::to_vec(&TakerToMakerMessage::Hello(hello.clone())).unwrap(),
            serde_cbor::to_vec(&MakerToTakerMessage::Hello(hello)).unwrap(),
        ] {
            assert!(serde_cbor::from_slice::<CompatV023TakerMessage>(&bytes).is_err());
            assert!(serde_cbor::from_slice::<CompatV023MakerMessage>(&bytes).is_err());
        }
        let old_refusal = CompatV023TakerMessage::Unsupported {
            what: "Hello".into(),
            reason: "unsupported".into(),
        };
        assert!(connection_replies(
            &maker,
            &[serde_cbor::to_vec(&old_refusal).unwrap()],
            false,
            Wire::Plaintext,
        )
        .is_empty());
        maker.watch_service.shutdown();
    }

    #[test]
    fn maker_hello_checks_features_while_wallet_is_write_locked() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let required = "future-v1".to_string();
        let maker = compat_test_maker(dir.path(), vec![required.clone()]);
        let wallet = maker.wallet.write().unwrap();
        for (features, accepted) in [(vec![], false), (vec![required], true)] {
            let frame = serde_cbor::to_vec(&TakerToMakerMessage::Hello(Hello {
                features,
                ..Default::default()
            }))
            .unwrap();
            let replies = compat_connection_replies(&maker, &[frame], true);
            if accepted {
                assert!(matches!(
                    replies.as_slice(),
                    [MakerToTakerMessage::Hello(_)]
                ));
            } else {
                assert!(matches!(
                    replies.as_slice(),
                    [MakerToTakerMessage::Unsupported(refusal)]
                        if refusal.reason.contains("future-v1")
                ));
            }
        }
        drop(wallet);
        maker.watch_service.shutdown();
    }

    #[test]
    fn compat_maker_gate_requires_hello_before_heartbeat_and_handover() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), vec![]);
        let legacy = PrivateKeyHandover {
            id: "cached-legacy".into(),
            privkeys: vec![],
            preimage: None,
        };
        let taproot = PrivateKeyHandover {
            id: "cached-taproot".into(),
            privkeys: vec![],
            preimage: None,
        };
        for (protocol, request, response) in [
            (
                ProtocolVersion::Legacy,
                legacy.clone(),
                MakerToTakerMessage::LegacyPrivateKeyHandover(legacy.clone()),
            ),
            (
                ProtocolVersion::Taproot,
                taproot.clone(),
                MakerToTakerMessage::TaprootPrivateKeyHandover(taproot.clone()),
            ),
        ] {
            if protocol == ProtocolVersion::Legacy {
                let reply = (request.clone(), request.clone(), vec![]);
                let mut wallet = maker.wallet.write().unwrap();
                let replies = &mut wallet.store.handover_replies;
                replies.insert(request.id.clone(), reply);
            } else {
                maker
                    .cache_completed_handover(protocol, request.clone(), &response)
                    .unwrap();
            }
            assert!(maker
                .replay_completed_handover(protocol, &request)
                .unwrap()
                .is_some());
        }
        for message in [
            TakerToMakerMessage::GetOffer(Default::default()),
            TakerToMakerMessage::WaitingFundingConfirmation("unknown".into()),
            TakerToMakerMessage::LegacyPrivateKeyHandover(legacy.clone()),
            TakerToMakerMessage::TaprootPrivateKeyHandover(taproot.clone()),
        ] {
            assert!(compat_connection_replies(
                &maker,
                &[serde_cbor::to_vec(&message).unwrap()],
                false
            )
            .is_empty());
        }
        let hello = serde_cbor::to_vec(&TakerToMakerMessage::Hello(Hello::default())).unwrap();
        for (request, expected) in [
            (
                TakerToMakerMessage::LegacyPrivateKeyHandover(legacy.clone()),
                MakerToTakerMessage::LegacyPrivateKeyHandover(legacy),
            ),
            (
                TakerToMakerMessage::TaprootPrivateKeyHandover(taproot.clone()),
                MakerToTakerMessage::TaprootPrivateKeyHandover(taproot),
            ),
        ] {
            let replies = compat_connection_replies(
                &maker,
                &[hello.clone(), serde_cbor::to_vec(&request).unwrap()],
                true,
            );
            assert_eq!(replies.len(), 2);
            assert!(matches!(replies[0], MakerToTakerMessage::Hello(_)));
            assert_eq!(to_value(&replies[1]).unwrap(), to_value(expected).unwrap());
        }
        let replies = compat_connection_replies(&maker, &[hello.clone(), hello], false);
        assert!(matches!(
            replies.as_slice(),
            [MakerToTakerMessage::Hello(_)]
        ));
        maker.watch_service.shutdown();
    }

    #[test]
    fn compat_maker_requirements_refuse_and_close_or_accept_higher_versions() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), vec!["x-v1".into()]);
        for (features, accepted) in [
            (vec!["x-v1", "x-v2"], true),
            (vec!["x-v2"], true),
            (vec!["x"], false),
            (vec![], false),
        ] {
            let hello = TakerToMakerMessage::Hello(Hello {
                features: features.into_iter().map(String::from).collect(),
                ..Default::default()
            });
            let replies =
                compat_connection_replies(&maker, &[serde_cbor::to_vec(&hello).unwrap()], accepted);
            if accepted {
                assert!(matches!(
                    replies.as_slice(),
                    [MakerToTakerMessage::Hello(_)]
                ));
            } else {
                assert!(
                    matches!(replies.as_slice(), [MakerToTakerMessage::Unsupported(refusal)] if refusal.what == "Hello" && refusal.reason.contains("x-v1"))
                );
            }
        }
        maker.watch_service.shutdown();
    }

    #[test]
    fn compat_maker_decode_failure_names_future_variants_without_reply_loops() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), vec![]);
        let hello = serde_cbor::to_vec(&TakerToMakerMessage::Hello(Hello::default())).unwrap();
        let tagged =
            |tag: &str, body: Value| Value::Map(BTreeMap::from([(Value::Text(tag.into()), body)]));
        for (value, expected) in [
            (Value::Text("FutureUnit".into()), Some("FutureUnit")),
            (tagged("FutureBody", Value::Integer(7)), Some("FutureBody")),
            (
                tagged("Lightning", tagged("FutureLn", Value::Null)),
                Some("Lightning::FutureLn"),
            ),
            (tagged("Unsupported", Value::Null), None),
            (Value::Text("Unsupported".into()), None),
            (Value::Integer(7), None),
        ] {
            let replies = compat_connection_replies(
                &maker,
                &[hello.clone(), serde_cbor::to_vec(&value).unwrap()],
                false,
            );
            assert!(matches!(
                replies.first(),
                Some(MakerToTakerMessage::Hello(_))
            ));
            match expected {
                Some(name) => assert!(
                    matches!(&replies[1..], [MakerToTakerMessage::Unsupported(refusal)] if refusal.what == name && refusal.reason == "cannot decode")
                ),
                None => assert_eq!(replies.len(), 1),
            }
        }
        let mut future_hello = to_value(TakerToMakerMessage::Hello(Hello::default())).unwrap();
        let Value::Map(outer) = &mut future_hello else {
            panic!()
        };
        let Value::Map(body) = outer.get_mut(&Value::Text("Hello".into())).unwrap() else {
            panic!()
        };
        body.insert(Value::Text("future".into()), Value::Bool(true));
        assert!(matches!(
            compat_connection_replies(&maker, &[serde_cbor::to_vec(&future_hello).unwrap()], true)
                .as_slice(),
            [MakerToTakerMessage::Hello(_)]
        ));
        maker.watch_service.shutdown();
    }

    /// The preimage check reads a spend's witness before it lets recovery
    /// refund. A watcher that cannot answer must stop the pass, or the
    /// timelock refund could race a preimage spend it never saw.
    #[test]
    fn preimage_check_stops_on_an_unknown_answer() {
        let outpoint = OutPoint::new(Txid::all_zeros(), 0);
        // A watch the watcher does not have is no answer either.
        for answer in [
            WatcherEvent::Error("not subscribed".to_string()),
            WatcherEvent::NoOutpoint,
        ] {
            let service = answering(answer.clone());
            assert!(watched_spend(&service, outpoint).is_err(), "{:?}", answer);
            service.shutdown();
        }

        let claim = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: Vec::new(),
        };
        let service = answering(WatcherEvent::UtxoSpent {
            outpoint,
            spending_tx: Some(claim.clone()),
        });
        assert_eq!(watched_spend(&service, outpoint).unwrap(), Some(claim));
        service.shutdown();
    }

    /// A crash after the handover is saved but before our reply leaves a known
    /// preimage and an outgoing coin nobody claimed. Once the sender took its
    /// coin back, a restart must refund ours, and drop it only when it is spent:
    /// by our refund, by the next hop's hashlock claim, or by its cooperative
    /// spend of the funding. With our refund already out and the sender's gone
    /// in a reorg, the saved preimage must not claim the incoming coin too.
    #[test]
    fn restart_after_the_senders_refund_keeps_the_outgoing_coin_until_it_is_spent() {
        #[derive(Clone, Copy, PartialEq)]
        enum Outgoing {
            Unclaimed,
            Claimed,
            SpentCooperatively,
            RefundOut,
        }
        for case in [
            Outgoing::Unclaimed,
            Outgoing::Claimed,
            Outgoing::SpentCooperatively,
            Outgoing::RefundOut,
        ] {
            let (incoming, funding) = handed_over_coin();
            let mut outgoing = outgoing_coin();
            let mut outgoing_funding = funding.clone();
            outgoing_funding.input[0].previous_output.vout = 1;
            if case == Outgoing::SpentCooperatively {
                outgoing.contract_tx.input[0].previous_output =
                    OutPoint::new(outgoing_funding.compute_txid(), 0);
                outgoing.funding_tx = Some(outgoing_funding.clone());
                // The stub server checks no signature, so any will do.
                let digest = bitcoin::secp256k1::Message::from_digest([1; 32]);
                let key = bitcoin::secp256k1::SecretKey::from_slice(&[4; 32]).unwrap();
                outgoing.others_contract_sig = Some(bitcoin::ecdsa::Signature::sighash_all(
                    crate::utill::global_secp().sign_ecdsa(&digest, &key),
                ));
            }
            let script = |script: &Option<bitcoin::ScriptBuf>| script.clone().unwrap();
            let sender_refund = contract_spend(
                &incoming.contract_tx,
                &script(&incoming.contract_redeemscript),
                &[],
            );
            let claim = contract_spend(
                &outgoing.contract_tx,
                &script(&outgoing.contract_redeemscript),
                &[7; 32],
            );
            let own_refund = contract_spend(
                &outgoing.contract_tx,
                &script(&outgoing.contract_redeemscript),
                &[],
            );
            let mut txs = vec![(&funding, 50), (&incoming.contract_tx, 50)];
            txs.extend(match case {
                Outgoing::Unclaimed => vec![(&sender_refund, 100), (&outgoing.contract_tx, 50)],
                Outgoing::Claimed => vec![
                    (&sender_refund, 100),
                    (&outgoing.contract_tx, 50),
                    (&claim, 100),
                ],
                Outgoing::SpentCooperatively => {
                    vec![(&sender_refund, 100), (&outgoing_funding, 50)]
                }
                Outgoing::RefundOut => vec![(&outgoing.contract_tx, 50), (&own_refund, 100)],
            });
            let chain = StubChain::with(&txs);
            let backend = BackendConfig::Electrum(ElectrumConfig {
                url: start_electrum_stub(chain.clone()),
                ..Default::default()
            });

            let dir = bitcoind::tempfile::tempdir().unwrap();
            let mut maker = compat_test_maker(dir.path(), Vec::new());
            maker.watch_service.shutdown();
            Arc::get_mut(&mut maker).unwrap().backend =
                BackendConnector::new(backend.clone(), Default::default());
            {
                let mut wallet = maker.wallet.write().unwrap();
                wallet.blockchain = AnyBlockchain::from_config(&backend).unwrap();
                wallet.add_incoming_swapcoin(&incoming);
                wallet.add_outgoing_swapcoin(&outgoing);
                wallet.save_to_disk().unwrap();
            }
            let restart = || {
                let (inc, out) = maker.wallet.read().unwrap().find_unfinished_swapcoins();
                recover_from_swap(maker.clone(), SWAP.to_string(), inc, out).unwrap();
            };

            let key = incoming.contract_tx.compute_txid().to_string();
            let preimage_known = || {
                let wallet = maker.wallet.read().unwrap();
                let coin = wallet.find_incoming_swapcoin(&key);
                coin.map(|coin| coin.is_preimage_known())
            };
            let outgoing_count = || maker.wallet.read().unwrap().get_outgoing_swapcoins_count();
            // Runs recovery until `seen`, then mines `next` and lets it end, or
            // stops it there when nothing is left to mine.
            let restart_until = |seen: &dyn Fn() -> bool, next: Option<&bitcoin::Transaction>| {
                let wait = |done: &dyn Fn() -> bool| {
                    let started = Instant::now();
                    while started.elapsed() < Duration::from_secs(60) && !done() {
                        sleep(Duration::from_millis(50));
                    }
                };
                thread::scope(|scope| {
                    let recovery = scope.spawn(restart);
                    wait(seen);
                    if let Some(tx) = next {
                        chain.lock().unwrap().mine(tx);
                        wait(&|| recovery.is_finished());
                    }
                    maker.shutdown.store(true, Relaxed);
                    recovery.join().unwrap();
                });
                maker.shutdown.store(false, Relaxed);
            };
            let refused = || chain.lock().unwrap().refused > 0;

            match case {
                Outgoing::Unclaimed => {
                    // The refund cannot go out yet: the coin must stay on
                    // record, and so must the claim on the incoming one.
                    chain.lock().unwrap().reject_broadcast = true;
                    restart_until(&refused, None);
                    assert_eq!(outgoing_count(), 1);
                    assert_eq!(preimage_known(), Some(true));
                    chain.lock().unwrap().reject_broadcast = false;
                    restart();
                }
                Outgoing::Claimed => restart(),
                Outgoing::SpentCooperatively => {
                    // Recovery knows the preimage when the spend is mined. That
                    // block must end it, though the incoming is never swept.
                    chain.lock().unwrap().reject_broadcast = true;
                    let spend = contract_spend(
                        &outgoing_funding,
                        &script(&outgoing.contract_redeemscript),
                        &[],
                    );
                    restart_until(&refused, Some(&spend));
                }
                Outgoing::RefundOut => {
                    // Our mined refund is recorded, but a reorg can undo it: the
                    // coin and the preimage stay until the sender takes its coin.
                    let recorded = || {
                        let wallet = maker.wallet.read().unwrap();
                        !wallet.swap_reports().recovery.is_empty()
                    };
                    restart_until(&recorded, None);
                    assert_eq!(outgoing_count(), 1);
                    assert_eq!(preimage_known(), Some(true));
                    restart_until(&recorded, Some(&sender_refund));
                }
            }
            let wallet = maker.wallet.read().unwrap();
            assert_eq!(wallet.get_incoming_swapcoins_count(), 0);
            assert_eq!(wallet.get_outgoing_swapcoins_count(), 0);
            let refunds: Vec<_> = wallet
                .swap_reports()
                .recovery
                .into_iter()
                .filter(|report| report.recovery_type == "timelock")
                .flat_map(|report| report.recovery_txids)
                .collect();
            let sent: Vec<_> = chain.lock().unwrap().broadcast.clone();
            assert_eq!(sent.len(), (case == Outgoing::Unclaimed) as usize);
            let expected = if case == Outgoing::RefundOut {
                vec![own_refund.compute_txid()]
            } else {
                sent
            };
            assert_eq!(
                refunds,
                expected.iter().map(Txid::to_string).collect::<Vec<_>>()
            );
        }
    }

    /// Recovery of a saved handover when the next hop may still need something
    /// from us, or already took a coin. Our incoming claim must survive, and the
    /// outgoing records must outlive it until the next hop has its coins.
    #[test]
    fn saved_handover_recovery_keeps_both_sides_until_they_settle() {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Case {
            /// Our reply never left, and the watcher cannot answer.
            ReplyLost,
            /// Every incoming swept, one outgoing claimed, its sibling unspent.
            SiblingUnspent,
            /// One outgoing refunded, then its sibling's hashlock claim enters the
            /// mempool between two blocks.
            ClaimInMempool,
            /// The same, with our refund still unconfirmed and fee-bumped.
            ClaimBesidePendingRefund,
            /// One outgoing refunded, its sibling swept with our key.
            SweptWithOurKey,
            /// The same after a restart, with every incoming swept before it.
            SweptThenSplit,
            /// A reorg undid our incoming sweep, and the next hop's claim stands.
            SweepUndone,
            /// The same, but the sender then took the incoming coin back.
            SenderRefunded,
            /// A reorg confirmed our earlier cooperative sweep after the wallet
            /// had replaced it with a hashlock one.
            EarlierSweepConfirmed,
            /// Our recorded refund was undone by a reorg, and the next hop claimed.
            RefundUndone,
            /// The sender took back one incoming coin after we swept the other,
            /// and nobody spends the outgoing one.
            PartlyRefunded,
            /// The same, but the other incoming coin lost its funding in a reorg,
            /// and only later a confirmed conflict proves that it is gone.
            IncomingFundingDead,
            /// The sender took back one incoming coin while our sweep of the other
            /// is stuck in the mempool.
            SiblingSweepPending,
            /// A confirmed conflict means the outgoing funding can never confirm.
            FundingDead,
        }
        for case in [
            Case::ReplyLost,
            Case::SiblingUnspent,
            Case::ClaimInMempool,
            Case::ClaimBesidePendingRefund,
            Case::SweptWithOurKey,
            Case::SweptThenSplit,
            Case::SweepUndone,
            Case::SenderRefunded,
            Case::EarlierSweepConfirmed,
            Case::RefundUndone,
            Case::PartlyRefunded,
            Case::IncomingFundingDead,
            Case::SiblingSweepPending,
            Case::FundingDead,
        ] {
            let second_refunded = matches!(
                case,
                Case::PartlyRefunded | Case::IncomingFundingDead | Case::SiblingSweepPending
            );
            // Every incoming coin was swept before this recovery starts.
            let archived = matches!(
                case,
                Case::SiblingUnspent
                    | Case::SweptThenSplit
                    | Case::SweepUndone
                    | Case::SenderRefunded
                    | Case::RefundUndone
                    | Case::PartlyRefunded
                    | Case::FundingDead
            );
            let (mut incoming, funding) = handed_over_coin();
            let redeemscript = incoming.contract_redeemscript.clone().unwrap();
            let mut refunded = outgoing_coin();
            if case == Case::ClaimBesidePendingRefund {
                let address = bitcoin::Address::p2wsh(&redeemscript, Network::Regtest);
                refunded.recovery_address = Some(address.into_unchecked());
            }
            let own_refund = contract_spend(
                &refunded.contract_tx,
                refunded.contract_redeemscript.as_ref().unwrap(),
                &[],
            );
            // The next hop's coin opens with the same preimage as the incoming one.
            let mut outgoing = outgoing_coin();
            let mut outgoing_funding = funding.clone();
            outgoing_funding.input[0].previous_output.vout = 1;
            // The outgoing funding's own input, and a conflict that takes it.
            let parent = outgoing_funding.clone();
            outgoing_funding.input[0].previous_output = OutPoint::new(parent.compute_txid(), 0);
            let conflict = contract_spend(&parent, &redeemscript, &[]);
            outgoing.contract_tx.input[0].previous_output =
                OutPoint::new(outgoing_funding.compute_txid(), 0);
            outgoing.contract_tx.output[0].script_pubkey = redeemscript.to_p2wsh();
            outgoing.contract_redeemscript = Some(redeemscript.clone());
            outgoing.funding_tx = Some(outgoing_funding.clone());
            let claim = contract_spend(&outgoing.contract_tx, &redeemscript, &[7; 32]);
            let key_sweep = contract_spend(&outgoing_funding, &redeemscript, &[]);
            let mut earlier_sweep = contract_spend(&funding, &redeemscript, &[]);
            earlier_sweep.output[0].script_pubkey = redeemscript.to_p2wsh();
            let mut second = incoming.clone();
            let mut second_funding = funding.clone();
            second_funding.input[0].previous_output.vout = 2;
            second.contract_tx.input[0].previous_output =
                OutPoint::new(second_funding.compute_txid(), 0);
            if case == Case::IncomingFundingDead {
                // No outgoing coin uses this funding here, so its conflict serves.
                incoming.contract_tx.input[0].previous_output =
                    OutPoint::new(outgoing_funding.compute_txid(), 0);
                incoming.funding_tx = Some(outgoing_funding.clone());
            }
            let sender_refund = contract_spend(
                if second_refunded {
                    &second.contract_tx
                } else {
                    &incoming.contract_tx
                },
                &redeemscript,
                &[],
            );
            if case == Case::EarlierSweepConfirmed {
                incoming.spending_tx = Some(contract_spend(
                    &incoming.contract_tx,
                    &redeemscript,
                    &[7; 32],
                ));
            }
            if archived {
                incoming.spending_tx = Some(earlier_sweep.clone());
            }

            let mut txs = vec![(&funding, 50), (&parent, 50)];
            if !matches!(case, Case::FundingDead | Case::IncomingFundingDead) {
                txs.push((&outgoing_funding, 50));
            }
            if second_refunded {
                txs.push((&second_funding, 50));
            }
            txs.extend(match case {
                Case::ReplyLost => vec![],
                Case::FundingDead => vec![(&earlier_sweep, 100), (&conflict, 100)],
                Case::PartlyRefunded => vec![
                    (&earlier_sweep, 100),
                    (&second.contract_tx, 50),
                    (&sender_refund, 100),
                    (&refunded.contract_tx, 50),
                ],
                Case::IncomingFundingDead | Case::SiblingSweepPending => vec![
                    (&second.contract_tx, 50),
                    (&sender_refund, 100),
                    (&refunded.contract_tx, 50),
                ],
                Case::SiblingUnspent => vec![
                    (&earlier_sweep, 100),
                    (&outgoing.contract_tx, 50),
                    (&claim, 100),
                    (&refunded.contract_tx, 50),
                ],
                // The sibling's own timelock has not matured yet.
                Case::ClaimInMempool => vec![
                    (&incoming.contract_tx, 50),
                    (&refunded.contract_tx, 50),
                    (&own_refund, 100),
                    (&outgoing.contract_tx, 595),
                ],
                Case::ClaimBesidePendingRefund => vec![
                    (&incoming.contract_tx, 50),
                    (&refunded.contract_tx, 50),
                    (&own_refund, 0),
                    (&outgoing.contract_tx, 595),
                ],
                Case::SweptThenSplit => vec![
                    (&earlier_sweep, 100),
                    (&refunded.contract_tx, 50),
                    (&own_refund, 100),
                    (&key_sweep, 100),
                ],
                Case::SweepUndone => vec![
                    (&incoming.contract_tx, 50),
                    (&outgoing.contract_tx, 50),
                    (&claim, 100),
                ],
                Case::SenderRefunded => vec![
                    (&incoming.contract_tx, 50),
                    (&sender_refund, 100),
                    (&outgoing.contract_tx, 50),
                    (&claim, 100),
                ],
                Case::SweptWithOurKey => vec![
                    (&incoming.contract_tx, 50),
                    (&refunded.contract_tx, 50),
                    (&own_refund, 100),
                    (&key_sweep, 100),
                ],
                Case::EarlierSweepConfirmed | Case::RefundUndone => vec![
                    (&earlier_sweep, 100),
                    (&outgoing.contract_tx, 50),
                    (&claim, 100),
                ],
            });
            let chain = StubChain::with(&txs);
            let backend = BackendConfig::Electrum(ElectrumConfig {
                url: start_electrum_stub(chain.clone()),
                ..Default::default()
            });

            let dir = bitcoind::tempfile::tempdir().unwrap();
            let mut maker = compat_test_maker(dir.path(), Vec::new());
            maker.watch_service.shutdown();
            let server = Arc::get_mut(&mut maker).unwrap();
            server.backend = BackendConnector::new(backend.clone(), Default::default());
            if case == Case::ReplyLost {
                server.watch_service = answering(WatcherEvent::NoOutpoint);
            }
            {
                let mut wallet = maker.wallet.write().unwrap();
                wallet.blockchain = AnyBlockchain::from_config(&backend).unwrap();
                let handover = PrivateKeyHandover {
                    id: SWAP.into(),
                    privkeys: vec![],
                    preimage: None,
                };
                let mut swept = Vec::new();
                if archived {
                    swept.push(incoming.clone());
                } else {
                    wallet.add_incoming_swapcoin(&incoming);
                }
                let reply = (handover.clone(), handover, swept);
                wallet.store.handover_replies.insert(SWAP.into(), reply);
                if second_refunded {
                    wallet.add_incoming_swapcoin(&second);
                } else {
                    wallet.add_outgoing_swapcoin(&outgoing);
                }
                if !matches!(
                    case,
                    Case::ReplyLost
                        | Case::SweepUndone
                        | Case::SenderRefunded
                        | Case::EarlierSweepConfirmed
                        | Case::RefundUndone
                        | Case::FundingDead
                ) {
                    wallet.add_outgoing_swapcoin(&refunded);
                }
                wallet.save_to_disk().unwrap();
            }
            // The handover saved a report. It counts only if the chain shows that
            // we got every incoming coin and the next hop every outgoing one.
            let earned = matches!(
                case,
                Case::ReplyLost
                    | Case::SweepUndone
                    | Case::EarlierSweepConfirmed
                    | Case::RefundUndone
            );
            {
                let state = ConnectionState::new(ProtocolVersion::Legacy);
                let report = maker_success_report(&maker, &state, SWAP);
                let mut wallet = maker.wallet.write().unwrap();
                wallet
                    .store
                    .pending_maker_reports
                    .insert(SWAP.into(), report);
                if case == Case::RefundUndone {
                    RecoveryReport {
                        swap_id: SWAP.into(),
                        role: SwapRole::Maker,
                        node: None,
                        recovery_type: "timelock".into(),
                        recovery_txids: vec![own_refund.compute_txid().to_string()],
                        network: Network::Regtest.to_string(),
                        timestamp: 0,
                    }
                    .store_in_wallet(&mut wallet)
                    .unwrap();
                }
                wallet.save_to_disk().unwrap();
            }
            let counts = || {
                let wallet = maker.wallet.read().unwrap();
                (
                    wallet.get_incoming_swapcoins_count(),
                    wallet.get_outgoing_swapcoins_count(),
                )
            };
            // Runs recovery as a restart does, until `seen` or until it ends.
            let restart_until = |seen: &dyn Fn() -> bool| {
                thread::scope(|scope| {
                    let recovery = scope.spawn(|| {
                        let (inc, out) = maker.wallet.read().unwrap().find_unfinished_swapcoins();
                        recover_from_swap(maker.clone(), SWAP.to_string(), inc, out).unwrap();
                    });
                    let started = Instant::now();
                    while started.elapsed() < Duration::from_secs(60)
                        && !seen()
                        && !recovery.is_finished()
                    {
                        sleep(Duration::from_millis(50));
                    }
                    maker.shutdown.store(true, Relaxed);
                    recovery.join().unwrap();
                });
                maker.shutdown.store(false, Relaxed);
            };

            match case {
                Case::ReplyLost => {
                    restart_until(&|| counts().0 == 0);
                    assert_eq!(counts(), (0, 1), "{:?}", case);
                    chain.lock().unwrap().mine(&key_sweep);
                }
                Case::SiblingUnspent => {
                    // Two heartbeats: the first pass must not drop the records.
                    let started = Instant::now();
                    restart_until(&|| started.elapsed() > 2 * HEART_BEAT_INTERVAL);
                    assert_eq!(counts(), (0, 2), "{:?}", case);
                    chain.lock().unwrap().mine(&own_refund);
                }
                Case::IncomingFundingDead => {
                    // One sender refund is enough to start ours. The records stay
                    // until the other incoming coin is proven gone.
                    restart_until(&|| !chain.lock().unwrap().broadcast.is_empty());
                    assert_eq!(chain.lock().unwrap().broadcast.len(), 1, "{:?}", case);
                    assert_eq!(counts(), (2, 1), "{:?}", case);
                    chain.lock().unwrap().mine(&conflict);
                }
                Case::SiblingSweepPending => {
                    // Our refund must go out while the sweep is still unconfirmed.
                    chain.lock().unwrap().broadcast_height = 0;
                    restart_until(&|| chain.lock().unwrap().broadcast.len() == 2);
                    assert_eq!(chain.lock().unwrap().broadcast.len(), 2, "{:?}", case);
                    assert_eq!(counts(), (2, 1), "{:?}", case);
                    chain.lock().unwrap().mine_mempool();
                }
                Case::ClaimInMempool => {
                    // The recorded refund shows the sweep is held back. Its coin
                    // stays, since a reorg can undo the refund.
                    let held = || {
                        let wallet = maker.wallet.read().unwrap();
                        !wallet.swap_reports().recovery.is_empty()
                    };
                    restart_until(&|| {
                        if held() {
                            chain.lock().unwrap().add_to_mempool(&claim);
                        }
                        counts().0 == 0
                    });
                    assert_eq!(counts(), (0, 2), "{:?}", case);
                    chain.lock().unwrap().mine(&claim);
                }
                Case::ClaimBesidePendingRefund => {
                    {
                        let mut chain = chain.lock().unwrap();
                        chain.feerate = 20.0;
                        chain.broadcast_height = 0;
                    }
                    // The bumped refund shows the sweep is held back. The claim
                    // must end that hold with no new block.
                    restart_until(&|| {
                        let mut chain = chain.lock().unwrap();
                        if !chain.broadcast.is_empty() && chain.broadcast_height == 0 {
                            chain.add_to_mempool(&claim);
                            chain.broadcast_height = 600;
                        }
                        drop(chain);
                        counts().0 == 0
                    });
                    assert_eq!(counts(), (0, 2), "{:?}", case);
                    let mut chain = chain.lock().unwrap();
                    chain.mine(&claim);
                    chain.mine(&own_refund);
                }
                Case::SweptWithOurKey => {
                    // Recording the refund must keep the preimage, the sibling
                    // that shows why, and the coin a reorg could reopen.
                    Wallet::recover_timelocked_swapcoins(
                        &maker.wallet,
                        &AnyBlockchain::from_config(&backend).unwrap(),
                        &maker.shutdown,
                        None,
                        &|_| false,
                    )
                    .unwrap();
                    assert_eq!(counts(), (1, 2), "{:?}", case);
                    let key = incoming.contract_tx.compute_txid().to_string();
                    let wallet = maker.wallet.read().unwrap();
                    assert!(wallet
                        .find_incoming_swapcoin(&key)
                        .unwrap()
                        .is_preimage_known());
                }
                Case::SweptThenSplit
                | Case::SweepUndone
                | Case::SenderRefunded
                | Case::EarlierSweepConfirmed
                | Case::RefundUndone
                | Case::PartlyRefunded
                | Case::FundingDead => {}
            }
            restart_until(&|| false);
            assert_eq!(counts(), (0, 0), "{:?}", case);
            {
                let wallet = maker.wallet.read().unwrap();
                assert!(wallet.store.pending_maker_reports.is_empty(), "{:?}", case);
                let reports: Vec<_> = wallet
                    .swap_reports()
                    .maker
                    .into_values()
                    .flatten()
                    .collect();
                assert_eq!(reports.len(), earned as usize, "{:?}", case);
                // The report names the sweep that confirmed, not the replaced one.
                if case == Case::EarlierSweepConfirmed {
                    let utxo = ReportUtxo::from_txout(&earlier_sweep.output[0], Network::Regtest);
                    assert_eq!(reports[0].incoming_utxos[0].address, utxo.unwrap().address);
                }
            }
            // Our only spend is the one sweep of the incoming coin, after the
            // bumped refund where there is one.
            let sent = chain.lock().unwrap().broadcast.len();
            let expected = match case {
                Case::SiblingUnspent
                | Case::SweptThenSplit
                | Case::SenderRefunded
                | Case::EarlierSweepConfirmed
                | Case::RefundUndone
                | Case::FundingDead => 0,
                Case::ClaimBesidePendingRefund | Case::SiblingSweepPending => 2,
                _ => 1,
            };
            assert_eq!(sent, expected, "{:?}", case);
            maker.watch_service.shutdown();
        }
    }

    /// A swept Legacy swap earns its fee only once the next hop has its coin.
    /// Until then the saved reply and the outgoing coin stay, with no report. A
    /// restart in that wait must not lose the report. Neither may a reorg that
    /// undoes the next hop's spend while the report's inputs are looked up. The
    /// next hop sweeps with our key or claims by hashlock, and recovery finishes
    /// each of the two on its own path.
    #[test]
    fn legacy_success_report_waits_for_the_next_hop() {
        let check = |restart: bool, claimed: bool| {
            let (mut incoming, funding) = handed_over_coin();
            let redeemscript = incoming.contract_redeemscript.clone().unwrap();
            let sweep = contract_spend(&funding, &redeemscript, &[]);
            incoming.spending_tx = Some(sweep.clone());
            let mut outgoing = outgoing_coin();
            let mut outgoing_funding = funding.clone();
            outgoing_funding.input[0].previous_output.vout = 1;
            outgoing.contract_tx.input[0].previous_output =
                OutPoint::new(outgoing_funding.compute_txid(), 0);
            outgoing.funding_tx = Some(outgoing_funding.clone());
            let mut txs = vec![(&funding, 50), (&outgoing_funding, 50), (&sweep, 100)];
            let settlement = if claimed {
                txs.push((&outgoing.contract_tx, 595));
                let script = outgoing.contract_redeemscript.as_ref().unwrap();
                contract_spend(&outgoing.contract_tx, script, &[7; 32])
            } else {
                contract_spend(&outgoing_funding, &redeemscript, &[])
            };
            let chain = StubChain::with(&txs);
            let backend = BackendConfig::Electrum(ElectrumConfig {
                url: start_electrum_stub(chain.clone()),
                ..Default::default()
            });
            let dir = bitcoind::tempfile::tempdir().unwrap();
            let mut maker = compat_test_maker(dir.path(), Vec::new());
            maker.watch_service.shutdown();
            let server = Arc::get_mut(&mut maker).unwrap();
            server.backend = BackendConnector::new(backend.clone(), Default::default());
            if !restart {
                // A live watcher, so recovery hears of blocks only from it.
                server.watch_service = answering(WatcherEvent::NoOutpoint);
                let hash = BlockHash::from_byte_array([0; 32]);
                server.watch_service.set_tip(600, hash);
            }
            let mut state = ConnectionState::new(ProtocolVersion::Legacy);
            state.incoming_swapcoins = vec![incoming.clone()];
            state.outgoing_swapcoins = vec![outgoing.clone()];
            state.service_fee_sats = 500;
            let mut report = maker_success_report(&maker, &state, SWAP);
            // The handover came long before the next hop settled.
            report.start_timestamp -= 1_000;
            report.end_timestamp = report.start_timestamp;
            {
                let mut wallet = maker.wallet.write().unwrap();
                wallet.blockchain = AnyBlockchain::from_config(&backend).unwrap();
                let handover = PrivateKeyHandover {
                    id: SWAP.into(),
                    privkeys: vec![],
                    preimage: None,
                };
                let reply = (handover.clone(), handover, vec![incoming]);
                wallet.store.handover_replies.insert(SWAP.into(), reply);
                wallet
                    .store
                    .pending_maker_reports
                    .insert(SWAP.into(), report);
                wallet.add_outgoing_swapcoin(&outgoing);
                wallet.save_to_disk().unwrap();
            }
            settle_legacy_swap(&maker, SWAP, &state).unwrap();

            let reported = || {
                let wallet = maker.wallet.read().unwrap();
                !wallet.swap_reports().maker.is_empty()
            };
            // Two heartbeats: the first pass must neither report nor clean up.
            sleep(2 * HEART_BEAT_INTERVAL);
            assert!(!reported());
            {
                let wallet = maker.wallet.read().unwrap();
                assert_eq!(wallet.get_outgoing_swapcoins_count(), 1);
                assert!(wallet.store.handover_replies.contains_key(SWAP));
            }
            if restart {
                maker.shutdown.store(true, Relaxed);
                maker.thread_pool.join_all_threads().unwrap();
                assert!(!reported());
                maker.shutdown.store(false, Relaxed);
                // Only what is on disk survives.
                let mut wallet = maker.wallet.write().unwrap();
                let password = Some("test-password".into());
                wallet.store = WalletStore::read_from_disk(&wallet.wallet_file_path, password)
                    .unwrap()
                    .0;
            }
            let wait_until = |done: &dyn Fn() -> bool| {
                let started = Instant::now();
                while started.elapsed() < Duration::from_secs(60) && !done() {
                    sleep(Duration::from_millis(50));
                }
            };
            // Only the report looks up the parent of the outgoing funding.
            let parent = outgoing_funding.input[0].previous_output.txid;
            {
                let mut chain = chain.lock().unwrap();
                chain.orphan_at_lookup = Some((parent, settlement.clone()));
                // The running thread must also see a reorg that keeps the height.
                chain.reorg_in(&settlement);
            }
            if restart {
                let (inc, out) = maker.wallet.read().unwrap().find_unfinished_swapcoins();
                let recovering = maker.clone();
                let recovery = thread::spawn(move || {
                    recover_from_swap(recovering, SWAP.to_string(), inc, out).unwrap()
                });
                maker.thread_pool.add_thread(recovery).unwrap();
            } else {
                let hash = BlockHash::from_byte_array([1; 32]);
                maker.watch_service.set_tip(600, hash);
            }
            wait_until(&|| chain.lock().unwrap().orphan_at_lookup.is_none());
            assert!(chain.lock().unwrap().orphan_at_lookup.is_none());
            sleep(2 * HEART_BEAT_INTERVAL);
            assert!(!reported(), "restart: {}, claimed: {}", restart, claimed);
            {
                let wallet = maker.wallet.read().unwrap();
                assert_eq!(wallet.get_outgoing_swapcoins_count(), 1);
                assert!(wallet.store.handover_replies.contains_key(SWAP));
            }
            chain.lock().unwrap().reorg_in(&settlement);
            if !restart {
                let hash = BlockHash::from_byte_array([2; 32]);
                maker.watch_service.set_tip(601, hash);
            }
            wait_until(&reported);
            let wallet = maker.wallet.read().unwrap();
            let fees: Vec<_> = wallet
                .swap_reports()
                .maker
                .into_values()
                .flatten()
                .map(|report| {
                    // The end is the settlement, not the handover.
                    assert!(report.end_timestamp >= report.start_timestamp + 1_000);
                    assert!(report.swap_duration_seconds >= 1_000.0);
                    report.fee_earned
                })
                .collect();
            assert_eq!(fees, [500], "restart: {restart}");
            assert_eq!(wallet.get_outgoing_swapcoins_count(), 0);
            assert!(wallet.store.handover_replies.is_empty());
            assert!(wallet.store.pending_maker_reports.is_empty());
        };
        // Each case mostly waits for heartbeats, so they run side by side.
        thread::scope(|scope| {
            for (restart, claimed) in [(false, false), (false, true), (true, false), (true, true)] {
                scope.spawn(move || check(restart, claimed));
            }
        });
    }

    /// Another worker finished the swap, and a taker reused its ID since. The
    /// stale worker must end without touching what the later swap saved.
    #[test]
    fn stale_recovery_leaves_a_later_swap_with_its_id_alone() {
        for with_outgoing in [false, true] {
            let dir = bitcoind::tempfile::tempdir().unwrap();
            let maker = compat_test_maker(dir.path(), Vec::new());
            maker.watch_service.shutdown();
            let (stale, _) = handed_over_coin();
            let mut later = stale.clone();
            later.contract_tx.output[0].value = bitcoin::Amount::from_sat(1);
            maker.save_incoming_swapcoin(&later).unwrap();
            let outgoing = with_outgoing.then(outgoing_coin).into_iter().collect();
            recover_from_swap(maker.clone(), SWAP.to_string(), vec![stale], outgoing).unwrap();
            let key = later.contract_tx.compute_txid().to_string();
            let wallet = maker.wallet.read().unwrap();
            assert!(wallet.find_incoming_swapcoin(&key).is_some());
        }
    }

    /// A fresh maker must get the default port when it is free.
    #[test]
    fn bind_port_retry_tries_the_given_port_first() {
        // Two free ports a step apart, below the search's upper bound.
        let (held, port) = (20_000..30_000)
            .step_by(2)
            .find_map(|port| {
                let held = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).ok()?;
                TcpListener::bind((Ipv4Addr::LOCALHOST, port + 2)).ok()?;
                Some((held, port))
            })
            .expect("no free port pair");

        let (_next, bound) = bind_port_retry(port).unwrap();
        assert_eq!(bound, port + 2, "a taken port moves the search on");
        drop(_next);

        drop(held);
        let (_listener, bound) = bind_port_retry(port).unwrap();
        assert_eq!(bound, port, "a free port is used as is");
    }

    /// A configured port at or above the search's upper bound is still tried.
    #[test]
    fn bind_port_retry_tries_a_given_port_above_the_search_bound() {
        // The probe listener is dropped before bind_port_retry runs, so
        // another process can take the port in between. Only then move on to
        // the next candidate: a port that is still free must have been bound.
        for port in 62_000..=u16::MAX {
            if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err() {
                continue;
            }
            match bind_port_retry(port) {
                Ok((_listener, bound)) => {
                    assert_eq!(bound, port);
                    return;
                }
                Err(e) => assert!(
                    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err(),
                    "bind_port_retry({}) refused a free port: {:?}",
                    port,
                    e
                ),
            }
        }
        panic!("no free port above the search bound");
    }

    #[test]
    fn pending_connections_are_bounded() {
        let limiter = ConnectionLimiter::new();
        let permits: Vec<_> = (0..MAX_PENDING_CONNECTIONS)
            .map(|_| limiter.try_acquire().expect("pending slot below limit"))
            .collect();

        limiter.state.lock().unwrap().tokens = CONNECTION_BURST;
        assert!(limiter.try_acquire().is_none());
        assert_eq!(
            limiter.state.lock().unwrap().pending,
            MAX_PENDING_CONNECTIONS
        );
        assert_eq!(limiter.state.lock().unwrap().tokens, CONNECTION_BURST - 1.0);
        drop(permits);
        let state = limiter.state.lock().unwrap();
        assert_eq!(state.active, 0);
        assert_eq!(state.pending, 0);
    }

    #[test]
    fn established_connections_are_bounded() {
        let limiter = ConnectionLimiter::new();
        let mut permits = Vec::new();
        for _ in 0..MAX_INBOUND_CONNECTIONS {
            limiter.state.lock().unwrap().tokens = 1.0;
            let mut permit = limiter.try_acquire().expect("active slot below limit");
            permit.mark_established();
            permits.push(permit);
        }

        limiter.state.lock().unwrap().tokens = 1.0;
        assert!(limiter.try_acquire().is_none());
        {
            let state = limiter.state.lock().unwrap();
            assert_eq!(state.active, MAX_INBOUND_CONNECTIONS);
            assert_eq!(state.pending, 0);
        }
        drop(permits);
        assert_eq!(limiter.state.lock().unwrap().active, 0);
    }

    #[test]
    fn token_bucket_limits_connection_burst() {
        let limiter = ConnectionLimiter::new();
        let mut permits = Vec::new();
        for _ in 0..MAX_PENDING_CONNECTIONS {
            let mut permit = limiter.try_acquire().expect("token within burst");
            permit.mark_established();
            permits.push(permit);
        }
        let mut state = limiter.state.lock().unwrap();
        state.tokens = 0.0;
        state.last_refill = Instant::now();
        drop(state);
        assert!(limiter.try_acquire().is_none());
    }

    #[test]
    fn heartbeat_admission_rejects_throttles_and_promotes() {
        let limiter = ConnectionLimiter::new();
        let mut permit = limiter.try_acquire().unwrap();
        let mut heartbeat_swap = None;
        let mut last_keepalive = None;

        assert!(matches!(
            admit_heartbeat(
                "a",
                false,
                &mut heartbeat_swap,
                &mut last_keepalive,
                &mut permit
            ),
            HeartbeatAction::Reject
        ));
        assert!(permit.pending);
        assert!(heartbeat_swap.is_none());

        assert!(matches!(
            admit_heartbeat(
                "a",
                true,
                &mut heartbeat_swap,
                &mut last_keepalive,
                &mut permit
            ),
            HeartbeatAction::Accept
        ));
        assert!(!permit.pending);
        assert_eq!(heartbeat_swap.as_deref(), Some("a"));
        assert!(matches!(
            admit_heartbeat(
                "a",
                true,
                &mut heartbeat_swap,
                &mut last_keepalive,
                &mut permit
            ),
            HeartbeatAction::Throttle
        ));
    }

    #[test]
    fn heartbeat_socket_cannot_switch_swap_id() {
        let limiter = ConnectionLimiter::new();
        let mut permit = limiter.try_acquire().unwrap();
        let mut heartbeat_swap = None;
        let mut last_keepalive = None;

        assert!(matches!(
            admit_heartbeat(
                "a",
                true,
                &mut heartbeat_swap,
                &mut last_keepalive,
                &mut permit
            ),
            HeartbeatAction::Accept
        ));
        // Past the throttle window, a different id is still refused.
        last_keepalive = Some(Instant::now() - MIN_KEEPALIVE_INTERVAL);
        assert!(matches!(
            admit_heartbeat(
                "b",
                true,
                &mut heartbeat_swap,
                &mut last_keepalive,
                &mut permit
            ),
            HeartbeatAction::Reject
        ));
        assert_eq!(heartbeat_swap.as_deref(), Some("a"));
        assert!(matches!(
            admit_heartbeat(
                "a",
                true,
                &mut heartbeat_swap,
                &mut last_keepalive,
                &mut permit
            ),
            HeartbeatAction::Accept
        ));
    }

    #[test]
    fn pending_deadline_stops_slow_reads() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let reader = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut stream =
                Bip324Stream::new(stream, Network::Regtest, bip324::Role::Responder, None).unwrap();
            stream.read_frame(Some(Instant::now() + Duration::from_millis(50)))
        });

        let client = TcpStream::connect(address).unwrap();
        let mut client =
            Bip324Stream::new(client, Network::Regtest, bip324::Role::Initiator, None).unwrap();
        // Start a packet, then stall: only its first length byte is sent.
        client.send_partial_for_test(1);
        thread::sleep(Duration::from_millis(150));

        assert!(matches!(
            reader.join().unwrap(),
            Err(NetError::Bip324Error(Bip324Error::ReadDeadlineExpired))
        ));
    }

    #[test]
    fn tip_guard_accepts_only_the_same_tip_read_before_and_after() {
        use bitcoin::BlockHash;
        let a = (100, BlockHash::from_byte_array([1; 32]));
        let same_height_other_block = (100, BlockHash::from_byte_array([2; 32]));
        let higher = (101, BlockHash::from_byte_array([3; 32]));

        assert!(tip_unchanged(Some(a), || Some(a)));
        assert!(!tip_unchanged(Some(a), || Some(higher)));
        assert!(!tip_unchanged(Some(higher), || Some(a)));
        assert!(!tip_unchanged(Some(a), || Some(same_height_other_block)));
        assert!(!tip_unchanged(Some(a), || None));
        assert!(!tip_unchanged(None, || panic!(
            "no second read after a failed first read"
        )));
        assert!(!tip_unchanged(None, || panic!(
            "no second read after a failed first read"
        )));
    }
}
