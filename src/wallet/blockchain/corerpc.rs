//! Bitcoin Core backend: drives JSON-RPC for wallet and watchtower queries and
//! a lazily-connected ZMQ subscriber for block/tx notifications.

use std::{
    collections::HashMap,
    convert::TryFrom,
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use bitcoin::{
    address::NetworkUnchecked, block::Header, Address, Amount, Block, BlockHash, Network, OutPoint,
    Script, Transaction, Txid,
};
use bitcoind::bitcoincore_rpc::{
    json::{
        GetBlockchainInfoResult, GetRawTransactionResult, GetTxOutResult, ListTransactionResult,
        ListUnspentResultEntry, ScanningDetails,
    },
    jsonrpc, Auth, Client, Error as CoreRpcError, RpcApi,
};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{BlockRef, Blockchain, FeePriority, WatchEvent};
use crate::{lock_debug, wallet::error::WalletError};

/// Configuration for connecting to a Bitcoin Core node via JSON-RPC + ZMQ.
#[derive(Debug, Clone)]
pub struct CoreRpcConfig {
    /// The Bitcoin node URL.
    pub url: String,
    /// The Bitcoin node authentication mechanism.
    // TODO: Make Auth take cookies too.
    pub auth: Auth,
    /// The wallet name in the Bitcoin node.
    pub wallet_name: String,
    /// ZMQ endpoint for block/tx notifications (e.g. `"tcp://127.0.0.1:28332"`).
    /// Consumed by the watchtower notification path.
    pub zmq_addr: String,
}

const RPC_HOSTPORT: &str = "localhost:18443";

/// Core answers `importdescriptors` and `rescanblockchain` only once the rescan
/// ends, which takes hours on mainnet.
const RESCAN_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// Bitcoin Core's conventional ZMQ notification port.
const ZMQ_DEFAULT_PORT: u16 = 28332;

impl CoreRpcConfig {
    /// Default ZMQ endpoint on the RPC host. Deriving the host from the RPC url
    /// keeps a remote-node setup from silently subscribing to localhost.
    pub fn default_zmq_addr(rpc_url: &str) -> String {
        let host = rpc_url.rsplit_once(':').map(|(h, _)| h).unwrap_or(rpc_url);
        format!("tcp://{host}:{ZMQ_DEFAULT_PORT}")
    }

    /// ZMQ endpoint for the `--zmq` value, or the default on the RPC host. The
    /// flag is documented as `address:port`, which libzmq refuses without a
    /// transport, so a bare value gets `tcp://`.
    pub fn resolve_zmq_addr(zmq: Option<&str>, rpc_url: &str) -> String {
        match zmq {
            Some(addr) if addr.contains("://") => addr.to_string(),
            Some(addr) => format!("tcp://{addr}"),
            None => Self::default_zmq_addr(rpc_url),
        }
    }
}

impl Default for CoreRpcConfig {
    fn default() -> Self {
        Self {
            url: RPC_HOSTPORT.to_string(),
            auth: Auth::UserPass("regtestrpcuser".to_string(), "regtestrpcpass".to_string()),
            wallet_name: "random-wallet-name".to_string(),
            zmq_addr: CoreRpcConfig::default_zmq_addr(RPC_HOSTPORT),
        }
    }
}

/// Lazily-connected ZMQ `rawtx`/`rawblock` subscriber for the watchtower.
///
/// The endpoint (`addr`) is always known up front; the SUB socket itself is
/// opened on demand the first time the watchtower primes or polls it. The
/// wallet's `CoreRPC` instance never does either, so it never opens a socket.
/// The socket sits behind a `Mutex` so `CoreRPC` stays `Sync` (a bare
/// `zmq::Socket` is not).
///
/// ZMQ drops messages silently (a full queue, a reconnect, a Core restart),
/// so the subscriber checks Core's per-topic sequence numbers and flags any
/// loss it can detect. A loss Core never numbers, such as a topic Core stops
/// publishing, stays invisible here.
struct ZmqSubscriber {
    addr: String,
    state: Mutex<ZmqState>,
}

#[derive(Default)]
struct ZmqState {
    socket: Option<zmq::Socket>,
    /// Last sequence number seen per topic. Kept when the socket is rebuilt,
    /// so the first message after a reconnect is still checked against it.
    last_sequence: HashMap<String, u32>,
    /// Notifications were lost since the watcher last asked.
    missed: bool,
}

impl ZmqSubscriber {
    fn new(addr: String) -> Self {
        Self {
            addr,
            state: Mutex::new(ZmqState::default()),
        }
    }

    /// Whether notifications were lost since the last call; clears the flag.
    fn take_missed(&self) -> bool {
        lock_debug!(self.state.lock()).is_ok_and(|mut state| std::mem::take(&mut state.missed))
    }

    /// Connect and subscribe to `rawtx`/`rawblock` if not already connected.
    /// Idempotent.
    ///
    /// Priming this **before** the watchtower's startup mempool scan is
    /// load-bearing: a SUB socket drops messages published during the
    /// slow-joiner handshake, so connecting first lets the subsequent mempool
    /// scan backstop the handshake window — without it, a transaction landing in
    /// that gap could be missed by both the scan and the ZMQ feed.
    fn ensure_connected(&self) -> Result<(), WalletError> {
        let mut guard = lock_debug!(self.state.lock())
            .map_err(|_| WalletError::Zmq("ZMQ socket mutex poisoned".to_string()))?;
        if guard.socket.is_some() {
            return Ok(());
        }
        let ctx = zmq::Context::new();
        let socket = ctx
            .socket(zmq::SUB)
            .map_err(|e| WalletError::Zmq(format!("ZMQ socket: {e}")))?;
        socket
            .connect(&self.addr)
            .map_err(|e| WalletError::Zmq(format!("ZMQ connect {}: {e}", self.addr)))?;
        socket
            .set_subscribe(b"rawtx")
            .map_err(|e| WalletError::Zmq(format!("ZMQ subscribe rawtx: {e}")))?;
        socket
            .set_subscribe(b"rawblock")
            .map_err(|e| WalletError::Zmq(format!("ZMQ subscribe rawblock: {e}")))?;
        guard.socket = Some(socket);
        Ok(())
    }

    /// Read the next raw ZMQ multipart message `(topic, payload)`, non-blocking.
    /// Connects the SUB socket on first call. `None` means nothing was queued,
    /// or a message was lost, which [`Self::take_missed`] then reports.
    ///
    /// A transport error drops the socket so the next call reconnects —
    /// otherwise a dead socket would stay installed and notifications would
    /// never resume.
    fn recv_event(&self) -> Option<(String, Vec<u8>)> {
        if let Err(e) = self.ensure_connected() {
            log::warn!("ZMQ connect {}: {e:?}", self.addr);
            return None;
        }
        let mut guard = lock_debug!(self.state.lock()).ok()?;
        let state = &mut *guard;
        let received = state.socket.as_ref()?.recv_multipart(zmq::DONTWAIT);
        let mut msg = match received {
            Ok(msg) => msg,
            // The only non-failure outcome of a DONTWAIT recv: the queue is
            // empty right now. The socket stays healthy.
            Err(zmq::Error::EAGAIN) => return None,
            Err(e) => {
                // Whatever Core publishes before the reconnect is lost.
                state.socket = None;
                state.missed = true;
                log::warn!("ZMQ recv {}: {e}", self.addr);
                return None;
            }
        };
        // Core sends topic, body, and a 4-byte little-endian sequence number
        // that counts each topic's messages separately.
        let sequence = match msg.as_slice() {
            [_, _, sequence] => <[u8; 4]>::try_from(sequence.as_slice())
                .ok()
                .map(u32::from_le_bytes),
            _ => None,
        };
        let Some(sequence) = sequence else {
            state.missed = true;
            log::warn!(
                "ZMQ recv {}: malformed message with {} frames, treating it as lost",
                self.addr,
                msg.len()
            );
            return None;
        };
        let body = msg.swap_remove(1);
        let topic = String::from_utf8_lossy(&msg[0]).to_string();
        // `wrapping_add` keeps Core's u32::MAX -> 0 rollover continuous. Any
        // other jump, including a reset to 0 when Core restarts, lost messages.
        if let Some(last) = state.last_sequence.insert(topic.clone(), sequence) {
            if sequence != last.wrapping_add(1) {
                state.missed = true;
                log::warn!(
                    "ZMQ {topic} sequence went from {last} to {sequence}: notifications were lost or Core restarted"
                );
            }
        }
        Some((topic, body))
    }
}

/// Bitcoin Core backend over JSON-RPC (+ ZMQ for notifications).
///
/// Holds the RPC client, the connection config (incl. the ZMQ endpoint), and a
/// lazily-connected ZMQ subscriber — the wallet's instance never primes or polls
/// it, so it never opens a socket.
pub struct CoreRPC {
    rpc: Client,
    /// Same endpoint as `rpc`, with [`RESCAN_TIMEOUT`] for the calls that rescan.
    rescan_rpc: Arc<Client>,
    config: CoreRpcConfig,
    /// `rawtx`/`rawblock` subscriber, established lazily by the watchtower.
    zmq: ZmqSubscriber,
    /// Set by the owner to stop waiting for a pending rescan.
    shutdown: Arc<AtomicBool>,
    /// Only set while the wallet is refreshing its coins before a spend.
    pub(crate) scan_deadline: Option<Instant>,
    /// A completed background scan remains valid across failed cache refreshes
    /// until the wallet saves the corresponding checkpoint.
    pub(crate) resumed_scan: bool,
    /// A timed-out spend can rejoin this scan and check its actual result.
    pending_scan: Mutex<Option<mpsc::Receiver<Result<(), WalletError>>>>,
}

#[derive(Deserialize)]
struct SpendingPrevout {
    spendingtxid: Option<Txid>,
}

impl std::fmt::Debug for CoreRPC {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreRPC")
            .field("url", &self.config.url)
            .field("wallet_name", &self.config.wallet_name)
            .finish()
    }
}

impl CoreRPC {
    /// Connect an RPC client for the configured wallet endpoint. Cheap — the
    /// client connects lazily on first use. A rescan holds its caller until it
    /// ends; an owner that shuts down uses `with_shutdown_flag`.
    pub fn new(config: &CoreRpcConfig) -> Result<Self, WalletError> {
        Self::with_shutdown_flag(config, Arc::new(AtomicBool::new(false)))
    }

    /// Like [`CoreRPC::new`], but setting `shutdown` stops waiting for a
    /// pending rescan, so a rescan cannot hold the owner's shutdown for hours.
    /// Used by `AnyBlockchain::from_config_with_shutdown`.
    pub(crate) fn with_shutdown_flag(
        config: &CoreRpcConfig,
        shutdown: Arc<AtomicBool>,
    ) -> Result<Self, WalletError> {
        let url = format!("http://{}/wallet/{}", config.url, config.wallet_name);
        let rpc = Client::new(&url, config.auth.clone())?;
        let mut builder = jsonrpc::simple_http::Builder::new()
            .timeout(RESCAN_TIMEOUT)
            .url(&url)
            .map_err(|e| CoreRpcError::JsonRpc(e.into()))?;
        if let (Some(user), pass) = config.auth.clone().get_user_pass()? {
            builder = builder.auth(user, pass);
        }
        let rescan_rpc = Arc::new(Client::from_jsonrpc(jsonrpc::Client::with_transport(
            builder.build(),
        )));
        Ok(Self {
            rpc,
            rescan_rpc,
            config: config.clone(),
            zmq: ZmqSubscriber::new(config.zmq_addr.clone()),
            shutdown,
            scan_deadline: None,
            resumed_scan: false,
            pending_scan: Mutex::new(None),
        })
    }

    /// Open a fresh Bitcoin Core RPC connection with the same config and the
    /// same shutdown flag, so the owner's shutdown also ends its rescan waits.
    ///
    /// Used to give a separate consumer (e.g. the watchtower discovery thread)
    /// its own connection without threading the config around separately.
    pub fn reconnect(&self) -> Result<Self, WalletError> {
        Self::with_shutdown_flag(&self.config, self.shutdown.clone())
    }

    /// Open a fresh connection whose rescan waits end on the consumer's own
    /// `shutdown`. Used by `AnyBlockchain::new_connection_with_shutdown`.
    pub(crate) fn reconnect_with_shutdown(
        &self,
        shutdown: Arc<AtomicBool>,
    ) -> Result<Self, WalletError> {
        Self::with_shutdown_flag(&self.config, shutdown)
    }

    pub(crate) fn scan_wait(&self, interval: Duration) -> Result<Duration, WalletError> {
        let Some(deadline) = self.scan_deadline else {
            return Ok(interval);
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(WalletError::Interrupted(
                "Core rescan timed out before spending",
            ));
        }
        Ok(interval.min(remaining))
    }

    /// The owner may stop waiting without aborting Core's scan. A shutdown
    /// already in progress still allows recovery sweeps and final syncs.
    fn wait_for_reply<T>(
        &self,
        replied: &mpsc::Receiver<Result<T, WalletError>>,
    ) -> Result<T, WalletError> {
        let stopping = self.shutdown.load(Ordering::SeqCst);
        loop {
            match replied.recv_timeout(self.scan_wait(Duration::from_millis(500))?) {
                Ok(result) => return result,
                Err(RecvTimeoutError::Timeout)
                    if !stopping && self.shutdown.load(Ordering::SeqCst) =>
                {
                    return Err(WalletError::Interrupted("Shutdown requested"));
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(WalletError::General(
                        "Core scan ended without a reply".into(),
                    ));
                }
            }
        }
    }

    /// Rejoin an import or rescan left running by a timed-out spend. Only
    /// a successful reply proves that the historical scan finished.
    pub(crate) fn resume_scan(&self) -> Result<bool, WalletError> {
        let mut pending = self
            .pending_scan
            .lock()
            .map_err(|_| WalletError::General("Core scan lock poisoned".into()))?;
        let Some(replied) = pending.as_ref() else {
            return Ok(false);
        };
        let result = self.wait_for_reply(replied);
        if !matches!(result, Err(WalletError::Interrupted(_))) {
            *pending = None;
        }
        result.map(|()| true)
    }

    // A deadline ends the wallet's wait. The worker can still run until
    // Core replies or the rescan client's RPC timeout expires.
    fn start_call<T: Send + 'static>(
        &self,
        method: &'static str,
        call: impl FnOnce(&Client) -> Result<T, WalletError> + Send + 'static,
    ) -> Result<mpsc::Receiver<Result<T, WalletError>>, WalletError> {
        self.scan_wait(Duration::ZERO)?;
        let client = Arc::clone(&self.rescan_rpc);
        let (reply, replied) = mpsc::channel();
        thread::Builder::new()
            .name(format!("core-{method}"))
            .spawn(move || {
                let _ = reply.send(call(&client));
            })
            .map_err(WalletError::IO)?;
        Ok(replied)
    }

    fn rescan_call(
        &self,
        method: &'static str,
        call: impl FnOnce(&Client) -> Result<(), WalletError> + Send + 'static,
    ) -> Result<(), WalletError> {
        let replied = self.start_call(method, call)?;
        let result = self.wait_for_reply(&replied);
        if self.scan_deadline.is_some() && matches!(result, Err(WalletError::Interrupted(_))) {
            *self
                .pending_scan
                .lock()
                .map_err(|_| WalletError::General("Core scan lock poisoned".into()))? =
                Some(replied);
        }
        result
    }

    /// Returns the active-chain height for a block received through ZMQ.
    pub(crate) fn block_height(&self, block_hash: &BlockHash) -> Result<u64, WalletError> {
        Ok(self.rpc.get_block_header_info(block_hash)?.height as u64)
    }

    /// Confirmations of `txid` on the active chain; `None` when Core does not
    /// know it. A reorged-out transaction stays indexed under its stale block,
    /// and Core reports it with 0 confirmations, like a mempool one.
    pub(crate) fn tx_confirmations(&self, txid: &Txid) -> Result<Option<u32>, WalletError> {
        match self.rpc.get_raw_transaction_info(txid, None) {
            Ok(info) => Ok(Some(info.confirmations.unwrap_or(0))),
            Err(CoreRpcError::JsonRpc(jsonrpc::Error::Rpc(ref e))) if e.code == -5 => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether the txindex has caught up with the chain. Until it has, Core
    /// cannot find every mined transaction.
    pub(crate) fn txindex_synced(&self) -> Result<bool, WalletError> {
        let indexes: Value = self.rpc.call("getindexinfo", &[])?;
        Ok(indexes["txindex"]["synced"].as_bool().unwrap_or(false))
    }

    /// The node's `incrementalrelayfee` in sat/vB: what a replacement must
    /// add over the tx it replaces. `None` when the node does not report one.
    pub(crate) fn incremental_relay_feerate(&self) -> Result<Option<f64>, WalletError> {
        Ok(self
            .rpc
            .get_mempool_info()?
            .incremental_relay_fee
            .map(|per_kvb| per_kvb.to_sat() as f64 / 1000.0))
    }

    pub(crate) fn spending_transaction(
        &self,
        outpoint: &OutPoint,
    ) -> Result<Option<Transaction>, WalletError> {
        match self.mempool_spending_transaction(outpoint)? {
            Some(tx) => Ok(Some(tx)),
            None => self.mined_spending_transaction(outpoint),
        }
    }

    /// Fees of mempool transaction `txid` and of every mempool descendant:
    /// what a replacement of `txid` has to pay above. `None` when `txid` is
    /// not in the mempool.
    #[cfg(feature = "lightning")]
    pub(crate) fn mempool_package_fee(
        &self,
        txid: &Txid,
    ) -> Result<Option<bitcoin::Amount>, WalletError> {
        // Read as raw JSON: the typed entry needs `bip125-replaceable`, which
        // Core 32 dropped.
        match self.rpc.call::<Value>("getmempoolentry", &[json!(txid)]) {
            Ok(entry) => entry["fees"]["descendant"]
                .as_f64()
                .and_then(|btc| bitcoin::Amount::from_btc(btc).ok())
                .map(Some)
                .ok_or_else(|| {
                    WalletError::General("getmempoolentry has no descendant fee".into())
                }),
            Err(CoreRpcError::JsonRpc(jsonrpc::Error::Rpc(ref e))) if e.code == -5 => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The mempool transaction spending `outpoint`.
    pub(crate) fn mempool_spending_transaction(
        &self,
        outpoint: &OutPoint,
    ) -> Result<Option<Transaction>, WalletError> {
        let spends: Vec<SpendingPrevout> = match self.rpc.call(
            "gettxspendingprevout",
            &[json!([{ "txid": outpoint.txid, "vout": outpoint.vout }])],
        ) {
            // Core 22/23 predate this RPC. Preserve their recovery support
            // using the existing UTXO and mempool queries. Other RPC errors
            // remain errors, never an assertion that the output is unspent.
            Err(CoreRpcError::JsonRpc(jsonrpc::Error::Rpc(ref e))) if e.code == -32601 => {
                if self
                    .get_tx_out(&outpoint.txid, outpoint.vout, Some(true))?
                    .is_some()
                {
                    return Ok(None);
                }
                // Do not scan unrelated mempool entries for an output spent
                // on chain. Both callers follow None with the mined lookup.
                if self.is_confirmed_spend(outpoint, Script::new())? {
                    return Ok(None);
                }
                // Only an output in the mempool or the confirmed UTXO set can
                // have a mempool spender. Look the funding up first: a block
                // mining it in between moves it into the UTXO set, where an
                // index lagging that block cannot hide it.
                if self.tx_confirmations(&outpoint.txid)?.is_none()
                    && self
                        .get_tx_out(&outpoint.txid, outpoint.vout, Some(false))?
                        .is_none()
                {
                    return Ok(None);
                }
                for txid in self.rpc.get_raw_mempool()? {
                    let tx = match self.get_raw_transaction(&txid, None) {
                        Ok(tx) => tx,
                        // The mempool snapshot can outlive an entry. Keep
                        // searching; the caller also checks mined spends.
                        Err(WalletError::Rpc(CoreRpcError::JsonRpc(jsonrpc::Error::Rpc(
                            ref e,
                        )))) if e.code == -5 => continue,
                        Err(e) => return Err(e),
                    };
                    if tx
                        .input
                        .iter()
                        .any(|input| input.previous_output == *outpoint)
                    {
                        return Ok(Some(tx));
                    }
                }
                return Ok(None);
            }
            result => result?,
        };
        match spends.first().and_then(|spend| spend.spendingtxid) {
            Some(txid) => self.get_raw_transaction(&txid, None).map(Some),
            None => Ok(None),
        }
    }

    /// The transaction spending `outpoint` in a block of the active chain,
    /// found by scanning from the funding block.
    pub(crate) fn mined_spending_transaction(
        &self,
        outpoint: &OutPoint,
    ) -> Result<Option<Transaction>, WalletError> {
        if self
            .get_tx_out(&outpoint.txid, outpoint.vout, Some(true))?
            .is_some()
        {
            return Ok(None);
        }
        // None here means "funding never confirmed" or "node cannot serve
        // the tx" (fresh, pruned, mid-rescan) — indistinguishable at this
        // RPC, and only the first makes "no spend" true. Accepted as a rare
        // silent miss; the real fix passes the caller-known height and errs.
        let Some(start) = self.tx_block_height(&outpoint.txid)? else {
            return Ok(None);
        };
        for height in start..=self.get_block_count()? {
            if let Some(tx) = self.block_at_height(height)?.txdata.into_iter().find(|tx| {
                tx.input
                    .iter()
                    .any(|input| input.previous_output == *outpoint)
            }) {
                return Ok(Some(tx));
            }
        }
        Ok(None)
    }

    /// Name of the Bitcoin Core wallet this backend is bound to.
    ///
    /// Only meaningful for the Core backend (Electrum has no server-side wallet),
    /// so this is an inherent `CoreRPC` method rather than part of the
    /// [`Blockchain`] trait. The wallet loader matches on
    /// `AnyBlockchain::CoreRPC` and compares this against the on-disk wallet
    /// file name.
    pub fn wallet_name(&self) -> &str {
        &self.config.wallet_name
    }

    /// Older nodes lack `listdescriptors` and `tr()`, so sync would fail
    /// and retry forever, whatever kind of wallet the node holds.
    pub(crate) fn require_v22(&self) -> Result<(), WalletError> {
        if self.rpc.version()? < 220_000 {
            return Err(WalletError::CoreTooOld);
        }
        Ok(())
    }

    /// Connect and subscribe the ZMQ notification socket up front.
    ///
    /// The watchtower calls this **before** its startup mempool scan so the SUB
    /// socket's slow-joiner handshake completes first (see
    /// `ZmqSubscriber::ensure_connected`). Only the Core backend has a ZMQ
    /// feed, so this is an inherent `CoreRPC` method rather than part of the
    /// [`Blockchain`] trait.
    pub fn prime_subscription(&self) -> Result<(), WalletError> {
        self.zmq.ensure_connected()
    }

    /// Startup gate for node capabilities the swap path depends on. Without it,
    /// a missing txindex or a dead ZMQ feed only surfaces mid-swap — as a false
    /// rebroadcast failure or a silently blind watchtower.
    pub fn check_node_requirements(&self) -> Result<(), WalletError> {
        // getindexinfo lists "txindex" only when the node runs -txindex=1.
        let indexes: Value = self.rpc.call("getindexinfo", &[])?;
        if indexes.get("txindex").is_none() {
            return Err(WalletError::General(
                "Bitcoin Core must run with -txindex=1".to_string(),
            ));
        }

        // One SUB socket receives both topics, so Core must publish them on a
        // shared endpoint. One that differs from --zmq only warns, below.
        #[derive(Deserialize)]
        struct ZmqNotification {
            #[serde(rename = "type")]
            kind: String,
            address: String,
        }
        let pubs: Vec<ZmqNotification> = self.rpc.call("getzmqnotifications", &[])?;
        let [rawtx, rawblock] = ["pubrawtx", "pubrawblock"].map(|topic| {
            pubs.iter()
                .filter(|p| p.kind == topic)
                .map(|p| p.address.as_str())
                .collect::<Vec<_>>()
        });
        for (topic, addresses) in [("pubrawtx", &rawtx), ("pubrawblock", &rawblock)] {
            if addresses.is_empty() {
                return Err(WalletError::Zmq(format!(
                    "Bitcoin Core does not publish {topic}; set -zmq{topic}=<addr>"
                )));
            }
        }
        let shared: Vec<&str> = rawtx
            .iter()
            .copied()
            .filter(|address| rawblock.contains(address))
            .collect();
        if shared.is_empty() {
            return Err(WalletError::Zmq(format!(
                "Bitcoin Core publishes pubrawtx on {} and pubrawblock on {}, but --zmq {} \
                 subscribes to both on one endpoint",
                rawtx.join(", "),
                rawblock.join(", "),
                self.config.zmq_addr
            )));
        }
        // A tunnel or port mapping makes a working endpoint differ from Core's bind.
        if !shared
            .iter()
            .any(|published| zmq_endpoint_matches(published, &self.config.zmq_addr))
        {
            log::warn!(
                "Bitcoin Core publishes pubrawtx and pubrawblock on {}, but --zmq is {}; \
                 this only works through a tunnel or port mapping",
                shared.join(", "),
                self.config.zmq_addr
            );
        }

        // A ZMQ SUB connect() to a dead endpoint "succeeds" and then stays
        // silent forever, so prove a listener exists with a real TCP dial.
        if let Some(hostport) = self.config.zmq_addr.strip_prefix("tcp://") {
            let addr = hostport
                .to_socket_addrs()
                .map_err(|e| WalletError::Zmq(format!("bad ZMQ address {hostport}: {e}")))?
                .next()
                .ok_or_else(|| {
                    WalletError::Zmq(format!("ZMQ address {hostport} resolves to nothing"))
                })?;
            TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| {
                WalletError::Zmq(format!(
                    "nothing listening at ZMQ endpoint {}: {e}",
                    self.config.zmq_addr
                ))
            })?;
        }
        Ok(())
    }
}

impl CoreRPC {
    /// [`Blockchain::is_spend_buried`] against the chain whose tip is `best`.
    /// The caller checks the tip did not move while this answered.
    fn spend_buried_at(
        &self,
        outpoint: &OutPoint,
        script: &Script,
        depth: u64,
        best: BlockHash,
    ) -> Result<bool, WalletError> {
        // The funding tx must be `depth` deep on the active chain, or no spend
        // of it can be. A tx whose block was reorged out keeps that block's
        // hash in the txindex, but has no confirmations.
        let confirmations = match self.rpc.get_raw_transaction_info(&outpoint.txid, None) {
            Ok(info) => info.confirmations.unwrap_or(0),
            Err(CoreRpcError::JsonRpc(jsonrpc::Error::Rpc(ref e))) if e.code == -5 => {
                return Ok(false)
            }
            Err(e) => return Err(e.into()),
        };
        if u64::from(confirmations) < depth || !self.is_confirmed_spend(outpoint, script)? {
            return Ok(false);
        }
        // Core keeps no spend index: the spend is buried unless one of the
        // `depth - 1` blocks from `best` down holds it.
        let mut hash = best;
        for _ in 1..depth {
            let block = self.rpc.get_block(&hash)?;
            if block
                .txdata
                .iter()
                .any(|tx| tx.input.iter().any(|i| i.previous_output == *outpoint))
            {
                return Ok(false);
            }
            hash = block.header.prev_blockhash;
        }
        Ok(true)
    }
}

/// Core 32 returns `bip125-replaceable` only with `-deprecatedrpc=bip125`,
/// but the client's `listtransactions` result requires it. Fill a missing
/// one with "unknown", a value Core itself uses.
fn with_bip125_field(mut entry: Value) -> Value {
    if let Some(fields) = entry.as_object_mut() {
        fields
            .entry("bip125-replaceable")
            .or_insert_with(|| json!("unknown"));
    }
    entry
}

impl Blockchain for CoreRPC {
    fn get_blockchain_info(&self) -> Result<GetBlockchainInfoResult, WalletError> {
        Ok(self.rpc.get_blockchain_info()?)
    }

    fn get_block_count(&self) -> Result<u64, WalletError> {
        Ok(self.rpc.get_block_count()?)
    }

    fn get_block_hash(&self, height: u64) -> Result<BlockHash, WalletError> {
        Ok(self.rpc.get_block_hash(height)?)
    }

    fn header_at_height(&self, height: u64) -> Result<Header, WalletError> {
        let hash = self.rpc.get_block_hash(height)?;
        Ok(self.rpc.get_block_header(&hash)?)
    }

    fn block_at_height(&self, height: u64) -> Result<Block, WalletError> {
        let hash = self.rpc.get_block_hash(height)?;
        Ok(self.rpc.get_block(&hash)?)
    }

    fn tx_block_height(&self, txid: &Txid) -> Result<Option<u64>, WalletError> {
        let info = match self.rpc.get_raw_transaction_info(txid, None) {
            Ok(info) => info,
            // An unknown txid is "not mined" per the trait contract, not an error.
            Err(CoreRpcError::JsonRpc(jsonrpc::Error::Rpc(ref e))) if e.code == -5 => {
                return Ok(None)
            }
            Err(e) => return Err(e.into()),
        };
        match info.blockhash {
            Some(hash) => {
                // The txindex keeps the entry of a tx whose block a reorg
                // orphaned, so the hash alone does not make it mined: only a
                // block in the active chain does (its header has confirmations).
                let header = self.rpc.get_block_header_info(&hash)?;
                Ok((header.confirmations > 0).then_some(header.height as u64))
            }
            None => Ok(None),
        }
    }

    fn is_confirmed_spend(
        &self,
        outpoint: &OutPoint,
        _script: &Script,
    ) -> Result<bool, WalletError> {
        // Core's UTXO set ignores mempool spends: a mined tx whose output is
        // missing from the confirmed view was spent by a mined transaction.
        Ok(self.tx_block_height(&outpoint.txid)?.is_some()
            && self
                .get_tx_out(&outpoint.txid, outpoint.vout, Some(false))?
                .is_none())
    }

    fn is_spend_buried(
        &self,
        outpoint: &OutPoint,
        script: &Script,
        depth: u64,
    ) -> Result<bool, WalletError> {
        on_one_tip(
            || Ok(self.rpc.get_best_block_hash()?),
            |best| self.spend_buried_at(outpoint, script, depth, best),
        )
    }

    fn get_raw_transaction(
        &self,
        txid: &Txid,
        block_hash: Option<&BlockHash>,
    ) -> Result<Transaction, WalletError> {
        Ok(self.rpc.get_raw_transaction(txid, block_hash)?)
    }

    fn get_raw_transaction_info(
        &self,
        txid: &Txid,
        block_hash: Option<&BlockHash>,
    ) -> Result<GetRawTransactionResult, WalletError> {
        Ok(self.rpc.get_raw_transaction_info(txid, block_hash)?)
    }

    fn abandon_transaction(&self, txid: &Txid) -> Result<(), WalletError> {
        match self
            .rpc
            .call::<Value>("abandontransaction", &[json!(txid.to_string())])
        {
            Ok(_) => Ok(()),
            // -5: not a wallet tx, or not eligible (in the mempool or a block).
            Err(CoreRpcError::JsonRpc(jsonrpc::Error::Rpc(ref e))) if e.code == -5 => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn is_tx_unknown(&self, txid: &Txid) -> Result<bool, WalletError> {
        let info = match self.rpc.get_raw_transaction_info(txid, None) {
            Ok(info) => info,
            // -5 (RPC_INVALID_ADDRESS_OR_KEY): Core's "no such mempool or
            // blockchain transaction" answer.
            Err(CoreRpcError::JsonRpc(jsonrpc::Error::Rpc(ref e))) if e.code == -5 => {
                return Ok(true)
            }
            Err(e) => return Err(e.into()),
        };
        if info.blockhash.is_some() {
            // Confirmed in a block.
            return Ok(false);
        }
        // Unconfirmed. `getrawtransaction` also returns wallet-record
        // transactions that were evicted from the mempool; those must count
        // as unknown so callers rebroadcast them. A live mempool entry is the
        // only proof of "known" here.
        // Read as raw JSON: only the entry's presence matters, and the typed
        // result needs `bip125-replaceable`, which Core 32 dropped.
        match self.rpc.call::<Value>("getmempoolentry", &[json!(txid)]) {
            Ok(_) => Ok(false),
            Err(CoreRpcError::JsonRpc(jsonrpc::Error::Rpc(ref e))) if e.code == -5 => Ok(true),
            Err(e) => Err(e.into()),
        }
    }

    fn get_tx_out(
        &self,
        txid: &Txid,
        vout: u32,
        include_mempool: Option<bool>,
    ) -> Result<Option<GetTxOutResult>, WalletError> {
        Ok(self.rpc.get_tx_out(txid, vout, include_mempool)?)
    }

    fn list_unspent(
        &self,
        minconf: Option<usize>,
        maxconf: Option<usize>,
    ) -> Result<Vec<ListUnspentResultEntry>, WalletError> {
        Ok(self.rpc.list_unspent(minconf, maxconf, None, None, None)?)
    }

    fn send_raw_transaction(&self, tx: &Transaction) -> Result<Txid, WalletError> {
        Ok(self.rpc.send_raw_transaction(tx)?)
    }

    fn derive_addresses(
        &self,
        descriptor: &str,
        range: Option<[u32; 2]>,
    ) -> Result<Vec<Address<NetworkUnchecked>>, WalletError> {
        Ok(self.rpc.derive_addresses(descriptor, range)?)
    }

    fn list_transactions(
        &self,
        label: Option<&str>,
        count: Option<usize>,
        skip: Option<usize>,
        include_watchonly: Option<bool>,
    ) -> Result<Vec<ListTransactionResult>, WalletError> {
        // Same defaults as the client's own `list_transactions`.
        let mut args = vec![
            json!(label.unwrap_or("*")),
            json!(count.unwrap_or(10)),
            json!(skip.unwrap_or(0)),
        ];
        if let Some(include_watchonly) = include_watchonly {
            args.push(json!(include_watchonly));
        }
        let entries: Vec<Value> = self.rpc.call("listtransactions", &args)?;
        entries
            .into_iter()
            .map(|entry| Ok(serde_json::from_value(with_bip125_field(entry))?))
            .collect()
    }

    fn script_has_history(&self, script: &Script, network: Network) -> Result<bool, WalletError> {
        let address = Address::from_script(script, network)
            .map_err(|e| WalletError::General(e.to_string()))?;
        // The transaction list hides change outputs; the received total
        // still counts an address after it is emptied.
        match self.rpc.get_received_by_address(&address, Some(0)) {
            Ok(received) => Ok(received > Amount::ZERO),
            // -4: not imported yet. The gap loop imports the wider range and asks again.
            Err(CoreRpcError::JsonRpc(jsonrpc::Error::Rpc(ref e))) if e.code == -4 => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn estimate_feerate(&self, priority: FeePriority) -> Result<f64, WalletError> {
        let res = self.rpc.estimate_smart_fee(priority as u16, None)?;
        let per_kvb = res.fee_rate.ok_or_else(|| {
            WalletError::General(format!("no estimate: {:?}", res.errors.unwrap_or_default()))
        })?;
        Ok(per_kvb.to_sat() as f64 / 1000.0)
    }

    /// Load the watch-only wallet on the node, creating it if absent. Refuses
    /// Core older than v22; only invoked on the Core sync path.
    fn prepare_backend_wallet(&self, wallet_name: &str) -> Result<(), WalletError> {
        self.require_v22()?;
        if self.rpc.list_wallets()?.contains(&wallet_name.to_string()) {
            log::debug!("wallet already loaded: {wallet_name}");
        } else if list_wallet_dir(&self.rpc)?.contains(&wallet_name.to_string()) {
            self.rpc.load_wallet(wallet_name)?;
            log::debug!("wallet loaded: {wallet_name}");
        } else {
            // https://github.com/rust-bitcoin/rust-bitcoincore-rpc/issues/225 is
            // still open, so we issue the call directly to request a descriptor wallet.
            let args = [
                Value::String(wallet_name.to_string()),
                Value::Bool(true),  // Disable Private Keys
                Value::Bool(false), // Create a blank wallet
                Value::Null,        // Optional Passphrase
                Value::Bool(false), // Avoid Reuse
                Value::Bool(true),  // Descriptor Wallet
            ];
            let _: Value = self.rpc.call("createwallet", &args)?;
            log::debug!("wallet created: {wallet_name}");
        }
        Ok(())
    }

    fn imported_range_covers(
        &self,
        descriptor: &str,
        last_index: u32,
    ) -> Result<bool, WalletError> {
        #[derive(Deserialize)]
        struct WalletKind {
            descriptors: Option<bool>,
        }
        let kind: WalletKind = self.rpc.call("getwalletinfo", &[])?;
        if kind.descriptors != Some(true) {
            // Legacy wallets have no `listdescriptors`: check that the first
            // and last address of the window are watched, as before.
            for index in [0, last_index] {
                let address = self
                    .rpc
                    .derive_addresses(descriptor, Some([index, index]))?
                    .swap_remove(0)
                    .assume_checked();
                #[derive(Deserialize)]
                struct Watched {
                    iswatchonly: Option<bool>,
                }
                let info: Watched = self.rpc.call("getaddressinfo", &[json!(address)])?;
                if info.iswatchonly != Some(true) {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        #[derive(Deserialize)]
        struct Listed {
            desc: String,
            range: Option<[u32; 2]>,
        }
        #[derive(Deserialize)]
        struct Descriptors {
            descriptors: Vec<Listed>,
        }
        let listed: Descriptors = self.rpc.call("listdescriptors", &[])?;
        // Core lists the range end inclusive, so `end == last_index` covers it.
        Ok(listed
            .descriptors
            .into_iter()
            .find(|listed| listed.desc == descriptor)
            .and_then(|listed| listed.range)
            // Like the legacy check, coverage must start at index 0.
            .is_some_and(|[start, end]| start == 0 && end >= last_index))
    }

    fn import_descriptors(&self, requests: &[Value]) -> Result<(), WalletError> {
        let requests = Value::Array(requests.to_vec());
        self.rescan_call("importdescriptors", move |client| {
            let results: Vec<Value> =
                client.call("importdescriptors", std::slice::from_ref(&requests))?;
            let requests = requests.as_array().expect("descriptor requests");
            if requests.len() != results.len() {
                return Err(WalletError::General(
                    "Incomplete importdescriptors response".into(),
                ));
            }
            // Core rejects a descriptor in its own result, not as an RPC error.
            let failures: Vec<_> = requests
                .iter()
                .zip(&results)
                .filter(|(_, result)| result["success"] != true)
                .map(|(request, result)| format!("{}: {}", request["desc"], result["error"]))
                .collect();
            if failures.is_empty() {
                Ok(())
            } else {
                Err(WalletError::General(format!(
                    "importdescriptors failed: {}",
                    failures.join("; ")
                )))
            }
        })
    }

    fn rescan_wallet_from(&self, height: u64) -> Result<(), WalletError> {
        self.rescan_call("rescanblockchain", move |client| {
            let _: Value = client.call("rescanblockchain", &[json!(height)])?;
            Ok(())
        })
    }

    fn wallet_scanning_status(&self) -> Result<Option<ScanningDetails>, WalletError> {
        #[derive(Deserialize)]
        struct WalletInfoScanningOnly {
            scanning: Option<ScanningDetails>,
        }
        // Parse only the field we need so upstream schema changes (e.g. v30
        // balance-field removals) do not break deserialization.
        let info: WalletInfoScanningOnly = if self.scan_deadline.is_some() {
            let replied = self.start_call("getwalletinfo", |client| {
                Ok(client.call("getwalletinfo", &[])?)
            })?;
            self.wait_for_reply(&replied)?
        } else {
            self.rpc.call("getwalletinfo", &[])?
        };
        Ok(info.scanning)
    }

    fn poll_event(&self) -> Option<WatchEvent> {
        // A loss flagged while reading the previous message is reported
        // before the next one, so the drain that read it also reports it.
        if self.zmq.take_missed() {
            return Some(WatchEvent::Missed);
        }
        let Some((topic, payload)) = self.zmq.recv_event() else {
            // A garbled message or failed read yields no message, only the loss.
            return self.zmq.take_missed().then_some(WatchEvent::Missed);
        };
        match topic.as_str() {
            "rawtx" => Some(WatchEvent::TxSeen { raw_tx: payload }),
            "rawblock" => Some(WatchEvent::BlockConnected(BlockRef {
                height: 0,
                hash: payload,
            })),
            // We only subscribe to the two topics above, so anything else means
            // the socket is not carrying what we asked for.
            other => {
                log::warn!("ZMQ unexpected topic {other:?}");
                None
            }
        }
    }

    fn get_raw_mempool(&self) -> Result<Vec<Txid>, WalletError> {
        Ok(self.rpc.get_raw_mempool()?)
    }

    fn chain_name(&self) -> Result<String, WalletError> {
        let name = super::chain_name_for(self.rpc.get_blockchain_info()?.chain).to_string();
        super::validate_chain_name(&name)?;
        Ok(name)
    }
}

/// Whether a subscriber at `configured` reaches a publisher bound at `published`.
/// A bind on the unspecified address (`*`, `0.0.0.0`, `[::]`) listens on every host.
fn zmq_endpoint_matches(published: &str, configured: &str) -> bool {
    let resolve = |endpoint: &str| -> Vec<SocketAddr> {
        let Some(hostport) = endpoint.strip_prefix("tcp://") else {
            return Vec::new();
        };
        let hostport = match hostport.strip_prefix("*:") {
            Some(port) => format!("0.0.0.0:{port}"),
            None => hostport.to_string(),
        };
        hostport
            .to_socket_addrs()
            .map(Iterator::collect)
            .unwrap_or_default()
    };
    let wanted = resolve(configured);
    published == configured
        || resolve(published).iter().any(|bound| {
            wanted.iter().any(|addr| {
                bound.port() == addr.port()
                    && (bound.ip().is_unspecified() || bound.ip() == addr.ip())
            })
        })
}

/// List the wallet names known to the node (`listwalletdir`).
fn list_wallet_dir(client: &Client) -> Result<Vec<String>, WalletError> {
    #[derive(Deserialize)]
    struct Name {
        name: String,
    }
    #[derive(Deserialize)]
    struct CallResult {
        wallets: Vec<Name>,
    }
    let result: CallResult = client.call("listwalletdir", &[])?;
    Ok(result.wallets.into_iter().map(|n| n.name).collect())
}

/// Runs `check` against the tip `best` reports, and keeps its answer only if
/// the tip is unchanged afterwards: a block connected or disconnected between
/// the queries could move a spend. Retried a few times, then reported
/// unproven (false).
fn on_one_tip(
    mut best: impl FnMut() -> Result<BlockHash, WalletError>,
    mut check: impl FnMut(BlockHash) -> Result<bool, WalletError>,
) -> Result<bool, WalletError> {
    for _ in 0..3 {
        let tip = best()?;
        let answer = check(tip)?;
        if best()? == tip {
            return Ok(answer);
        }
    }
    Ok(false)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        collections::HashSet,
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        thread,
        time::Instant,
    };

    use super::*;
    use crate::{
        security::KeyMaterial,
        wallet::{api::test_support::test_wallet, AnyBlockchain, BackendConfig, Wallet},
    };
    use zeroize::Zeroizing;

    #[test]
    fn legacy_mempool_spend_lookup_preserves_errors_and_finds_claims() {
        use crate::watch_tower::watcher::tests::mock_core_rpc;
        use bitcoin::{consensus::encode::serialize_hex, hashes::Hash, TxIn};
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let outpoint = OutPoint::new(Txid::from_byte_array([9; 32]), 0);
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                ..Default::default()
            }],
            output: Vec::new(),
        };
        let mut unrelated = tx.clone();
        unrelated.input[0].previous_output.vout += 1;
        let missing = Txid::from_byte_array([10; 32]);
        let state = Arc::new(AtomicUsize::new(0));
        let (url, _) = mock_core_rpc({
            let state = state.clone();
            let tx = tx.clone();
            let unrelated = unrelated.clone();
            move |method, params| match method {
                "gettxspendingprevout" if state.load(Ordering::SeqCst) == 2 => {
                    Err(json!({"code": -28, "message": "warming up"}))
                }
                "gettxspendingprevout" => {
                    Err(json!({"code": -32601, "message": "Method not found"}))
                }
                "gettxout" if state.load(Ordering::SeqCst) == 0 => Ok(json!({
                    "bestblock": "00".repeat(32), "confirmations": 100, "value": 0.0004,
                    "scriptPubKey": {"asm": "", "hex": "", "type": "nonstandard"}, "coinbase": false
                })),
                // The funding is unknown to getrawtransaction, as when a block
                // mines it mid-lookup, yet its output is in the confirmed UTXO
                // set, so the mempool must still be searched.
                "gettxout" if params[2] == json!(false) => Ok(json!({
                    "bestblock": "00".repeat(32), "confirmations": 1, "value": 0.0004,
                    "scriptPubKey": {"asm": "", "hex": "", "type": "nonstandard"}, "coinbase": false
                })),
                "gettxout" => Ok(Value::Null),
                "getrawmempool" if state.load(Ordering::SeqCst) == 3 => {
                    Err(json!({"code": -28, "message": "mempool unavailable"}))
                }
                "getrawmempool" if state.load(Ordering::SeqCst) == 4 => Ok(json!([
                    missing,
                    unrelated.compute_txid(),
                    tx.compute_txid()
                ])),
                "getrawmempool" if state.load(Ordering::SeqCst) == 5 => {
                    Ok(json!([unrelated.compute_txid()]))
                }
                "getrawmempool" if state.load(Ordering::SeqCst) == 6 => Ok(json!([])),
                "getrawmempool" => Ok(json!([unrelated.compute_txid(), tx.compute_txid()])),
                "getrawtransaction"
                    if params[0] == json!(outpoint.txid) || params[0] == json!(missing) =>
                {
                    Err(json!({"code": -5, "message": "transaction disappeared"}))
                }
                "getrawtransaction" if state.load(Ordering::SeqCst) == 7 => {
                    Err(json!({"code": -28, "message": "transaction lookup failed"}))
                }
                "getrawtransaction" if params[0] == json!(unrelated.compute_txid()) => {
                    Ok(json!(serialize_hex(&unrelated)))
                }
                "getrawtransaction" if params[0] == json!(tx.compute_txid()) => {
                    Ok(json!(serialize_hex(&tx)))
                }
                other => panic!("unexpected RPC {}", other),
            }
        });
        let core = CoreRPC::new(&CoreRpcConfig {
            url,
            ..Default::default()
        })
        .unwrap();
        assert!(core
            .mempool_spending_transaction(&outpoint)
            .unwrap()
            .is_none());
        for mode in [1, 4] {
            state.store(mode, Ordering::SeqCst);
            assert_eq!(
                core.mempool_spending_transaction(&outpoint).unwrap(),
                Some(tx.clone())
            );
        }
        for mode in [5, 6] {
            state.store(mode, Ordering::SeqCst);
            assert_eq!(core.mempool_spending_transaction(&outpoint).unwrap(), None);
        }
        for mode in [2, 3, 7] {
            state.store(mode, Ordering::SeqCst);
            assert!(core.mempool_spending_transaction(&outpoint).is_err());
        }
    }

    #[test]
    fn legacy_spend_lookup_skips_the_mempool_for_an_unknown_funding_tx() {
        use crate::watch_tower::watcher::tests::mock_core_rpc;
        use bitcoin::{consensus::encode::serialize_hex, hashes::Hash, TxIn};
        // A contract never broadcast: its output is in neither the mempool
        // nor the UTXO set, so nothing can spend it and no mempool entry is
        // fetched.
        let outpoint = OutPoint::new(Txid::from_byte_array([11; 32]), 0);
        let unrelated = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([12; 32]), 0),
                ..Default::default()
            }],
            output: Vec::new(),
        };
        let (url, calls) = mock_core_rpc({
            let unrelated = unrelated.clone();
            move |method, params| match method {
                "gettxspendingprevout" => {
                    Err(json!({"code": -32601, "message": "Method not found"}))
                }
                "gettxout" => Ok(Value::Null),
                "getrawtransaction" if params[0] == json!(outpoint.txid) => {
                    Err(json!({"code": -5, "message": "No such transaction"}))
                }
                "getrawmempool" => Ok(json!([unrelated.compute_txid()])),
                "getrawtransaction" => Ok(json!(serialize_hex(&unrelated))),
                other => panic!("unexpected RPC {}", other),
            }
        });
        let core = CoreRPC::new(&CoreRpcConfig {
            url,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(core.spending_transaction(&outpoint).unwrap(), None);
        let calls = calls.lock().unwrap();
        assert!(
            !calls.iter().any(|call| call == "getrawmempool"),
            "{:?}",
            calls
        );
    }

    /// Core 32 leaves `bip125-replaceable` out of `getmempoolentry`; the
    /// family fee is still read from the entry.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_reads_a_core_32_mempool_entry() {
        use crate::watch_tower::watcher::tests::mock_core_rpc;
        let (url, _) = mock_core_rpc(|method, _| match method {
            "getmempoolentry" => Ok(json!({
                "vsize": 141, "weight": 561, "time": 0, "height": 101,
                "descendantcount": 2, "descendantsize": 300, "ancestorcount": 1,
                "ancestorsize": 141, "wtxid": "00".repeat(32),
                "fees": {"base": 0.000003, "modified": 0.000003,
                    "ancestor": 0.000003, "descendant": 0.0000195},
                "depends": [], "spentby": [], "unbroadcast": false
            })),
            other => panic!("unexpected RPC {}", other),
        });
        let core = CoreRPC::new(&CoreRpcConfig {
            url,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            core.mempool_package_fee(&{
                use bitcoin::hashes::Hash;
                Txid::from_byte_array([1; 32])
            })
            .unwrap(),
            Some(bitcoin::Amount::from_sat(1950))
        );
    }

    /// Core's txindex keeps the entry of a tx whose block a reorg orphaned, and
    /// `getrawtransaction` still names that block. Only a block in the active
    /// chain makes the tx mined, or a spend of its output confirmed.
    #[test]
    fn tx_in_an_orphaned_block_is_not_mined() {
        use crate::watch_tower::watcher::tests::mock_core_rpc;
        use bitcoin::{consensus::encode::serialize_hex, hashes::Hash, TxIn};
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: Vec::new(),
        };
        let block = BlockHash::from_byte_array([7; 32]);
        // (header confirmations, getrawtransaction confirmations, expected)
        for (in_chain, tx_confirmations, expected) in [(-1, 0, None), (1, 1, Some(102))] {
            let raw = tx.clone();
            let (url, _) = mock_core_rpc(move |method, _| match method {
                "getrawtransaction" => Ok(json!({
                    "hex": serialize_hex(&raw),
                    "txid": raw.compute_txid(),
                    "hash": raw.compute_wtxid(),
                    "size": raw.total_size(),
                    "vsize": raw.vsize(),
                    "version": 2,
                    "locktime": 0,
                    "vin": [{ "txid": raw.input[0].previous_output.txid, "vout": 0, "sequence": raw.input[0].sequence.0 }],
                    "vout": [],
                    "blockhash": block,
                    "confirmations": tx_confirmations,
                })),
                "getblockheader" => Ok(json!({
                    "hash": block,
                    "confirmations": in_chain,
                    "height": 102,
                    "version": 0x2000_0000,
                    "merkleroot": raw.compute_txid(),
                    "time": 0,
                    "mediantime": 0,
                    "nonce": 0,
                    "bits": "207fffff",
                    "difficulty": 1.0,
                    "chainwork": "00",
                    "nTx": 1,
                })),
                // The output is in no UTXO set: spent, or its tx was orphaned.
                "gettxout" => Ok(Value::Null),
                other => Err(json!({ "code": -32601, "message": format!("unexpected {other}") })),
            });
            let core = CoreRPC::new(&CoreRpcConfig {
                url,
                ..Default::default()
            })
            .unwrap();
            assert_eq!(
                core.tx_block_height(&tx.compute_txid()).unwrap(),
                expected,
                "header confirmations {in_chain}"
            );
            let outpoint = OutPoint::new(tx.compute_txid(), 0);
            assert_eq!(
                core.is_confirmed_spend(&outpoint, &bitcoin::ScriptBuf::new())
                    .unwrap(),
                expected.is_some(),
                "header confirmations {in_chain}"
            );
            if expected.is_none() {
                // Any block scan starts with `getblockcount`, which the mock
                // refuses, so this also proves none is attempted.
                assert_eq!(core.mined_spending_transaction(&outpoint).unwrap(), None);
            }
        }
    }

    /// Reads one HTTP JSON-RPC request; `None` once the client hangs up.
    fn read_request(reader: &mut BufReader<TcpStream>) -> Option<Value> {
        let mut line = String::new();
        let mut body_len = 0;
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return None;
            }
            if line.trim().is_empty() {
                break;
            }
            if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                body_len = n.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; body_len];
        reader.read_exact(&mut body).ok()?;
        Some(serde_json::from_slice(&body).unwrap())
    }

    fn write_result(writer: &mut TcpStream, request: &Value, result: Value) {
        let reply =
            json!({ "jsonrpc": "2.0", "id": request["id"], "result": result, "error": null })
                .to_string();
        let _ = write!(
            writer,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}",
            reply.len()
        )
        .and_then(|()| writer.flush());
    }

    /// A node with `-txindex` whose ZMQ topics are published on `rawtx` and
    /// `rawblock`, checked against `zmq_addr`.
    fn check_zmq(zmq_addr: &str, rawtx: &str, rawblock: &str) -> Result<(), WalletError> {
        let (core, server) = mock_core(vec![
            (
                "getindexinfo",
                json!({ "txindex": { "synced": true, "best_block_height": 0 } }),
            ),
            (
                "getzmqnotifications",
                json!([
                    { "type": "pubrawtx", "address": rawtx, "hwm": 1000 },
                    { "type": "pubrawblock", "address": rawblock, "hwm": 1000 },
                ]),
            ),
        ]);
        let core = CoreRPC::new(&CoreRpcConfig {
            zmq_addr: zmq_addr.to_string(),
            ..core.config.clone()
        })
        .unwrap();
        let result = core.check_node_requirements();
        server.join().unwrap();
        result
    }

    #[test]
    fn zmq_address_mismatch_is_reported() {
        let zmq = TcpListener::bind("127.0.0.1:0").unwrap();
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        let configured = format!("tcp://{}", zmq.local_addr().unwrap());
        let rawblock = format!("tcp://{}", other.local_addr().unwrap());
        let err = check_zmq(&configured, &configured, &rawblock).unwrap_err();
        assert!(matches!(err, WalletError::Zmq(_)), "{:?}", err);
        let message = format!("{err:?}");
        assert!(message.contains("pubrawblock"), "{}", message);
        assert!(message.contains(&configured), "{}", message);
        assert!(message.contains(&rawblock), "{}", message);
    }

    #[test]
    fn zmq_forwarded_endpoint_is_accepted() {
        let zmq = TcpListener::bind("127.0.0.1:0").unwrap();
        let core_bind = TcpListener::bind("127.0.0.1:0").unwrap();
        let published = format!("tcp://{}", core_bind.local_addr().unwrap());
        check_zmq(
            &format!("tcp://{}", zmq.local_addr().unwrap()),
            &published,
            &published,
        )
        .unwrap();
    }

    #[test]
    fn zmq_matcher_compares_host_and_port() {
        let configured = "tcp://127.0.0.1:28332";
        for published in [
            configured,
            "tcp://*:28332",
            "tcp://0.0.0.0:28332",
            "tcp://[::]:28332",
        ] {
            assert!(zmq_endpoint_matches(published, configured), "{}", published);
        }
        assert!(zmq_endpoint_matches(configured, "tcp://localhost:28332"));
        for published in ["tcp://*:28333", "tcp://127.0.0.2:28332", "ipc:///tmp/zmq"] {
            assert!(
                !zmq_endpoint_matches(published, configured),
                "{}",
                published
            );
        }
    }

    /// Serves one canned reply per JSON-RPC method, failing on any other.
    fn mock_core(
        replies: Vec<(&'static str, Value)>,
    ) -> (CoreRPC, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock core");
        let addr = listener.local_addr().unwrap();
        let expected = replies.len();
        let server = thread::spawn(move || {
            let mut seen = Vec::new();
            while seen.len() < expected {
                let (stream, _) = listener.accept().expect("accept core client");
                let mut writer = stream.try_clone().unwrap();
                let mut reader = BufReader::new(stream);
                while seen.len() < expected {
                    let Some(request) = read_request(&mut reader) else {
                        break;
                    };
                    let method = request["method"].as_str().unwrap().to_string();
                    let result = replies
                        .iter()
                        .find(|(m, _)| *m == method)
                        .unwrap_or_else(|| panic!("unexpected call {}", method))
                        .1
                        .clone();
                    seen.push(method);
                    write_result(&mut writer, &request, result);
                }
            }
            seen
        });
        let core = CoreRPC::new(&CoreRpcConfig {
            url: addr.to_string(),
            ..Default::default()
        })
        .unwrap();
        (core, server)
    }

    #[test]
    fn resolve_zmq_addr_adds_tcp_to_a_bare_address() {
        let rpc = "10.0.0.5:38332";
        for (given, expected) in [
            (Some("127.0.0.1:28332"), "tcp://127.0.0.1:28332"),
            (Some("tcp://127.0.0.1:28332"), "tcp://127.0.0.1:28332"),
            (Some("ipc:///tmp/bitcoind.zmq"), "ipc:///tmp/bitcoind.zmq"),
            (None, "tcp://10.0.0.5:28332"),
        ] {
            assert_eq!(CoreRpcConfig::resolve_zmq_addr(given, rpc), expected);
        }
    }

    #[test]
    fn imported_range_covers_needs_the_range_to_start_at_zero() {
        let desc = "wpkh(xpub/0/*)#abcd1234";
        // `listdescriptors` reports both ends inclusive (`range_end - 1` in Core).
        for (range, last_index, expected) in [
            ([20, 200], 100, false),
            ([0, 200], 100, true),
            ([0, 100], 100, true),
            ([0, 99], 100, false),
        ] {
            let (core, server) = mock_core(vec![
                (
                    "getwalletinfo",
                    json!({ "walletname": "w", "descriptors": true }),
                ),
                (
                    "listdescriptors",
                    json!({ "wallet_name": "w", "descriptors": [{ "desc": desc, "range": range }] }),
                ),
            ]);
            assert_eq!(
                core.imported_range_covers(desc, last_index).unwrap(),
                expected,
                "range {range:?}, last index {last_index}"
            );
            server.join().unwrap();
        }
    }

    /// Core 0.21 has no `listdescriptors`, and its default wallets are legacy:
    /// the version is refused before any wallet is loaded or inspected.
    #[test]
    fn prepare_backend_wallet_refuses_core_before_v22() {
        let (core, server) = mock_core(vec![("getnetworkinfo", json!({ "version": 210100 }))]);
        assert!(matches!(
            core.prepare_backend_wallet("w"),
            Err(WalletError::CoreTooOld)
        ));
        assert_eq!(server.join().unwrap(), ["getnetworkinfo"]);
    }

    /// Core answers `rescanblockchain` only when the scan ends, long after
    /// simple_http's default 15 s timeout.
    #[test]
    fn rescan_survives_long_scan_without_resend() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock core");
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&requests);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.expect("accept core client");
                let counter = Arc::clone(&counter);
                thread::spawn(move || {
                    let mut writer = stream.try_clone().unwrap();
                    let mut reader = BufReader::new(stream);
                    while let Some(request) = read_request(&mut reader) {
                        assert_eq!(request["method"], "rescanblockchain");
                        counter.fetch_add(1, Ordering::SeqCst);
                        thread::sleep(Duration::from_secs(20));
                        write_result(
                            &mut writer,
                            &request,
                            json!({ "start_height": 0, "stop_height": 0 }),
                        );
                    }
                });
            }
        });
        let core = CoreRPC::new(&CoreRpcConfig {
            url: addr.to_string(),
            ..Default::default()
        })
        .unwrap();
        core.rescan_wallet_from(0).unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    /// A mock Core that answers each request after `delay`, as during a long
    /// rescan or on a dead link, and records the method of each one it receives.
    fn slow_core(delay: Duration) -> (CoreRpcConfig, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock core");
        let addr = listener.local_addr().unwrap();
        let methods = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&methods);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.expect("accept core client");
                let seen = Arc::clone(&seen);
                thread::spawn(move || {
                    let mut writer = stream.try_clone().unwrap();
                    let mut reader = BufReader::new(stream);
                    while let Some(request) = read_request(&mut reader) {
                        let method = request["method"].as_str().unwrap().to_string();
                        seen.lock().unwrap().push(method);
                        thread::sleep(delay);
                        write_result(&mut writer, &request, json!([{ "success": true }]));
                    }
                });
            }
        });
        let config = CoreRpcConfig {
            url: addr.to_string(),
            ..Default::default()
        };
        (config, methods)
    }

    /// Sets `shutdown` while `backend` waits on an import, which must then
    /// return `Interrupted` well before the mock's 20 s reply.
    fn assert_shutdown_stops_the_wait(backend: &impl Blockchain, shutdown: Arc<AtomicBool>) {
        let stop = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            shutdown.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let result = backend.import_descriptors(&[json!({ "desc": "raw(51)", "timestamp": 0 })]);
        stop.join().unwrap();
        assert!(
            matches!(result, Err(WalletError::Interrupted(_))),
            "{:?}",
            result
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// The scan is left to finish in Core: aborting it would leave the imported
    /// range unscanned, and no RPC is needed for the shutdown to return.
    #[test]
    fn shutdown_stops_waiting_for_a_rescan() {
        let (config, methods) = slow_core(Duration::from_secs(20));
        let shutdown = Arc::new(AtomicBool::new(false));
        let core = CoreRPC::with_shutdown_flag(&config, Arc::clone(&shutdown)).unwrap();
        assert_shutdown_stops_the_wait(&core, shutdown);
        assert_eq!(*methods.lock().unwrap(), ["importdescriptors"]);
    }

    #[test]
    fn pre_spend_deadline_bounds_a_blocking_core_import() {
        let (config, methods) = slow_core(Duration::from_secs(10));
        let mut core = CoreRPC::new(&config).unwrap();
        let start = Instant::now();
        core.scan_deadline = Some(start + Duration::from_millis(250));
        let result = core.import_descriptors(&[json!({"desc": "raw(51)", "timestamp": 0})]);
        assert!(matches!(
            result,
            Err(WalletError::Interrupted(
                "Core rescan timed out before spending"
            ))
        ));
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_eq!(*methods.lock().unwrap(), ["importdescriptors"]);
        assert!(core.scan_wait(Duration::from_secs(1)).is_err());
    }

    #[test]
    fn pre_spend_deadline_bounds_a_blocking_core_scan_status() {
        let (config, methods) = slow_core(Duration::from_secs(10));
        let mut core = CoreRPC::new(&config).unwrap();
        let start = Instant::now();
        core.scan_deadline = Some(start + Duration::from_millis(250));
        assert!(matches!(
            core.wallet_scanning_status(),
            Err(WalletError::Interrupted(
                "Core rescan timed out before spending"
            ))
        ));
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_eq!(*methods.lock().unwrap(), ["getwalletinfo"]);
    }

    /// Recovery sweeps and final syncs run after their owner's shutdown, so a
    /// rescan they start must not be cut short.
    #[test]
    fn a_rescan_started_after_shutdown_runs_to_the_end() {
        let (config, _) = slow_core(Duration::from_millis(1500));
        let core = CoreRPC::with_shutdown_flag(&config, Arc::new(AtomicBool::new(true))).unwrap();
        core.import_descriptors(&[json!({ "desc": "raw(51)", "timestamp": 0 })])
            .unwrap();
        core.rescan_wallet_from(0).unwrap();
    }

    #[test]
    fn any_blockchain_gives_core_its_shutdown_flag() {
        use crate::wallet::blockchain::{AnyBlockchain, BackendConfig};

        let shutdown = Arc::new(AtomicBool::new(false));
        let backend = AnyBlockchain::from_config_with_shutdown(
            &BackendConfig::CoreRpc(slow_core(Duration::from_secs(20)).0),
            Arc::clone(&shutdown),
        )
        .unwrap();
        assert_shutdown_stops_the_wait(&backend, shutdown);

        let parent_shutdown = Arc::new(AtomicBool::new(false));
        let parent = AnyBlockchain::from_config_with_shutdown(
            &BackendConfig::CoreRpc(slow_core(Duration::from_secs(20)).0),
            Arc::clone(&parent_shutdown),
        )
        .unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let consumer = parent
            .new_connection_with_shutdown(Arc::clone(&shutdown))
            .unwrap();
        assert_shutdown_stops_the_wait(&consumer, shutdown);
        assert!(!parent_shutdown.load(Ordering::SeqCst));
    }

    fn blockchain_info(chain: &str) -> Value {
        json!({ "chain": chain, "blocks": 0, "headers": 0,
            "bestblockhash": "0".repeat(64), "difficulty": 0.0,
            "mediantime": 0, "verificationprogress": 1.0, "initialblockdownload": false,
            "chainwork": "00", "size_on_disk": 0, "pruned": false, "warnings": "" })
    }

    #[test]
    fn chain_name_maps_every_network() {
        for (network, chain) in [
            (Network::Bitcoin, "main"),
            (Network::Testnet, "test"),
            (Network::Testnet4, "testnet4"),
            (Network::Signet, "signet"),
            (Network::Regtest, "regtest"),
        ] {
            let (core, server) = mock_core(vec![
                ("getblockchaininfo", blockchain_info(chain)),
                ("getnetworkinfo", json!({ "version": 280100 })),
            ]);
            assert_eq!(core.chain_name().unwrap(), chain, "{network:?}");
            server.join().unwrap();
        }
    }

    /// A Core 0.21 node answering only the backup/restore backend probe.
    fn mock_core_v21() -> (CoreRPC, thread::JoinHandle<Vec<String>>) {
        mock_core(vec![
            ("getblockchaininfo", blockchain_info("regtest")),
            // Asked once by `get_blockchain_info` itself, once by the v22 gate.
            ("getnetworkinfo", json!({ "version": 210100 })),
            ("getnetworkinfo", json!({ "version": 210100 })),
        ])
    }

    /// The restore's backend probe refuses Core 0.21, so no wallet file is left.
    #[test]
    fn restore_refuses_core_before_v22_without_a_wallet_file() {
        let (core, server) = mock_core_v21();
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("w");
        let err = Wallet::restore_from_mnemonic(
            Zeroizing::new("abandon ".repeat(11) + "about"),
            &path,
            &BackendConfig::CoreRpc(core.config.clone()),
            Default::default(),
            Zeroizing::new("pass".to_string()),
        )
        .expect_err("Core 0.21 must be refused");
        assert!(matches!(err, WalletError::CoreTooOld), "{}", err);
        assert!(!path.exists());
        assert_eq!(
            server.join().unwrap(),
            ["getblockchaininfo", "getnetworkinfo", "getnetworkinfo"]
        );
    }

    /// A new CLI wallet refuses Core 0.21 before its file and sealed seed are written.
    #[test]
    fn init_interactive_refuses_core_before_v22_without_a_wallet_file() {
        let (core, server) = mock_core_v21();
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("w");
        let err = Wallet::init_interactive(
            &path,
            &BackendConfig::CoreRpc(core.config.clone()),
            Some("pass".to_string()),
        )
        .expect_err("Core 0.21 must be refused");
        assert!(matches!(err, WalletError::CoreTooOld), "{}", err);
        assert!(!path.exists());
        assert_eq!(
            server.join().unwrap(),
            ["getblockchaininfo", "getnetworkinfo", "getnetworkinfo"]
        );
    }

    /// Library callers (`MakerServer::init`, `Taker::init`) create wallets
    /// through `load_or_init`; Core 0.21 is refused there too, with no file.
    #[test]
    fn load_or_init_refuses_core_before_v22_without_a_wallet_file() {
        let (core, server) = mock_core_v21();
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("w");
        let err = Wallet::load_or_init(
            &path,
            AnyBlockchain::CoreRPC(core),
            Some("pass".to_string()),
        )
        .expect_err("Core 0.21 must be refused");
        assert!(matches!(err, WalletError::CoreTooOld), "{}", err);
        assert!(!path.exists());
        assert_eq!(
            server.join().unwrap(),
            ["getblockchaininfo", "getnetworkinfo", "getnetworkinfo"]
        );
    }

    /// Loading an existing wallet refuses Core 0.21 before the file is opened,
    /// and leaves the file untouched.
    #[test]
    fn load_or_init_refuses_core_before_v22_for_an_existing_wallet() {
        let (core, server) = mock_core(vec![("getnetworkinfo", json!({ "version": 210100 }))]);
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("w");
        drop(test_wallet(&path));
        let before = std::fs::read(&path).unwrap();
        let err = Wallet::load_or_init(
            &path,
            AnyBlockchain::CoreRPC(core),
            Some("test-password".to_string()),
        )
        .expect_err("Core 0.21 must be refused");
        assert!(matches!(err, WalletError::CoreTooOld), "{}", err);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(server.join().unwrap(), ["getnetworkinfo"]);
    }

    /// The backup's backend probe refuses Core 0.21, so no backup file is left.
    #[test]
    fn backup_refuses_core_before_v22_without_a_backup_file() {
        let (core, server) = mock_core_v21();
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let mut wallet = test_wallet(&dir.path().join("w"));
        wallet.blockchain = AnyBlockchain::CoreRPC(core);
        let path = dir.path().join("backup.json");
        let err = wallet
            .backup(
                &path,
                Zeroizing::new("test-password".to_string()),
                KeyMaterial::new_ephemeral(),
            )
            .expect_err("Core 0.21 must be refused");
        assert!(matches!(err, WalletError::CoreTooOld), "{}", err);
        assert!(!path.exists());
        assert_eq!(
            server.join().unwrap(),
            ["getblockchaininfo", "getnetworkinfo", "getnetworkinfo"]
        );
    }

    #[test]
    fn imported_range_covers_legacy_wallet_without_listdescriptors() {
        let addr = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
        let (core, server) = mock_core(vec![
            (
                "getwalletinfo",
                json!({ "walletname": "w", "descriptors": false }),
            ),
            ("deriveaddresses", json!([addr])),
            (
                "getaddressinfo",
                json!({ "address": addr, "iswatchonly": false }),
            ),
        ]);
        assert!(!core.imported_range_covers("wpkh(xpub/0/*)", 99).unwrap());
        assert_eq!(
            server.join().unwrap(),
            ["getwalletinfo", "deriveaddresses", "getaddressinfo"],
            "a legacy wallet must not reach listdescriptors"
        );
    }

    /// Stands in for Core's ZMQ publisher.
    pub(crate) struct ZmqPublisher {
        socket: zmq::Socket,
        pub(crate) addr: String,
    }

    impl ZmqPublisher {
        pub(crate) fn bind(endpoint: &str) -> Self {
            // XPUB rather than PUB: it reports incoming subscriptions, so a
            // test can wait out the slow-joiner handshake instead of sleeping.
            let socket = zmq::Context::new().socket(zmq::XPUB).unwrap();
            socket.bind(endpoint).unwrap();
            let addr = socket.get_last_endpoint().unwrap().unwrap();
            Self { socket, addr }
        }

        /// Blocks until both topic subscriptions arrive; nothing published
        /// after that is lost to the handshake. `poll` must call into the
        /// subscriber: a SUB socket connects lazily and, after a reconnect,
        /// only re-sends its subscriptions while its owner keeps calling it.
        pub(crate) fn wait_for_subscriber(&self, mut poll: impl FnMut()) {
            self.socket.set_rcvtimeo(50).unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut topics = HashSet::new();
            while topics.len() < 2 {
                assert!(
                    Instant::now() < deadline,
                    "subscriber did not subscribe within 10s"
                );
                poll();
                if let Ok(frame) = self.socket.recv_bytes(0) {
                    if frame.first() == Some(&1) {
                        topics.insert(frame[1..].to_vec());
                    }
                }
            }
        }

        /// Publishes Core's three-frame message: topic, body, LE `u32` sequence.
        pub(crate) fn publish(&self, topic: &str, body: &[u8], sequence: u32) {
            self.send(&[topic.as_bytes(), body, &sequence.to_le_bytes()]);
        }

        pub(crate) fn send(&self, frames: &[&[u8]]) {
            self.socket
                .send_multipart(frames.iter().copied(), 0)
                .unwrap();
        }
    }

    /// A Core backend subscribed to `publisher`. The RPC side is never used.
    fn subscribed_core(publisher: &ZmqPublisher) -> CoreRPC {
        let core = CoreRPC::new(&CoreRpcConfig {
            zmq_addr: publisher.addr.clone(),
            ..CoreRpcConfig::default()
        })
        .unwrap();
        publisher.wait_for_subscriber(|| assert!(core.poll_event().is_none()));
        core
    }

    /// Polls until `messages` notifications have arrived, plus one more poll
    /// to catch a loss flagged by the last of them. Returns the event kinds.
    fn poll_kinds(core: &CoreRPC, messages: usize) -> Vec<&'static str> {
        let kind = |event: &WatchEvent| match event {
            WatchEvent::TxSeen { .. } => "tx",
            WatchEvent::BlockConnected(_) => "block",
            WatchEvent::Missed => "missed",
            WatchEvent::Unreachable => "unreachable",
            WatchEvent::Unfetched(_) => "unfetched",
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut kinds = Vec::new();
        while kinds.iter().filter(|k| **k != "missed").count() < messages {
            assert!(Instant::now() < deadline, "only got {:?}", kinds);
            match core.poll_event() {
                Some(event) => kinds.push(kind(&event)),
                None => thread::sleep(Duration::from_millis(5)),
            }
        }
        kinds.extend(core.poll_event().as_ref().map(kind));
        kinds
    }

    #[test]
    fn zmq_sequence_gap_is_reported() {
        let publisher = ZmqPublisher::bind("tcp://127.0.0.1:*");
        let core = subscribed_core(&publisher);
        for sequence in [0, 1, 3] {
            publisher.publish("rawtx", b"tx", sequence);
        }
        assert_eq!(poll_kinds(&core, 3), ["tx", "tx", "tx", "missed"]);
    }

    #[test]
    fn zmq_sequence_wraparound_is_not_a_gap() {
        let publisher = ZmqPublisher::bind("tcp://127.0.0.1:*");
        let core = subscribed_core(&publisher);
        // The first message only sets the baseline, wherever Core's count is.
        for sequence in [u32::MAX - 1, u32::MAX, 0, 1] {
            publisher.publish("rawtx", b"tx", sequence);
        }
        assert_eq!(poll_kinds(&core, 4), ["tx", "tx", "tx", "tx"]);
    }

    #[test]
    fn zmq_sequence_reset_is_reported() {
        let publisher = ZmqPublisher::bind("tcp://127.0.0.1:*");
        let core = subscribed_core(&publisher);
        // A restarted Core counts from 0 again.
        for sequence in [5, 6, 0] {
            publisher.publish("rawblock", b"block", sequence);
        }
        assert_eq!(poll_kinds(&core, 3), ["block", "block", "block", "missed"]);
    }

    #[test]
    fn zmq_topics_are_sequenced_independently() {
        let publisher = ZmqPublisher::bind("tcp://127.0.0.1:*");
        let core = subscribed_core(&publisher);
        publisher.publish("rawtx", b"tx", 0);
        publisher.publish("rawblock", b"block", 0);
        publisher.publish("rawtx", b"tx", 1);
        publisher.publish("rawblock", b"block", 1);
        publisher.publish("rawtx", b"tx", 2);
        assert_eq!(poll_kinds(&core, 5), ["tx", "block", "tx", "block", "tx"]);

        publisher.publish("rawblock", b"block", 3);
        assert_eq!(poll_kinds(&core, 1), ["block", "missed"]);
    }

    #[test]
    fn zmq_malformed_message_is_reported_as_missed() {
        let publisher = ZmqPublisher::bind("tcp://127.0.0.1:*");
        let core = subscribed_core(&publisher);
        publisher.publish("rawtx", b"tx", 0);
        // No sequence frame, then a sequence frame of the wrong width.
        publisher.send(&[b"rawtx", b"tx"]);
        publisher.send(&[b"rawtx", b"tx", &[1, 0, 0]]);
        publisher.publish("rawtx", b"tx", 1);
        assert_eq!(poll_kinds(&core, 2), ["tx", "missed", "missed", "tx"]);
    }

    #[test]
    fn zmq_publisher_restart_is_reported() {
        let publisher = ZmqPublisher::bind("tcp://127.0.0.1:*");
        let core = subscribed_core(&publisher);
        publisher.publish("rawtx", b"tx", 0);
        publisher.publish("rawtx", b"tx", 1);
        assert_eq!(poll_kinds(&core, 2), ["tx", "tx"]);

        // Core restarts on the same endpoint; libzmq reconnects on its own.
        let addr = publisher.addr.clone();
        drop(publisher);
        let publisher = ZmqPublisher::bind(&addr);
        publisher.wait_for_subscriber(|| assert!(core.poll_event().is_none()));
        publisher.publish("rawtx", b"tx", 0);
        assert_eq!(poll_kinds(&core, 1), ["tx", "missed"]);
    }

    #[test]
    fn zmq_receive_error_is_reported_and_reconnects() {
        let publisher = ZmqPublisher::bind("tcp://127.0.0.1:*");
        let core = subscribed_core(&publisher);
        // The replacement socket re-sends subscriptions the publisher may still
        // hold for the old one; have them reported anyway.
        publisher.socket.set_xpub_verbose(true).unwrap();
        publisher.publish("rawtx", b"tx", 0);
        assert_eq!(poll_kinds(&core, 1), ["tx"]);

        // A PUB socket cannot receive, so the next read fails.
        let broken = zmq::Context::new().socket(zmq::PUB).unwrap();
        core.zmq.state.lock().unwrap().socket = Some(broken);
        assert!(matches!(core.poll_event(), Some(WatchEvent::Missed)));

        // The next poll connects a new socket and reports nothing further.
        publisher.wait_for_subscriber(|| assert!(core.poll_event().is_none()));
        publisher.publish("rawtx", b"tx", 1);
        assert_eq!(poll_kinds(&core, 1), ["tx"]);
    }

    #[test]
    fn estimate_feerate_forwards_target_and_converts() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock core");
        let addr = listener.local_addr().unwrap();

        // Answers one estimate, then Core's "no estimate" shape, on any connection.
        let server = thread::spawn(move || {
            let mut replies = vec![
                (2, json!({ "feerate": 0.0002, "blocks": 2 })),
                (
                    144,
                    json!({ "errors": ["Insufficient data or no feerate found"], "blocks": 0 }),
                ),
            ]
            .into_iter();
            while replies.len() > 0 {
                let (stream, _) = listener.accept().expect("accept core client");
                let mut writer = stream.try_clone().unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                while replies.len() > 0 && reader.read_line(&mut line).unwrap_or(0) > 0 {
                    let mut body_len = 0;
                    while line.trim() != "" {
                        if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                            body_len = n.trim().parse().unwrap();
                        }
                        line.clear();
                        reader.read_line(&mut line).unwrap();
                    }
                    line.clear();
                    let mut body = vec![0; body_len];
                    reader.read_exact(&mut body).unwrap();
                    let request: Value = serde_json::from_slice(&body).unwrap();
                    let (target, result) = replies.next().unwrap();
                    assert_eq!(request["method"], "estimatesmartfee");
                    assert_eq!(request["params"], json!([target]));
                    let reply = json!({ "jsonrpc": "2.0", "id": request["id"], "result": result, "error": null })
                        .to_string();
                    write!(
                        writer,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}",
                        reply.len()
                    )
                    .unwrap();
                    writer.flush().unwrap();
                }
            }
        });

        let core = CoreRPC::new(&CoreRpcConfig {
            url: addr.to_string(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(core.estimate_feerate(FeePriority::Urgent).unwrap(), 20.0);
        let err = format!(
            "{:?}",
            core.estimate_feerate(FeePriority::Economy).unwrap_err()
        );
        assert!(err.contains("Insufficient data"), "{}", err);
        server.join().unwrap();
    }

    /// A tip that moves during the check discards its answer: the check is
    /// retried on the new tip, and a tip that keeps moving reads unproven.
    #[test]
    fn a_spend_is_proven_buried_only_on_one_tip() {
        use bitcoin::hashes::Hash;
        let hash = |n: u8| BlockHash::from_byte_array([n; 32]);
        let run = |tips: &[u8]| {
            let mut tips = tips.iter().map(|n| hash(*n));
            let mut checked = Vec::new();
            let answer = on_one_tip(
                || Ok(tips.next().unwrap()),
                |tip| {
                    checked.push(tip);
                    Ok(true)
                },
            )
            .unwrap();
            (answer, checked)
        };
        assert_eq!(run(&[1, 1]), (true, vec![hash(1)]));
        // A reorg during the first check: the answer comes from the new tip.
        assert_eq!(run(&[1, 2, 2, 2]), (true, vec![hash(1), hash(2)]));
        assert_eq!(
            run(&[1, 2, 3, 4, 5, 6]),
            (false, vec![hash(1), hash(3), hash(5)])
        );
    }

    /// A `getmempoolentry` reply from Core 32.1, which has no
    /// `bip125-replaceable` unless started with `-deprecatedrpc=bip125`.
    fn core_32_mempool_entry() -> Value {
        json!({
            "vsize_adjusted": 141,
            "vsize": 141,
            "vsize_bip141": 141,
            "weight": 561,
            "time": 1796490054,
            "height": 101,
            "descendantcount": 1,
            "descendantsize": 141,
            "ancestorcount": 1,
            "ancestorsize": 141,
            "wtxid": "9886510a1b64a6000f7e502516c247fba5d1f028c4901f062fc35d2dae064dbd",
            "chunkweight": 561,
            "fees": {
                "base": 0.0000141,
                "modified": 0.0000141,
                "ancestor": 0.0000141,
                "descendant": 0.0000141,
                "chunk": 0.0000141
            },
            "depends": [],
            "spentby": [],
            "unbroadcast": true
        })
    }

    /// One `listtransactions` entry from Core 32.1, again without
    /// `bip125-replaceable`.
    fn core_32_send_entry() -> Value {
        json!({
            "address": "bcrt1q4xyzjpe7f5wlvw2ye8eu4kqydd9lpp5q0xcx8s",
            "category": "send",
            "amount": -1.0,
            "label": "",
            "vout": 0,
            "fee": -0.0000141,
            "confirmations": 0,
            "trusted": true,
            "txid": "4eeb7c42e84bd51a7814b1cee71e880f2203068a7923786a2f433d344ac44870",
            "wtxid": "9886510a1b64a6000f7e502516c247fba5d1f028c4901f062fc35d2dae064dbd",
            "alternate_wtxids": [],
            "walletconflicts": [],
            "mempoolconflicts": [],
            "time": 1796490054,
            "timereceived": 1796490054,
            "abandoned": false
        })
    }

    /// An unconfirmed tx in Core 32's mempool is known, not an error.
    #[test]
    fn a_core_32_mempool_entry_counts_as_known() {
        use crate::watch_tower::watcher::tests::mock_core_rpc;
        use bitcoin::{consensus::encode::serialize_hex, TxIn};
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: Vec::new(),
        };
        let txid = tx.compute_txid();
        let (url, calls) = mock_core_rpc(move |method, _| match method {
            // No blockhash: the tx is unconfirmed.
            "getrawtransaction" => Ok(json!({
                "hex": serialize_hex(&tx),
                "txid": tx.compute_txid(),
                "hash": tx.compute_wtxid(),
                "size": tx.total_size(),
                "vsize": tx.vsize(),
                "version": 2,
                "locktime": 0,
                "vin": [{ "txid": tx.input[0].previous_output.txid, "vout": 0, "sequence": tx.input[0].sequence.0 }],
                "vout": [],
            })),
            "getmempoolentry" => Ok(core_32_mempool_entry()),
            other => Err(json!({ "code": -32601, "message": format!("unexpected {other}") })),
        });
        let core = CoreRPC::new(&CoreRpcConfig {
            url,
            ..Default::default()
        })
        .unwrap();
        assert!(!core.is_tx_unknown(&txid).unwrap());
        assert_eq!(
            *calls.lock().unwrap(),
            ["getrawtransaction", "getmempoolentry"]
        );
    }

    /// Core 32's `listtransactions` entries parse, with the missing
    /// `bip125-replaceable` read as "unknown"; an older Core's value is kept.
    #[test]
    fn core_32_listtransactions_entries_parse() {
        use crate::watch_tower::watcher::tests::mock_core_rpc;
        use bitcoind::bitcoincore_rpc::json::{
            Bip125Replaceable, GetTransactionResultDetailCategory,
        };
        let params = Arc::new(Mutex::new(Value::Null));
        let seen = params.clone();
        let (url, _) = mock_core_rpc(move |method, args| match method {
            "listtransactions" => {
                *seen.lock().unwrap() = args.clone();
                let mut core_28 = core_32_send_entry();
                core_28["bip125-replaceable"] = json!("yes");
                Ok(json!([core_32_send_entry(), core_28]))
            }
            other => Err(json!({ "code": -32601, "message": format!("unexpected {other}") })),
        });
        let core = CoreRPC::new(&CoreRpcConfig {
            url,
            ..Default::default()
        })
        .unwrap();
        let entries = core
            .list_transactions(None, Some(1000), None, Some(true))
            .unwrap();
        assert_eq!(*params.lock().unwrap(), json!(["*", 1000, 0, true]));
        let replaceable: Vec<_> = entries
            .iter()
            .map(|entry| entry.info.bip125_replaceable)
            .collect();
        assert_eq!(
            replaceable,
            [Bip125Replaceable::Unknown, Bip125Replaceable::Yes]
        );
        assert!(matches!(
            entries[0].detail.category,
            GetTransactionResultDetailCategory::Send
        ));
    }
}
