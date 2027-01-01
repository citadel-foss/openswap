//! Electrum-protocol backend.
//!
//! Electrum servers index chain data by scripthash and have no server-side
//! wallet. This backend fakes the wallet-style queries the rest of the codebase
//! expects (UTXO listing, descriptor expansion, block-hash lookups) using local
//! maps, and drives the watchtower notification stream via
//! `blockchain.headers.subscribe` + per-script `scripthash.subscribe`. Coin
//! locking is handled wallet-side, not here.

use std::{
    borrow::Borrow,
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use bitcoin::{
    address::NetworkUnchecked,
    bip32::{ChildNumber, Xpub},
    block::Header,
    blockdata::constants::COINBASE_MATURITY,
    consensus::encode::serialize,
    hashes::Hash,
    hex::DisplayHex,
    Address, BlockHash, CompressedPublicKey, Network, OutPoint, Script, ScriptBuf, SignedAmount,
    Transaction, Txid,
};
use bitcoind::bitcoincore_rpc::json::{
    Bip125Replaceable, GetBlockchainInfoResult, GetRawTransactionResult,
    GetTransactionResultDetail, GetTransactionResultDetailCategory as Category, GetTxOutResult,
    ListTransactionResult, ListUnspentResultEntry, WalletTxInfo,
};
use electrum_client::{
    Batch, ClientType, Config as ClientConfig, ConfigBuilder, ElectrumApi, GetHistoryRes,
    HeaderNotification, Param, ScriptStatus, ServerFeaturesRes, Socks5Config, ToElectrumScriptHash,
};
use serde_json::{json, Value};

use super::{
    network_from_electrum_genesis, BlockRef, Blockchain, FeePriority, HdOrigin, WatchEvent,
};
use crate::{lock_debug, wallet::error::WalletError};

/// Configuration for connecting to an Electrum-protocol server.
///
/// Electrum has no server-side wallet, so there is no wallet name here — the
/// on-disk wallet file name comes from the wallet path, not the backend.
#[derive(Debug, Clone)]
pub struct ElectrumConfig {
    /// Electrum server endpoint (e.g. `"tcp://localhost:50001"` or
    /// `"ssl://electrum.example.org:50002"`).
    pub url: String,
    /// SOCKS5 proxy to reach the server through, e.g. `"127.0.0.1:9050"` for Tor.
    /// Works for onion and clearnet servers alike. `None` connects directly, which
    /// cannot reach an onion address at all.
    pub socks5: Option<String>,
    /// Socket read timeout in seconds. `None` picks 30s direct and 120s through a
    /// proxy, since a slow large response over Tor must not be mistaken for a
    /// dead connection.
    pub timeout: Option<u8>,
    /// Seconds between notification pings. `None` picks 1s direct and 10s through
    /// a proxy, where each ping costs a circuit round-trip.
    pub poll_interval_secs: Option<u64>,
    /// Reconnect attempts after a transport failure before giving up. A dropped
    /// Tor circuit should not abort a swap.
    pub max_retries: u8,
}

impl Default for ElectrumConfig {
    fn default() -> Self {
        Self {
            url: "tcp://<your-electrum-server>:<port>".to_string(),
            socks5: None,
            timeout: None,
            poll_interval_secs: None,
            max_retries: 3,
        }
    }
}

/// Ping cadence on a direct connection.
pub const PING_INTERVAL_DIRECT: Duration = Duration::from_secs(1);
/// Ping cadence through a proxy. A Tor round-trip costs far more than a local
/// one, and every consumer of watchtower latency reacts on a block timescale.
pub const PING_INTERVAL_PROXIED: Duration = Duration::from_secs(10);
/// Read timeout for a direct connection.
pub const READ_TIMEOUT_DIRECT_SECS: u8 = 30;
/// Read timeout through a proxy. Generous on purpose: a large batched response
/// over a congested circuit must not be mistaken for a dead transport, or we
/// reconnect when we should have waited.
pub const READ_TIMEOUT_PROXIED_SECS: u8 = 120;
/// Read timeout for the watchtower's own direct connection. Much shorter than
/// [`READ_TIMEOUT_DIRECT_SECS`]: a wedged read there sits ahead of preimage
/// answers, and the watcher retries a failed call on its own tick.
pub const WATCHER_READ_TIMEOUT_DIRECT_SECS: u8 = 5;

/// Wait before reconnecting after the server says we are over its rate limit.
/// The ordinary 1s/2s/4s backoff would only feed the limit it tripped.
const RATE_LIMIT_BACKOFF: Duration = Duration::from_secs(30);
/// How long a script's history or unspent list is reused. Covers one recovery
/// pass asking about the same contract several times, while a mempool change
/// still shows on the next poll.
pub(crate) const SCRIPT_CACHE_TTL: Duration = Duration::from_secs(3);
/// How long a tip read serves confirmation counts without asking again.
const TIP_CACHE_TTL: Duration = Duration::from_secs(3);
/// Headers at least this far below the tip are cached for the current tip.
const HEADER_CACHE_DEPTH: u64 = 6;
/// Cached transactions kept before the cache is emptied and refilled.
const TX_CACHE_CAP: usize = 1000;

/// Request labels for the per-method counters, named after the protocol method.
const TX_GET: &str = "blockchain.transaction.get";
const GET_HISTORY: &str = "blockchain.scripthash.get_history";
#[cfg(feature = "lightning")]
const GET_MEMPOOL: &str = "blockchain.scripthash.get_mempool";
const SUBSCRIBE: &str = "blockchain.scripthash.subscribe";
const HEADERS_SUBSCRIBE: &str = "blockchain.headers.subscribe";
const BLOCK_HEADER: &str = "blockchain.block.header";
const LIST_UNSPENT: &str = "blockchain.scripthash.listunspent";
const BROADCAST: &str = "blockchain.transaction.broadcast";
const ESTIMATE_FEE: &str = "blockchain.estimatefee";
const PING: &str = "server.ping";
/// Reads of already-received notifications. They never touch the socket, so
/// they are not counted.
const LOCAL: &str = "local";

/// The `host:port` a side connection for `cfg` connects to first: the
/// SOCKS5 proxy when there is one, else the server. `None` for an onion
/// server with no proxy, which has nothing to look up.
#[cfg(feature = "lightning")]
fn side_address(cfg: &ElectrumConfig) -> Option<String> {
    if let Some(proxy) = &cfg.socks5 {
        return Some(proxy.clone());
    }
    if url_host(&cfg.url).ends_with(".onion") {
        return None;
    }
    let target = cfg
        .url
        .strip_prefix("ssl://")
        .or_else(|| cfg.url.strip_prefix("tcp://"))
        .unwrap_or(&cfg.url);
    Some(target.to_string())
}

/// Host portion of an Electrum URL, without scheme or port.
fn url_host(url: &str) -> &str {
    let no_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    no_scheme
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(no_scheme)
}

/// Notification ping cadence for a config: explicit override, else derived from
/// whether a proxy is in play.
fn derive_ping_interval(cfg: &ElectrumConfig) -> Duration {
    cfg.poll_interval_secs
        .map(Duration::from_secs)
        .unwrap_or(if cfg.socks5.is_some() {
            PING_INTERVAL_PROXIED
        } else {
            PING_INTERVAL_DIRECT
        })
}

/// Socket read timeout for a config, in seconds. Proxied connections get a much
/// longer one; see [`READ_TIMEOUT_PROXIED_SECS`].
fn derive_timeout_secs(cfg: &ElectrumConfig) -> u8 {
    cfg.timeout.unwrap_or(if cfg.socks5.is_some() {
        READ_TIMEOUT_PROXIED_SECS
    } else {
        READ_TIMEOUT_DIRECT_SECS
    })
}

/// Build the `electrum_client` config from ours.
fn client_config(cfg: &ElectrumConfig) -> ClientConfig {
    let is_onion = url_host(&cfg.url).ends_with(".onion");
    ConfigBuilder::new()
        .socks5(cfg.socks5.as_deref().map(Socks5Config::new))
        .timeout(Some(derive_timeout_secs(cfg)))
        // A hidden-service name has no certificate to validate against.
        .validate_domain(!is_onion)
        .build()
}

/// One Electrum connection, used without `electrum_client::Client`'s retry
/// wrapper.
///
/// That wrapper's retry rebuilds the connection and then returns `Ok`, hiding
/// that every server-side script subscription was dropped. With `retry(0)` it
/// instead replaces every error except `Protocol` and `AlreadySubscribed` with
/// an empty `AllAttemptsErrored`, so the root cause is lost. Reconnection is
/// handled by [`Electrum::call`], which knows what to re-arm.
struct ElectrumClient(Transport);

/// How an [`ElectrumClient`] reaches its server.
enum Transport {
    /// One of `electrum_client`'s own connections.
    Lib(ClientType),
    /// A side connection whose every read and write ends by a deadline and
    /// whose replies are capped in size. See [`side`].
    #[cfg(feature = "lightning")]
    Guarded(electrum_client::raw_client::RawClient<side::GuardedStream>),
}

macro_rules! raw {
    ($client:expr, $method:ident($($arg:expr),*)) => {
        match &$client.0 {
            Transport::Lib(ClientType::TCP(c)) => c.$method($($arg),*),
            Transport::Lib(ClientType::SSL(c)) => c.$method($($arg),*),
            Transport::Lib(ClientType::Socks5(c)) => c.$method($($arg),*),
            #[cfg(feature = "lightning")]
            Transport::Guarded(c) => c.$method($($arg),*),
        }
    };
}

impl ElectrumClient {
    fn from_config(url: &str, config: ClientConfig) -> Result<Self, electrum_client::Error> {
        ClientType::from_config(url, &config).map(|client| Self(Transport::Lib(client)))
    }

    fn raw_call(
        &self,
        method: &str,
        params: impl IntoIterator<Item = Param>,
    ) -> Result<Value, electrum_client::Error> {
        raw!(self, raw_call(method, params))
    }

    fn batch_call(&self, batch: &Batch) -> Result<Vec<Value>, electrum_client::Error> {
        raw!(self, batch_call(batch))
    }

    fn server_features(&self) -> Result<ServerFeaturesRes, electrum_client::Error> {
        raw!(self, server_features())
    }

    fn ping(&self) -> Result<(), electrum_client::Error> {
        raw!(self, ping())
    }

    fn block_header(&self, height: usize) -> Result<Header, electrum_client::Error> {
        raw!(self, block_header(height))
    }

    fn block_headers_subscribe(&self) -> Result<HeaderNotification, electrum_client::Error> {
        raw!(self, block_headers_subscribe())
    }

    fn block_headers_pop(&self) -> Result<Option<HeaderNotification>, electrum_client::Error> {
        raw!(self, block_headers_pop())
    }

    fn estimate_fee(&self, blocks: usize) -> Result<f64, electrum_client::Error> {
        raw!(self, estimate_fee(blocks))
    }

    fn script_subscribe(
        &self,
        script: &Script,
    ) -> Result<Option<ScriptStatus>, electrum_client::Error> {
        raw!(self, script_subscribe(script))
    }

    fn batch_script_subscribe<'s, I>(
        &self,
        scripts: I,
    ) -> Result<Vec<Option<ScriptStatus>>, electrum_client::Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'s Script>,
    {
        raw!(self, batch_script_subscribe(scripts))
    }

    fn script_pop(&self, script: &Script) -> Result<Option<ScriptStatus>, electrum_client::Error> {
        raw!(self, script_pop(script))
    }

    fn script_get_history(
        &self,
        script: &Script,
    ) -> Result<Vec<GetHistoryRes>, electrum_client::Error> {
        raw!(self, script_get_history(script))
    }

    fn batch_script_get_history<'s, I>(
        &self,
        scripts: I,
    ) -> Result<Vec<Vec<GetHistoryRes>>, electrum_client::Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'s Script>,
    {
        raw!(self, batch_script_get_history(scripts))
    }

    fn transaction_get(&self, txid: &Txid) -> Result<Transaction, electrum_client::Error> {
        raw!(self, transaction_get(txid))
    }

    fn batch_transaction_get<'t, I>(
        &self,
        txids: I,
    ) -> Result<Vec<Transaction>, electrum_client::Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'t Txid>,
    {
        raw!(self, batch_transaction_get(txids))
    }

    fn transaction_broadcast(&self, tx: &Transaction) -> Result<Txid, electrum_client::Error> {
        raw!(self, transaction_broadcast(tx))
    }
}

/// How long to wait before retry `attempt` (1-based): 1s, 2s, 4s, then capped.
/// A Tor circuit needs a moment to rebuild, so the first retry is not immediate.
fn retry_backoff(attempt: u8) -> Duration {
    Duration::from_secs(1 << (attempt - 1).min(5))
}

/// How long a script refused `refusals` times running waits before the
/// connection is recycled to retry it. The first refusal may be the stale
/// record of an earlier failure, so it is retried at once.
fn refusal_backoff(refusals: u8) -> Duration {
    match refusals {
        0 | 1 => Duration::ZERO,
        n => retry_backoff(n - 1),
    }
}

/// True for errors that mean the request was answered, not that the transport
/// failed. Reconnecting cannot help these. `NotSubscribed` is included because
/// it is local client state, and after a rebuild it means "re-arm", not "retry".
/// An answer that does not decode as hex or a bitcoin type is terminal too. A
/// JSON error never is: the client also raises one for a notification it could
/// not decode while reading another reply, and only a reconnect re-reads what
/// that notification carried.
fn is_terminal(e: &electrum_client::Error) -> bool {
    !is_rate_limited(e)
        && matches!(
            e,
            electrum_client::Error::Protocol(_)
                | electrum_client::Error::AlreadySubscribed(_)
                | electrum_client::Error::NotSubscribed(_)
                | electrum_client::Error::InvalidResponse(_)
                | electrum_client::Error::Hex(_)
                | electrum_client::Error::Bitcoin(_)
        )
}

/// True for a protocol error saying we sent too much. ElectrumX-family servers
/// report "excessive resource usage"; others word it as a rate limit. Waiting
/// helps these, so they are retried after [`RATE_LIMIT_BACKOFF`].
fn is_rate_limited(e: &electrum_client::Error) -> bool {
    matches!(e, electrum_client::Error::Protocol(v) if {
        let message = v
            .get("message")
            .and_then(serde_json::Value::as_str)
            .or_else(|| v.as_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        message.contains("excessive resource usage")
            || message.contains("rate limit")
            || message.contains("too many requests")
    })
}

/// Wait before retry `attempt` after error `last`.
fn backoff_after(attempt: u8, last: &electrum_client::Error) -> Duration {
    if is_rate_limited(last) {
        RATE_LIMIT_BACKOFF
    } else {
        retry_backoff(attempt)
    }
}

/// True only for protocol errors that explicitly say the transaction is
/// unknown. Electrs and Fulcrum usually use bitcoind's wording, while some
/// servers return the shorter "missing transaction" message.
fn is_unknown_txid(e: &electrum_client::Error) -> bool {
    matches!(e, electrum_client::Error::Protocol(v) if {
        let message = v
            .get("message")
            .and_then(serde_json::Value::as_str)
            .or_else(|| v.as_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        message.contains("no such mempool or blockchain transaction")
            || message.contains("missing transaction")
    })
}

/// `scripthash.listunspent` entry with a signed height. The crate's own type
/// uses `usize`, which fails to parse the `-1` ElectrumX-family servers report
/// for a mempool UTXO with unconfirmed parents. `<= 0` means unconfirmed.
#[derive(Debug, Clone, serde::Deserialize)]
struct UnspentRes {
    height: i64,
    tx_hash: Txid,
    tx_pos: u32,
    value: u64,
}

/// `scripthash.listunspent` through [`UnspentRes`] instead of the crate type.
fn script_list_unspent_signed(
    c: &ElectrumClient,
    spk: &Script,
) -> Result<Vec<UnspentRes>, electrum_client::Error> {
    let hash = spk.to_electrum_scripthash();
    let params = vec![Param::String(hash.to_lower_hex_string())];
    let raw = c.raw_call("blockchain.scripthash.listunspent", params)?;
    serde_json::from_value(raw).map_err(electrum_client::Error::JSON)
}

/// Batched `scripthash.listunspent` through [`UnspentRes`], one result vector
/// per input script, in order.
fn batch_list_unspent_signed(
    c: &ElectrumClient,
    scripts: &[ScriptBuf],
) -> Result<Vec<Vec<UnspentRes>>, electrum_client::Error> {
    let mut batch = Batch::default();
    for spk in scripts {
        let hash = spk.to_electrum_scripthash();
        batch.raw(
            "blockchain.scripthash.listunspent".to_string(),
            vec![Param::String(hash.to_lower_hex_string())],
        );
    }
    c.batch_call(&batch)?
        .into_iter()
        .map(|v| serde_json::from_value(v).map_err(electrum_client::Error::JSON))
        .collect()
}

/// One script's subscription: the watched outpoints keeping it armed (the set size
/// *is* the refcount) and the txids already surfaced for dedup.
#[derive(Debug, Default)]
struct Subscription {
    watchers: HashSet<OutPoint>,
    /// Append-only — a tx reorged out is never retracted, so an event's `in_block`
    /// can go stale. The registry re-checks that; this set is not the safety net.
    seen: HashSet<Txid>,
}

/// Notification state for the watchtower and the wallet sync, mutated through a
/// `Mutex` so the backend stays `Sync` while exposing `&self` methods.
#[derive(Debug, Default)]
struct NotifierState {
    /// Highest header height seen, so duplicate tip notifications are ignored.
    last_height: i64,
    /// Hash at `last_height`, so a same-height replacement is not dropped.
    last_hash: Option<BlockHash>,
    /// Live subscription per scriptPubKey. An entry exists only once its history
    /// has been replayed, which is what lets `retry_subscribes` spot the gap.
    subscriptions: HashMap<ScriptBuf, Subscription>,
    /// Failed `transaction.get` tries per txid. Past `max_retries` we stop
    /// re-reading that txid's script on every tick, which would otherwise
    /// cycle forever. The txid stays unseen, so the next read still fetches it.
    fetch_attempts: HashMap<Txid, u8>,
    /// Scripts whose history still needs re-reading after a failed tx fetch. The
    /// server only notifies on status changes, so nothing else would revisit them.
    dirty: HashSet<ScriptBuf>,
    /// Scripts whose history failure has already been warned about.
    history_failures: HashSet<ScriptBuf>,
    /// Last recycle warning's reason, error category, and time. Only logs are throttled.
    recycle_warning: Option<(
        &'static str,
        std::mem::Discriminant<electrum_client::Error>,
        Instant,
    )>,
    /// Last reported (blind, total) outpoint counts for backend-known subscriptions.
    blind_counts: Option<(usize, usize)>,
    /// Events buffered between `poll_event` calls (one notification can yield
    /// many new transactions; we hand them back one at a time).
    pending: VecDeque<WatchEvent>,
    /// Last time the socket was pumped with a real RPC (see `poll_event`).
    last_ping: Option<std::time::Instant>,
    /// Scripts whose subscribe failed on this connection. electrum-client
    /// records a script before asking the server and keeps the record when
    /// that fails, so its `AlreadySubscribed` for one of these is no
    /// subscription. Cleared when the connection is recycled.
    failed_arms: HashSet<ScriptBuf>,
    /// Refusals running per script, and when the connection may next be
    /// recycled to retry it. Kept across connections, dropped once it arms.
    refusals: HashMap<ScriptBuf, (u8, Instant)>,
    /// Wallet scripts subscribed on this connection, with their last `listunspent`
    /// answer, or `None` once an alert says their coins changed.
    wallet_scripts: HashMap<ScriptBuf, Option<Vec<UnspentRes>>>,
    /// `reconnects` when `wallet_scripts` was armed. A rebuilt socket holds none of them.
    wallet_connection: u64,
}

impl NotifierState {
    fn log_blind_watches(&mut self, needs_rearm: bool) {
        let total: usize = self
            .subscriptions
            .values()
            .map(|sub| sub.watchers.len())
            .sum();
        let blind: usize = self
            .subscriptions
            .iter()
            .filter(|(spk, _)| needs_rearm || self.dirty.contains(*spk))
            .map(|(_, sub)| sub.watchers.len())
            .sum();
        if self.blind_counts != Some((blind, total)) {
            if blind > 0 {
                log::warn!("{blind} of {total} watches blind (backend-known subscriptions)");
            } else if self.blind_counts.is_some_and(|(previous, _)| previous > 0) {
                log::info!("{blind} of {total} watches blind (backend-known subscriptions)");
            }
            self.blind_counts = (total > 0).then_some((blind, total));
        }
    }
}

/// Answers kept so the same question is not sent twice. Public servers
/// rate-limit hard, and one recovery pass asks about the same contract script
/// and transactions several times over.
///
/// Transactions are immutable under their txid. Headers are kept only while
/// the tip is unchanged. Script answers can change with any mempool update,
/// so they last [`SCRIPT_CACHE_TTL`], and are dropped on a new tip and after
/// our own broadcast. The watcher's reads bypass this: a
/// subscription replay must see the server's current answer.
#[derive(Debug, Default)]
struct Cache {
    txs: HashMap<Txid, Transaction>,
    headers: HashMap<u64, Header>,
    /// Last tip read from the server, and when.
    tip: Option<(u64, BlockHash, Instant)>,
    /// Prevent a read started before a tip change or broadcast from putting
    /// its old answer back after the script cache was cleared.
    script_generation: u64,
    histories: HashMap<ScriptBuf, (Instant, Vec<GetHistoryRes>)>,
    unspents: HashMap<ScriptBuf, (Instant, Vec<UnspentRes>)>,
}

impl Cache {
    /// A changed tip drops chain-dependent answers, including same-height
    /// replacements and deep reorgs.
    fn note_tip(&mut self, height: u64, hash: BlockHash) {
        if let Some((last_height, last_hash, _)) = self.tip {
            if height != last_height || hash != last_hash {
                self.forget_scripts();
                self.headers.clear();
            }
        }
        self.tip = Some((height, hash, Instant::now()));
    }

    fn forget_scripts(&mut self) {
        self.script_generation = self.script_generation.wrapping_add(1);
        self.histories.clear();
        self.unspents.clear();
    }

    fn insert_tx(&mut self, txid: Txid, tx: Transaction) {
        if self.txs.len() >= TX_CACHE_CAP {
            self.txs.clear();
        }
        self.txs.insert(txid, tx);
    }
}

/// A cached script answer, if still within [`SCRIPT_CACHE_TTL`].
fn fresh<T: Clone>(entry: Option<&(Instant, T)>) -> Option<T> {
    entry
        .filter(|(at, _)| at.elapsed() < SCRIPT_CACHE_TTL)
        .map(|(_, v)| v.clone())
}

/// Electrum-protocol backend. One owned connection serves both the wallet's
/// queries and the watchtower's notifications for a given consumer.
pub struct Electrum {
    /// Held for the process lifetime and reused by every call. Calls are
    /// serialized because `electrum_client::RawClient` can strand a concurrent
    /// caller on its response channel if that caller loses the reader-lock race.
    /// The mutex also lets [`Electrum::call`] replace a dead connection in place.
    inner: Mutex<ElectrumClient>,
    /// Connection config, retained so a fresh independent connection can be
    /// built via [`Electrum::reconnect`] (the watchtower needs its own).
    config: ElectrumConfig,
    /// Ping cadence for `poll_event`, resolved from the config at construction.
    ping_interval: Duration,
    /// Set when a call's connection fails or `call` rebuilds the client.
    /// Neither a dead nor a fresh socket carries the server-side script
    /// subscriptions, so `poll_event` must re-arm them.
    needs_rearm: AtomicBool,
    /// Set after the final watcher for a script is removed, or when a
    /// subscribe failed with its connection. Recycling the connection clears
    /// electrum-client's unsafe-to-unsubscribe local state.
    subscription_reset_pending: AtomicBool,
    /// Times the transport was rebuilt for failure recovery or subscription cleanup.
    /// A change tells `list_unspent` its subscriptions are gone. Tests use it to
    /// prove ordinary sync and watch calls reuse the connection.
    reconnects: AtomicU64,
    /// Scripts the wallet asked us to track (Core's server-side wallet equivalent).
    watched: Mutex<HashSet<ScriptBuf>>,
    /// HD-origin hint per watched script, for UTXO classification without a descriptor.
    hd_paths: Mutex<HashMap<ScriptBuf, HdOrigin>>,
    /// Network derived from the server's reported genesis hash.
    network: bitcoin::Network,
    // Unit tests can exercise rejection with ordinary on-chain values.
    #[cfg(test)]
    history_output_limit: bitcoin::Amount,
    /// Watchtower notification bookkeeping.
    notifier: Mutex<NotifierState>,
    /// Set by the owner on shutdown so a retry loop stuck in backoff aborts
    /// instead of stalling the join.
    shutdown: Arc<AtomicBool>,
    /// Answers reused instead of asked again; see [`Cache`].
    cache: Mutex<Cache>,
    /// Requests sent per protocol method, logged when the connection drops.
    requests: Mutex<HashMap<&'static str, u64>>,
}

impl Drop for Electrum {
    fn drop(&mut self) {
        let requests = self.requests.get_mut().unwrap_or_else(|e| e.into_inner());
        if requests.is_empty() {
            return;
        }
        let mut counts: Vec<_> = requests.iter().collect();
        counts.sort();
        let total: u64 = counts.iter().map(|(_, n)| **n).sum();
        log::debug!("electrum connection sent {total} request(s): {counts:?}");
    }
}

impl std::fmt::Debug for Electrum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Electrum")
            .field("network", &self.network)
            .finish()
    }
}

impl Electrum {
    /// The transaction under `txid`, from the cache when we have fetched it
    /// before. Only a tx that hashes to the txid asked for is returned or kept.
    pub(crate) fn transaction_get_validating(
        &self,
        txid: &Txid,
    ) -> Result<Transaction, WalletError> {
        if let Some(tx) = self.cache().txs.get(txid) {
            return Ok(tx.clone());
        }
        self.transaction_get_live(txid)
    }

    /// Presence-sensitive callers must ask the server even if we still have
    /// the bytes: a mempool transaction can be evicted while its txid stays
    /// cached locally.
    fn transaction_get_live(&self, txid: &Txid) -> Result<Transaction, WalletError> {
        let tx = self.call(TX_GET, |c| c.transaction_get(txid))?;
        check_txid(&tx, txid)?;
        self.cache().insert_tx(*txid, tx.clone());
        Ok(tx)
    }

    /// Fetch every txid not yet cached in batched round-trips, so the
    /// per-tx reads that follow are answered locally.
    fn prefetch_transactions(&self, txids: &[Txid]) -> Result<(), WalletError> {
        const TX_BATCH: usize = 100;
        let missing: Vec<Txid> = {
            let cache = self.cache();
            let mut seen = HashSet::new();
            txids
                .iter()
                .filter(|txid| !cache.txs.contains_key(*txid) && seen.insert(**txid))
                .copied()
                .collect()
        };
        for chunk in missing.chunks(TX_BATCH) {
            let txs = self.call(TX_GET, |c| c.batch_transaction_get(chunk.iter()))?;
            if txs.len() != chunk.len() {
                return Err(electrum_err(format!(
                    "electrum: asked for {} transactions, got {}",
                    chunk.len(),
                    txs.len()
                )));
            }
            for (txid, tx) in chunk.iter().zip(&txs) {
                check_txid(tx, txid)?;
            }
            let mut cache = self.cache();
            for (txid, tx) in chunk.iter().zip(txs) {
                cache.insert_tx(*txid, tx);
            }
        }
        Ok(())
    }

    /// `scripthash.get_history`, reused for [`SCRIPT_CACHE_TTL`]. Not for the
    /// watcher, whose replays must see the server's current answer.
    fn history(&self, script: &Script) -> Result<Vec<GetHistoryRes>, WalletError> {
        let generation = {
            let cache = self.cache();
            if let Some(hist) = fresh(cache.histories.get(script)) {
                return Ok(hist);
            }
            cache.script_generation
        };
        let hist = self.call(GET_HISTORY, |c| c.script_get_history(script))?;
        let mut cache = self.cache();
        if cache.script_generation == generation {
            cache
                .histories
                .insert(script.to_owned(), (Instant::now(), hist.clone()));
        }
        Ok(hist)
    }

    /// `scripthash.listunspent`, reused for [`SCRIPT_CACHE_TTL`].
    fn unspent(&self, script: &Script) -> Result<Vec<UnspentRes>, WalletError> {
        let generation = {
            let cache = self.cache();
            if let Some(entries) = fresh(cache.unspents.get(script)) {
                return Ok(entries);
            }
            cache.script_generation
        };
        let entries = self.call(LIST_UNSPENT, |c| script_list_unspent_signed(c, script))?;
        let mut cache = self.cache();
        if cache.script_generation == generation {
            cache
                .unspents
                .insert(script.to_owned(), (Instant::now(), entries.clone()));
        }
        Ok(entries)
    }

    /// The server's tip, asked fresh.
    fn tip(&self) -> Result<electrum_client::HeaderNotification, WalletError> {
        let tip = self.call(HEADERS_SUBSCRIBE, |c| c.block_headers_subscribe())?;
        self.cache()
            .note_tip(tip.height as u64, tip.header.block_hash());
        Ok(tip)
    }

    /// The tip height, reusing a read from the last [`TIP_CACHE_TTL`] that
    /// already reaches `mined`. Only for confirmation counts; `get_block_count`
    /// always asks. A script answer read after the cached tip can name a newer
    /// block, so a tip below it is read again.
    fn recent_tip_height(&self, mined: u64) -> Result<u64, WalletError> {
        if let Some((height, _, at)) = self.cache().tip {
            if at.elapsed() < TIP_CACHE_TTL && height >= mined {
                return Ok(height);
            }
        }
        Ok(self.tip()?.height as u64)
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        lock_debug!(self.cache.lock()).unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn spending_transaction(
        &self,
        outpoint: &OutPoint,
        script: &Script,
        expected_txid: Option<&Txid>,
    ) -> Result<Option<Transaction>, WalletError> {
        if let Some(txid) = expected_txid {
            let tx = match self.transaction_get_validating(txid) {
                Ok(tx) => tx,
                Err(WalletError::Electrum(ref e)) if is_unknown_txid(e) => return Ok(None),
                Err(e) => return Err(e),
            };
            return Ok(tx
                .input
                .iter()
                .any(|input| input.previous_output == *outpoint)
                .then_some(tx));
        }
        self.spender_in(self.history(script)?, outpoint)
    }

    /// [`Self::spending_transaction`] from the server's current history, not
    /// the cache. The watcher asks this in place of a subscription that is not
    /// armed, so a spend made since the last read must show.
    pub(crate) fn live_spending_transaction(
        &self,
        outpoint: &OutPoint,
        script: &Script,
    ) -> Result<Option<Transaction>, WalletError> {
        let history = self.call(GET_HISTORY, |c| c.script_get_history(script))?;
        self.spender_in(history, outpoint)
    }

    /// Settings for a separate short-lived connection to the same server,
    /// sharing this backend's shutdown flag: every read on it gives up after a
    /// few seconds, longer through a proxy, and nothing is retried. For a
    /// lookup that must not hold the wallet's lock while it waits on the server.
    #[cfg(feature = "lightning")]
    pub(crate) fn side_connection_config(&self) -> (ElectrumConfig, Arc<AtomicBool>) {
        let mut config = self.config.clone();
        config.timeout = Some(if config.socks5.is_some() { 15 } else { 5 });
        config.max_retries = 0;
        (config, self.shutdown.clone())
    }

    /// Fees of mempool transaction `txid` and of every mempool transaction
    /// spending from it: what a replacement of `txid` has to pay above. Read
    /// on a separate connection built from `config`, on a thread of its own,
    /// and the whole answer, name lookup and connection setup included, is
    /// given at most `budget`. Every read and write on it also ends by then
    /// and its replies are capped in size (see [`side`]), so a server that
    /// trickles or pads its reply cannot hold the thread past the budget.
    /// Names are looked up first, one lookup per name at a time, before the
    /// read counts as running, so a hung lookup holds that thread, not a read.
    /// The family comes from the server's mempool entries per script, or full
    /// histories without that call, and each fee is worked out from the
    /// transaction's inputs and outputs, not taken from the server.
    /// Returns the family's fee and `txid`'s own. `None` when `txid` is not
    /// in the mempool. The own fee is read first: a family no replacement
    /// could evict, or one too slow to read, comes back as `None` beside it,
    /// so a partial sum is never taken for the whole. It is an error only
    /// when the own fee was not read either. One read of each `txid` runs at
    /// a time, and two in all: while a thread a caller gave up on is still
    /// finishing, a caller beyond that gets an error, not another thread.
    #[cfg(feature = "lightning")]
    pub(crate) fn package_fee_on_side_connection(
        config: ElectrumConfig,
        shutdown: Arc<AtomicBool>,
        txid: Txid,
        budget: Duration,
    ) -> Result<Option<(Option<bitcoin::Amount>, bitcoin::Amount)>, WalletError> {
        static RUNNING: std::sync::Mutex<Vec<Txid>> = std::sync::Mutex::new(Vec::new());
        struct Running(Txid);
        impl Drop for Running {
            fn drop(&mut self) {
                let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
                running.retain(|txid| *txid != self.0);
            }
        }
        // A server that keeps reads alive can hold at most this many threads
        // and connections.
        const MAX_RUNNING: usize = 2;
        let refused = |running: &Vec<Txid>| -> Result<(), WalletError> {
            if running.contains(&txid) {
                return Err(electrum_err(format!(
                    "electrum: an earlier read of what spends from {txid} is still running"
                )));
            }
            if running.len() >= MAX_RUNNING {
                return Err(electrum_err(format!(
                    "electrum: {MAX_RUNNING} reads of what spends from a refund are still \
                     running, so {txid} is not read"
                )));
            }
            Ok(())
        };
        // A read that would be refused is refused before any lookup.
        refused(&RUNNING.lock().unwrap_or_else(|e| e.into_inner()))?;
        let started = Instant::now();
        let deadline = started + budget;
        let addrs = match side_address(&config) {
            Some(address) => side::resolve(&address, deadline)
                .map_err(|e| electrum_err(format!("electrum: {e}")))?,
            None => Vec::new(),
        };
        {
            let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
            refused(&running)?;
            running.push(txid);
        }
        let running = Running(txid);
        let cancel = Arc::new(AtomicBool::new(false));
        let cancelled = cancel.clone();
        let (answer, wait) = std::sync::mpsc::channel();
        let (first, own_read) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("electrum-package-fee".to_string())
            .spawn(move || {
                #[cfg(test)]
                while side::HELD
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&txid)
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                let fee =
                    Self::side_connection(&config, shutdown, deadline, &addrs).and_then(|side| {
                        // The transaction's own fee first: it needs only what the
                        // transaction spends, so a family that cannot be read
                        // still leaves it.
                        let in_time = || {
                            if Instant::now() > deadline || cancelled.load(Ordering::SeqCst) {
                                return Err(electrum_err(format!(
                                    "electrum: reading what {txid} pays ran out of time"
                                )));
                            }
                            Ok(())
                        };
                        let own = in_time()
                            .and_then(|()| side.transaction_get_validating(&txid))
                            .and_then(|tx| side.fee_from_inputs(&tx, &in_time));
                        if let Ok(own) = own {
                            let _ = first.send(own);
                        }
                        side.package_fee_until(
                            &txid,
                            budget.saturating_sub(started.elapsed()),
                            &cancelled,
                        )
                    });
                // Done before answering, so a caller that asks again right
                // after the answer finds no read running.
                drop(running);
                let _ = answer.send(fee);
            })
            .map_err(|e| {
                electrum_err(format!("electrum: cannot start the package fee read: {e}"))
            })?;
        let fees = wait
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|_| {
                cancel.store(true, Ordering::SeqCst);
                Err(electrum_err(format!(
                    "electrum: reading what spends from {txid} took more than {budget:?}"
                )))
            });
        match fees {
            Ok(fees) => Ok(fees.map(|(family, own)| (Some(family), own))),
            Err(e) => match own_read.try_recv() {
                Ok(own) => {
                    log::warn!("electrum: only {txid}'s own fee was read: {e:?}");
                    Ok(Some((None, own)))
                }
                Err(_) => Err(e),
            },
        }
    }

    /// The package fee of `txid` read on this connection within `budget`,
    /// checked before every round trip. See
    /// [`Self::package_fee_on_side_connection`].
    #[cfg(all(test, feature = "lightning"))]
    fn package_fee_within(
        &self,
        txid: &Txid,
        budget: Duration,
    ) -> Result<Option<bitcoin::Amount>, WalletError> {
        let fees = self.package_fee_until(txid, budget, &AtomicBool::new(false))?;
        Ok(fees.map(|(family, _)| family))
    }

    /// The package fee of `txid` read on this connection within `budget`,
    /// checked before every round trip, and stopping before the next one
    /// once `cancel` is set.
    #[cfg(feature = "lightning")]
    fn package_fee_until(
        &self,
        txid: &Txid,
        budget: Duration,
        cancel: &AtomicBool,
    ) -> Result<Option<(bitcoin::Amount, bitcoin::Amount)>, WalletError> {
        // A replacement may evict at most 100 transactions (BIP125 rule 5).
        const MAX_FAMILY: usize = 100;
        // Transactions per batched fetch.
        const TX_BATCH: usize = 100;
        let started = Instant::now();
        let in_time = || {
            if started.elapsed() > budget || cancel.load(Ordering::SeqCst) {
                return Err(electrum_err(format!(
                    "electrum: reading what spends from {txid} took more than {budget:?}"
                )));
            }
            Ok(())
        };
        let mut total = bitcoin::Amount::ZERO;
        let mut own = bitcoin::Amount::ZERO;
        let mut mempool_only = true;
        let mut family = HashSet::from([*txid]);
        let mut queue = vec![*txid];
        while let Some(parent) = queue.pop() {
            in_time()?;
            // Read fresh for each transaction: an output paying a script read
            // for an earlier one may have a spender that history missed.
            let mut histories: HashMap<ScriptBuf, Vec<GetHistoryRes>> = HashMap::new();
            let tx = match self.transaction_get_validating(&parent) {
                Ok(tx) => tx,
                Err(WalletError::Electrum(ref e)) if is_unknown_txid(e) && parent == *txid => {
                    return Ok(None)
                }
                Err(e) => return Err(e),
            };
            // Every output's entries in one round trip, however many outputs
            // the transaction has.
            // An `OP_RETURN` output has no entries to read.
            let unread: Vec<ScriptBuf> = tx
                .output
                .iter()
                .filter(|output| !output.script_pubkey.is_op_return())
                .map(|output| output.script_pubkey.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            if !unread.is_empty() {
                in_time()?;
                let scripts: Vec<&Script> =
                    unread.iter().map(|script| script.as_script()).collect();
                let read = self.script_entries(&scripts, &mut mempool_only)?;
                if read.len() != unread.len() {
                    return Err(electrum_err(format!(
                        "electrum: asked for {} scripts' mempool entries, got {}",
                        unread.len(),
                        read.len()
                    )));
                }
                histories.extend(unread.into_iter().zip(read));
            }
            let mut pending = false;
            let mut candidates = Vec::new();
            let mut listed = HashSet::new();
            for output in &tx.output {
                let Some(history) = histories.get(&output.script_pubkey) else {
                    continue;
                };
                for entry in history {
                    if entry.tx_hash == parent {
                        pending |= entry.height <= 0;
                    } else if entry.height <= 0
                        && !family.contains(&entry.tx_hash)
                        && listed.insert(entry.tx_hash)
                    {
                        candidates.push(entry.tx_hash);
                    }
                }
            }
            // Only the refund itself is looked for in histories: a
            // transaction spending from it was found unconfirmed in its
            // parent's. A refund paying only to `OP_RETURN` has no history
            // among its outputs, so it is looked for under a script it
            // spends, which lists it.
            if histories.is_empty() && parent == *txid {
                if let Some(input) = tx.input.first() {
                    in_time()?;
                    let spent = self.transaction_get_validating(&input.previous_output.txid)?;
                    if let Some(output) = spent.output.get(input.previous_output.vout as usize) {
                        in_time()?;
                        let read = self.script_entries(
                            &[output.script_pubkey.as_script()],
                            &mut mempool_only,
                        )?;
                        pending = read
                            .iter()
                            .flatten()
                            .any(|entry| entry.tx_hash == parent && entry.height <= 0);
                    }
                }
            }
            if !pending && parent == *txid {
                return Ok(None);
            }
            for chunk in candidates.chunks(TX_BATCH) {
                in_time()?;
                self.prefetch_transactions(chunk)?;
            }
            for candidate in candidates {
                if family.contains(&candidate) {
                    continue;
                }
                in_time()?;
                let spends_parent = self
                    .transaction_get_validating(&candidate)?
                    .input
                    .iter()
                    .any(|input| input.previous_output.txid == parent);
                if spends_parent {
                    if family.len() >= MAX_FAMILY {
                        return Err(electrum_err(format!(
                            "electrum: more than {MAX_FAMILY} transactions spend from {txid}"
                        )));
                    }
                    family.insert(candidate);
                    queue.push(candidate);
                }
            }
            let fee = self.fee_from_inputs(&tx, &in_time)?;
            if parent == *txid {
                own = fee;
            }
            total = checked_add_amount(total, fee, "package fee", bitcoin::Amount::MAX_MONEY)?;
        }
        Ok(Some((total, own)))
    }

    /// The entries the server lists for each of `scripts`, in one round trip:
    /// only the mempool's while `mempool_only`, so a script's confirmed
    /// history, which anyone can make too long to read by paying to it, is
    /// not read. A server without that call (-32601, as electrs) gives full
    /// histories instead, and `mempool_only` is cleared so the rest of the
    /// read asks for those directly.
    #[cfg(feature = "lightning")]
    fn script_entries(
        &self,
        scripts: &[&Script],
        mempool_only: &mut bool,
    ) -> Result<Vec<Vec<GetHistoryRes>>, WalletError> {
        if *mempool_only {
            let mut batch = Batch::default();
            for script in scripts {
                batch.raw(
                    GET_MEMPOOL.to_string(),
                    vec![Param::String(
                        script.to_electrum_scripthash().to_lower_hex_string(),
                    )],
                );
            }
            match self.call(GET_MEMPOOL, |c| c.batch_call(&batch)) {
                Ok(answers) => {
                    return answers
                        .into_iter()
                        .map(|answer| {
                            serde_json::from_value(answer).map_err(|e| {
                                electrum_err(format!("electrum: bad mempool entries: {e}"))
                            })
                        })
                        .collect()
                }
                Err(WalletError::Electrum(electrum_client::Error::Protocol(ref value)))
                    if value.get("code").and_then(Value::as_i64) == Some(-32601) =>
                {
                    *mempool_only = false;
                }
                Err(e) => return Err(e),
            }
        }
        self.call(GET_HISTORY, |c| {
            c.batch_script_get_history(scripts.iter().copied())
        })
    }

    /// What `tx` pays in fees: its inputs' values, read in batches from the
    /// transactions they spend, each checked against its txid, less its
    /// outputs. `in_time` is asked before every round trip.
    #[cfg(feature = "lightning")]
    fn fee_from_inputs(
        &self,
        tx: &Transaction,
        in_time: &impl Fn() -> Result<(), WalletError>,
    ) -> Result<bitcoin::Amount, WalletError> {
        let spent: Vec<Txid> = tx
            .input
            .iter()
            .map(|input| input.previous_output.txid)
            .collect();
        for chunk in spent.chunks(100) {
            in_time()?;
            self.prefetch_transactions(chunk)?;
        }
        let mut inputs = bitcoin::Amount::ZERO;
        for input in &tx.input {
            in_time()?;
            let prev = self.transaction_get_validating(&input.previous_output.txid)?;
            let output = prev
                .output
                .get(input.previous_output.vout as usize)
                .ok_or_else(|| electrum_err(format!("electrum: no {}", input.previous_output)))?;
            inputs = checked_add_amount(
                inputs,
                output.value,
                "input value",
                bitcoin::Amount::MAX_MONEY,
            )?;
        }
        let outputs = tx
            .output
            .iter()
            .try_fold(bitcoin::Amount::ZERO, |sum, output| {
                checked_add_amount(
                    sum,
                    output.value,
                    "output value",
                    bitcoin::Amount::MAX_MONEY,
                )
            })?;
        inputs.checked_sub(outputs).ok_or_else(|| {
            electrum_err(format!(
                "electrum: {} pays out more than it spends",
                tx.compute_txid()
            ))
        })
    }

    /// The transaction in `history` that spends `outpoint`. A transaction the
    /// server cannot serve leaves the answer unknown only if it could be the
    /// spend: the funding itself, and anything mined before it, cannot.
    fn spender_in(
        &self,
        history: Vec<GetHistoryRes>,
        outpoint: &OutPoint,
    ) -> Result<Option<Transaction>, WalletError> {
        let funded_at = history
            .iter()
            .find(|entry| entry.tx_hash == outpoint.txid)
            .map(|entry| entry.height)
            .filter(|height| *height > 0);
        let mut unfetched = None;
        for entry in history {
            let mined_before_funding =
                entry.height > 0 && funded_at.is_some_and(|funded| entry.height < funded);
            if entry.tx_hash == outpoint.txid || mined_before_funding {
                continue;
            }
            match self.transaction_get_validating(&entry.tx_hash) {
                Ok(tx) if tx.input.iter().any(|i| i.previous_output == *outpoint) => {
                    return Ok(Some(tx))
                }
                Ok(_) => {}
                // The server answered, just not with this transaction.
                Err(e @ WalletError::Electrum(_)) => unfetched = Some(e),
                // Unreachable or shutting down: the rest would fail the same way.
                Err(e) => return Err(e),
            }
        }
        unfetched.map_or(Ok(None), Err)
    }

    /// Queue a `TxSeen` for each transaction in `spk`'s `history` not surfaced
    /// yet. A failed fetch leaves the txid unseen, so any later read fetches it
    /// again, and reports the script as `Unfetched`, since the transaction may
    /// be a watched spend. The script is re-read on the ping tick until the
    /// txid's retries are spent; then it waits for the next notification or
    /// reconnect, while the watcher asks the server about its watches.
    fn surface_history(
        &self,
        state: &mut NotifierState,
        spk: &Script,
        history: Vec<GetHistoryRes>,
    ) {
        let NotifierState {
            subscriptions,
            fetch_attempts,
            dirty,
            pending,
            ..
        } = state;
        // Unsubscribed under us. Panicking would kill the watch loop; losing
        // one tick does not.
        let Some(sub) = subscriptions.get_mut(spk) else {
            return;
        };
        let mut unfetched = false;
        for h in history {
            if !sub.seen.insert(h.tx_hash) {
                continue;
            }
            match self.transaction_get_validating(&h.tx_hash) {
                Ok(tx) => {
                    fetch_attempts.remove(&h.tx_hash);
                    pending.push_back(WatchEvent::TxSeen {
                        raw_tx: serialize(&tx),
                    });
                }
                Err(e) => {
                    sub.seen.remove(&h.tx_hash);
                    unfetched = true;
                    if retry_fetch(fetch_attempts, h.tx_hash, self.config.max_retries) {
                        dirty.insert(spk.to_owned());
                    } else {
                        log::warn!(
                            "fetching tx {} keeps failing, re-reading its history only when notified: {e:?}",
                            h.tx_hash
                        );
                    }
                }
            }
        }
        if unfetched {
            pending.push_back(WatchEvent::Unfetched(spk.to_owned()));
        }
    }

    /// The mined transaction spending `outpoint`, skipping mempool entries.
    ///
    /// Unlike [`Self::spending_transaction`], an unconfirmed conflict listed
    /// first in history (a replaced tx, say) is passed over for the spend that
    /// mined. Anyone can deposit to a public contract script, so a mined tx
    /// only counts if one of its inputs consumes our outpoint.
    pub(crate) fn confirmed_spending_transaction(
        &self,
        outpoint: &OutPoint,
        script: &Script,
    ) -> Result<Option<Transaction>, WalletError> {
        for entry in self.history(script)? {
            if entry.tx_hash == outpoint.txid || entry.height <= 0 {
                continue;
            }
            let tx = self.get_raw_transaction(&entry.tx_hash, None)?;
            if tx.input.iter().any(|i| i.previous_output == *outpoint) {
                return Ok(Some(tx));
            }
        }
        Ok(None)
    }

    /// Connect to an Electrum server and derive the network from its genesis
    /// hash. Used by `AnyBlockchain::from_config`; each consumer gets its own
    /// connection.
    pub fn new(cfg: &ElectrumConfig) -> Result<Self, WalletError> {
        Self::with_shutdown_flag(cfg, Arc::new(AtomicBool::new(false)))
    }

    /// `new` with a caller-owned shutdown flag, so a clone made by `reconnect`
    /// aborts when its parent does.
    pub(crate) fn with_shutdown_flag(
        cfg: &ElectrumConfig,
        shutdown: Arc<AtomicBool>,
    ) -> Result<Self, WalletError> {
        Self::with_client(cfg, shutdown, || {
            ElectrumClient::from_config(&cfg.url, client_config(cfg))
        })
    }

    /// A side connection to the server in `cfg` that gives up at `deadline`:
    /// every read and write on it, the handshakes included, ends by then, and
    /// its replies are capped in size. See [`side`].
    #[cfg(feature = "lightning")]
    fn side_connection(
        cfg: &ElectrumConfig,
        shutdown: Arc<AtomicBool>,
        deadline: Instant,
        addrs: &[std::net::SocketAddr],
    ) -> Result<Self, WalletError> {
        // One attempt, never reconnected: a retry would sleep past the
        // deadline, and a reconnect would open an unguarded connection.
        let mut cfg = cfg.clone();
        cfg.max_retries = 0;
        let idle = Duration::from_secs(u64::from(derive_timeout_secs(&cfg)));
        Self::with_client(&cfg, shutdown, || {
            side::connect(
                &cfg.url,
                cfg.socks5.as_deref(),
                addrs,
                !url_host(&cfg.url).ends_with(".onion"),
                deadline,
                idle,
            )
            .map(|stream| {
                ElectrumClient(Transport::Guarded(
                    electrum_client::raw_client::RawClient::from(stream),
                ))
            })
            .map_err(electrum_client::Error::IOError)
        })
    }

    /// The backend on the client `make` opens. See [`Self::connect`].
    fn with_client(
        cfg: &ElectrumConfig,
        shutdown: Arc<AtomicBool>,
        make: impl Fn() -> Result<ElectrumClient, electrum_client::Error>,
    ) -> Result<Self, WalletError> {
        // Without a proxy an onion host has no route: it cannot be resolved, so
        // fail with the reason rather than an opaque DNS error.
        if cfg.socks5.is_none() && url_host(&cfg.url).ends_with(".onion") {
            return Err(electrum_err(
                "electrum url is an onion address but no socks5 proxy is configured".to_string(),
            ));
        }
        let (inner, genesis, last_height, last_hash) = Self::connect(cfg, &shutdown, make)?;
        let config = cfg.clone();
        // Not retried: a server on the wrong chain will keep saying so.
        let network = network_from_electrum_genesis(&genesis).ok_or_else(|| {
            electrum_err(format!(
                "unknown genesis from electrum server: {:?}",
                genesis
            ))
        })?;
        let ping_interval = derive_ping_interval(cfg);
        Ok(Self {
            inner: Mutex::new(inner),
            config,
            ping_interval,
            needs_rearm: AtomicBool::new(false),
            subscription_reset_pending: AtomicBool::new(false),
            reconnects: AtomicU64::new(0),
            watched: Mutex::new(HashSet::new()),
            hd_paths: Mutex::new(HashMap::new()),
            network,
            #[cfg(test)]
            history_output_limit: bitcoin::Amount::MAX_MONEY,
            notifier: Mutex::new(NotifierState {
                last_height,
                last_hash: Some(last_hash),
                ..Default::default()
            }),
            shutdown,
            cache: Mutex::new(Cache::default()),
            requests: Mutex::new(HashMap::new()),
        })
    }

    /// Open the connection and run the opening handshake, retrying on transport
    /// failure.
    ///
    /// A first connect over Tor often fails while the circuit or the onion
    /// descriptor is still settling, and that should not kill process startup.
    /// Returns the client, the server's genesis hash, and the tip height.
    /// `make` opens each attempt's client.
    fn connect(
        cfg: &ElectrumConfig,
        shutdown: &AtomicBool,
        make: impl Fn() -> Result<ElectrumClient, electrum_client::Error>,
    ) -> Result<(ElectrumClient, [u8; 32], i64, BlockHash), WalletError> {
        if shutdown.load(Ordering::Relaxed) {
            return Err(WalletError::Interrupted("Shutdown requested"));
        }
        let once = || -> Result<_, electrum_client::Error> {
            let inner = make()?;
            // Some servers do not implement `server.features` (-32601 is the
            // JSON-RPC "method not found" code). Read the genesis header
            // instead, which every server answers.
            let genesis = match inner.server_features() {
                Ok(features) => features.genesis_hash,
                Err(electrum_client::Error::Protocol(ref value))
                    if value.get("code").and_then(Value::as_i64) == Some(-32601) =>
                {
                    let mut genesis = inner
                        .block_header(0)?
                        .block_hash()
                        .to_raw_hash()
                        .to_byte_array();
                    genesis.reverse();
                    genesis
                }
                Err(e) => return Err(e),
            };
            // Arm the header subscription so the watchtower's `poll_event` sees
            // tip updates; harmless for the wallet's instance, which never polls.
            let tip = inner.block_headers_subscribe()?;
            Ok((inner, genesis, tip.height as i64, tip.header.block_hash()))
        };

        let mut last = match once() {
            Ok(v) => return Ok(v),
            Err(e) if is_terminal(&e) => return Err(e.into()),
            Err(e) => e,
        };

        for attempt in 1..=cfg.max_retries {
            let backoff = backoff_after(attempt, &last);
            log::warn!(
                "electrum connect failed ({last:?}); retrying in {}s (attempt {attempt}/{})",
                backoff.as_secs(),
                cfg.max_retries
            );
            // Same slicing as the call backoff: a retry stuck here must not
            // stall a shutdown join.
            let mut remaining = backoff;
            while !remaining.is_zero() {
                if shutdown.load(Ordering::Relaxed) {
                    return Err(WalletError::Interrupted("Shutdown requested"));
                }
                let slice = remaining.min(Duration::from_secs(1));
                std::thread::sleep(slice);
                remaining -= slice;
            }
            match once() {
                Ok(v) => return Ok(v),
                Err(e) if is_terminal(&e) => return Err(e.into()),
                Err(e) => last = e,
            }
        }

        let attempts = cfg.max_retries.saturating_add(1);
        log::error!(
            "electrum backend unreachable at connect after {attempts} attempt(s): {last:?}"
        );
        Err(WalletError::ElectrumUnreachable { attempts, last })
    }

    /// Open a fresh, independent Electrum connection with the same config.
    ///
    /// Used to give a separate consumer (e.g. the watchtower discovery thread)
    /// its own connection without threading the config around separately. The
    /// shutdown flag is shared, so aborting the parent aborts the clone. This is
    /// not the reconnect-on-failure path, which replaces a dead socket in place.
    pub fn reconnect(&self) -> Result<Self, WalletError> {
        Self::with_shutdown_flag(&self.config, self.shutdown.clone())
    }

    pub(crate) fn reconnect_with_shutdown(
        &self,
        shutdown: Arc<AtomicBool>,
    ) -> Result<Self, WalletError> {
        Self::with_shutdown_flag(&self.config, shutdown)
    }

    /// Times the transport was rebuilt since construction.
    ///
    /// The connection is normally held. A non-zero value means the socket was
    /// replaced after a transport failure or to clean up inactive subscriptions.
    pub fn reconnect_count(&self) -> u64 {
        self.reconnects.load(Ordering::Relaxed)
    }

    /// Outpoints currently holding this script's subscription open. Zero means no
    /// active notifier entry; the connection is recycled to retire the server subscription.
    pub fn subscription_watchers(&self, spk: &Script) -> usize {
        lock_debug!(self.notifier.lock())
            .unwrap_or_else(|e| {
                log::warn!("electrum notifier lock poisoned; recovering");
                e.into_inner()
            })
            .subscriptions
            .get(spk)
            .map_or(0, |s| s.watchers.len())
    }

    /// Whether `watch` is among the outpoints holding this script's
    /// subscription open.
    pub(crate) fn holds_subscription(&self, spk: &Script, watch: &OutPoint) -> bool {
        lock_debug!(self.notifier.lock())
            .unwrap_or_else(|e| {
                log::warn!("electrum notifier lock poisoned; recovering");
                e.into_inner()
            })
            .subscriptions
            .get(spk)
            .is_some_and(|s| s.watchers.contains(watch))
    }

    /// Whether a spend paying from `spk` may have gone unheard: the script is
    /// not subscribed, a reconnect has not re-armed it yet, or its history
    /// still needs the re-read that replays what was missed.
    pub(crate) fn may_have_missed(&self, spk: &Script) -> bool {
        if self.needs_rearm.load(Ordering::SeqCst) {
            return true;
        }
        let state = lock_debug!(self.notifier.lock()).unwrap_or_else(|e| {
            log::warn!("electrum notifier lock poisoned; recovering");
            e.into_inner()
        });
        !state.subscriptions.contains_key(spk) || state.dirty.contains(spk)
    }

    /// Flag that aborts in-flight retry backoffs when set.
    /// Shared with the owner (e.g. `WatchService`) so shutdown can cancel them.
    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        self.shutdown.clone()
    }

    /// Run a backend call, reconnecting and retrying on transport failure.
    ///
    /// [`ElectrumClient`] has no retry of its own, so a dropped connection
    /// surfaces here instead of being papered over. A rebuilt Tor circuit or a
    /// restarted server must not abort a swap, so we reconnect and retry up to
    /// `max_retries` times with a widening backoff before failing loudly.
    ///
    /// The happy path serializes requests on the held connection. The upstream
    /// client multiplexes concurrent calls through a reader-election channel,
    /// where a missed wakeup can otherwise block a caller forever. A successful
    /// call never reconnects.
    fn call<T>(
        &self,
        method: &'static str,
        f: impl Fn(&ElectrumClient) -> Result<T, electrum_client::Error>,
    ) -> Result<T, WalletError> {
        if self.shutdown.load(Ordering::Relaxed) {
            return Err(WalletError::Interrupted("Shutdown requested"));
        }
        let mut last = match self.try_call(method, &f) {
            Ok(v) => return Ok(v),
            Err(e) if is_terminal(&e) => return Err(e.into()),
            Err(e) => e,
        };
        // The connection failed and took its server-side subscriptions with
        // it, whether or not a reconnect below succeeds. A rate limit is the
        // server answering, so the subscriptions still stand.
        if !is_rate_limited(&last) {
            self.needs_rearm.store(true, Ordering::SeqCst);
        }

        for attempt in 1..=self.config.max_retries {
            let backoff = backoff_after(attempt, &last);
            // An idle server dropping the session is routine, so only the first
            // attempt is a warning; the rest are noise until we actually fail.
            let msg = format!(
                "electrum call failed ({last:?}); reconnecting in {}s (attempt {attempt}/{})",
                backoff.as_secs(),
                self.config.max_retries
            );
            if attempt == 1 {
                log::warn!("{msg}");
            } else {
                log::debug!("{msg}");
            }
            // Sleep in short slices, polling the shutdown flag, so a retry
            // stuck in backoff cannot stall a shutdown join.
            let mut remaining = backoff;
            loop {
                if self.shutdown.load(Ordering::Relaxed) {
                    return Err(WalletError::Interrupted("Shutdown requested"));
                }
                if remaining.is_zero() {
                    break;
                }
                let slice = remaining.min(Duration::from_secs(1));
                std::thread::sleep(slice);
                remaining -= slice;
            }

            if let Err(e) = self.reconnect_client() {
                last = e;
                continue;
            }
            match self.try_call(method, &f) {
                Ok(v) => return Ok(v),
                Err(e) if is_terminal(&e) => return Err(e.into()),
                Err(e) => last = e,
            }
        }

        let attempts = self.config.max_retries.saturating_add(1);
        log::error!("electrum backend unreachable after {attempts} attempt(s): {last:?}");
        Err(WalletError::ElectrumUnreachable { attempts, last })
    }

    /// One attempt against the currently held client.
    ///
    /// A poisoned lock is recovered rather than propagated: the guarded value is
    /// a live socket, and refusing to touch it would brick the backend for the
    /// process lifetime with no way for `reconnect_client` to heal it.
    fn try_call<T>(
        &self,
        method: &'static str,
        f: &impl Fn(&ElectrumClient) -> Result<T, electrum_client::Error>,
    ) -> Result<T, electrum_client::Error> {
        if method != LOCAL {
            *lock_debug!(self.requests.lock())
                .unwrap_or_else(|e| e.into_inner())
                .entry(method)
                .or_default() += 1;
        }
        let client = lock_debug!(self.inner.lock()).unwrap_or_else(|e| e.into_inner());
        f(&client)
    }

    /// Replace the held client with a fresh connection and flag subscriptions
    /// for re-arming, since the new socket carries none.
    fn reconnect_client(&self) -> Result<(), electrum_client::Error> {
        let fresh = ElectrumClient::from_config(&self.config.url, client_config(&self.config))?;
        let mut guard = lock_debug!(self.inner.lock()).unwrap_or_else(|e| e.into_inner());
        *guard = fresh;
        self.needs_rearm.store(true, Ordering::SeqCst);
        self.reconnects.fetch_add(1, Ordering::Relaxed);
        log::info!("reconnected to electrum backend");
        Ok(())
    }

    /// Arm the server-side scripthash subscription, treating an existing one as
    /// success unless it is left from a subscribe that failed (`failed_arms`).
    /// Shared by the initial subscribe and the post-reconnect re-arm.
    fn arm_subscription(&self, state: &mut NotifierState, spk: &Script) -> Result<(), WalletError> {
        match self.call(SUBSCRIBE, |c| c.script_subscribe(spk).map(|_| ())) {
            // Armed by the server on this connection, rebuilt by `call` since
            // a failure perhaps, so the client's record is now a real one.
            Ok(()) => {
                state.failed_arms.remove(spk);
            }
            Err(WalletError::Electrum(electrum_client::Error::AlreadySubscribed(_)))
                if !state.failed_arms.contains(spk) => {}
            Err(e) => {
                // Only a fresh connection forgets the failed subscribe, so
                // the retry waits for the connection to be recycled.
                let first_here = state.failed_arms.insert(spk.to_owned());
                match &e {
                    // The server refused. Recycling at once would most likely
                    // be refused again, so `poll_event` waits a little longer
                    // after each refusal. A repeat on this connection is the
                    // client's own record, not the server.
                    WalletError::Electrum(_) => {
                        if first_here {
                            let now = Instant::now();
                            let (refused, retry_at) =
                                state.refusals.entry(spk.to_owned()).or_insert((0, now));
                            *refused = refused.saturating_add(1);
                            let backoff = refusal_backoff(*refused);
                            *retry_at = now + backoff;
                            log::warn!(
                                "electrum subscription refused for {}: refusal count {refused}, backoff {}s: {e:?}",
                                spk.to_electrum_scripthash().to_lower_hex_string(),
                                backoff.as_secs()
                            );
                        }
                    }
                    // The connection failed: recycle on the next poll.
                    _ => {
                        if first_here {
                            log::warn!(
                                "electrum subscription failed for {}: {e:?}",
                                spk.to_electrum_scripthash().to_lower_hex_string()
                            );
                        }
                        self.subscription_reset_pending
                            .store(true, Ordering::SeqCst);
                    }
                }
                return Err(e);
            }
        }
        if let Some((refused, _)) = state.refusals.remove(spk) {
            log::info!(
                "electrum subscription successfully re-armed for {}: prior refusal count {refused}",
                spk.to_electrum_scripthash().to_lower_hex_string()
            );
        }
        Ok(())
    }

    /// Mined height of an already-fetched transaction, or `None` while it is
    /// unconfirmed.
    ///
    /// Electrum has no txid→height index, but `scripthash.get_history` reports
    /// the mined height of every tx touching a script, so any output of this tx
    /// serves as the lookup key. That height is the server's own answer — no
    /// arithmetic against a tip that may have moved — and works at any depth,
    /// for scripts inside or outside our watch set.
    fn mined_height(&self, tx: &Transaction) -> Result<Option<u64>, WalletError> {
        let txid = tx.compute_txid();
        // With every output unspendable there is no history to ask, so the loop
        // below would report a mined tx as unconfirmed.
        if tx.output.iter().all(|o| o.script_pubkey.is_op_return()) {
            return Err(electrum_err(format!(
                "electrum: {txid} has only OP_RETURN outputs; its height is unreadable"
            )));
        }
        for txout in &tx.output {
            // Unspendable outputs (OP_RETURN) have no scripthash history.
            if txout.script_pubkey.is_op_return() {
                continue;
            }
            // A missing entry is a legitimate "not mined"; a failed read is a
            // server problem and must not be collapsed into that answer.
            let history = self.history(txout.script_pubkey.as_script())?;
            if let Some(entry) = history.iter().find(|e| e.tx_hash == txid) {
                // `height` is 0 for a mempool tx and -1 for one with unconfirmed
                // parents; both mean "not mined yet".
                return Ok((entry.height > 0).then_some(entry.height as u64));
            }
        }
        Ok(None)
    }

    /// Confirmation count for a mined height against the current tip, and `0`
    /// for an unconfirmed transaction.
    fn confirmations_at(&self, height: Option<u64>) -> Result<u32, WalletError> {
        let Some(height) = height else { return Ok(0) };
        let tip = self.recent_tip_height(height)?;
        checked_confirmations(tip, height)
    }

    /// Expand a wallet-emitted descriptor (`wpkh(<xpub>/<chain>/*)` or
    /// `tr(<xpub>/<chain>/*)`) to addresses at indices `start..=end`. Strips an
    /// optional `#checksum` suffix and the BIP-32 `*` wildcard.
    fn derive_addresses_local(
        &self,
        descriptor: &str,
        start: u32,
        end: u32,
    ) -> Result<Vec<Address>, WalletError> {
        let bad = |msg: String| electrum_err(format!("deriveaddresses: {msg}"));

        if start > end {
            return Err(bad(format!("inverted range: start {start} > end {end}")));
        }

        let body = descriptor.split('#').next().unwrap_or(descriptor);
        let (kind, inner) = if let Some(rest) = body.strip_prefix("wpkh(") {
            ("wpkh", rest)
        } else if let Some(rest) = body.strip_prefix("tr(") {
            ("tr", rest)
        } else {
            return Err(bad(format!("unsupported descriptor: {descriptor}")));
        };
        let inner = inner
            .strip_suffix(')')
            .ok_or_else(|| bad(format!("missing closing `)`: {descriptor}")))?;
        // Expect: `<xpub>/<chain>/*`
        let parts: Vec<&str> = inner.rsplitn(3, '/').collect();
        if parts.len() != 3 || parts[0] != "*" {
            return Err(bad(format!("unexpected key form: {inner}")));
        }
        let chain_idx: u32 = parts[1]
            .parse()
            .map_err(|_| bad("chain index parse".to_string()))?;
        let xpub: Xpub = parts[2]
            .parse()
            .map_err(|_| bad("xpub parse".to_string()))?;

        let secp = crate::utill::global_secp();
        let mut out = Vec::new();
        for i in start..=end {
            let path = [
                ChildNumber::Normal { index: chain_idx },
                ChildNumber::Normal { index: i },
            ];
            let child = xpub
                .derive_pub(secp, &path)
                .map_err(|e| bad(format!("derive: {e}")))?;
            let addr = match kind {
                "wpkh" => {
                    let pk = CompressedPublicKey(child.public_key);
                    Address::p2wpkh(&pk, self.network)
                }
                "tr" => {
                    let (xonly, _parity) = child.public_key.x_only_public_key();
                    Address::p2tr(secp, xonly, None, self.network)
                }
                _ => unreachable!(),
            };
            out.push(addr);
        }
        Ok(out)
    }
}

/// Build a [`WalletError`] for a backend-side condition that has no
/// Electrum-client error of its own (unexpected responses, poisoned locks).
/// Raw client errors convert directly via `From<electrum_client::Error>`.
fn electrum_err(msg: String) -> WalletError {
    WalletError::Electrum(electrum_client::Error::Message(msg))
}

/// Reject a transaction the server handed back for a txid it does not hash to.
fn check_txid(tx: &Transaction, txid: &Txid) -> Result<(), WalletError> {
    if tx.compute_txid() != *txid {
        return Err(WalletError::Electrum(electrum_client::Error::Protocol(
            serde_json::Value::String(format!(
                "Server returned transaction {} for requested {}",
                tx.compute_txid(),
                txid
            )),
        )));
    }
    Ok(())
}

/// Map a poisoned mutex into a [`WalletError`].
fn poisoned<T>(_e: T) -> WalletError {
    electrum_err("Electrum: mutex poisoned".into())
}

/// Add a server-reported value into a running total. `Amount`'s `Add` panics on
/// overflow instead of erroring, and the fee math truncates through `as i64`.
fn checked_add_amount(
    total: bitcoin::Amount,
    v: bitcoin::Amount,
    what: &str,
    limit: bitcoin::Amount,
) -> Result<bitcoin::Amount, WalletError> {
    total
        .checked_add(v)
        .filter(|t| *t <= limit)
        .ok_or_else(|| electrum_err(format!("electrum: {what} exceeds max money")))
}

/// Validate history output totals before computing signed amounts and fees.
fn history_output_total(
    values: impl IntoIterator<Item = bitcoin::Amount>,
    limit: bitcoin::Amount,
) -> Result<SignedAmount, WalletError> {
    let total = values
        .into_iter()
        .try_fold(bitcoin::Amount::ZERO, |total, value| {
            checked_add_amount(total, value, "output total", limit)
        })?;
    Ok(SignedAmount::from_sat(total.to_sat() as i64))
}

/// Confirmations for a mined height against a tip from the same server. A height
/// above that tip is the server contradicting itself, not 0 confirmations.
fn checked_confirmations(tip: u64, height: u64) -> Result<u32, WalletError> {
    if height > tip {
        return Err(electrum_err(format!(
            "electrum: mined height {height} above reported tip {tip}"
        )));
    }
    Ok((tip + 1 - height) as u32)
}

/// Count a failed `transaction.get` for `txid`. `true` means retry later, `false`
/// means the cap is spent, so the caller stops re-reading the script on its own.
fn retry_fetch(attempts: &mut HashMap<Txid, u8>, txid: Txid, cap: u8) -> bool {
    let tries = attempts.entry(txid).or_default();
    // Counted again on every later read of the script, so it must not wrap.
    *tries = tries.saturating_add(1);
    *tries <= cap
}

impl Blockchain for Electrum {
    fn is_electrum(&self) -> bool {
        true
    }

    fn get_blockchain_info(&self) -> Result<GetBlockchainInfoResult, WalletError> {
        let tip = self.tip()?;
        let best = tip.header.block_hash();
        // Build via serde so we don't have to enumerate every field (some are
        // private or non-`Default` upstream).
        let v = json!({
            "chain": super::chain_name_for(self.network),
            "blocks": tip.height as u64,
            "headers": tip.height as u64,
            "bestblockhash": best,
            "difficulty": 0.0,
            "mediantime": 0u64,
            "verificationprogress": 1.0,
            "initialblockdownload": false,
            "chainwork": "00",
            "size_on_disk": 0u64,
            "pruned": false,
            "softforks": {},
            "warnings": "",
        });
        Ok(serde_json::from_value(v)?)
    }

    fn get_block_count(&self) -> Result<u64, WalletError> {
        Ok(self.tip()?.height as u64)
    }

    fn get_block_hash(&self, height: u64) -> Result<BlockHash, WalletError> {
        Ok(self.header_at_height(height)?.block_hash())
    }

    fn header_at_height(&self, height: u64) -> Result<Header, WalletError> {
        let generation = {
            let cache = self.cache();
            if let Some(header) = cache.headers.get(&height) {
                return Ok(*header);
            }
            cache.script_generation
        };
        let header = self.call(BLOCK_HEADER, |c| c.block_header(height as usize))?;
        // Cache deep headers only for the current known tip. A tip change
        // during the fetch bumps the generation, and may have been a reorg.
        let mut cache = self.cache();
        if cache.script_generation == generation
            && cache
                .tip
                .is_some_and(|(tip, _, _)| height.saturating_add(HEADER_CACHE_DEPTH) <= tip)
        {
            cache.headers.insert(height, header);
        }
        Ok(header)
    }

    fn tx_block_height(&self, txid: &Txid) -> Result<Option<u64>, WalletError> {
        // A txid the server does not know cannot be mined; that is the
        // routine answer for a contract nobody broadcast. Any other Protocol
        // error is a server problem and must surface, not read as "not mined".
        let tx = match self.transaction_get_validating(txid) {
            Ok(tx) => tx,
            Err(WalletError::Electrum(ref e)) if is_unknown_txid(e) => return Ok(None),
            Err(e) => return Err(e),
        };
        // The height comes from cached script history, which is only dropped
        // when a changed tip is noticed. Read the tip first, so history cached
        // before a reorg cannot report a block that is no longer on the
        // active chain, as the trait requires.
        self.tip()?;
        self.mined_height(&tx)
    }

    fn is_confirmed_spend(
        &self,
        outpoint: &OutPoint,
        script: &Script,
    ) -> Result<bool, WalletError> {
        // listunspent folds mempool spends in, so a missing output alone is
        // ambiguous. And anyone can deposit to a public contract script, so a
        // confirmed tx only counts if one of its inputs consumes our outpoint.
        let history = self.history(script)?;
        for entry in &history {
            if entry.tx_hash == outpoint.txid || entry.height <= 0 {
                continue;
            }
            let tx = self.get_raw_transaction(&entry.tx_hash, None)?;
            if tx.input.iter().any(|i| i.previous_output == *outpoint) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn script_has_history(&self, script: &Script, _network: Network) -> Result<bool, WalletError> {
        // History keeps spent outputs, so an emptied address still answers here
        // while `listunspent` reports nothing.
        Ok(!self.history(script)?.is_empty())
    }

    fn get_raw_transaction(
        &self,
        txid: &Txid,
        _block_hash: Option<&BlockHash>,
    ) -> Result<Transaction, WalletError> {
        self.transaction_get_validating(txid)
    }

    fn get_raw_transaction_info(
        &self,
        txid: &Txid,
        _block_hash: Option<&BlockHash>,
    ) -> Result<GetRawTransactionResult, WalletError> {
        // The verbose form of `transaction.get` carries `confirmations` and block
        // info, but plenty of servers refuse it. Fetch the plain tx every server
        // serves and derive the rest from its mined height.
        // Only the few fields the wallet actually reads are populated.
        let tx = self.transaction_get_live(txid)?;
        let hex = serialize(&tx).to_lower_hex_string();
        let height = self.mined_height(&tx)?;
        let confirmations = self.confirmations_at(height)?;
        let (blockhash, blocktime) = match height {
            Some(h) => {
                let header = self.header_at_height(h)?;
                (Some(header.block_hash()), Some(header.time as u64))
            }
            None => (None, None),
        };

        let vout: Vec<Value> = tx
            .output
            .iter()
            .enumerate()
            .map(|(n, o)| {
                json!({
                    "value": o.value.to_btc(),
                    "n": n,
                    "scriptPubKey": {
                        "asm": "",
                        "hex": o.script_pubkey.as_bytes().to_lower_hex_string(),
                        "type": null,
                    },
                })
            })
            .collect();

        let is_coinbase = tx.is_coinbase();
        let vin: Vec<Value> = tx
            .input
            .iter()
            .map(|i| {
                let script_sig = i.script_sig.as_bytes().to_lower_hex_string();
                // Core prints a coinbase input as a bare `coinbase` script with no
                // outpoint behind it; every other input carries txid/vout/scriptSig.
                let mut v = if is_coinbase {
                    json!({ "coinbase": script_sig, "sequence": i.sequence.0 })
                } else {
                    json!({
                        "txid": i.previous_output.txid,
                        "vout": i.previous_output.vout,
                        "scriptSig": { "asm": "", "hex": script_sig },
                        "sequence": i.sequence.0,
                    })
                };
                // Core omits the field entirely for a non-witness input.
                if !i.witness.is_empty() {
                    let items: Vec<String> =
                        i.witness.iter().map(|w| w.to_lower_hex_string()).collect();
                    v["txinwitness"] = json!(items);
                }
                v
            })
            .collect();

        let stub = json!({
            "in_active_chain": null,
            "hex": hex,
            "txid": txid,
            "hash": tx.compute_wtxid(),
            "size": tx.total_size(),
            // BIP141 weight units, rounded up to whole vbytes — same as Core's
            // `GetVirtualTransactionSize`.
            "vsize": tx.vsize(),
            "version": tx.version.0 as u32,
            "locktime": tx.lock_time.to_consensus_u32(),
            "vin": vin,
            "vout": vout,
            "blockhash": blockhash,
            "confirmations": confirmations,
            // Core reports the block time in both fields once a tx is mined, and
            // the receive time before that, which no Electrum server tracks.
            "time": blocktime,
            "blocktime": blocktime,
        });
        Ok(serde_json::from_value(stub)?)
    }

    fn is_tx_unknown(&self, txid: &Txid) -> Result<bool, WalletError> {
        match self.transaction_get_live(txid) {
            Ok(_) => Ok(false),
            Err(WalletError::Electrum(ref e)) if is_unknown_txid(e) => Ok(true),
            Err(e) => Err(e),
        }
    }

    fn get_tx_out(
        &self,
        txid: &Txid,
        vout: u32,
        include_mempool: Option<bool>,
    ) -> Result<Option<GetTxOutResult>, WalletError> {
        // Core's `gettxout` returns `None` once the output is spent — recovery and
        // funding-confirmation logic rely on this transition. Electrum's
        // `transaction.get` always returns the tx, so we confirm liveness via
        // `scripthash.listunspent`, which also hands back the mined height.
        // The server answering "no such transaction" is a real absence, like Core.
        // Any other failure must surface: `Ok(None)` reads as "spent", the
        // fail-dangerous answer for those callers.
        let tx = match self.transaction_get_validating(txid) {
            Ok(tx) => tx,
            Err(WalletError::Electrum(ref e)) if is_unknown_txid(e) => return Ok(None),
            Err(e) => return Err(e),
        };
        let txout = match tx.output.get(vout as usize) {
            Some(o) => o.clone(),
            None => return Ok(None),
        };

        // Is this specific outpoint still unspent at its scriptPubKey?
        let entries = self.unspent(txout.script_pubkey.as_script())?;
        let Some(entry) = entries
            .iter()
            .find(|e| e.tx_hash == *txid && e.tx_pos == vout)
        else {
            return Ok(None);
        };

        // `height <= 0` means the output still sits in the mempool.
        let height = (entry.height > 0).then_some(entry.height as u64);
        let confirmations = self.confirmations_at(height)?;
        // with `include_mempool = false`, only confirmed outputs are returned.
        if include_mempool == Some(false) && confirmations == 0 {
            return Ok(None);
        }
        let v = json!({
            "bestblock": BlockHash::all_zeros(),
            "confirmations": confirmations,
            "value": txout.value.to_btc(),
            "scriptPubKey": {
                "asm": "",
                "hex": txout.script_pubkey.as_bytes().to_lower_hex_string(),
                "type": null,
            },
            "coinbase": tx.is_coinbase(),
        });
        Ok(Some(serde_json::from_value(v)?))
    }

    fn list_unspent(
        &self,
        minconf: Option<usize>,
        maxconf: Option<usize>,
    ) -> Result<Vec<ListUnspentResultEntry>, WalletError> {
        let watched: Vec<ScriptBuf> = lock_debug!(self.watched.lock())
            .map_err(poisoned)?
            .iter()
            .cloned()
            .collect();
        // Also pulls off the socket every alert the server sent before this reply.
        let tip = self.get_block_count()?;
        let min_conf = minconf.unwrap_or(0) as u32;
        // Mirror Bitcoin Core's `listunspent` default: no upper bound.
        let max_conf = maxconf.map(|c| c as u32).unwrap_or(u32::MAX);

        let mut guard = lock_debug!(self.notifier.lock()).map_err(poisoned)?;
        let state = &mut *guard;
        let connection = self.reconnects.load(Ordering::Relaxed);
        if state.wallet_connection != connection {
            state.wallet_scripts.clear();
            state.wallet_connection = connection;
        }

        // Batch the per-script queries so N watched scripts become ~N/BATCH
        // round-trips. Some servers cap batch payload size, so we chunk.
        const LIST_UNSPENT_BATCH: usize = 200;
        let mut unarmed = Vec::new();
        for spk in &watched {
            // The watcher reads this script's alerts. Taking them here would hide a spend from it.
            if state.subscriptions.contains_key(spk) {
                state.wallet_scripts.remove(spk);
                continue;
            }
            let Some(answer) = state.wallet_scripts.get_mut(spk) else {
                unarmed.push(spk.clone());
                continue;
            };
            // Any queued alert means this script's coins changed.
            loop {
                match self.try_call(LOCAL, &|c| c.script_pop(spk)) {
                    Ok(None) => break,
                    Ok(Some(_)) => *answer = None,
                    // The socket was rebuilt after `connection` was read.
                    Err(_) => {
                        *answer = None;
                        break;
                    }
                }
            }
        }
        for chunk in unarmed.chunks(LIST_UNSPENT_BATCH) {
            // No hidden retry: a reconnect inside `call` would arm these on a socket
            // newer than `wallet_connection`, and the next sync would be refused them.
            let statuses = match self.try_call(SUBSCRIBE, &|c| {
                c.batch_script_subscribe(chunk.iter().map(ScriptBuf::as_script))
            }) {
                Ok(statuses) => statuses,
                Err(e) => {
                    // The client records a subscription before the server confirms it and
                    // refuses to arm it again. Rebuild, and ask every script directly.
                    log::warn!("electrum wallet subscribe failed: {e:?}");
                    let _ = self.reconnect_client();
                    state.wallet_scripts.clear();
                    break;
                }
            };
            // No status means no history, so there is no coin to ask about.
            for (spk, status) in chunk.iter().zip(statuses) {
                state
                    .wallet_scripts
                    .insert(spk.clone(), status.is_none().then(Vec::new));
            }
        }

        let stale: Vec<ScriptBuf> = watched
            .iter()
            .filter(|spk| !matches!(state.wallet_scripts.get(*spk), Some(Some(_))))
            .cloned()
            .collect();
        let mut watcher_answers = HashMap::new();
        for chunk in stale.chunks(LIST_UNSPENT_BATCH) {
            let results = self.call(LIST_UNSPENT, |c| batch_list_unspent_signed(c, chunk))?;
            for (spk, entries) in chunk.iter().zip(results) {
                match state.wallet_scripts.get_mut(spk) {
                    Some(answer) => *answer = Some(entries),
                    None => {
                        watcher_answers.insert(spk, entries);
                    }
                }
            }
        }

        let mut out = Vec::new();
        for script in &watched {
            let entries = state
                .wallet_scripts
                .get(script)
                .and_then(Option::as_ref)
                .or_else(|| watcher_answers.get(script));
            for e in entries.into_iter().flatten() {
                // A value past 21M BTC is a server lie; letting it through
                // would panic the `Amount` folds in `get_balances` on every sync.
                if e.value > bitcoin::Amount::MAX_MONEY.to_sat() {
                    return Err(electrum_err(format!(
                        "electrum: utxo {}:{} value {} exceeds max money",
                        e.tx_hash, e.tx_pos, e.value
                    )));
                }
                let confirmations = if e.height <= 0 {
                    0
                } else {
                    // Drop just this entry: one impossible height must not
                    // stop every other utxo in the wallet from being seen.
                    match checked_confirmations(tip, e.height as u64) {
                        Ok(c) => c,
                        Err(err) => {
                            log::warn!(
                                "skipping utxo {}:{} with bad height: {err:?}",
                                e.tx_hash,
                                e.tx_pos
                            );
                            continue;
                        }
                    }
                };
                if confirmations < min_conf || confirmations > max_conf {
                    continue;
                }
                // HD-origin is surfaced out-of-band via `hd_origin_for_script`,
                // so `descriptor` is left empty here. Coin locking is handled
                // wallet-side (see `Wallet`'s lock set), not by this backend.
                out.push(ListUnspentResultEntry {
                    txid: e.tx_hash,
                    vout: e.tx_pos,
                    address: None,
                    label: None,
                    redeem_script: None,
                    witness_script: None,
                    script_pub_key: script.clone(),
                    amount: bitcoin::Amount::from_sat(e.value),
                    confirmations,
                    spendable: true,
                    solvable: true,
                    descriptor: None,
                    safe: true,
                });
            }
        }
        Ok(out)
    }

    fn send_raw_transaction(&self, tx: &Transaction) -> Result<Txid, WalletError> {
        let sent = self.call(BROADCAST, |c| c.transaction_broadcast(tx));
        // The spend changes the history of every script it touches, so no
        // script answer from before it can be reused.
        {
            let mut cache = self.cache();
            cache.forget_scripts();
            if let Ok(txid) = &sent {
                if *txid == tx.compute_txid() {
                    cache.insert_tx(*txid, tx.clone());
                }
            }
        }
        // Keep subscriptions armed, but refresh unspents before an alert arrives.
        let mut state = lock_debug!(self.notifier.lock()).unwrap_or_else(|e| {
            log::warn!("electrum notifier lock poisoned; recovering");
            e.into_inner()
        });
        for answer in state.wallet_scripts.values_mut() {
            *answer = None;
        }
        sent
    }

    fn derive_addresses(
        &self,
        descriptor: &str,
        range: Option<[u32; 2]>,
    ) -> Result<Vec<Address<NetworkUnchecked>>, WalletError> {
        let (start, end) = range.map(|r| (r[0], r[1])).unwrap_or((0, 0));
        Ok(self
            .derive_addresses_local(descriptor, start, end)?
            .into_iter()
            .map(|a| a.as_unchecked().clone())
            .collect())
    }

    fn estimate_feerate(&self, priority: FeePriority) -> Result<f64, WalletError> {
        // BTC/kvB. Servers that forward to Core answer -1 when it has no estimate.
        let per_kvb = self.call(ESTIMATE_FEE, |c| c.estimate_fee(priority as usize))?;
        if per_kvb <= 0.0 {
            return Err(WalletError::General(format!("no estimate: {per_kvb}")));
        }
        Ok(per_kvb * 100_000.0)
    }

    fn list_transactions(
        &self,
        _label: Option<&str>,
        count: Option<usize>,
        skip: Option<usize>,
        _include_watchonly: Option<bool>,
    ) -> Result<Vec<ListTransactionResult>, WalletError> {
        let watched: Vec<ScriptBuf> = lock_debug!(self.watched.lock())
            .map_err(poisoned)?
            .iter()
            .cloned()
            .collect();
        let watched_set: HashSet<&ScriptBuf> = watched.iter().collect();

        // Every transaction touching a watched script, with the height the server
        // mined it at (0 in the mempool, -1 with unconfirmed parents).
        const HISTORY_BATCH: usize = 200;
        let mut heights: HashMap<Txid, i32> = HashMap::new();
        for chunk in watched.chunks(HISTORY_BATCH) {
            let refs: Vec<&Script> = chunk.iter().map(|s| s.as_script()).collect();
            for entries in self.call(GET_HISTORY, |c| {
                c.batch_script_get_history(refs.iter().copied())
            })? {
                for e in entries {
                    heights.insert(e.tx_hash, e.height);
                }
            }
        }

        // Page over the txid list before fetching anything, so a long history
        // costs one batched round-trip instead of a `transaction.get` per entry.
        let mut ordered: Vec<(Txid, i32)> = heights.into_iter().collect();
        let rank = |height: i32| if height > 0 { height } else { i32::MAX };
        ordered.sort_by(|a, b| rank(b.1).cmp(&rank(a.1)).then(a.0.cmp(&b.0)));
        let mut page: Vec<(Txid, i32)> = ordered
            .into_iter()
            .skip(skip.unwrap_or(0))
            .take(count.unwrap_or(10))
            .collect();
        // Core hands back the requested window oldest-first.
        page.reverse();

        // The page's txs, then the txs their inputs spend, each in batched
        // round-trips; the per-tx reads below are then answered from the cache.
        let page_txids: Vec<Txid> = page.iter().map(|(txid, _)| *txid).collect();
        self.prefetch_transactions(&page_txids)?;
        let prev_txids: Vec<Txid> = {
            let cache = self.cache();
            page_txids
                .iter()
                .filter_map(|txid| cache.txs.get(txid))
                .filter(|tx| !tx.is_coinbase())
                .flat_map(|tx| tx.input.iter().map(|i| i.previous_output.txid))
                .collect()
        };
        self.prefetch_transactions(&prev_txids)?;

        let tip = self.get_block_count()?;
        let mut headers: HashMap<u64, Header> = HashMap::new();
        #[cfg(not(test))]
        let output_limit = bitcoin::Amount::MAX_MONEY;
        #[cfg(test)]
        let output_limit = self.history_output_limit;
        let mut out = Vec::new();
        for (txid, height) in page {
            let tx = self.transaction_get_validating(&txid)?;

            // Value our own inputs: that is what separates a spend from a
            // receive, and the input total gives the fee.
            let mut input_total = bitcoin::Amount::ZERO;
            let mut spent_by_us = bitcoin::Amount::ZERO;
            let is_coinbase = tx.is_coinbase();
            if !is_coinbase {
                for input in &tx.input {
                    let prev = self.transaction_get_validating(&input.previous_output.txid)?;
                    let prev_out = prev
                        .output
                        .get(input.previous_output.vout as usize)
                        .ok_or_else(|| {
                            electrum_err(format!(
                                "electrum: {} spends missing output {}",
                                txid, input.previous_output
                            ))
                        })?;
                    input_total = checked_add_amount(
                        input_total,
                        prev_out.value,
                        "input total",
                        bitcoin::Amount::MAX_MONEY,
                    )?;
                    if watched_set.contains(&prev_out.script_pubkey) {
                        spent_by_us = checked_add_amount(
                            spent_by_us,
                            prev_out.value,
                            "spent-by-us total",
                            bitcoin::Amount::MAX_MONEY,
                        )?;
                    }
                }
            }
            let is_send = spent_by_us > bitcoin::Amount::ZERO;
            let output_total =
                history_output_total(tx.output.iter().map(|output| output.value), output_limit)?;
            let mut fee = (is_send && !is_coinbase)
                .then(|| output_total - SignedAmount::from_sat(input_total.to_sat() as i64));

            // Drop just this entry, and before the header fetch below, so a
            // garbage height costs no further server query.
            let confirmations = if height > 0 {
                match checked_confirmations(tip, height as u64) {
                    Ok(c) => c as i32,
                    Err(err) => {
                        log::warn!("skipping tx {txid} with bad height: {err:?}");
                        continue;
                    }
                }
            } else {
                0
            };
            let (blockhash, blocktime, blockheight) = if height > 0 {
                let header = match headers.get(&(height as u64)) {
                    Some(h) => *h,
                    None => {
                        let h = self.header_at_height(height as u64)?;
                        headers.insert(height as u64, h);
                        h
                    }
                };
                (
                    Some(header.block_hash()),
                    Some(header.time as u64),
                    Some(height as u32),
                )
            } else {
                (None, None, None)
            };

            // Core distinguishes mining rewards from ordinary receipts. A reward
            // is still immature at exactly COINBASE_MATURITY confirmations.
            let receive_category = if !is_coinbase {
                Category::Receive
            } else if confirmations < 1 {
                Category::Orphan
            } else if confirmations <= COINBASE_MATURITY as i32 {
                Category::Immature
            } else {
                Category::Generate
            };

            // A wallet-funded payment to a local receive address is both a
            // send and a receive. Internal change stays hidden.
            let wallet_funded = is_send && spent_by_us == input_total;
            for (vout, txout) in tx.output.iter().enumerate() {
                let ours = watched_set.contains(&txout.script_pubkey);
                let self_recipient = wallet_funded
                    && ours
                    && self
                        .hd_origin_for_script(&txout.script_pubkey)
                        .is_some_and(|origin| origin.keychain_idx == 0);
                let category = if ours {
                    if is_send && !self_recipient {
                        continue;
                    }
                    receive_category
                } else if is_send {
                    Category::Send
                } else {
                    continue;
                };
                let value = SignedAmount::from_sat(txout.value.to_sat() as i64);
                let amount = if ours { value } else { -value };
                let row = ListTransactionResult {
                    info: WalletTxInfo {
                        confirmations,
                        blockhash,
                        blockindex: None,
                        blocktime,
                        blockheight,
                        txid,
                        time: blocktime.unwrap_or(0),
                        timereceived: blocktime.unwrap_or(0),
                        bip125_replaceable: Bip125Replaceable::Unknown,
                        wallet_conflicts: Vec::new(),
                    },
                    detail: GetTransactionResultDetail {
                        address: Address::from_script(&txout.script_pubkey, self.network)
                            .ok()
                            .map(|a| a.as_unchecked().clone()),
                        category,
                        amount,
                        label: None,
                        vout: vout as u32,
                        fee: if ours { None } else { fee.take() },
                        abandoned: None,
                    },
                    trusted: None,
                    comment: None,
                };
                if self_recipient {
                    let mut sent = row.clone();
                    sent.detail.category = Category::Send;
                    sent.detail.amount = -value;
                    sent.detail.fee = fee.take();
                    out.push(sent);
                }
                out.push(row);
            }
        }
        Ok(out)
    }

    fn watch_script(&self, script: &Script, hd: Option<HdOrigin>) {
        // Skipping the insert on a poisoned lock hides this script's UTXOs from
        // `list_unspent` for the rest of the process, with nothing in the log.
        let mut watched = lock_debug!(self.watched.lock()).unwrap_or_else(|e| {
            log::warn!("electrum watched-scripts lock poisoned; recovering");
            e.into_inner()
        });
        watched.insert(script.to_owned());
        drop(watched);
        if let Some(hd) = hd {
            let mut paths = lock_debug!(self.hd_paths.lock()).unwrap_or_else(|e| {
                log::warn!("electrum hd-paths lock poisoned; recovering");
                e.into_inner()
            });
            paths.insert(script.to_owned(), hd);
        }
    }

    fn hd_origin_for_script(&self, script: &Script) -> Option<HdOrigin> {
        lock_debug!(self.hd_paths.lock())
            .unwrap_or_else(|e| {
                log::warn!("electrum hd-paths lock poisoned; recovering");
                e.into_inner()
            })
            .get(script)
            .cloned()
    }

    fn subscribe_script(&self, spk: &Script, watch: OutPoint) -> Result<(), WalletError> {
        let mut guard = lock_debug!(self.notifier.lock()).map_err(poisoned)?;
        let state = &mut *guard;
        // Arm the server side first, even when a local entry already exists: a
        // reconnect leaves the entry behind with no subscription under it.
        self.arm_subscription(state, spk)?;
        if let Some(sub) = state.subscriptions.get_mut(spk) {
            sub.watchers.insert(watch);
            return Ok(());
        }
        // Read the history before the entry exists. An entry left behind by a failed
        // read would make `retry_subscribes` skip the replay this script still needs.
        let hist = self.call(GET_HISTORY, |c| c.script_get_history(spk))?;

        // Backend subscription works. Now record it as seen.
        state
            .subscriptions
            .entry(spk.to_owned())
            .or_default()
            .watchers
            .insert(watch);
        self.surface_history(state, spk, hist);
        Ok(())
    }

    fn unsubscribe_script(&self, spk: &Script, watch: OutPoint) -> Result<(), WalletError> {
        let mut guard = lock_debug!(self.notifier.lock()).map_err(poisoned)?;
        if let Some(sub) = guard.subscriptions.get_mut(spk) {
            sub.watchers.remove(&watch);
            // Another watched outpoint still shares this script and needs the
            // notifications, so leave the server subscription armed.
            if !sub.watchers.is_empty() {
                guard.log_blind_watches(self.needs_rearm.load(Ordering::SeqCst));
                return Ok(());
            }
            guard.subscriptions.remove(spk);
        }
        guard.dirty.remove(spk);
        guard.refusals.remove(spk);
        guard.history_failures.remove(spk);
        guard.log_blind_watches(self.needs_rearm.load(Ordering::SeqCst));
        // Keep the electrum-client subscription alive until this connection is
        // dropped. Its `script_unsubscribe` holds the internal notification-map
        // mutex while waiting for the server response. If a queued script
        // notification is read first, the same reader tries to lock that mutex
        // and deadlocks forever, which in turn makes watcher shutdown hang.
        self.subscription_reset_pending
            .store(true, Ordering::SeqCst);
        Ok(())
    }

    fn poll_event(&self) -> Option<WatchEvent> {
        // Recover a poisoned lock like `try_call` does; bailing here would
        // silence the watchtower for the process lifetime with no log line.
        let mut guard = lock_debug!(self.notifier.lock()).unwrap_or_else(|e| {
            log::warn!("electrum notifier lock poisoned; recovering");
            e.into_inner()
        });
        let state = &mut *guard;
        state.log_blind_watches(self.needs_rearm.load(Ordering::SeqCst));
        if let Some(ev) = state.pending.pop_front() {
            return Some(ev);
        }

        // Calling electrum-client's unsubscribe can self-deadlock. Drop the
        // whole connection instead, then use the normal reconnect path below to
        // restore only subscriptions that still have watcher entries. A
        // refused subscribe is retried the same way, once its backoff is up.
        let reset = self
            .subscription_reset_pending
            .swap(false, Ordering::SeqCst);
        let now = Instant::now();
        let refusal_due = state.failed_arms.iter().any(|spk| {
            state
                .refusals
                .get(spk)
                .is_some_and(|(_, retry_at)| *retry_at <= now)
        });
        if reset || refusal_due {
            let reason = match (reset, refusal_due) {
                (true, true) => "reset+refusal_due",
                (true, false) => "reset",
                _ => "refusal_due",
            };
            if let Err(e) = self.reconnect_client() {
                let category = std::mem::discriminant(&e);
                if state
                    .recycle_warning
                    .is_none_or(|(last_reason, last_category, at)| {
                        reason != last_reason
                            || category != last_category
                            || at.elapsed() >= Duration::from_secs(30)
                    })
                {
                    log::warn!("failed to recycle Electrum subscriptions (reason={reason}): {e:?}");
                    state.recycle_warning = Some((reason, category, Instant::now()));
                } else {
                    log::debug!(
                        "failed to recycle Electrum subscriptions (reason={reason}): {e:?}"
                    );
                }
                if reset {
                    self.subscription_reset_pending
                        .store(true, Ordering::SeqCst);
                }
                return None;
            }
            state.recycle_warning = None;
            log::info!("recycled Electrum subscriptions (reason={reason})");
            state.failed_arms.clear();
        }

        // A reconnect hands us a socket with no server-side subscriptions.
        // Re-arm them and force a history re-read so anything that happened
        // while we were deaf still surfaces.
        if self.needs_rearm.swap(false, Ordering::SeqCst) {
            let armed: Vec<ScriptBuf> = state.subscriptions.keys().cloned().collect();
            let mut refused = false;
            for spk in armed {
                match self.arm_subscription(state, &spk) {
                    Ok(()) => {
                        state.dirty.insert(spk);
                    }
                    // Refused for this script alone, so the others still go.
                    Err(e @ WalletError::Electrum(_)) => {
                        log::debug!(
                            "re-arm after reconnect refused for {}: {e:?}",
                            spk.to_electrum_scripthash().to_lower_hex_string()
                        );
                        refused = true;
                    }
                    // Unreachable: the rest would fail the same way, each
                    // after its own retries.
                    Err(e) => {
                        log::debug!(
                            "re-arm after reconnect failed for {}: {e:?}",
                            spk.to_electrum_scripthash().to_lower_hex_string()
                        );
                        self.needs_rearm.store(true, Ordering::SeqCst);
                        return Some(WatchEvent::Unreachable);
                    }
                }
            }
            // Still flagged, every watch stays blind until all are armed.
            if refused {
                self.needs_rearm.store(true, Ordering::SeqCst);
            }
            // The rebuilt socket lost the header subscription too; without it
            // `block_headers_pop` stays empty and tip updates silently stop. The
            // reply is the tip, which covers blocks mined while we were deaf.
            // Recovery reads its height from that, so a refusal must not stop it.
            match self.call(HEADERS_SUBSCRIBE, |c| c.block_headers_subscribe()) {
                Ok(tip) => {
                    let (height, hash) = (tip.height as i64, tip.header.block_hash());
                    // A refused pass runs again on the next poll, so only a new
                    // tip is news there; repeating the same one would keep the
                    // drain from ever finishing.
                    let moved = height != state.last_height || state.last_hash != Some(hash);
                    if moved || !refused {
                        state.last_height = height;
                        state.last_hash = Some(hash);
                        state
                            .pending
                            .push_back(WatchEvent::BlockConnected(BlockRef {
                                height: height as u64,
                                hash: serialize(&hash),
                            }));
                    }
                }
                Err(e) => {
                    log::warn!("re-arm header subscription after reconnect failed: {e:?}");
                    self.needs_rearm.store(true, Ordering::SeqCst);
                    state.pending.push_back(WatchEvent::Unreachable);
                }
            }
            // The poll ends here: the scripts wait for the re-arm.
            if refused {
                state.log_blind_watches(self.needs_rearm.load(Ordering::SeqCst));
                return state.pending.pop_front();
            }
        }

        // The electrum client only reads from the socket while waiting for a
        // reply to its own request, so notifications never arrive on an idle
        // connection. Ping periodically to trigger a socket read. With no script
        // subscribed only tip alerts arrive, which the watcher ignores on Electrum.
        let ping_due = !state.subscriptions.is_empty()
            && state
                .last_ping
                .is_none_or(|at| at.elapsed() >= self.ping_interval);
        if ping_due {
            let pinged = self.call(PING, |c| c.ping());
            // Timed from the end: a ping that failed after its retries must
            // not leave the next poll due to fail the same way at once.
            state.last_ping = Some(std::time::Instant::now());
            if let Err(e) = pinged {
                // Without the ping the socket is never read and the watcher
                // goes deaf while looking alive — loud, not a warning.
                log::error!("electrum notification ping failed: {e:?}");
                state.log_blind_watches(self.needs_rearm.load(Ordering::SeqCst));
                return Some(WatchEvent::Unreachable);
            }
        }

        // Walk subscribed scripts; for any with a pending status change, diff its
        // current history against last-seen and queue new txs.
        let scripts: Vec<ScriptBuf> = state.subscriptions.keys().cloned().collect();
        for spk in scripts {
            // A flagged script is re-read without a fresh notification; the server
            // won't send one just because our last fetch failed. Rate-limited to the
            // ping tick so a broken server isn't hammered.
            let flagged = ping_due && state.dirty.remove(&spk);
            if !flagged {
                match self.call(LOCAL, |c| c.script_pop(&spk)) {
                    Ok(Some(_)) => {}
                    Ok(None) => continue,
                    // The client has no record of this subscription, so it was
                    // rebuilt under us. Re-arm and re-read on the next tick
                    // rather than skipping this script forever.
                    Err(_) => {
                        state.dirty.insert(spk.clone());
                        // Still flagged, a script that fails here is re-armed
                        // on the next poll.
                        match self.arm_subscription(state, &spk) {
                            Ok(()) => {}
                            Err(e @ WalletError::Electrum(_)) => {
                                log::debug!(
                                    "re-arm after script_pop failure refused for {}: {e:?}",
                                    spk.to_electrum_scripthash().to_lower_hex_string()
                                );
                                self.needs_rearm.store(true, Ordering::SeqCst);
                            }
                            // Unreachable: the rest would wait out the same retries.
                            Err(e) => {
                                log::debug!(
                                    "re-arm after script_pop failure for {}: {e:?}",
                                    spk.to_electrum_scripthash().to_lower_hex_string()
                                );
                                self.needs_rearm.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                        continue;
                    }
                }
            }
            let hist = match self.call(GET_HISTORY, |c| c.script_get_history(&spk)) {
                Ok(hist) => {
                    state.history_failures.remove(&spk);
                    hist
                }
                Err(e) => {
                    if state.history_failures.insert(spk.clone()) {
                        log::warn!(
                            "electrum get_history failed for {}: {e:?}",
                            spk.to_electrum_scripthash().to_lower_hex_string()
                        );
                    }
                    state.dirty.insert(spk.clone());
                    // A server answer fails this script alone; an unreachable
                    // transport would make the others wait out the same retries.
                    if matches!(e, WalletError::Electrum(_)) {
                        continue;
                    }
                    break;
                }
            };
            self.surface_history(state, &spk, hist);
        }
        state.log_blind_watches(self.needs_rearm.load(Ordering::SeqCst));
        if let Some(ev) = state.pending.pop_front() {
            return Some(ev);
        }

        // Header tip update.
        let n = match self.call(LOCAL, |c| c.block_headers_pop()) {
            Ok(n) => n?,
            // The client pops a header before decoding it, so one that fails is
            // gone; the re-arm path re-subscribes and reads the tip again.
            Err(e) => {
                log::warn!("electrum header notification unreadable: {e:?}");
                self.needs_rearm.store(true, Ordering::SeqCst);
                return None;
            }
        };
        let height = n.height as i64;
        let hash = n.header.block_hash();
        if height == state.last_height && state.last_hash == Some(hash) {
            return None;
        }
        state.last_height = height;
        state.last_hash = Some(hash);
        Some(WatchEvent::BlockConnected(BlockRef {
            height: height as u64,
            hash: serialize(&hash),
        }))
    }

    fn chain_name(&self) -> Result<String, WalletError> {
        let name = super::chain_name_for(self.network).to_string();
        super::validate_chain_name(&name)?;
        Ok(name)
    }
}

/// The side connection a refund's family is read on.
///
/// `electrum_client` keeps no deadline on a whole reply: its socket timeout
/// restarts with every byte, and it buffers a reply until its newline
/// however long that is. A server could keep a read going, or grow it, for
/// as long as it liked. Here the socket is our own, and every read and write
/// on it, TLS and proxy handshakes included, ends by one deadline and counts
/// against one cap on the bytes read, so the read ends with an error when
/// either runs out.
#[cfg(feature = "lightning")]
mod side {
    use std::{
        convert::TryFrom,
        io::{self, Read, Write},
        net::{SocketAddr, TcpStream, ToSocketAddrs},
        sync::{Arc, Condvar, Mutex},
        time::{Duration, Instant},
    };

    /// The most bytes a refund's family read takes from its server, every
    /// reply and any TLS overhead included: a bound on what a server can make
    /// the read hold, not a size an honest family needs.
    pub(super) const MAX_READ_BYTES: usize = 16 * 1024 * 1024;

    /// Test-only: reads of these txids wait before they connect, holding
    /// their slot, as a server that stalls would.
    #[cfg(test)]
    pub(super) static HELD: std::sync::Mutex<Vec<bitcoin::Txid>> =
        std::sync::Mutex::new(Vec::new());

    /// Test-only: lookups of these names wait, as a resolver that hangs.
    #[cfg(test)]
    pub(super) static HELD_NAMES: Mutex<Vec<String>> = Mutex::new(Vec::new());

    /// Test-only: the name each lookup thread started for, in order.
    #[cfg(test)]
    pub(super) static LOOKUP_NAMES: Mutex<Vec<String>> = Mutex::new(Vec::new());

    /// A name lookup's answer once it is in.
    type Lookup = Arc<(Mutex<Option<Result<Vec<SocketAddr>, String>>>, Condvar)>;

    /// The addresses `address`, `host:port`, looks up to. The lookup runs on
    /// a thread of its own, one per name at a time, since the system resolver
    /// takes no deadline: a lookup that hangs holds that thread, and a caller
    /// waits for it only until `deadline`.
    pub(super) fn resolve(address: &str, deadline: Instant) -> io::Result<Vec<SocketAddr>> {
        static LOOKUPS: Mutex<Vec<(String, Lookup)>> = Mutex::new(Vec::new());
        let lookup = {
            let mut lookups = LOOKUPS.lock().unwrap_or_else(|e| e.into_inner());
            match lookups.iter().find(|(name, _)| name == address) {
                Some((_, lookup)) => lookup.clone(),
                None => {
                    let lookup: Lookup = Arc::new((Mutex::new(None), Condvar::new()));
                    let (name, done) = (address.to_string(), lookup.clone());
                    // Registered under the lock, so the thread removes it
                    // only after it is there.
                    #[cfg(test)]
                    LOOKUP_NAMES
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(address.to_string());
                    std::thread::Builder::new()
                        .name("electrum-lookup".to_string())
                        .spawn(move || {
                            #[cfg(test)]
                            while HELD_NAMES
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .contains(&name)
                            {
                                std::thread::sleep(Duration::from_millis(10));
                            }
                            let found = name
                                .to_socket_addrs()
                                .map(Iterator::collect)
                                .map_err(|e| format!("cannot look up the server's name: {e}"));
                            LOOKUPS
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .retain(|(looked_up, _)| *looked_up != name);
                            *done.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(found);
                            done.1.notify_all();
                        })
                        .map_err(|e| failed(format!("cannot start the name lookup: {e}")))?;
                    lookups.push((address.to_string(), lookup.clone()));
                    lookup
                }
            }
        };
        let (found, ready) = &*lookup;
        let mut found = found.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(found) = found.as_ref() {
                return found.clone().map_err(failed);
            }
            let left = deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "looking up the server's name ran out of time",
                    )
                })?;
            found = ready
                .wait_timeout(found, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// A socket that gives up at `deadline` and after reading `left` more
    /// bytes.
    #[derive(Debug)]
    pub(super) struct Guarded {
        stream: TcpStream,
        deadline: Instant,
        /// The longest one read or write waits, as `electrum_client`'s own
        /// socket timeout.
        idle: Duration,
        left: usize,
    }

    impl Guarded {
        fn remaining(&self) -> io::Result<Duration> {
            time_left(self.deadline).map(|left| left.min(self.idle))
        }
    }

    /// A read or write that waited out its timeout reads the same on every
    /// platform: Unix reports it as `WouldBlock`, Windows as `TimedOut`.
    fn quiet(e: io::Error) -> io::Error {
        if e.kind() == io::ErrorKind::WouldBlock {
            io::Error::new(io::ErrorKind::TimedOut, "electrum: the server went quiet")
        } else {
            e
        }
    }

    impl Read for Guarded {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if self.left == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "electrum: the server sent more than the read takes",
                ));
            }
            self.stream.set_read_timeout(Some(self.remaining()?))?;
            let take = buf.len().min(self.left);
            let read = self.stream.read(&mut buf[..take]).map_err(quiet)?;
            self.left -= read;
            Ok(read)
        }
    }

    impl Write for Guarded {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.stream.set_write_timeout(Some(self.remaining()?))?;
            self.stream.write(buf).map_err(quiet)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.stream.flush()
        }
    }

    /// The side connection's stream: [`Guarded`], or TLS over it.
    #[derive(Debug)]
    pub(super) enum GuardedStream {
        Plain(Guarded),
        Tls(Box<rustls::StreamOwned<rustls::ClientConnection, Guarded>>),
    }

    impl Read for GuardedStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self {
                Self::Plain(stream) => stream.read(buf),
                Self::Tls(stream) => stream.read(buf),
            }
        }
    }

    impl Write for GuardedStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            match self {
                Self::Plain(stream) => stream.write(buf),
                Self::Tls(stream) => stream.write(buf),
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            match self {
                Self::Plain(stream) => stream.flush(),
                Self::Tls(stream) => stream.flush(),
            }
        }
    }

    fn failed(msg: impl Into<String>) -> io::Error {
        io::Error::other(msg.into())
    }

    /// Opens the stream to the server at `url`, `tcp://` or `ssl://`, through
    /// the SOCKS5 proxy at `socks5` when there is one, checking the server's
    /// certificate when `validate_domain`.
    pub(super) fn connect(
        url: &str,
        socks5: Option<&str>,
        addrs: &[SocketAddr],
        validate_domain: bool,
        deadline: Instant,
        idle: Duration,
    ) -> io::Result<GuardedStream> {
        let (tls, target) = match url.strip_prefix("ssl://") {
            Some(target) => (true, target),
            None => (false, url.strip_prefix("tcp://").unwrap_or(url)),
        };
        let (host, port) = target
            .rsplit_once(':')
            .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)))
            .ok_or_else(|| failed("electrum: the server address has no port"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let mut stream = open(addrs, deadline, idle)?;
        if socks5.is_some() {
            socks5_connect(&mut stream, host, port)?;
        }
        if !tls {
            return Ok(GuardedStream::Plain(stream));
        }
        let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| {
            failed(format!(
                "electrum: the server's host is not a valid name: {e}"
            ))
        })?;
        let connection =
            rustls::ClientConnection::new(Arc::new(tls_config(validate_domain)?), name)
                .map_err(|e| failed(format!("electrum: cannot start TLS: {e}")))?;
        // The handshake runs on the first read or write, under the deadline.
        Ok(GuardedStream::Tls(Box::new(rustls::StreamOwned::new(
            connection, stream,
        ))))
    }

    /// A socket to the server or proxy, trying each of `addrs`, the
    /// addresses its name was looked up to, while the deadline lasts.
    fn open(addrs: &[SocketAddr], deadline: Instant, idle: Duration) -> io::Result<Guarded> {
        let mut last = None;
        for resolved in addrs {
            // Past the deadline, the last address's own failure says more.
            let time = match time_left(deadline) {
                Ok(time) => time.min(idle),
                Err(e) => return Err(last.unwrap_or(e)),
            };
            match TcpStream::connect_timeout(resolved, time) {
                Ok(stream) => {
                    return Ok(Guarded {
                        stream,
                        deadline,
                        idle,
                        left: MAX_READ_BYTES,
                    })
                }
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| failed("electrum: the server's name resolves to nothing")))
    }

    /// The time to `deadline`, or an error once it has passed.
    fn time_left(deadline: Instant) -> io::Result<Duration> {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "electrum: the read ran out of time",
                )
            })
    }

    /// The no-authentication SOCKS5 handshake (RFC 1928) asking the proxy to
    /// connect to `host:port` by name.
    fn socks5_connect(stream: &mut Guarded, host: &str, port: u16) -> io::Result<()> {
        stream.write_all(&[5, 1, 0])?;
        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice)?;
        match choice {
            [5, 0] => {}
            [5, _] => {
                return Err(failed(
                    "electrum: the socks5 proxy takes no connection without authentication",
                ))
            }
            _ => return Err(failed("electrum: the proxy did not answer as socks5")),
        }
        // An address goes as one, as `electrum_client` sends it; a name goes
        // for the proxy to resolve.
        let mut request = vec![5, 1, 0];
        match host.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) => {
                request.push(1);
                request.extend_from_slice(&ip.octets());
            }
            Ok(std::net::IpAddr::V6(ip)) => {
                request.push(4);
                request.extend_from_slice(&ip.octets());
            }
            Err(_) => {
                let name = u8::try_from(host.len())
                    .map_err(|_| failed("electrum: the server's host is too long for socks5"))?;
                request.push(3);
                request.push(name);
                request.extend_from_slice(host.as_bytes());
            }
        }
        request.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&request)?;
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply)?;
        if reply[0] != 5 || reply[1] != 0 {
            return Err(failed(format!(
                "electrum: the socks5 proxy could not connect, code {}",
                reply[1]
            )));
        }
        let bound = match reply[3] {
            1 => 4,
            4 => 16,
            3 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len)?;
                len[0] as usize
            }
            other => return Err(failed(format!("electrum: socks5 address type {other}"))),
        };
        stream.read_exact(&mut vec![0u8; bound + 2])
    }

    /// TLS settings as `electrum_client` uses them: the web's root
    /// certificates, or, for an onion server, no certificate check.
    fn tls_config(validate_domain: bool) -> io::Result<rustls::ClientConfig> {
        // ring is the provider this crate builds rustls with; rustls 0.23.48
        // deprecates it only for lacking post-quantum key exchange.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| failed(format!("electrum: cannot set up TLS: {e}")))?;
        Ok(if validate_domain {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            builder.with_root_certificates(roots).with_no_client_auth()
        } else {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerification(provider)))
                .with_no_client_auth()
        })
    }

    /// Accepts any certificate, for an onion server: Tor authenticates it.
    #[derive(Debug)]
    struct NoVerification(Arc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for NoVerification {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        sync::{Arc, Barrier},
        thread,
    };

    use bitcoin::{consensus::encode::serialize_hex, Amount};
    use electrum_client::Error;

    use super::*;
    use crate::{utill::MIN_RELAY_FEE_RATE, wallet::AnyBlockchain};

    // Unit tests do not use the integration fixture's file logger. Capture only
    // this thread so parallel tests cannot contribute to these assertions.
    thread_local! {
        static LOGS: std::cell::RefCell<Vec<(log::Level, String)>> = const {
            std::cell::RefCell::new(Vec::new())
        };
    }

    pub(crate) fn take_logs() -> Vec<(log::Level, String)> {
        struct Logger;
        impl log::Log for Logger {
            fn enabled(&self, _: &log::Metadata<'_>) -> bool {
                true
            }
            fn log(&self, record: &log::Record<'_>) {
                if record.target().starts_with("openswap::") {
                    LOGS.with(|logs| {
                        logs.borrow_mut()
                            .push((record.level(), record.args().to_string()))
                    });
                }
            }
            fn flush(&self) {}
        }
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            log::set_logger(&Logger).expect("install unit test logger");
            log::set_max_level(log::LevelFilter::Debug);
        });
        LOGS.with(|logs| std::mem::take(&mut *logs.borrow_mut()))
    }

    fn cfg(url: &str, socks5: Option<&str>) -> ElectrumConfig {
        ElectrumConfig {
            url: url.to_string(),
            socks5: socks5.map(str::to_string),
            ..Default::default()
        }
    }

    fn read_request(reader: &mut BufReader<std::net::TcpStream>) -> Value {
        let mut line = String::new();
        reader.read_line(&mut line).expect("read electrum request");
        serde_json::from_str(&line).expect("parse electrum request")
    }

    fn write_result(stream: &mut std::net::TcpStream, request: &Value, result: Value) {
        serde_json::to_writer(
            &mut *stream,
            &json!({ "jsonrpc": "2.0", "id": request["id"], "result": result }),
        )
        .expect("write electrum response");
        stream.write_all(b"\n").expect("terminate response");
        stream.flush().expect("flush electrum response");
    }

    /// A running [`mock_electrum`] server.
    pub(crate) struct MockElectrum {
        pub(crate) url: String,
        /// Every method called, in order.
        pub(crate) calls: Arc<Mutex<Vec<String>>>,
        hang_up: Arc<AtomicBool>,
        down: Arc<AtomicBool>,
        dropped: Arc<Mutex<Option<String>>>,
        tip: Arc<Mutex<(u64, String)>>,
        notifications: Arc<Mutex<Vec<Value>>>,
    }

    impl MockElectrum {
        /// Send a `method` notification with `params` ahead of the next reply.
        pub(crate) fn notify(&self, method: &str, params: Value) {
            self.notifications
                .lock()
                .unwrap()
                .push(json!({ "jsonrpc": "2.0", "method": method, "params": params }));
        }

        /// The tip `blockchain.headers.subscribe` reports from now on.
        pub(crate) fn set_tip(&self, height: u64, header: &bitcoin::block::Header) {
            *self.tip.lock().unwrap() = (height, serialize_hex(header));
        }

        /// Drop the connection at its next request, unanswered, as a
        /// restarting server would. Later connections are served as before.
        pub(crate) fn hang_up(&self) {
            self.hang_up.store(true, Ordering::SeqCst);
        }

        /// While set the server is down: connections are refused, and open
        /// ones are dropped at their next request.
        pub(crate) fn set_down(&self, down: bool) {
            self.down.store(down, Ordering::SeqCst);
        }

        /// Drop the connection, unanswered, at each request for `method`,
        /// after recording it. `None` serves every method again.
        pub(crate) fn drop_requests_for(&self, method: Option<&str>) {
            *self.dropped.lock().unwrap() = method.map(str::to_string);
        }
    }

    /// Serves the Electrum protocol from `answer` on every connection and
    /// records each method called. The handshake and pings are answered here;
    /// an `Err` is sent as the JSON-RPC error object. Runs until the test
    /// process exits.
    pub(crate) fn mock_electrum(
        answer: impl Fn(&str, &Value) -> Result<Value, Value> + Send + Sync + 'static,
    ) -> MockElectrum {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock electrum");
        let url = format!("tcp://{}", listener.local_addr().unwrap());
        let header_hex =
            serialize_hex(&bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let hang_up = Arc::new(AtomicBool::new(false));
        let down = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(Mutex::new(None::<String>));
        let tip = Arc::new(Mutex::new((1, header_hex.clone())));
        let notifications = Arc::new(Mutex::new(Vec::new()));
        let answer = Arc::new(answer);
        let (server_calls, server_hang_up, server_down) =
            (calls.clone(), hang_up.clone(), down.clone());
        let (server_dropped, server_tip) = (dropped.clone(), tip.clone());
        let server_notifications = notifications.clone();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            // Polled rather than blocking in accept, so going down can close
            // the listener and refuse connections, and coming back can rebind.
            let mut listener = Some(listener);
            loop {
                if server_down.load(Ordering::SeqCst) {
                    listener = None;
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                let Some(open) = &listener else {
                    listener = TcpListener::bind(addr).ok();
                    if listener.is_none() {
                        thread::sleep(Duration::from_millis(5));
                    }
                    continue;
                };
                open.set_nonblocking(true).expect("poll mock electrum");
                let stream = match open.accept() {
                    Ok((stream, _)) => stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(_) => return,
                };
                stream
                    .set_nonblocking(false)
                    .expect("block mock connection");
                let (answer, calls) = (answer.clone(), server_calls.clone());
                let (header_hex, hang_up) = (header_hex.clone(), server_hang_up.clone());
                let (down, dropped) = (server_down.clone(), server_dropped.clone());
                let (tip, notifications) = (server_tip.clone(), server_notifications.clone());
                thread::spawn(move || {
                    let mut writer = stream.try_clone().expect("clone electrum stream");
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        if hang_up.swap(false, Ordering::SeqCst) || down.load(Ordering::SeqCst) {
                            return;
                        }
                        let request: Value = serde_json::from_str(&line).unwrap();
                        line.clear();
                        let method = request["method"].as_str().unwrap_or_default();
                        calls.lock().unwrap().push(method.to_string());
                        if dropped.lock().unwrap().as_deref() == Some(method) {
                            return;
                        }
                        let reply = match method {
                            // Fall back to the genesis header for the network.
                            "server.features" => {
                                Err(json!({ "code": -32601, "message": "method not found" }))
                            }
                            "blockchain.block.header" => Ok(json!(header_hex)),
                            "blockchain.headers.subscribe" => {
                                let (height, hex) = tip.lock().unwrap().clone();
                                Ok(json!({ "height": height, "hex": hex }))
                            }
                            "server.ping" => Ok(Value::Null),
                            method => answer(method, &request["params"]),
                        };
                        let mut response = json!({ "jsonrpc": "2.0", "id": request["id"] });
                        match reply {
                            Ok(result) => response["result"] = result,
                            Err(error) => response["error"] = error,
                        }
                        let queued = std::mem::take(&mut *notifications.lock().unwrap());
                        for message in queued.iter().chain([&response]) {
                            if serde_json::to_writer(&mut writer, message).is_err()
                                || writer.write_all(b"\n").is_err()
                            {
                                return;
                            }
                        }
                        if writer.flush().is_err() {
                            return;
                        }
                    }
                });
            }
        });
        MockElectrum {
            url,
            calls,
            hang_up,
            down,
            dropped,
            tip,
            notifications,
        }
    }

    /// A block header distinct for each `nonce`, standing in for a block mined
    /// on genesis. The parent keeps it apart from genesis, whose nonce is 2.
    fn block_header(nonce: u32) -> bitcoin::block::Header {
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        bitcoin::block::Header {
            nonce,
            prev_blockhash: genesis.block_hash(),
            ..genesis
        }
    }

    /// The Electrum scripthash of `script`, as the protocol sends it.
    pub(crate) fn scripthash(script: &Script) -> String {
        script.to_electrum_scripthash().to_lower_hex_string()
    }

    /// A transaction spending `outpoint`, with one output so it has a script
    /// whose history lists it.
    fn spend_of(outpoint: OutPoint) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: outpoint,
                ..Default::default()
            }],
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        }
    }

    /// A backend whose server lists `tx` in every script's history and serves
    /// it from `transaction.get` only while `fetchable` is set. Nothing is
    /// subscribed yet.
    fn backend_with_unfetchable(tx: &Transaction, fetchable: &Arc<AtomicBool>) -> Electrum {
        let (txid, hex) = (tx.compute_txid(), serialize_hex(tx));
        let fetchable = fetchable.clone();
        let server = mock_electrum(move |method, _params| match method {
            "blockchain.scripthash.subscribe" => Ok(Value::Null),
            "blockchain.scripthash.get_history" => Ok(json!([{ "tx_hash": txid, "height": 0 }])),
            "blockchain.transaction.get" if fetchable.load(Ordering::SeqCst) => Ok(json!(hex)),
            "blockchain.transaction.get" => Err(json!({ "code": 1, "message": "daemon error" })),
            method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
        });
        Electrum::new(&ElectrumConfig {
            url: server.url,
            max_retries: 1,
            // Every poll is a ping tick, so a flagged script is re-read on each.
            poll_interval_secs: Some(0),
            ..Default::default()
        })
        .expect("connect to mock electrum")
    }

    /// Whether a few polls surface a transaction.
    fn polls_see_a_tx(backend: &Electrum) -> bool {
        (0..5)
            .filter_map(|_| backend.poll_event())
            .any(|event| matches!(event, WatchEvent::TxSeen { .. }))
    }

    /// Once the retries for a failing fetch are spent, the transaction must
    /// still be fetched by a later read of the script's history, here the one
    /// after a reconnect.
    #[test]
    fn a_fetch_given_up_on_is_retried_by_a_later_history_read() {
        let claim = spend_of(OutPoint::new(Txid::from_byte_array([1; 32]), 0));
        let fetchable = Arc::new(AtomicBool::new(false));
        let backend = backend_with_unfetchable(&claim, &fetchable);
        let script = ScriptBuf::from_bytes(vec![0x51]);

        backend
            .subscribe_script(&script, OutPoint::null())
            .expect("subscribe");
        assert!(!polls_see_a_tx(&backend), "the fetch still fails");

        fetchable.store(true, Ordering::SeqCst);
        backend.needs_rearm.store(true, Ordering::SeqCst);
        assert!(
            polls_see_a_tx(&backend),
            "the transaction the retries gave up on was never fetched again"
        );
    }

    /// A transaction that never fetches is counted again on every later read
    /// of its script, so the count must stop at its ceiling, not overflow, and
    /// spent retries must stay spent.
    #[test]
    fn a_fetch_failing_for_good_stops_counting_at_the_ceiling() {
        let txid = Txid::from_byte_array([1; 32]);
        let mut attempts = HashMap::from([(txid, u8::MAX - 1)]);
        for _ in 0..3 {
            assert!(!retry_fetch(&mut attempts, txid, 1));
            assert_eq!(attempts[&txid], u8::MAX);
        }
    }

    /// A count at its ceiling must not keep the transaction from being fetched
    /// by a later history read once the server can serve it.
    #[test]
    fn a_fetch_counted_to_the_ceiling_is_still_recovered() {
        let claim = spend_of(OutPoint::new(Txid::from_byte_array([1; 32]), 0));
        let fetchable = Arc::new(AtomicBool::new(false));
        let backend = backend_with_unfetchable(&claim, &fetchable);
        let script = ScriptBuf::from_bytes(vec![0x51]);

        backend
            .subscribe_script(&script, OutPoint::null())
            .expect("subscribe");
        backend
            .notifier
            .lock()
            .unwrap()
            .fetch_attempts
            .insert(claim.compute_txid(), u8::MAX);
        assert!(!polls_see_a_tx(&backend), "the fetch still fails");

        fetchable.store(true, Ordering::SeqCst);
        backend.needs_rearm.store(true, Ordering::SeqCst);
        assert!(
            polls_see_a_tx(&backend),
            "the transaction at the count ceiling was never fetched again"
        );
        assert!(!backend
            .notifier
            .lock()
            .unwrap()
            .fetch_attempts
            .contains_key(&claim.compute_txid()));
    }

    /// While the server keeps refusing a re-arm, each new tip must still come
    /// through once, a block replaced at the same height included, and an
    /// unchanged tip not at all, so the poll keeps ending.
    #[test]
    fn a_refused_re_arm_reports_each_new_tip_once() {
        let refuse = Arc::new(AtomicBool::new(false));
        let server = {
            let refuse = refuse.clone();
            mock_electrum(move |method, _params| match method {
                "blockchain.scripthash.subscribe" if refuse.load(Ordering::SeqCst) => {
                    Err(json!({ "code": 1, "message": "too many subscriptions" }))
                }
                "blockchain.scripthash.subscribe" => Ok(Value::Null),
                "blockchain.scripthash.get_history" => Ok(json!([])),
                method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
            })
        };
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries: 1,
            poll_interval_secs: Some(0),
            ..Default::default()
        })
        .expect("connect to mock electrum");
        let script = ScriptBuf::from_bytes(vec![0x51]);
        backend
            .subscribe_script(&script, OutPoint::null())
            .expect("subscribe");
        refuse.store(true, Ordering::SeqCst);
        server.hang_up();
        let tips = || -> Vec<(u64, Vec<u8>)> {
            (0..5)
                .filter_map(|_| backend.poll_event())
                .filter_map(|event| match event {
                    WatchEvent::BlockConnected(b) => Some((b.height, b.hash)),
                    _ => None,
                })
                .collect()
        };
        assert!(tips().is_empty(), "the tip has not moved");

        let mined = block_header(2);
        server.set_tip(2, &mined);
        assert_eq!(tips(), [(2, serialize(&mined.block_hash()))]);
        let replacement = block_header(3);
        server.set_tip(2, &replacement);
        assert_eq!(tips(), [(2, serialize(&replacement.block_hash()))]);
        assert!(backend.may_have_missed(&script));
    }

    #[test]
    fn malformed_replies_are_not_retried() {
        let reply = Arc::new(Mutex::new(Value::Null));
        let server = {
            let reply = reply.clone();
            mock_electrum(move |method, _params| match method {
                "blockchain.transaction.get" => Ok(reply.lock().unwrap().clone()),
                method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
            })
        };
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries: 1,
            ..Default::default()
        })
        .expect("connect to mock electrum");
        let txid = Txid::from_byte_array([1; 32]);
        for (answer, expected) in [
            (json!(5), "InvalidResponse"),
            (json!("zz"), "Hex"),
            (json!("00"), "Bitcoin"),
        ] {
            *reply.lock().unwrap() = answer;
            let fetches = |calls: &Vec<String>| {
                calls
                    .iter()
                    .filter(|m| *m == "blockchain.transaction.get")
                    .count()
            };
            let before = fetches(&server.calls.lock().unwrap());
            let result = backend.call("blockchain.transaction.get", |c| c.transaction_get(&txid));
            let name = match &result {
                Err(WalletError::Electrum(Error::InvalidResponse(_))) => "InvalidResponse",
                Err(WalletError::Electrum(Error::Hex(_))) => "Hex",
                Err(WalletError::Electrum(Error::Bitcoin(_))) => "Bitcoin",
                other => panic!("expected {}, got {:?}", expected, other),
            };
            assert_eq!(name, expected);
            assert_eq!(
                fetches(&server.calls.lock().unwrap()) - before,
                1,
                "{}",
                expected
            );
            assert_eq!(backend.reconnect_count(), 0, "{}", expected);
        }
    }

    /// A script whose last mempool transaction is evicted gets a `null` status,
    /// which the client fails to decode while reading another reply.
    #[test]
    fn an_unreadable_script_notification_drops_cached_coins() {
        let script = ScriptBuf::from_bytes(vec![0x51]);
        let coins = Arc::new(Mutex::new(vec![json!({
            "height": 0, "tx_hash": "11".repeat(32), "tx_pos": 0, "value": 1_000
        })]));
        let server = {
            let coins = coins.clone();
            mock_electrum(move |method, _params| match method {
                "blockchain.scripthash.subscribe" => Ok(json!("aa".repeat(32))),
                "blockchain.scripthash.listunspent" => Ok(json!(coins.lock().unwrap().clone())),
                method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
            })
        };
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries: 1,
            ..Default::default()
        })
        .expect("connect to mock electrum");
        backend.watch_script(&script, None);
        assert_eq!(backend.list_unspent(None, None).unwrap().len(), 1);
        assert_eq!(backend.list_unspent(None, None).unwrap().len(), 1);

        coins.lock().unwrap().clear();
        server.notify(
            "blockchain.scripthash.subscribe",
            json!([scripthash(&script), null]),
        );
        assert!(backend.list_unspent(None, None).unwrap().is_empty());
    }

    #[test]
    fn an_unreadable_header_notification_rereads_the_tip() {
        let server = mock_electrum(|method, _params| {
            Err(json!({ "code": -32601, "message": format!("unexpected {method}") }))
        });
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries: 1,
            poll_interval_secs: Some(0),
            ..Default::default()
        })
        .expect("connect to mock electrum");
        let mined = block_header(2);
        server.set_tip(2, &mined);
        server.notify(
            "blockchain.headers.subscribe",
            json!([{ "height": 2, "hex": "00" }]),
        );
        backend.call(PING, |c| c.ping()).expect("ping");

        assert!(backend.poll_event().is_none(), "the bad header is dropped");
        match backend.poll_event() {
            Some(WatchEvent::BlockConnected(b)) => {
                assert_eq!((b.height, b.hash), (2, serialize(&mined.block_hash())))
            }
            other => panic!("expected the tip, got {:?}", other),
        }
    }

    /// Retries spent on a script's earlier subscription must not leave its
    /// next one giving up at the first failed fetch.
    #[test]
    fn a_resubscribed_script_retries_a_failed_fetch() {
        let claim = spend_of(OutPoint::new(Txid::from_byte_array([1; 32]), 0));
        let fetchable = Arc::new(AtomicBool::new(false));
        let backend = backend_with_unfetchable(&claim, &fetchable);
        let script = ScriptBuf::from_bytes(vec![0x51]);

        backend
            .subscribe_script(&script, OutPoint::null())
            .expect("subscribe");
        assert!(!polls_see_a_tx(&backend), "the fetch still fails");
        backend
            .unsubscribe_script(&script, OutPoint::null())
            .expect("unsubscribe");
        backend
            .subscribe_script(&script, OutPoint::null())
            .expect("subscribe again");

        fetchable.store(true, Ordering::SeqCst);
        assert!(
            polls_see_a_tx(&backend),
            "the second subscription gave up on the failed fetch at once"
        );
    }

    /// The raw transactions `txs` by txid, as `transaction.get` serves them.
    #[cfg(feature = "lightning")]
    fn served_by_txid(txs: &[&Transaction]) -> HashMap<String, String> {
        txs.iter()
            .map(|tx| (tx.compute_txid().to_string(), serialize_hex(*tx)))
            .collect()
    }

    /// The `transaction.get` answer for the txid in `params`.
    fn get_served(served: &HashMap<String, String>, params: &Value) -> Result<Value, Value> {
        served
            .get(params[0].as_str().unwrap_or_default())
            .map(|hex| json!(hex))
            .ok_or_else(|| json!({ "code": 1, "message": "daemon error" }))
    }

    /// A backend whose one script lists `history` as (tx, height), and whose
    /// `transaction.get` fails for each tx in `unfetchable`.
    fn backend_over(history: &[(Transaction, i32)], unfetchable: &[&Transaction]) -> Electrum {
        let entries: Vec<Value> = history
            .iter()
            .map(|(tx, height)| json!({ "tx_hash": tx.compute_txid(), "height": height }))
            .collect();
        let served: HashMap<String, String> = history
            .iter()
            .filter(|(tx, _)| !unfetchable.contains(&tx))
            .map(|(tx, _)| (tx.compute_txid().to_string(), serialize_hex(tx)))
            .collect();
        let server = mock_electrum(move |method, params| match method {
            "blockchain.scripthash.get_history" => Ok(json!(entries)),
            "blockchain.transaction.get" => get_served(&served, params),
            method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
        });
        Electrum::new(&ElectrumConfig {
            url: server.url,
            max_retries: 0,
            ..Default::default()
        })
        .expect("connect to mock electrum")
    }

    /// A transaction paying the test script, made distinct by `n`.
    fn deposit(n: u8) -> Transaction {
        spend_of(OutPoint::new(Txid::from_byte_array([n; 32]), 0))
    }

    /// What replacing a mempool transaction has to beat: its fee and the
    /// fees of everything spending from it, each worked out from its inputs
    /// and outputs. A fee the server reports, right or wrong, is not used.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_adds_up_the_mempool_family() {
        let pay = |outpoint, sats| {
            let mut tx = spend_of(outpoint);
            tx.output[0].value = Amount::from_sat(sats);
            tx
        };
        let funding = deposit(1);
        let refund = pay(OutPoint::new(funding.compute_txid(), 0), 700);
        let child = pay(OutPoint::new(refund.compute_txid(), 0), 200);
        let unrelated = deposit(9);
        let entries = json!([
            { "tx_hash": funding.compute_txid(), "height": 101 },
            { "tx_hash": refund.compute_txid(), "height": 0, "fee": 60_000 },
            { "tx_hash": child.compute_txid(), "height": -1 },
            { "tx_hash": unrelated.compute_txid(), "height": 0, "fee": 50 },
        ]);
        let (backend, _server) = family_backend(entries, &[&funding, &refund, &child, &unrelated]);
        // The refund's own fee comes from the same read.
        assert_eq!(
            backend
                .package_fee_until(
                    &refund.compute_txid(),
                    Duration::from_secs(20),
                    &AtomicBool::new(false)
                )
                .unwrap(),
            Some((Amount::from_sat(800), Amount::from_sat(300)))
        );
        // 1000 - 700 for the refund, whatever the server reports, and 700 - 200
        // for its child.
        assert_eq!(
            backend
                .package_fee_within(&refund.compute_txid(), Duration::from_secs(20))
                .unwrap(),
            Some(Amount::from_sat(800))
        );
        assert_eq!(
            backend
                .package_fee_within(&child.compute_txid(), Duration::from_secs(20))
                .unwrap(),
            Some(Amount::from_sat(500))
        );
        // A confirmed transaction is not in the mempool.
        assert_eq!(
            backend
                .package_fee_within(&funding.compute_txid(), Duration::from_secs(20))
                .unwrap(),
            None
        );
    }

    /// A refund with many outputs is read in one round trip for its
    /// histories, so its width cannot run a reader out of budget.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_reads_a_wide_refund() {
        let funding = deposit(1);
        let mut refund = spend_of(OutPoint::new(funding.compute_txid(), 0));
        refund.output = (0..120u8)
            .map(|i| bitcoin::TxOut {
                value: Amount::from_sat(5),
                script_pubkey: ScriptBuf::from_bytes(vec![0x01, i]),
            })
            .collect();
        let entries = json!([
            { "tx_hash": funding.compute_txid(), "height": 101 },
            { "tx_hash": refund.compute_txid(), "height": 0 },
        ]);
        let (backend, _server) = family_backend(entries, &[&funding, &refund]);
        // 1000 in, 120 outputs of 5 out.
        assert_eq!(
            backend
                .package_fee_within(&refund.compute_txid(), Duration::from_secs(20))
                .unwrap(),
            Some(Amount::from_sat(400))
        );
    }

    /// A child paying only to `OP_RETURN` has no history of its own on an
    /// Electrum server, as on Core it has no output to look up, and its fee
    /// still counts in the refund's family.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_counts_a_child_paying_only_to_op_return() {
        let funding = deposit(1);
        let mut refund = spend_of(OutPoint::new(funding.compute_txid(), 0));
        refund.output[0].value = Amount::from_sat(600);
        refund.output.push(bitcoin::TxOut {
            value: Amount::from_sat(100),
            script_pubkey: ScriptBuf::from_bytes(vec![0x01, 0x02]),
        });
        let mut child = spend_of(OutPoint::new(refund.compute_txid(), 1));
        child.output[0] = bitcoin::TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(vec![0x6a, 0x04, 0x42, 0x42, 0x42, 0x42]),
        };
        assert!(child.output[0].script_pubkey.is_op_return());
        let op_return = scripthash(&child.output[0].script_pubkey);
        let entries = json!([
            { "tx_hash": funding.compute_txid(), "height": 101 },
            { "tx_hash": refund.compute_txid(), "height": 0 },
            { "tx_hash": child.compute_txid(), "height": 0 },
        ]);
        let served = served_by_txid(&[&funding, &refund, &child]);
        let server = mock_electrum(move |method, params| match method {
            // A server keeps no entries for an `OP_RETURN` script.
            "blockchain.scripthash.get_mempool"
                if params[0].as_str() == Some(op_return.as_str()) =>
            {
                Ok(json!([]))
            }
            "blockchain.scripthash.get_mempool" => Ok(entries.clone()),
            "blockchain.transaction.get" => get_served(&served, params),
            method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
        });
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries: 0,
            ..Default::default()
        })
        .expect("connect to mock electrum");
        // 1000 - 700 for the refund, and 100 - 0 for its child.
        assert_eq!(
            backend
                .package_fee_within(&refund.compute_txid(), Duration::from_secs(20))
                .unwrap(),
            Some(Amount::from_sat(400))
        );
    }

    /// A refund paying only to `OP_RETURN` has no history among its
    /// outputs, and is found under the script it spends rather than read as
    /// gone, so it is still outbid.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_finds_a_refund_paying_only_to_op_return() {
        let funding = deposit(1);
        let mut refund = spend_of(OutPoint::new(funding.compute_txid(), 0));
        refund.output[0] = bitcoin::TxOut {
            value: Amount::from_sat(900),
            script_pubkey: ScriptBuf::from_bytes(vec![0x6a, 0x01, 0x42]),
        };
        let entries = json!([
            { "tx_hash": funding.compute_txid(), "height": 101 },
            { "tx_hash": refund.compute_txid(), "height": 0 },
        ]);
        let (backend, _server) = family_backend(entries, &[&funding, &refund]);
        // 1000 in, 900 to `OP_RETURN`.
        assert_eq!(
            backend
                .package_fee_until(
                    &refund.compute_txid(),
                    Duration::from_secs(20),
                    &AtomicBool::new(false)
                )
                .unwrap(),
            Some((Amount::from_sat(100), Amount::from_sat(100)))
        );
    }

    /// A family larger than a replacement can evict is an error, never a
    /// partial sum.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_refuses_a_family_no_replacement_can_evict() {
        let funding = deposit(1);
        let mut refund = spend_of(OutPoint::new(funding.compute_txid(), 0));
        refund.output = (0..101u8)
            .map(|i| bitcoin::TxOut {
                value: Amount::from_sat(5),
                script_pubkey: ScriptBuf::from_bytes(vec![0x01, i]),
            })
            .collect();
        let children: Vec<Transaction> = (0..101)
            .map(|vout| {
                let mut child = spend_of(OutPoint::new(refund.compute_txid(), vout));
                child.output[0].value = Amount::from_sat(1);
                child
            })
            .collect();
        let mut entries = vec![
            json!({ "tx_hash": funding.compute_txid(), "height": 101 }),
            json!({ "tx_hash": refund.compute_txid(), "height": 0 }),
        ];
        entries.extend(
            children
                .iter()
                .map(|tx| json!({ "tx_hash": tx.compute_txid(), "height": 0 })),
        );
        let mut served = vec![&funding, &refund];
        served.extend(children.iter());
        let (backend, _server) = family_backend(json!(entries), &served);
        assert!(backend
            .package_fee_within(&refund.compute_txid(), Duration::from_secs(20))
            .is_err());
    }

    /// A server too slow for the budget gets an error, not a partial sum: the
    /// budget is asked before every round trip.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_gives_up_when_the_server_is_too_slow() {
        let funding = deposit(1);
        let mut refund = spend_of(OutPoint::new(funding.compute_txid(), 0));
        refund.output[0].value = Amount::from_sat(700);
        let mut child = spend_of(OutPoint::new(refund.compute_txid(), 0));
        child.output[0].value = Amount::from_sat(200);
        let entries = json!([
            { "tx_hash": funding.compute_txid(), "height": 101 },
            { "tx_hash": refund.compute_txid(), "height": 0 },
            { "tx_hash": child.compute_txid(), "height": 0 },
        ]);
        let served = served_by_txid(&[&funding, &refund, &child]);
        let server = mock_electrum(move |method, params| match method {
            "blockchain.scripthash.get_mempool" => {
                thread::sleep(Duration::from_millis(300));
                Ok(entries.clone())
            }
            "blockchain.transaction.get" => get_served(&served, params),
            method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
        });
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries: 0,
            ..Default::default()
        })
        .expect("connect to mock electrum");
        assert!(backend
            .package_fee_within(&refund.compute_txid(), Duration::from_millis(100))
            .is_err());
        // With time to spare the same family reads in full: 300 for the
        // refund and 500 for its child.
        assert_eq!(
            backend
                .package_fee_within(&refund.compute_txid(), Duration::from_secs(20))
                .unwrap(),
            Some(Amount::from_sat(800))
        );
    }

    /// Side reads share one process-wide count of running reads, so the tests
    /// that make them take turns.
    #[cfg(feature = "lightning")]
    static SIDE_READS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A server at the returned url that hands each connection to `serve` on
    /// a thread of its own.
    #[cfg(feature = "lightning")]
    fn side_server(serve: impl Fn(std::net::TcpStream) + Send + Sync + 'static) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("tcp://{}", listener.local_addr().unwrap());
        let serve = Arc::new(serve);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let serve = serve.clone();
                thread::spawn(move || serve(stream));
            }
        });
        url
    }

    /// A family read of `txid` on a side connection to `url` within `budget`,
    /// with the 5 s socket timeout a side connection has.
    #[cfg(feature = "lightning")]
    fn side_read(
        url: &str,
        txid: Txid,
        budget: Duration,
    ) -> Result<Option<bitcoin::Amount>, WalletError> {
        side_read_via(url, None, txid, budget)
    }

    /// [`side_read`] through the SOCKS5 proxy at `socks5`, if any.
    #[cfg(feature = "lightning")]
    fn side_read_via(
        url: &str,
        socks5: Option<&str>,
        txid: Txid,
        budget: Duration,
    ) -> Result<Option<bitcoin::Amount>, WalletError> {
        let fees = Electrum::package_fee_on_side_connection(
            ElectrumConfig {
                url: url.to_string(),
                socks5: socks5.map(str::to_string),
                timeout: Some(5),
                max_retries: 0,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
            txid,
            budget,
        )?;
        match fees {
            Some((None, _)) => Err(electrum_err("the family was not read".to_string())),
            fees => Ok(fees.and_then(|(family, _)| family)),
        }
    }

    /// Whether a read was refused because others are still running.
    #[cfg(feature = "lightning")]
    fn refused(fee: &Result<Option<bitcoin::Amount>, WalletError>) -> bool {
        matches!(fee, Err(e) if format!("{:?}", e).contains("still running"))
    }

    /// A server that accepts the connection and never answers the handshake
    /// holds neither the caller nor the reading thread past the budget: the
    /// thread's reads end at the same deadline, well before the 5 s socket
    /// timeout, so the next read of that refund goes ahead.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_gives_up_on_a_stalled_connection() {
        let _turn = SIDE_READS.lock().unwrap_or_else(|e| e.into_inner());
        let url = side_server(|stream| {
            let _held = stream;
            thread::sleep(Duration::from_secs(30));
        });
        let refund = Txid::from_byte_array([7; 32]);
        let started = Instant::now();
        let fee = side_read(&url, refund, Duration::from_millis(300));
        assert!(fee.is_err(), "{:?}", fee);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the caller waited {:?}",
            started.elapsed()
        );
        thread::sleep(Duration::from_millis(500));
        let fee = side_read(&url, refund, Duration::from_millis(300));
        assert!(fee.is_err() && !refused(&fee), "{:?}", fee);
    }

    /// A server that answers a byte at a time, never finishing the reply,
    /// cannot keep the reading thread going: its reads end at the deadline.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_cuts_off_a_trickling_reply() {
        let _turn = SIDE_READS.lock().unwrap_or_else(|e| e.into_inner());
        let url = side_server(|mut stream| {
            let mut request = [0u8; 256];
            let _ = std::io::Read::read(&mut stream, &mut request);
            let _ = stream.write_all(b"{");
            while stream.write_all(b" ").is_ok() {
                thread::sleep(Duration::from_millis(20));
            }
        });
        let refund = Txid::from_byte_array([10; 32]);
        let fee = side_read(&url, refund, Duration::from_millis(400));
        assert!(fee.is_err(), "{:?}", fee);
        thread::sleep(Duration::from_millis(500));
        let fee = side_read(&url, refund, Duration::from_millis(400));
        assert!(fee.is_err() && !refused(&fee), "{:?}", fee);
    }

    /// A server that pads its reply past what a family read takes is cut off
    /// at that size, long before the deadline.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_stops_a_reply_past_its_size_limit() {
        let _turn = SIDE_READS.lock().unwrap_or_else(|e| e.into_inner());
        let url = side_server(|mut stream| {
            let mut request = [0u8; 256];
            let _ = std::io::Read::read(&mut stream, &mut request);
            let chunk = vec![b' '; 64 * 1024];
            let mut sent = 0;
            while sent <= side::MAX_READ_BYTES && stream.write_all(&chunk).is_ok() {
                sent += chunk.len();
            }
        });
        let started = Instant::now();
        let fee = side_read(
            &url,
            Txid::from_byte_array([11; 32]),
            Duration::from_secs(20),
        );
        assert!(
            matches!(&fee, Err(e) if format!("{:?}", e).contains("more than the read takes")),
            "{:?}",
            fee
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the reply ran {:?}",
            started.elapsed()
        );
    }

    /// At most one read of a refund runs at a time, and two in all: while two
    /// threads are held up before they connect, as a stalled server would hold them, the
    /// same refund and any third one are refused at once, and once they end
    /// a read goes ahead again.
    #[cfg(feature = "lightning")]
    #[test]
    fn at_most_two_family_reads_run_at_once() {
        let _turn = SIDE_READS.lock().unwrap_or_else(|e| e.into_inner());
        let url = side_server(|stream| {
            let _held = stream;
            thread::sleep(Duration::from_secs(30));
        });
        let budget = Duration::from_millis(200);
        let held = [
            Txid::from_byte_array([12; 32]),
            Txid::from_byte_array([13; 32]),
        ];
        // Cleared however the test ends, so no thread stays held.
        struct Hold([Txid; 2]);
        impl Drop for Hold {
            fn drop(&mut self) {
                side::HELD
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .retain(|txid| !self.0.contains(txid));
            }
        }
        side::HELD
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(held);
        let hold = Hold(held);
        let fee = side_read(&url, held[0], budget);
        assert!(fee.is_err() && !refused(&fee), "{:?}", fee);
        // A refusal answers at once, well inside the read's budget.
        let refused_now = |txid| {
            let started = Instant::now();
            refused(&side_read(&url, txid, budget)) && started.elapsed() < budget
        };
        assert!(refused_now(held[0]));
        let fee = side_read(&url, held[1], budget);
        assert!(fee.is_err() && !refused(&fee), "{:?}", fee);
        let third = Txid::from_byte_array([14; 32]);
        assert!(refused_now(third));
        drop(hold);
        // Released past their deadline, both threads end at once.
        thread::sleep(Duration::from_millis(300));
        let fee = side_read(&url, third, budget);
        assert!(fee.is_err() && !refused(&fee), "{:?}", fee);
    }

    /// A name lookup that hangs holds no read: each read gives up on the
    /// lookup within its budget, and one lookup serves them all, so a third
    /// refund is still read rather than refused as two reads already running.
    /// Only one lookup thread starts for the name, and a read from another
    /// server goes through while it hangs.
    #[cfg(feature = "lightning")]
    #[test]
    fn a_hung_name_lookup_holds_no_read() {
        let _turn = SIDE_READS.lock().unwrap_or_else(|e| e.into_inner());
        let name = "hung-lookup.invalid:50001".to_string();
        struct Hold(String);
        impl Drop for Hold {
            fn drop(&mut self) {
                side::HELD_NAMES
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .retain(|held| *held != self.0);
            }
        }
        side::HELD_NAMES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(name.clone());
        let _hold = Hold(name.clone());
        let url = format!("tcp://{name}");
        let lookups_of = |name: &str| {
            side::LOOKUP_NAMES
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .filter(|looked_up| *looked_up == name)
                .count()
        };
        let before = lookups_of(&name);
        for n in 0..3u8 {
            let started = Instant::now();
            let fee = side_read(
                &url,
                Txid::from_byte_array([20 + n; 32]),
                Duration::from_millis(200),
            );
            assert!(
                matches!(&fee, Err(e) if format!("{:?}", e).contains("looking up")),
                "read {n}: {:?}",
                fee
            );
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "read {n} waited {:?}",
                started.elapsed()
            );
        }
        assert_eq!(
            lookups_of(&name) - before,
            1,
            "three reads of one held name must share one lookup thread"
        );

        // Still held: a read from another server looks its own name up and
        // reads the family, with one read slot already taken by a read held
        // before it connects, so the lookup must hold neither slot.
        let (refund, server) = family_on_server(43);
        let held = Txid::from_byte_array([24; 32]);
        struct HeldRead(Txid);
        impl Drop for HeldRead {
            fn drop(&mut self) {
                side::HELD
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .retain(|txid| *txid != self.0);
            }
        }
        side::HELD
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(held);
        let held_read = HeldRead(held);
        let fee = side_read(&server.url, held, Duration::from_millis(200));
        assert!(fee.is_err() && !refused(&fee), "{:?}", fee);
        let other_before = lookups_of(&address_of(&server.url));
        let started = Instant::now();
        let fee = side_read(&server.url, refund, Duration::from_secs(20));
        assert_eq!(fee.unwrap(), Some(Amount::from_sat(800)));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the other read waited {:?} on the held name",
            started.elapsed()
        );
        assert_eq!(
            lookups_of(&address_of(&server.url)) - other_before,
            1,
            "the other server's name gets a lookup of its own"
        );
        assert_eq!(lookups_of(&name) - before, 1);
        drop(held_read);
        // Released past its deadline, the held read ends at once.
        thread::sleep(Duration::from_millis(300));
    }

    /// The side connection's errors name the step that failed, never the
    /// configured address, which can carry credentials: a lookup that fails,
    /// one that runs out of time, and an address with no port behind a proxy.
    #[cfg(feature = "lightning")]
    #[test]
    fn endpoint_credentials_are_omitted_from_side_connection_errors() {
        let _turn = SIDE_READS.lock().unwrap_or_else(|e| e.into_inner());
        let check = |what: &str, address: &str, fee: &Result<Option<Amount>, WalletError>| {
            let shown = match fee {
                Err(e) => format!("{e:?} {e}"),
                Ok(fee) => panic!("{}: the read succeeded: {:?}", what, fee),
            };
            assert!(
                !shown.contains("SECRET") && !shown.contains(address),
                "{}: {}",
                what,
                shown
            );
            shown
        };

        // A name that cannot be looked up.
        let unknown = "user:SECRET@unknown-name.invalid:50001";
        let fee = side_read(
            &format!("tcp://{unknown}"),
            Txid::from_byte_array([30; 32]),
            Duration::from_secs(20),
        );
        let shown = check("failed lookup", unknown, &fee);
        assert!(shown.contains("the server's name"), "{}", shown);

        // A lookup that hangs past the read's budget.
        let held = "user:SECRET@held-name.invalid:50001".to_string();
        struct Hold(String);
        impl Drop for Hold {
            fn drop(&mut self) {
                side::HELD_NAMES
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .retain(|name| *name != self.0);
            }
        }
        side::HELD_NAMES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(held.clone());
        let hold = Hold(held.clone());
        let fee = side_read(
            &format!("tcp://{held}"),
            Txid::from_byte_array([31; 32]),
            Duration::from_millis(200),
        );
        let shown = check("lookup out of time", &held, &fee);
        assert!(shown.contains("ran out of time"), "{}", shown);
        drop(hold);

        // Behind a proxy only the proxy is looked up, and the server address
        // is read for its port.
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let no_port = "user:SECRET@no-port.invalid";
        let fee = side_read_via(
            &format!("tcp://{no_port}"),
            Some(&proxy.local_addr().unwrap().to_string()),
            Txid::from_byte_array([32; 32]),
            Duration::from_secs(5),
        );
        let shown = check("no port", no_port, &fee);
        assert!(shown.contains("no port"), "{}", shown);
    }

    /// An Electrum server listing `entries` as every script's history and
    /// serving `txs`.
    #[cfg(feature = "lightning")]
    fn family_server(entries: Value, txs: &[&Transaction]) -> MockElectrum {
        let served = served_by_txid(txs);
        mock_electrum(move |method, params| match method {
            // Every full history is refused, as for a script paid to too
            // often: the family is read from mempool entries alone.
            "blockchain.scripthash.get_history" => {
                Err(json!({ "code": 1, "message": "history too large" }))
            }
            "blockchain.scripthash.get_mempool" => Ok(entries.clone()),
            "blockchain.transaction.get" => get_served(&served, params),
            method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
        })
    }

    /// A server that refuses every script read still serves transactions, so
    /// a refund's own fee is read, every input of it, and its family is not.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_keeps_the_own_fee_of_a_family_it_cannot_read() {
        let _turn = SIDE_READS.lock().unwrap_or_else(|e| e.into_inner());
        let (funding, other) = (deposit(41), deposit(42));
        let mut refund = spend_of(OutPoint::new(funding.compute_txid(), 0));
        refund.input.push(bitcoin::TxIn {
            previous_output: OutPoint::new(other.compute_txid(), 0),
            ..Default::default()
        });
        refund.output[0].value = Amount::from_sat(1_700);
        let served = served_by_txid(&[&funding, &other, &refund]);
        let server = mock_electrum(move |method, params| match method {
            "blockchain.scripthash.get_mempool" => {
                Err(json!({ "code": 1, "message": "too many entries" }))
            }
            "blockchain.transaction.get" => get_served(&served, params),
            method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
        });
        let fees = Electrum::package_fee_on_side_connection(
            ElectrumConfig {
                url: server.url.clone(),
                timeout: Some(5),
                max_retries: 0,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
            refund.compute_txid(),
            Duration::from_secs(20),
        )
        .unwrap();
        // 1000 from each deposit, 1700 out.
        assert_eq!(fees, Some((None, Amount::from_sat(300))));
    }

    /// A server without `get_mempool`, as electrs, gives the family from full
    /// histories, and is asked for mempool entries only once.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_reads_full_histories_without_get_mempool() {
        let funding = deposit(43);
        let mut refund = spend_of(OutPoint::new(funding.compute_txid(), 0));
        refund.output[0].value = Amount::from_sat(700);
        let mut child = spend_of(OutPoint::new(refund.compute_txid(), 0));
        child.output[0].value = Amount::from_sat(200);
        let entries = json!([
            { "tx_hash": funding.compute_txid(), "height": 101 },
            { "tx_hash": refund.compute_txid(), "height": 0 },
            { "tx_hash": child.compute_txid(), "height": 0 },
        ]);
        let served = served_by_txid(&[&funding, &refund, &child]);
        let server = mock_electrum(move |method, params| match method {
            "blockchain.scripthash.get_mempool" => {
                Err(json!({ "code": -32601, "message": "method not found" }))
            }
            "blockchain.scripthash.get_history" => Ok(entries.clone()),
            "blockchain.transaction.get" => get_served(&served, params),
            method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
        });
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries: 0,
            ..Default::default()
        })
        .expect("connect to mock electrum");
        // 300 for the refund, 500 for its child.
        assert_eq!(
            backend
                .package_fee_until(
                    &refund.compute_txid(),
                    Duration::from_secs(20),
                    &AtomicBool::new(false)
                )
                .unwrap(),
            Some((Amount::from_sat(800), Amount::from_sat(300)))
        );
        let asked = server
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|method| *method == "blockchain.scripthash.get_mempool")
            .count();
        assert_eq!(
            asked, 1,
            "mempool entries asked for again after the server refused"
        );
    }

    /// A refund paying 300 with a child paying 500, built on deposit `n` so
    /// each test reads a refund of its own, and the server holding them.
    #[cfg(feature = "lightning")]
    fn family_on_server(n: u8) -> (Txid, MockElectrum) {
        let pay = |outpoint, sats| {
            let mut tx = spend_of(outpoint);
            tx.output[0].value = Amount::from_sat(sats);
            tx
        };
        let funding = deposit(n);
        let refund = pay(OutPoint::new(funding.compute_txid(), 0), 700);
        let child = pay(OutPoint::new(refund.compute_txid(), 0), 200);
        let entries = json!([
            { "tx_hash": funding.compute_txid(), "height": 101 },
            { "tx_hash": refund.compute_txid(), "height": 0 },
            { "tx_hash": child.compute_txid(), "height": 0 },
        ]);
        let server = family_server(entries, &[&funding, &refund, &child]);
        (refund.compute_txid(), server)
    }

    /// The `host:port` of a mock server's `tcp://` url.
    #[cfg(feature = "lightning")]
    fn address_of(url: &str) -> String {
        url.trim_start_matches("tcp://").to_string()
    }

    /// Copies bytes both ways between `client` and `server` until one side
    /// closes.
    #[cfg(feature = "lightning")]
    fn relay(client: std::net::TcpStream, server: std::net::TcpStream) {
        let (mut from_client, mut to_server) = match (client.try_clone(), server.try_clone()) {
            (Ok(from_client), Ok(to_server)) => (from_client, to_server),
            _ => return,
        };
        let upload = thread::spawn(move || {
            let _ = std::io::copy(&mut from_client, &mut to_server);
            let _ = to_server.shutdown(std::net::Shutdown::Write);
        });
        let (mut from_server, mut to_client) = (server, client);
        let _ = std::io::copy(&mut from_server, &mut to_client);
        let _ = to_client.shutdown(std::net::Shutdown::Both);
        let _ = upload.join();
    }

    /// How a [`socks5_proxy`] answers a connection.
    #[cfg(feature = "lightning")]
    enum ProxyAnswer {
        /// Takes the greeting and says nothing.
        Silent,
        /// Answers the greeting with these two bytes and hangs up.
        Choice([u8; 2]),
        /// Takes the connect request and refuses it with this code.
        Refuse(u8),
        /// Connects to the server at this address whatever was asked for,
        /// reports this bound address (type, address and port), and relays.
        Relay(String, Vec<u8>),
    }

    /// A running [`socks5_proxy`].
    #[cfg(feature = "lightning")]
    struct MockProxy {
        address: String,
        /// What each connection sent before it was relayed: the greeting,
        /// then the connect request if the proxy took one.
        handshakes: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    /// A SOCKS5 proxy (RFC 1928) that answers every connection as `answer`
    /// says and records its handshake.
    #[cfg(feature = "lightning")]
    fn socks5_proxy(answer: ProxyAnswer) -> MockProxy {
        use std::io::Read;
        let handshakes = Arc::new(Mutex::new(Vec::new()));
        let seen = handshakes.clone();
        let url = side_server(move |mut client| {
            let mut sent = vec![0u8; 2];
            if client.read_exact(&mut sent).is_err() {
                return;
            }
            let mut methods = vec![0u8; usize::from(sent[1])];
            if client.read_exact(&mut methods).is_err() {
                return;
            }
            sent.extend(methods);
            match &answer {
                ProxyAnswer::Silent => {
                    seen.lock().unwrap().push(sent);
                    thread::sleep(Duration::from_secs(30));
                    return;
                }
                ProxyAnswer::Choice(choice) => {
                    seen.lock().unwrap().push(sent);
                    let _ = client.write_all(choice);
                    return;
                }
                ProxyAnswer::Refuse(_) | ProxyAnswer::Relay(..) => {}
            }
            let mut request = vec![0u8; 4];
            if client.write_all(&[5, 0]).is_err() || client.read_exact(&mut request).is_err() {
                seen.lock().unwrap().push(sent);
                return;
            }
            let address = match request[3] {
                1 => 4,
                4 => 16,
                3 => {
                    let mut len = [0u8; 1];
                    if client.read_exact(&mut len).is_err() {
                        return;
                    }
                    request.push(len[0]);
                    usize::from(len[0])
                }
                _ => 0,
            };
            let mut target = vec![0u8; address + 2];
            if client.read_exact(&mut target).is_err() {
                return;
            }
            request.extend(target);
            sent.extend(request);
            seen.lock().unwrap().push(sent);
            let (upstream, bound) = match &answer {
                ProxyAnswer::Relay(upstream, bound) => (upstream, bound),
                ProxyAnswer::Refuse(code) => {
                    let _ = client.write_all(&[5, *code, 0, 1, 0, 0, 0, 0, 0, 0]);
                    return;
                }
                ProxyAnswer::Silent | ProxyAnswer::Choice(_) => return,
            };
            let Ok(server) = std::net::TcpStream::connect(upstream) else {
                return;
            };
            let mut reply = vec![5, 0, 0];
            reply.extend_from_slice(bound);
            if client.write_all(&reply).is_ok() {
                relay(client, server);
            }
        });
        MockProxy {
            address: address_of(&url),
            handshakes,
        }
    }

    /// The SOCKS5 greeting a side connection sends, offering no
    /// authentication, then a connect request for `target` (type and
    /// address) at `port`.
    #[cfg(feature = "lightning")]
    fn socks5_handshake(target: &[u8], port: u16) -> Vec<u8> {
        let mut sent = vec![5, 1, 0, 5, 1, 0];
        sent.extend_from_slice(target);
        sent.extend_from_slice(&port.to_be_bytes());
        sent
    }

    /// A name goes to the proxy for it to look up: `.invalid` never resolves
    /// (RFC 6761), so the read only works if nothing looks it up here. The
    /// family reads in full whichever form of bound address the proxy
    /// reports, so the reply is read to its exact end, and one connection is
    /// opened for it.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_reads_through_a_socks5_proxy() {
        let _turn = SIDE_READS.lock().unwrap_or_else(|e| e.into_inner());
        let (refund, server) = family_on_server(40);
        let port = 50001u16.to_be_bytes();
        let mut ipv6 = vec![4];
        ipv6.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        ipv6.extend_from_slice(&port);
        let mut name = vec![3, 9];
        name.extend_from_slice(b"localhost");
        name.extend_from_slice(&port);
        let mut asked = vec![3, 16];
        asked.extend_from_slice(b"electrum.invalid");
        for bound in [vec![1, 127, 0, 0, 1, port[0], port[1]], ipv6, name] {
            let proxy = socks5_proxy(ProxyAnswer::Relay(address_of(&server.url), bound.clone()));
            let fee = side_read_via(
                "tcp://electrum.invalid:50001",
                Some(&proxy.address),
                refund,
                Duration::from_secs(20),
            );
            assert_eq!(fee.unwrap(), Some(Amount::from_sat(800)), "bound {bound:?}");
            assert_eq!(
                *proxy.handshakes.lock().unwrap(),
                vec![socks5_handshake(&asked, 50001)],
                "bound {bound:?}"
            );
        }
    }

    /// An IP address goes to the proxy as one, IPv4 or IPv6, not as a name.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_asks_a_socks5_proxy_for_an_address_as_one() {
        let _turn = SIDE_READS.lock().unwrap_or_else(|e| e.into_inner());
        let (refund, server) = family_on_server(41);
        let mut ipv6 = vec![4];
        ipv6.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        for (url, target) in [
            ("tcp://127.0.0.1:50001", vec![1, 127, 0, 0, 1]),
            ("tcp://[::1]:50001", ipv6),
        ] {
            let proxy = socks5_proxy(ProxyAnswer::Relay(
                address_of(&server.url),
                vec![1, 0, 0, 0, 0, 0, 0],
            ));
            let fee = side_read_via(url, Some(&proxy.address), refund, Duration::from_secs(20));
            assert_eq!(fee.unwrap(), Some(Amount::from_sat(800)), "{url}");
            assert_eq!(
                *proxy.handshakes.lock().unwrap(),
                vec![socks5_handshake(&target, 50001)],
                "{url}"
            );
        }
    }

    /// A proxy that wants a password, one that is not SOCKS5, one that
    /// cannot reach the server, and a name too long to ask for each end the
    /// read at once with the reason.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_says_why_a_socks5_proxy_failed() {
        let _turn = SIDE_READS.lock().unwrap_or_else(|e| e.into_inner());
        let long = format!("tcp://{}.invalid:50001", "a".repeat(250));
        let cases = vec![
            (
                ProxyAnswer::Choice([5, 2]),
                "tcp://electrum.invalid:50001",
                "without authentication",
            ),
            (
                ProxyAnswer::Choice([5, 0xFF]),
                "tcp://electrum.invalid:50001",
                "without authentication",
            ),
            (
                ProxyAnswer::Choice(*b"HT"),
                "tcp://electrum.invalid:50001",
                "did not answer as socks5",
            ),
            (
                ProxyAnswer::Refuse(5),
                "tcp://electrum.invalid:50001",
                "could not connect, code 5",
            ),
            (ProxyAnswer::Refuse(0), long.as_str(), "too long for socks5"),
        ];
        for (n, (answer, url, reason)) in cases.into_iter().enumerate() {
            let proxy = socks5_proxy(answer);
            let started = Instant::now();
            let fee = side_read_via(
                url,
                Some(&proxy.address),
                Txid::from_byte_array([42 + n as u8; 32]),
                Duration::from_secs(20),
            );
            assert!(
                matches!(&fee, Err(e) if format!("{:?}", e).contains(reason)),
                "{reason}: {:?}",
                fee
            );
            assert!(started.elapsed() < Duration::from_secs(2), "{}", reason);
        }
    }

    /// A proxy that takes the greeting and never answers holds neither the
    /// caller nor the reading thread past the budget.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_gives_up_on_a_silent_socks5_proxy() {
        let _turn = SIDE_READS.lock().unwrap_or_else(|e| e.into_inner());
        let proxy = socks5_proxy(ProxyAnswer::Silent);
        let refund = Txid::from_byte_array([50; 32]);
        let started = Instant::now();
        let fee = side_read_via(
            "tcp://electrum.invalid:50001",
            Some(&proxy.address),
            refund,
            Duration::from_millis(300),
        );
        assert!(fee.is_err(), "{:?}", fee);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        thread::sleep(Duration::from_millis(500));
        let fee = side_read_via(
            "tcp://electrum.invalid:50001",
            Some(&proxy.address),
            refund,
            Duration::from_millis(300),
        );
        assert!(fee.is_err() && !refused(&fee), "{:?}", fee);
    }

    /// A throwaway self-signed certificate for `localhost` and 127.0.0.1,
    /// valid to 2126, and its key, for the TLS servers below. It guards
    /// nothing.
    #[cfg(feature = "lightning")]
    const TEST_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBlzCCAT6gAwIBAgIUYYcZu/aNmaDBEF19N3Ow/m3xCdgwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTEyNTIyMTQyOVoYDzIxMjYxMTAx
MjIxNDI5WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAQHVnmlPmfYwF02xvojN2CChQ/hghB0KOiigxkL6TvYwP19SOxz/Uxx
fMkGUpBfd/SGj8yBQfC9i2sTAVpsDL6Ao2wwajAdBgNVHQ4EFgQUA30fw4Ti73q2
v/yPVcxG8Q0fScQwHwYDVR0jBBgwFoAUA30fw4Ti73q2v/yPVcxG8Q0fScQwGgYD
VR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMAwGA1UdEwEB/wQCMAAwCgYIKoZIzj0E
AwIDRwAwRAIgHE0CmjeekXNOihnVsliuitv5/9W3Lsb3XcV+ju10JGcCIHfdKemb
c1D+U8XAr3M3oATMgkuifzN1EZT2IzBtcby3
-----END CERTIFICATE-----
";
    #[cfg(feature = "lightning")]
    const TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgZVU1sKxADAux5J+I
HP//PqN3NGob0AuB6soSmwyyOfmhRANCAAQHVnmlPmfYwF02xvojN2CChQ/hghB0
KOiigxkL6TvYwP19SOxz/UxxfMkGUpBfd/SGj8yBQfC9i2sTAVpsDL6A
-----END PRIVATE KEY-----
";

    /// A TLS server presenting [`TEST_CERT`] that hands each connection to
    /// `serve`, at the returned `host:port`.
    #[cfg(feature = "lightning")]
    fn tls_server(
        serve: impl Fn(rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream>)
            + Send
            + Sync
            + 'static,
    ) -> String {
        use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring supports the default TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(TEST_CERT.as_bytes()).expect("test cert")],
                PrivateKeyDer::from_pem_slice(TEST_KEY.as_bytes()).expect("test key"),
            )
            .expect("TLS server config");
        let config = Arc::new(config);
        let url = side_server(move |stream| {
            if let Ok(connection) = rustls::ServerConnection::new(config.clone()) {
                serve(rustls::StreamOwned::new(connection, stream));
            }
        });
        address_of(&url)
    }

    /// Passes each request line from `client` to the Electrum server at
    /// `upstream` and its one reply line back, setting `asked` once a
    /// request arrives.
    #[cfg(feature = "lightning")]
    fn relay_lines(client: impl std::io::Read + Write, upstream: &str, asked: &AtomicBool) {
        let Ok(server) = std::net::TcpStream::connect(upstream) else {
            return;
        };
        let Ok(mut to_server) = server.try_clone() else {
            return;
        };
        let (mut from_server, mut client) = (BufReader::new(server), BufReader::new(client));
        let mut line = String::new();
        loop {
            line.clear();
            if client.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            asked.store(true, Ordering::SeqCst);
            if to_server.write_all(line.as_bytes()).is_err() {
                return;
            }
            line.clear();
            if from_server.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let back = client.get_mut();
            if back
                .write_all(line.as_bytes())
                .and_then(|()| back.flush())
                .is_err()
            {
                return;
            }
        }
    }

    /// An onion server is reached by name through its proxy and read over
    /// TLS without a certificate check, as Tor authenticates it: the family
    /// reads in full.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_reads_an_onion_server_over_tls() {
        let _turn = SIDE_READS.lock().unwrap_or_else(|e| e.into_inner());
        let (refund, server) = family_on_server(60);
        let upstream = address_of(&server.url);
        let asked = Arc::new(AtomicBool::new(false));
        let seen = asked.clone();
        let tls = tls_server(move |stream| relay_lines(stream, &upstream, &seen));
        let proxy = socks5_proxy(ProxyAnswer::Relay(tls, vec![1, 0, 0, 0, 0, 0, 0]));
        let onion = format!("{}.onion", "a".repeat(56));
        let fee = side_read_via(
            &format!("ssl://{onion}:50002"),
            Some(&proxy.address),
            refund,
            Duration::from_secs(20),
        );
        assert_eq!(fee.unwrap(), Some(Amount::from_sat(800)));
        assert!(asked.load(Ordering::SeqCst));
        let mut target = vec![3, 62];
        target.extend_from_slice(onion.as_bytes());
        assert_eq!(
            *proxy.handshakes.lock().unwrap(),
            vec![socks5_handshake(&target, 50002)]
        );
    }

    /// Off Tor the server's certificate is checked against the web's roots:
    /// one they do not vouch for ends the read in the handshake, before any
    /// request is sent.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_refuses_a_certificate_it_cannot_verify() {
        let _turn = SIDE_READS.lock().unwrap_or_else(|e| e.into_inner());
        let (refund, server) = family_on_server(61);
        let upstream = address_of(&server.url);
        let asked = Arc::new(AtomicBool::new(false));
        let seen = asked.clone();
        let tls = tls_server(move |stream| relay_lines(stream, &upstream, &seen));
        let fee = side_read(&format!("ssl://{tls}"), refund, Duration::from_secs(20));
        assert!(
            matches!(&fee, Err(e) if format!("{:?}", e).contains("UnknownIssuer")),
            "{:?}",
            fee
        );
        assert!(!asked.load(Ordering::SeqCst));
    }

    /// A TLS server that answers a byte at a time cannot keep the reading
    /// thread going: its reads end at the deadline, under TLS as over plain
    /// TCP.
    #[cfg(feature = "lightning")]
    #[test]
    fn package_fee_cuts_off_a_trickling_tls_reply() {
        let _turn = SIDE_READS.lock().unwrap_or_else(|e| e.into_inner());
        // Set once the handshake is done and the reply has begun, so the read
        // is shown to end in the trickle and not in the handshake.
        let trickling = Arc::new(AtomicBool::new(false));
        let began = trickling.clone();
        let tls = tls_server(move |mut stream| {
            let mut request = [0u8; 256];
            let _ = std::io::Read::read(&mut stream, &mut request);
            if stream.write_all(b"{").and_then(|()| stream.flush()).is_ok() {
                began.store(true, Ordering::SeqCst);
            }
            while stream.write_all(b" ").and_then(|()| stream.flush()).is_ok() {
                thread::sleep(Duration::from_millis(20));
            }
        });
        let proxy = socks5_proxy(ProxyAnswer::Relay(tls, vec![1, 0, 0, 0, 0, 0, 0]));
        let url = format!("ssl://{}.onion:50002", "b".repeat(56));
        let refund = Txid::from_byte_array([62; 32]);
        let started = Instant::now();
        let fee = side_read_via(
            &url,
            Some(&proxy.address),
            refund,
            Duration::from_millis(400),
        );
        assert!(fee.is_err(), "{:?}", fee);
        assert!(trickling.load(Ordering::SeqCst), "the reply never began");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        thread::sleep(Duration::from_millis(500));
        let fee = side_read_via(
            &url,
            Some(&proxy.address),
            refund,
            Duration::from_millis(400),
        );
        assert!(fee.is_err() && !refused(&fee), "{:?}", fee);
    }

    /// A backend whose server lists `entries` as every script's history and
    /// serves `txs`.
    #[cfg(feature = "lightning")]
    fn family_backend(entries: Value, txs: &[&Transaction]) -> (Electrum, MockElectrum) {
        let server = family_server(entries, txs);
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries: 0,
            ..Default::default()
        })
        .expect("connect to mock electrum");
        (backend, server)
    }

    /// A block reorged out must stop being reported at once, even while the
    /// script history that named it is still cached: callers time refunds and
    /// authorize claims against this height. Here the reorg replaces the tip
    /// at the same height, well inside `SCRIPT_CACHE_TTL`.
    #[test]
    fn tx_block_height_drops_a_reorged_block_inside_the_cache_window() {
        let tx = deposit(7);
        let txid = tx.compute_txid();
        let height = Arc::new(Mutex::new(Some(5)));
        let server = {
            let (height, hex) = (height.clone(), serialize_hex(&tx));
            mock_electrum(move |method, _params| match method {
                "blockchain.scripthash.get_history" => Ok(match *height.lock().unwrap() {
                    Some(h) => json!([{ "tx_hash": txid, "height": h }]),
                    None => json!([]),
                }),
                "blockchain.transaction.get" => Ok(json!(hex)),
                method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
            })
        };
        server.set_tip(5, &block_header(1));
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries: 1,
            ..Default::default()
        })
        .expect("connect to mock electrum");
        assert_eq!(backend.tx_block_height(&txid).unwrap(), Some(5));

        // Block 5 is replaced and the tx falls out of the chain.
        server.set_tip(5, &block_header(2));
        *height.lock().unwrap() = None;
        assert_eq!(
            backend.tx_block_height(&txid).unwrap(),
            None,
            "a height from the abandoned block was served from cache"
        );
    }

    /// A transaction the server cannot serve leaves the spend unknown only if
    /// it could be the spend. The funding itself, and anything mined before
    /// it, cannot.
    #[test]
    fn spend_check_ignores_unfetchable_txs_that_cannot_spend() {
        let script = ScriptBuf::from_bytes(vec![0x51]);
        let (funding, earlier) = (deposit(1), deposit(2));
        let outpoint = OutPoint::new(funding.compute_txid(), 0);
        let history = [(earlier.clone(), 100), (funding.clone(), 101)];
        let backend = backend_over(&history, &[&earlier, &funding]);
        assert_eq!(
            backend
                .live_spending_transaction(&outpoint, &script)
                .unwrap(),
            None,
            "a tx that cannot spend the outpoint left its spend unknown"
        );

        // A mempool tx could be the spend, so the spend stays unknown.
        let pending = deposit(3);
        let history = [(funding.clone(), 101), (pending.clone(), 0)];
        let backend = backend_over(&history, &[&pending]);
        assert!(backend
            .live_spending_transaction(&outpoint, &script)
            .is_err());
    }

    /// A backend watching `script`, on a server whose `get_history` answers
    /// `error` for `failing` and is empty for everything else.
    fn watching_backend(
        script: &Script,
        failing: &Script,
        error: Value,
        max_retries: u8,
    ) -> (Electrum, MockElectrum) {
        let failing = scripthash(failing);
        let server = mock_electrum(move |method, params| match method {
            "blockchain.scripthash.subscribe" => Ok(Value::Null),
            "blockchain.scripthash.get_history" if params[0].as_str() == Some(&failing) => {
                Err(error.clone())
            }
            "blockchain.scripthash.get_history" => Ok(json!([])),
            method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
        });
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries,
            poll_interval_secs: Some(0),
            ..Default::default()
        })
        .expect("connect to mock electrum");
        backend
            .subscribe_script(script, OutPoint::null())
            .expect("subscribe");
        (backend, server)
    }

    /// electrum-client records a script before asking the server and keeps
    /// the record when the server refuses. A retry on that connection must
    /// still reach the server, or the script counts as armed while unheard.
    #[test]
    fn a_refused_subscribe_is_sent_again_on_retry() {
        let script = ScriptBuf::from_bytes(vec![0x51]);
        let refuse = Arc::new(AtomicBool::new(true));
        let refusing = refuse.clone();
        let server = mock_electrum(move |method, _params| match method {
            "blockchain.scripthash.subscribe" if refusing.load(Ordering::SeqCst) => {
                Err(json!({ "code": 1, "message": "too many subscriptions" }))
            }
            "blockchain.scripthash.subscribe" => Ok(Value::Null),
            "blockchain.scripthash.get_history" => Ok(json!([])),
            method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
        });
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries: 1,
            poll_interval_secs: Some(0),
            ..Default::default()
        })
        .expect("connect to mock electrum");
        assert!(backend.subscribe_script(&script, OutPoint::null()).is_err());

        refuse.store(false, Ordering::SeqCst);
        // Before the connection is recycled, the record left by the refusal
        // must not pass for a subscription.
        assert!(backend.subscribe_script(&script, OutPoint::null()).is_err());
        // What the watcher's loop does between retries.
        backend.poll_event();
        backend
            .subscribe_script(&script, OutPoint::null())
            .expect("subscribe on retry");
        let subscribes = server
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| *call == "blockchain.scripthash.subscribe")
            .count();
        assert_eq!(subscribes, 2, "the retry never asked the server");
    }

    impl Electrum {
        pub(crate) fn take_test_logs() -> Vec<(log::Level, String)> {
            take_logs()
        }

        /// Lets every refused script be retried on the next poll, as once its
        /// backoff has passed.
        pub(crate) fn expire_refusal_backoff(&self) {
            let now = Instant::now();
            for (_, retry_at) in self.notifier.lock().unwrap().refusals.values_mut() {
                *retry_at = now;
            }
        }
    }

    /// Two subscribed scripts on a server that refuses the ones at `refused`
    /// while `refuse` is set. The hang-up's reconnect finds them refused. The
    /// first script's history lists the transactions put in the returned list.
    fn refusing_backend(
        refuse: &Arc<AtomicBool>,
        refused: &[usize],
    ) -> (
        Electrum,
        MockElectrum,
        [ScriptBuf; 2],
        Arc<Mutex<Vec<Transaction>>>,
    ) {
        let scripts = [
            ScriptBuf::from_bytes(vec![0x51]),
            ScriptBuf::from_bytes(vec![0x52]),
        ];
        let history = Arc::new(Mutex::new(Vec::<Transaction>::new()));
        let (refusing, listed) = (refuse.clone(), history.clone());
        let first = scripthash(&scripts[0]);
        let refused: Vec<String> = refused.iter().map(|&i| scripthash(&scripts[i])).collect();
        let server = mock_electrum(move |method, params| {
            let param = params[0].as_str().unwrap_or_default();
            match method {
                "blockchain.scripthash.subscribe"
                    if refusing.load(Ordering::SeqCst) && refused.iter().any(|h| h == param) =>
                {
                    Err(json!({ "code": 1, "message": "too many subscriptions" }))
                }
                "blockchain.scripthash.subscribe" => Ok(Value::Null),
                "blockchain.scripthash.get_history" if param == first => Ok(json!(listed
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|tx| json!({ "tx_hash": tx.compute_txid(), "height": 0 }))
                    .collect::<Vec<_>>())),
                "blockchain.scripthash.get_history" => Ok(json!([])),
                "blockchain.transaction.get" => listed
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|tx| tx.compute_txid().to_string() == param)
                    .map(|tx| json!(serialize_hex(tx)))
                    .ok_or_else(|| json!({ "code": 2, "message": "missing transaction" })),
                method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
            }
        });
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries: 1,
            poll_interval_secs: Some(0),
            ..Default::default()
        })
        .expect("connect to mock electrum");
        for spk in &scripts {
            backend
                .subscribe_script(spk, OutPoint::null())
                .expect("subscribe");
        }
        refuse.store(true, Ordering::SeqCst);
        server.hang_up();
        backend.poll_event();
        (backend, server, scripts, history)
    }

    fn subscribes_sent(server: &MockElectrum) -> usize {
        server
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| *call == SUBSCRIBE)
            .count()
    }

    /// While the server keeps refusing, recycling the connection on every
    /// poll would re-arm every script each time. After one immediate retry
    /// the recycle waits, and the watches stay blind meanwhile.
    #[test]
    fn a_persistent_refusal_does_not_recycle_on_every_poll() {
        let refuse = Arc::new(AtomicBool::new(false));
        let (backend, server, scripts, _) = refusing_backend(&refuse, &[0, 1]);
        let (reconnects, sent) = (backend.reconnect_count(), subscribes_sent(&server));

        for _ in 0..10 {
            backend.poll_event();
        }
        assert_eq!(backend.reconnect_count() - reconnects, 1);
        assert_eq!(subscribes_sent(&server) - sent, 2);
        assert!(scripts.iter().all(|spk| backend.may_have_missed(spk)));
    }

    #[test]
    fn refusal_logs_report_transitions_without_poll_spam() {
        take_logs();
        let refuse = Arc::new(AtomicBool::new(false));
        let (backend, _server, scripts, _) = refusing_backend(&refuse, &[0]);
        let hash = scripthash(&scripts[0]);
        let logs = take_logs();
        assert!(logs.iter().any(|(level, msg)| *level == log::Level::Warn
            && msg.contains(&hash)
            && msg.contains("refusal count 1")
            && msg.contains("backoff 0s")
            && msg.contains("too many subscriptions")));
        let initial_blind_warnings = logs
            .iter()
            .filter(|(level, msg)| *level == log::Level::Warn && msg.contains("watches blind"))
            .count();
        for _ in 0..4 {
            backend.poll_event();
        }
        let logs = take_logs();
        assert_eq!(
            logs.iter()
                .filter(|(level, msg)| *level == log::Level::Warn && msg.contains("refusal count"))
                .count(),
            1
        );
        assert!(logs
            .iter()
            .any(|(_, msg)| msg.contains("refusal count 2") && msg.contains("backoff 1s")));
        assert_eq!(
            initial_blind_warnings
                + logs
                    .iter()
                    .filter(
                        |(level, msg)| *level == log::Level::Warn && msg.contains("watches blind")
                    )
                    .count(),
            1
        );
        assert!(logs
            .iter()
            .any(|(_, msg)| msg.contains("reason=refusal_due")));
        refuse.store(false, Ordering::SeqCst);
        backend.expire_refusal_backoff();
        for _ in 0..4 {
            backend.poll_event();
        }
        let logs = take_logs();
        assert_eq!(
            logs.iter()
                .filter(|(level, msg)| *level == log::Level::Info
                    && msg.contains(&hash)
                    && msg.contains("successfully re-armed")
                    && msg.contains("refusal count 2"))
                .count(),
            1
        );
        assert!(logs
            .iter()
            .any(|(_, msg)| msg.contains("0 of 2 watches blind")));
    }

    #[test]
    fn recycle_warning_suppression_preserves_attempts_and_reasons() {
        take_logs();
        let refuse = Arc::new(AtomicBool::new(false));
        let (backend, server, _, _) = refusing_backend(&refuse, &[0]);
        let wait_for_server = |up| {
            let start = Instant::now();
            while std::net::TcpStream::connect(server.url.trim_start_matches("tcp://")).is_ok()
                != up
            {
                assert!(start.elapsed() < Duration::from_secs(2));
                thread::sleep(Duration::from_millis(2));
            }
        };
        server.set_down(true);
        wait_for_server(false);
        take_logs();
        for _ in 0..3 {
            backend.poll_event();
        }
        let logs = take_logs();
        let warnings: Vec<_> = logs
            .iter()
            .filter(|(level, msg)| *level == log::Level::Warn && msg.contains("failed to recycle"))
            .collect();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].1.contains("reason=refusal_due"));
        assert_eq!(
            logs.iter()
                .filter(
                    |(level, msg)| *level == log::Level::Debug && msg.contains("failed to recycle")
                )
                .count(),
            2
        );
        // Advance only the log-suppression clock, leaving retry deadlines alone.
        backend
            .notifier
            .lock()
            .unwrap()
            .recycle_warning
            .as_mut()
            .unwrap()
            .2 = Instant::now() - Duration::from_secs(30);
        backend.poll_event();
        assert_eq!(
            take_logs()
                .iter()
                .filter(
                    |(level, msg)| *level == log::Level::Warn && msg.contains("failed to recycle")
                )
                .count(),
            1
        );
        backend
            .subscription_reset_pending
            .store(true, Ordering::SeqCst);
        backend.poll_event();
        let logs = take_logs();
        assert!(logs
            .iter()
            .any(|(level, msg)| *level == log::Level::Warn
                && msg.contains("reason=reset+refusal_due")));
        server.set_down(false);
        wait_for_server(true);
        refuse.store(false, Ordering::SeqCst);
        for _ in 0..3 {
            backend.poll_event();
        }
        assert!(take_logs()
            .iter()
            .any(|(level, msg)| *level == log::Level::Info
                && msg.contains("reason=reset+refusal_due")));
        assert!(backend.notifier.lock().unwrap().recycle_warning.is_none());
        backend
            .subscription_reset_pending
            .store(true, Ordering::SeqCst);
        backend.poll_event();
        assert!(take_logs()
            .iter()
            .any(|(_, msg)| msg.contains("reason=reset") && !msg.contains("refusal_due")));
    }

    #[test]
    fn blind_watch_logs_count_shared_outpoints_and_global_rearm() {
        take_logs();
        let refuse = Arc::new(AtomicBool::new(false));
        let (backend, _server, scripts, _) = refusing_backend(&refuse, &[0]);
        let extra = OutPoint::new(Txid::from_byte_array([7; 32]), 0);
        backend.subscribe_script(&scripts[1], extra).unwrap();
        backend.poll_event();
        backend.poll_event();
        assert!(
            take_logs()
                .iter()
                .any(|(level, msg)| *level == log::Level::Warn
                    && msg.contains("3 of 3 watches blind"))
        );
        assert!(backend.may_have_missed(&scripts[1]));
        backend.unsubscribe_script(&scripts[1], extra).unwrap();
        backend.poll_event();
        assert!(take_logs()
            .iter()
            .any(|(_, msg)| msg.contains("2 of 2 watches blind")));
        refuse.store(false, Ordering::SeqCst);
        backend.expire_refusal_backoff();
        for _ in 0..4 {
            backend.poll_event();
        }
        assert!(take_logs()
            .iter()
            .any(|(_, msg)| msg.contains("0 of 2 watches blind")));
        for spk in &scripts {
            backend.unsubscribe_script(spk, OutPoint::null()).unwrap();
        }
        backend.poll_event();
        assert!(!take_logs()
            .iter()
            .any(|(level, msg)| *level == log::Level::Warn && msg.contains("watches blind")));
    }

    #[test]
    fn history_warnings_reset_after_recovery_and_unsubscription() {
        take_logs();
        let fail = Arc::new(AtomicBool::new(false));
        let failing = fail.clone();
        let server = mock_electrum(move |method, _| match method {
            SUBSCRIBE => Ok(Value::Null),
            GET_HISTORY if failing.load(Ordering::SeqCst) => {
                Err(json!({"code": 1, "message": "history unavailable"}))
            }
            GET_HISTORY => Ok(json!([])),
            _ => Err(json!({"code": -32601, "message": "unexpected method"})),
        });
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries: 0,
            poll_interval_secs: Some(0),
            ..Default::default()
        })
        .unwrap();
        let script = ScriptBuf::from_bytes(vec![0x51]);
        backend.subscribe_script(&script, OutPoint::null()).unwrap();
        let poll = || {
            backend
                .notifier
                .lock()
                .unwrap()
                .dirty
                .insert(script.clone());
            backend.poll_event();
        };
        fail.store(true, Ordering::SeqCst);
        for _ in 0..3 {
            poll();
        }
        let logs = take_logs();
        assert_eq!(
            logs.iter()
                .filter(|(level, msg)| *level == log::Level::Warn
                    && msg.contains("get_history failed")
                    && msg.contains(&scripthash(&script))
                    && msg.contains("history unavailable"))
                .count(),
            1
        );
        fail.store(false, Ordering::SeqCst);
        poll();
        fail.store(true, Ordering::SeqCst);
        poll();
        assert_eq!(
            take_logs()
                .iter()
                .filter(
                    |(level, msg)| *level == log::Level::Warn && msg.contains("get_history failed")
                )
                .count(),
            1
        );
        backend
            .unsubscribe_script(&script, OutPoint::null())
            .unwrap();
        fail.store(false, Ordering::SeqCst);
        backend.subscribe_script(&script, OutPoint::null()).unwrap();
        fail.store(true, Ordering::SeqCst);
        poll();
        assert_eq!(
            take_logs()
                .iter()
                .filter(
                    |(level, msg)| *level == log::Level::Warn && msg.contains("get_history failed")
                )
                .count(),
            1
        );
    }

    #[test]
    fn endpoint_credentials_are_omitted_from_connection_logs() {
        take_logs();
        let (mut backend, _server) = watching_backend(
            &ScriptBuf::from_bytes(vec![0x51]),
            &ScriptBuf::new(),
            json!({"code": 1, "message": "unused"}),
            1,
        );
        backend.reconnect_client().unwrap();
        let endpoint = "tcp://user:SECRET@host:50001/private?token=SECRET";
        backend.config.url = endpoint.to_owned();
        let _ = backend.call::<()>(PING, |_| {
            Err(Error::IOError(std::io::Error::from(
                std::io::ErrorKind::ConnectionReset,
            )))
        });
        drop(backend);
        let _ = Electrum::new(&ElectrumConfig {
            url: endpoint.to_owned(),
            max_retries: 0,
            ..Default::default()
        });
        let onion_error =
            Electrum::new(&cfg("tcp://user:SECRET@private.onion:50001", None)).unwrap_err();
        assert!(!onion_error.to_string().contains("SECRET"));
        let logs = take_logs();
        assert!(logs
            .iter()
            .any(|(_, msg)| msg.contains("reconnected to electrum backend")));
        assert!(logs
            .iter()
            .any(|(_, msg)| msg.contains("unreachable after")));
        assert!(
            logs.iter()
                .all(|(_, msg)| !msg.contains("SECRET") && !msg.contains("tcp://")),
            "{:?}",
            logs
        );
    }

    /// The wait doubles with each refusal running, from an immediate first
    /// retry, and stops growing at the cap.
    #[test]
    fn refusal_backoff_grows_to_a_cap() {
        let waits: Vec<u64> = (0..=7).map(|n| refusal_backoff(n).as_secs()).collect();
        assert_eq!(waits, [0, 0, 1, 2, 4, 8, 16, 32]);
        assert_eq!(refusal_backoff(u8::MAX), Duration::from_secs(32));
    }

    /// Once its backoff is up, a refused script the server now accepts is
    /// armed on a fresh connection, and the history it missed is replayed.
    /// Arming drops its refusal count, and every watch is heard again.
    #[test]
    fn a_refused_script_is_armed_and_replayed_once_its_backoff_is_up() {
        let refuse = Arc::new(AtomicBool::new(false));
        let (backend, _server, scripts, history) = refusing_backend(&refuse, &[0]);
        // The immediate retry, refused too.
        backend.poll_event();
        let claim = spend_of(OutPoint::new(Txid::from_byte_array([1; 32]), 0));
        history.lock().unwrap().push(claim.clone());
        refuse.store(false, Ordering::SeqCst);

        // Accepted now, but not retried before the backoff is up.
        let reconnects = backend.reconnect_count();
        for _ in 0..3 {
            backend.poll_event();
        }
        assert_eq!(backend.reconnect_count(), reconnects);
        assert!(scripts.iter().all(|spk| backend.may_have_missed(spk)));

        backend.expire_refusal_backoff();
        let seen: Vec<Vec<u8>> = (0..5)
            .filter_map(|_| backend.poll_event())
            .filter_map(|event| match event {
                WatchEvent::TxSeen { raw_tx } => Some(raw_tx),
                _ => None,
            })
            .collect();
        assert_eq!(
            seen,
            [serialize(&claim)],
            "the missed spend was not replayed"
        );
        assert_eq!(backend.reconnect_count() - reconnects, 1);
        assert!(scripts.iter().all(|spk| !backend.may_have_missed(spk)));
        assert!(backend.notifier.lock().unwrap().refusals.is_empty());
    }

    /// The backoff only holds back retries of a refusal. Dropping the refused
    /// watch still recycles the connection on the next poll, and the rest are
    /// heard again with no refusal left on record.
    #[test]
    fn an_unsubscribe_recycles_the_connection_during_a_refusal_backoff() {
        let refuse = Arc::new(AtomicBool::new(false));
        let (backend, _server, scripts, _) = refusing_backend(&refuse, &[0]);
        backend.poll_event();
        let reconnects = backend.reconnect_count();
        backend.poll_event();
        assert_eq!(backend.reconnect_count(), reconnects, "not backing off");

        backend
            .unsubscribe_script(&scripts[0], OutPoint::null())
            .unwrap();
        backend.poll_event();
        assert_eq!(backend.reconnect_count() - reconnects, 1);
        for _ in 0..3 {
            backend.poll_event();
        }
        assert!(!backend.may_have_missed(&scripts[1]));
        assert!(backend.notifier.lock().unwrap().refusals.is_empty());
    }

    /// One refused script must not hold back the others: while it backs off,
    /// a script the server accepts still subscribes, and once the refused one
    /// arms every watch is heard.
    #[test]
    fn other_scripts_subscribe_while_one_is_refused() {
        let refuse = Arc::new(AtomicBool::new(false));
        let (backend, server, scripts, _) = refusing_backend(&refuse, &[0]);
        backend.poll_event();
        let third = ScriptBuf::from_bytes(vec![0x53]);
        let sent = subscribes_sent(&server);
        backend
            .subscribe_script(&third, OutPoint::null())
            .expect("an accepted script subscribes during the backoff");
        assert_eq!(subscribes_sent(&server) - sent, 1);

        refuse.store(false, Ordering::SeqCst);
        backend.expire_refusal_backoff();
        for _ in 0..5 {
            backend.poll_event();
        }
        for spk in scripts.iter().chain([&third]) {
            assert!(!backend.may_have_missed(spk));
        }
    }

    /// A refused script can arm on a connection `call` rebuilt on its own,
    /// without a recycle. Its subscription there is real, so a second watch on
    /// the script must not read the client's record of it as a failed one.
    #[test]
    fn a_script_armed_after_a_reconnect_takes_another_watch() {
        let refuse = Arc::new(AtomicBool::new(false));
        let (backend, server, scripts, _) = refusing_backend(&refuse, &[0]);
        // Far off, so no recycle clears the failure on record.
        for (_, retry_at) in backend.notifier.lock().unwrap().refusals.values_mut() {
            *retry_at = Instant::now() + Duration::from_secs(3600);
        }
        refuse.store(false, Ordering::SeqCst);
        let reconnects = backend.reconnect_count();
        server.hang_up();
        // The first poll meets the hang-up and rebuilds; the second re-arms there.
        backend.poll_event();
        backend.poll_event();
        assert_eq!(backend.reconnect_count() - reconnects, 1, "no rebuild");
        assert!(backend.notifier.lock().unwrap().refusals.is_empty());

        backend
            .subscribe_script(
                &scripts[0],
                OutPoint::new(Txid::from_byte_array([2; 32]), 0),
            )
            .expect("a second watch on an armed script");
    }

    /// A subscribe that failed without a refusal, rate-limited here, is
    /// recycled for on the next poll, as before, whatever backoff a refusal
    /// has running. On the same connection its retry would only meet the
    /// client's own record of it.
    #[test]
    fn an_unanswered_subscribe_recycles_at_once_during_a_refusal_backoff() {
        let (refused, limited) = (
            ScriptBuf::from_bytes(vec![0x51]),
            ScriptBuf::from_bytes(vec![0x53]),
        );
        let (refused_hash, limited_hash) = (scripthash(&refused), scripthash(&limited));
        let server = mock_electrum(move |method, params| {
            let param = params[0].as_str().unwrap_or_default();
            match method {
                "blockchain.scripthash.subscribe" if param == refused_hash => {
                    Err(json!({ "code": 1, "message": "too many subscriptions" }))
                }
                "blockchain.scripthash.subscribe" if param == limited_hash => {
                    Err(json!({ "code": -32600, "message": "excessive resource usage" }))
                }
                "blockchain.scripthash.subscribe" => Ok(Value::Null),
                "blockchain.scripthash.get_history" => Ok(json!([])),
                method => Err(json!({ "code": -32601, "message": format!("unexpected {method}") })),
            }
        });
        // No retries: a rate limit backs off for 30s before each one.
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries: 0,
            poll_interval_secs: Some(0),
            ..Default::default()
        })
        .expect("connect to mock electrum");
        assert!(backend
            .subscribe_script(&refused, OutPoint::null())
            .is_err());
        // Far off, so only the other subscribe can trigger the recycle.
        for (_, retry_at) in backend.notifier.lock().unwrap().refusals.values_mut() {
            *retry_at = Instant::now() + Duration::from_secs(3600);
        }
        assert!(backend
            .subscribe_script(&limited, OutPoint::null())
            .is_err());

        let reconnects = backend.reconnect_count();
        backend.poll_event();
        assert_eq!(backend.reconnect_count() - reconnects, 1);
    }

    /// A dropped connection takes its subscriptions with it, whether or not a
    /// reconnect follows. Until they are re-armed and replayed, nothing heard
    /// on them can be trusted.
    #[test]
    fn a_transport_failure_leaves_every_script_unheard() {
        take_logs();
        let script = ScriptBuf::from_bytes(vec![0x51]);
        let daemon_error = json!({ "code": 1, "message": "daemon error" });
        let (backend, server) = watching_backend(&script, &ScriptBuf::new(), daemon_error, 1);
        assert!(!backend.may_have_missed(&script));

        server.set_down(true);
        assert!(backend.get_block_count().is_err());
        assert!(
            backend.may_have_missed(&script),
            "subscriptions on a dead connection still counted as heard"
        );

        server.set_down(false);
        for _ in 0..5 {
            backend.poll_event();
        }
        assert!(!backend.may_have_missed(&script));
        let logs = take_logs();
        assert!(logs
            .iter()
            .any(|(level, msg)| *level == log::Level::Info
                && msg == "reconnected to electrum backend"));
        assert!(!logs.iter().any(|(_, msg)| msg.contains("refusal_due")));
    }

    /// A history read the server never answers would fail the same way for
    /// every other script, so the walk stops there and leaves them all for
    /// the next poll instead of waiting out each one's retries.
    #[test]
    fn an_unreachable_history_read_stops_the_script_walk() {
        let scripts = [
            ScriptBuf::from_bytes(vec![0x51]),
            ScriptBuf::from_bytes(vec![0x52]),
        ];
        let daemon_error = json!({ "code": 1, "message": "daemon error" });
        let (backend, server) = watching_backend(&scripts[0], &ScriptBuf::new(), daemon_error, 0);
        backend
            .subscribe_script(&scripts[1], OutPoint::null())
            .expect("subscribe");
        let history_reads = || backend.requests.lock().unwrap().get(GET_HISTORY).copied();
        let before = history_reads().unwrap_or_default();

        backend
            .notifier
            .lock()
            .unwrap()
            .dirty
            .extend(scripts.clone());
        server.drop_requests_for(Some(GET_HISTORY));
        backend.poll_event();

        assert_eq!(history_reads().unwrap_or_default() - before, 1);
        let state = backend.notifier.lock().unwrap();
        assert!(scripts.iter().all(|spk| state.dirty.contains(spk)));
    }

    /// An error the server answers with, a rate limit included, says nothing
    /// about the connection, so it must not cast doubt on the subscriptions.
    #[test]
    fn a_server_error_leaves_the_subscriptions_trusted() {
        let (script, failing) = (
            ScriptBuf::from_bytes(vec![0x51]),
            ScriptBuf::from_bytes(vec![0x52]),
        );
        let outpoint = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
        for (error, max_retries) in [
            (json!({ "code": 1, "message": "daemon error" }), 1),
            // No retries: a rate limit backs off for 30s before each one.
            (
                json!({ "code": -32600, "message": "excessive resource usage" }),
                0,
            ),
        ] {
            let (backend, _server) =
                watching_backend(&script, &failing, error.clone(), max_retries);
            assert!(backend
                .live_spending_transaction(&outpoint, &failing)
                .is_err());
            assert!(!backend.may_have_missed(&script), "{}", error);
        }
    }

    /// A spend mined in the same block as its funding is still a spend.
    #[test]
    fn spend_check_finds_a_spend_mined_with_its_funding() {
        let script = ScriptBuf::from_bytes(vec![0x51]);
        let funding = deposit(1);
        let outpoint = OutPoint::new(funding.compute_txid(), 0);
        let claim = spend_of(outpoint);
        let history = [(funding.clone(), 101), (claim.clone(), 101)];
        let backend = backend_over(&history, &[]);
        assert_eq!(
            backend
                .live_spending_transaction(&outpoint, &script)
                .unwrap(),
            Some(claim)
        );

        // And one the server cannot serve leaves the spend unknown.
        let pending = deposit(3);
        let history = [(funding, 101), (pending.clone(), 101)];
        let backend = backend_over(&history, &[&pending]);
        assert!(backend
            .live_spending_transaction(&outpoint, &script)
            .is_err());
    }

    /// One transaction the server cannot serve must not hide a spend it can.
    #[test]
    fn spend_check_finds_the_spend_past_an_unfetchable_tx() {
        let script = ScriptBuf::from_bytes(vec![0x51]);
        let funding = deposit(1);
        let outpoint = OutPoint::new(funding.compute_txid(), 0);
        let (other, claim) = (deposit(2), spend_of(outpoint));
        let history = [(funding, 101), (other.clone(), 0), (claim.clone(), 0)];
        let backend = backend_over(&history, &[&other]);
        assert_eq!(
            backend
                .live_spending_transaction(&outpoint, &script)
                .unwrap(),
            Some(claim)
        );
    }

    /// A concurrent call can enter `RawClient::recv` after the elected reader
    /// checked an empty waiter map but before it released the reader lock. It
    /// then sleeps on a channel that nobody will wake. Keep calls on one socket
    /// serialized so every request is its own reader and gets the socket timeout.
    #[test]
    fn calls_on_one_electrum_socket_are_serialized() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock electrum");
        let addr = listener.local_addr().unwrap();
        let header_hex =
            serialize_hex(&bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header);

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept electrum client");
            stream
                .set_read_timeout(Some(Duration::from_millis(250)))
                .unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);

            // Opening handshake: reject server.features so the backend falls
            // back to the genesis header, then answer its header subscription.
            let features = read_request(&mut reader);
            serde_json::to_writer(
                &mut writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": features["id"],
                    "error": { "code": -32601, "message": "method not found" }
                }),
            )
            .unwrap();
            writer.write_all(b"\n").unwrap();
            writer.flush().unwrap();
            let genesis = read_request(&mut reader);
            write_result(&mut writer, &genesis, json!(header_hex));
            let subscribe = read_request(&mut reader);
            write_result(
                &mut writer,
                &subscribe,
                json!({ "height": 0, "hex": header_hex }),
            );

            let first = read_request(&mut reader);
            let mut second_line = String::new();
            let (overlapped, second) = match reader.read_line(&mut second_line) {
                Ok(n) if n > 0 => (
                    true,
                    Some(serde_json::from_str::<Value>(&second_line).unwrap()),
                ),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    (false, None)
                }
                other => panic!("unexpected second-request read: {:?}", other),
            };
            write_result(
                &mut writer,
                &first,
                json!({ "height": 0, "hex": header_hex }),
            );
            let second = second.unwrap_or_else(|| {
                reader
                    .get_mut()
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                read_request(&mut reader)
            });
            write_result(
                &mut writer,
                &second,
                json!({ "height": 0, "hex": header_hex }),
            );
            overlapped
        });

        let mut config = cfg(&format!("tcp://{addr}"), None);
        config.max_retries = 0;
        let backend = Electrum::new(&config).expect("connect to mock electrum");
        let start = Arc::new(Barrier::new(3));
        thread::scope(|scope| {
            let calls = (0..2)
                .map(|_| {
                    let start = start.clone();
                    let backend = &backend;
                    scope.spawn(move || {
                        start.wait();
                        backend.get_block_count()
                    })
                })
                .collect::<Vec<_>>();
            start.wait();
            for call in calls {
                assert_eq!(call.join().unwrap().unwrap(), 0);
            }
        });
        let overlapped = server.join().unwrap();
        assert!(
            !overlapped,
            "two requests reached the shared electrum socket concurrently"
        );
    }

    #[test]
    fn estimate_feerate_converts_btc_per_kvb_and_rejects_no_estimate() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock electrum");
        let addr = listener.local_addr().unwrap();
        let header_hex =
            serialize_hex(&bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header);

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept electrum client");
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);

            // Opening handshake: fail server.features, answer genesis and tip.
            let features = read_request(&mut reader);
            serde_json::to_writer(
                &mut writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": features["id"],
                    "error": { "code": -32601, "message": "method not found" }
                }),
            )
            .unwrap();
            writer.write_all(b"\n").unwrap();
            writer.flush().unwrap();
            let genesis = read_request(&mut reader);
            write_result(&mut writer, &genesis, json!(header_hex));
            let headers = read_request(&mut reader);
            write_result(
                &mut writer,
                &headers,
                json!({ "height": 0, "hex": header_hex }),
            );

            // A real estimate, then the -1 servers send when Core has none.
            for (target, answer) in [(2, json!(0.0002)), (144, json!(-1))] {
                let request = read_request(&mut reader);
                assert_eq!(request["method"], "blockchain.estimatefee");
                assert_eq!(request["params"], json!([target]));
                write_result(&mut writer, &request, answer);
            }
        });

        let backend = Electrum::new(&cfg(&format!("tcp://{addr}"), None)).unwrap();
        assert_eq!(backend.estimate_feerate(FeePriority::Urgent).unwrap(), 20.0);
        assert!(backend.estimate_feerate(FeePriority::Economy).is_err());
        server.join().unwrap();
    }

    #[test]
    fn recovery_feerates_stop_at_a_dead_link() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock electrum");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let header_hex =
            serialize_hex(&bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header);
        let done = Arc::new(AtomicBool::new(false));

        // Serves the handshake on every connection and drops it at the first fee
        // request, so each reconnect the backend makes is one more connection.
        let server = thread::spawn({
            let done = done.clone();
            move || {
                let mut connections = 0;
                while !done.load(Ordering::Relaxed) {
                    let Ok((stream, _)) = listener.accept() else {
                        thread::sleep(Duration::from_millis(20));
                        continue;
                    };
                    connections += 1;
                    stream.set_nonblocking(false).unwrap();
                    let mut writer = stream.try_clone().unwrap();
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        let request: Value = serde_json::from_str(&line).unwrap();
                        line.clear();
                        let reply = match request["method"].as_str().unwrap() {
                            "blockchain.estimatefee" => break,
                            "blockchain.block.header" => json!({ "result": header_hex }),
                            "blockchain.headers.subscribe" => {
                                json!({ "result": { "height": 0, "hex": header_hex } })
                            }
                            _ => json!({ "error": { "code": -32601, "message": "not found" } }),
                        };
                        let mut reply = reply.as_object().unwrap().clone();
                        reply.insert("jsonrpc".into(), json!("2.0"));
                        reply.insert("id".into(), request["id"].clone());
                        serde_json::to_writer(&mut writer, &reply).unwrap();
                        writer.write_all(b"\n").unwrap();
                        writer.flush().unwrap();
                    }
                }
                connections
            }
        });

        let mut config = cfg(&format!("tcp://{addr}"), None);
        config.max_retries = 1;
        let chain = AnyBlockchain::Electrum(Electrum::new(&config).unwrap());
        assert_eq!(chain.recovery_feerates(), vec![MIN_RELAY_FEE_RATE]);
        done.store(true, Ordering::Relaxed);
        // The first target's one reconnect, then no more targets asked.
        assert_eq!(server.join().unwrap(), 2);
    }

    #[test]
    fn unwatch_avoids_upstream_unsubscribe_and_allows_rewatch() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock electrum");
        let addr = listener.local_addr().unwrap();
        let header_hex =
            serialize_hex(&bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header);

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept electrum client");
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);

            // Opening handshake.
            let features = read_request(&mut reader);
            serde_json::to_writer(
                &mut writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": features["id"],
                    "error": { "code": -32601, "message": "method not found" }
                }),
            )
            .unwrap();
            writer.write_all(b"\n").unwrap();
            writer.flush().unwrap();
            let genesis = read_request(&mut reader);
            write_result(&mut writer, &genesis, json!(header_hex));
            let headers = read_request(&mut reader);
            write_result(
                &mut writer,
                &headers,
                json!({ "height": 0, "hex": header_hex }),
            );

            let subscribe = read_request(&mut reader);
            assert_eq!(subscribe["method"], "blockchain.scripthash.subscribe");
            write_result(&mut writer, &subscribe, Value::Null);
            let history = read_request(&mut reader);
            assert_eq!(history["method"], "blockchain.scripthash.get_history");
            write_result(&mut writer, &history, json!([]));

            // Unwatch must not send `scripthash.unsubscribe`: electrum-client
            // can self-deadlock there when a notification precedes the reply.
            // Rewatching instead reuses the live client subscription and goes
            // straight to the history replay.
            let next = read_request(&mut reader);
            let next_method = next["method"].as_str().unwrap().to_string();
            write_result(&mut writer, &next, json!([]));
            next_method
        });

        let mut config = cfg(&format!("tcp://{addr}"), None);
        config.max_retries = 0;
        let backend = Electrum::new(&config).expect("connect to mock electrum");
        let script = ScriptBuf::new();
        let first_watch = OutPoint::new(Txid::all_zeros(), 0);
        let second_watch = OutPoint::new(Txid::all_zeros(), 1);

        backend
            .subscribe_script(&script, first_watch)
            .expect("subscribe first watch");
        backend
            .unsubscribe_script(&script, first_watch)
            .expect("remove first watch");
        assert_eq!(backend.subscription_watchers(&script), 0);
        assert!(backend.subscription_reset_pending.load(Ordering::SeqCst));
        backend
            .subscribe_script(&script, second_watch)
            .expect("reuse subscription for second watch");
        assert_eq!(backend.subscription_watchers(&script), 1);

        assert_eq!(server.join().unwrap(), "blockchain.scripthash.get_history");
    }

    #[test]
    fn url_host_strips_scheme_and_port() {
        assert_eq!(url_host("tcp://localhost:50001"), "localhost");
        assert_eq!(
            url_host("ssl://electrum.example.org:50002"),
            "electrum.example.org"
        );
        assert_eq!(url_host("tcp://abcdef.onion:21"), "abcdef.onion");
        // No scheme and no port are both tolerated.
        assert_eq!(url_host("abcdef.onion"), "abcdef.onion");
    }

    #[test]
    fn ping_cadence_follows_proxy() {
        assert_eq!(
            derive_ping_interval(&cfg("tcp://localhost:50001", None)),
            PING_INTERVAL_DIRECT
        );
        assert_eq!(
            derive_ping_interval(&cfg("tcp://x.onion:21", Some("127.0.0.1:9050"))),
            PING_INTERVAL_PROXIED
        );
    }

    #[test]
    fn ping_cadence_override_wins() {
        let mut c = cfg("tcp://x.onion:21", Some("127.0.0.1:9050"));
        c.poll_interval_secs = Some(2);
        assert_eq!(derive_ping_interval(&c), Duration::from_secs(2));

        let mut c = cfg("tcp://localhost:50001", None);
        c.poll_interval_secs = Some(45);
        assert_eq!(derive_ping_interval(&c), Duration::from_secs(45));
    }

    #[test]
    fn read_timeout_is_generous_when_proxied() {
        assert_eq!(
            derive_timeout_secs(&cfg("tcp://localhost:50001", None)),
            READ_TIMEOUT_DIRECT_SECS
        );
        // A slow large response over Tor must not look like a dead transport.
        assert_eq!(
            derive_timeout_secs(&cfg("tcp://x.onion:21", Some("127.0.0.1:9050"))),
            READ_TIMEOUT_PROXIED_SECS
        );
        let mut c = cfg("tcp://x.onion:21", Some("127.0.0.1:9050"));
        c.timeout = Some(7);
        assert_eq!(derive_timeout_secs(&c), 7);
    }

    #[test]
    fn proxy_does_not_require_an_onion_url() {
        // Tor reaches clearnet through an exit node, so a proxy suits any host.
        let clearnet = client_config(&cfg(
            "ssl://electrum.example.org:50002",
            Some("127.0.0.1:9050"),
        ));
        assert!(clearnet.socks5().is_some());
        // A real domain has a real certificate, so keep checking it.
        assert!(clearnet.validate_domain());

        // An onion host has no certificate, so validation is dropped there only.
        let onion = client_config(&cfg("tcp://x.onion:21", Some("127.0.0.1:9050")));
        assert!(!onion.validate_domain());
    }

    #[test]
    fn onion_without_proxy_is_rejected_before_connecting() {
        // The guard runs before any socket work, so this needs no server.
        let err = Electrum::new(&cfg("tcp://abcdef.onion:21", None)).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("onion") && msg.contains("socks5"),
            "expected an explicit onion/proxy error, got: {}",
            msg
        );
    }

    #[test]
    fn clearnet_default_has_no_proxy() {
        let c = ElectrumConfig::default();
        assert!(c.socks5.is_none());
        assert_eq!(derive_ping_interval(&c), PING_INTERVAL_DIRECT);
        assert_eq!(derive_timeout_secs(&c), READ_TIMEOUT_DIRECT_SECS);
        assert_eq!(c.max_retries, 3);
    }

    #[test]
    fn terminal_errors_are_not_retried() {
        // Answered-but-negative, or local state: reconnecting cannot help.
        assert!(is_terminal(&Error::AlreadySubscribed([0u8; 32].into())));
        assert!(is_terminal(&Error::NotSubscribed([0u8; 32].into())));
        // A reply that does not decode as hex or a bitcoin type was answered.
        assert!(is_terminal(&Error::InvalidResponse(json!(5))));
        let bad_hex = <Vec<u8> as bitcoin::hex::FromHex>::from_hex("zz").unwrap_err();
        assert!(is_terminal(&Error::Hex(bad_hex)));
        let bad_tx = bitcoin::consensus::deserialize::<Transaction>(&[0]).unwrap_err();
        assert!(is_terminal(&Error::Bitcoin(bad_tx)));
        // A transport-shaped error must stay retryable.
        assert!(!is_terminal(&Error::Message("socket closed".into())));
        // A JSON error may come from a notification, so it is retried.
        let bad_shape = serde_json::from_value::<u64>(json!("x")).unwrap_err();
        assert!(!is_terminal(&Error::JSON(bad_shape)));
        let eof = serde_json::from_str::<Value>("").unwrap_err();
        assert!(!is_terminal(&Error::JSON(eof)));
    }

    #[test]
    fn rate_limit_errors_are_retried_after_a_long_wait() {
        // ElectrumX's wording, and the generic one.
        let excessive = Error::Protocol(json!({
            "code": -101,
            "message": "excessive resource usage"
        }));
        let generic = Error::Protocol(json!("Rate limit exceeded"));
        for e in [&excessive, &generic] {
            assert!(is_rate_limited(e));
            assert!(!is_terminal(e));
            assert_eq!(backoff_after(1, e), RATE_LIMIT_BACKOFF);
        }
        // Any other protocol error is still an answer, not a reason to wait.
        let other = Error::Protocol(json!({ "code": -32600, "message": "bad request" }));
        assert!(!is_rate_limited(&other));
        assert!(is_terminal(&other));
        let transport = Error::Message("socket closed".into());
        assert_eq!(backoff_after(1, &transport), retry_backoff(1));
    }

    #[test]
    fn a_changed_tip_drops_script_answers_and_headers() {
        let header = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let hash = header.block_hash();
        let replacement = BlockHash::all_zeros();
        let script = ScriptBuf::new();
        let mut cache = Cache::default();
        let fill = |cache: &mut Cache| {
            cache
                .histories
                .insert(script.clone(), (Instant::now(), Vec::new()));
            cache
                .unspents
                .insert(script.clone(), (Instant::now(), Vec::new()));
            cache.headers.insert(1, header);
        };

        cache.note_tip(100, hash);
        fill(&mut cache);
        // The same tip again leaves every answer in place.
        cache.note_tip(100, hash);
        assert!(fresh(cache.histories.get(&script)).is_some());
        assert!(fresh(cache.unspents.get(&script)).is_some());
        assert!(cache.headers.contains_key(&1));

        // A same-height replacement is a reorg even though the height held.
        cache.note_tip(100, replacement);
        assert!(cache.histories.is_empty() && cache.unspents.is_empty());
        assert!(cache.headers.is_empty());

        // A new block can also be part of a deeper reorg.
        fill(&mut cache);
        cache.note_tip(101, hash);
        assert!(cache.histories.is_empty() && cache.headers.is_empty());

        fill(&mut cache);
        cache.note_tip(99, replacement);
        assert!(cache.histories.is_empty() && cache.headers.is_empty());
    }

    #[test]
    fn script_answers_expire() {
        let stale = (Instant::now() - SCRIPT_CACHE_TTL, vec![1u8]);
        assert_eq!(fresh(Some(&stale)), None);
        let recent = (Instant::now(), vec![1u8]);
        assert_eq!(fresh(Some(&recent)), Some(vec![1u8]));
    }

    #[test]
    fn a_full_tx_cache_starts_over() {
        let mut cache = Cache::default();
        let tx = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).txdata[0].clone();
        for i in 0..TX_CACHE_CAP as u64 {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&i.to_le_bytes());
            cache.insert_tx(Txid::from_byte_array(bytes), tx.clone());
        }
        assert_eq!(cache.txs.len(), TX_CACHE_CAP);
        cache.insert_tx(tx.compute_txid(), tx.clone());
        assert_eq!(cache.txs.len(), 1);
    }

    #[test]
    fn cached_transaction_does_not_hide_server_eviction() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock electrum");
        let addr = listener.local_addr().unwrap();
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        let header_hex = serialize_hex(&genesis.header);
        let tx = genesis.txdata[0].clone();
        let tx_hex = serialize_hex(&tx);
        let txid = tx.compute_txid();

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept electrum client");
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);

            let features = read_request(&mut reader);
            serde_json::to_writer(
                &mut writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": features["id"],
                    "error": { "code": -32601, "message": "method not found" }
                }),
            )
            .unwrap();
            writer.write_all(b"\n").unwrap();
            writer.flush().unwrap();
            let header = read_request(&mut reader);
            write_result(&mut writer, &header, json!(header_hex));
            let subscribe = read_request(&mut reader);
            write_result(
                &mut writer,
                &subscribe,
                json!({ "height": 0, "hex": header_hex }),
            );

            let first = read_request(&mut reader);
            assert_eq!(first["method"], TX_GET);
            write_result(&mut writer, &first, json!(tx_hex));
            for _ in 0..2 {
                let missing = read_request(&mut reader);
                assert_eq!(missing["method"], TX_GET);
                serde_json::to_writer(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": missing["id"],
                        "error": { "code": -32603, "message": "missing transaction" }
                    }),
                )
                .unwrap();
                writer.write_all(b"\n").unwrap();
                writer.flush().unwrap();
            }
        });

        let mut config = cfg(&format!("tcp://{addr}"), None);
        config.max_retries = 0;
        let backend = Electrum::new(&config).expect("connect to mock electrum");
        assert_eq!(backend.transaction_get_validating(&txid).unwrap(), tx);
        assert!(backend.cache().txs.contains_key(&txid));
        assert!(backend.is_tx_unknown(&txid).unwrap());
        assert!(backend.get_raw_transaction_info(&txid, None).is_err());
        server.join().unwrap();
    }

    /// A history read after the cached tip can name the next block. The
    /// count must then read the tip again, not compare against the old one.
    #[test]
    fn a_cached_tip_below_the_mined_height_is_read_again() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock electrum");
        let addr = listener.local_addr().unwrap();
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        let header_hex = serialize_hex(&genesis.header);
        let tx = genesis.txdata[0].clone();
        let tx_hex = serialize_hex(&tx);
        let txid = tx.compute_txid();

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept electrum client");
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);

            let features = read_request(&mut reader);
            serde_json::to_writer(
                &mut writer,
                &json!({
                    "jsonrpc": "2.0",
                    "id": features["id"],
                    "error": { "code": -32601, "message": "method not found" }
                }),
            )
            .unwrap();
            writer.write_all(b"\n").unwrap();
            writer.flush().unwrap();
            let header = read_request(&mut reader);
            write_result(&mut writer, &header, json!(header_hex));
            let subscribe = read_request(&mut reader);
            write_result(
                &mut writer,
                &subscribe,
                json!({ "height": 0, "hex": header_hex }),
            );

            // Tip H, then a history that already has the tx at H+1.
            let mut answer = |method: &str, result: Value| {
                let request = read_request(&mut reader);
                assert_eq!(request["method"], method);
                write_result(&mut writer, &request, result);
            };
            answer(HEADERS_SUBSCRIBE, json!({ "height": 0, "hex": header_hex }));
            answer(TX_GET, json!(tx_hex));
            answer(
                GET_HISTORY,
                json!([{ "tx_hash": txid.to_string(), "height": 1 }]),
            );
            answer(HEADERS_SUBSCRIBE, json!({ "height": 1, "hex": header_hex }));
            answer(BLOCK_HEADER, json!(header_hex));
        });

        let mut config = cfg(&format!("tcp://{addr}"), None);
        config.max_retries = 0;
        let backend = Electrum::new(&config).expect("connect to mock electrum");
        assert_eq!(backend.get_block_count().unwrap(), 0);
        let info = backend.get_raw_transaction_info(&txid, None).unwrap();
        assert_eq!(info.confirmations, Some(1));
        server.join().unwrap();
    }

    #[test]
    fn only_the_unknown_txid_protocol_error_reads_as_absent() {
        // bitcoind's wording, relayed by electrs and Fulcrum alike.
        let unknown = Error::Protocol(json!({
            "code": -32603,
            "message": "No such mempool or blockchain transaction. Use gettransaction for wallet transactions."
        }));
        assert!(is_unknown_txid(&unknown));
        let missing = Error::Protocol(json!({
            "code": -32603,
            "message": "missing transaction"
        }));
        assert!(is_unknown_txid(&missing));
        assert!(is_unknown_txid(&Error::Protocol(json!(
            "Missing transaction"
        ))));
        assert!(is_unknown_txid(&Error::Protocol(json!(
            "No such mempool or blockchain transaction"
        ))));
        assert!(!is_unknown_txid(&Error::Protocol(json!("rate limited"))));
        // Every other Protocol value is a server problem, not an absence.
        let other = Error::Protocol(json!({ "code": -32600, "message": "rate limited" }));
        assert!(!is_unknown_txid(&other));
        let non_protocol = Error::Message("no such mempool or blockchain transaction".into());
        assert!(!is_unknown_txid(&non_protocol));
    }

    #[test]
    fn unspent_height_minus_one_deserializes_as_unconfirmed() {
        // ElectrumX-family servers report a mempool UTXO with unconfirmed
        // parents at height -1; the crate's `usize` type rejects it.
        let v = json!([{
            "height": -1,
            "tx_hash": Txid::all_zeros().to_string(),
            "tx_pos": 0,
            "value": 1000u64,
        }]);
        let entries: Vec<UnspentRes> = serde_json::from_value(v).expect("height -1 must parse");
        let e = &entries[0];
        assert_eq!(e.height, -1);
        // The classification both call sites use: `<= 0` is unconfirmed.
        assert!((e.height > 0).then_some(e.height as u64).is_none());
    }

    #[test]
    fn accumulated_total_above_max_money_errors() {
        // A consensus-valid tx cannot carry this, but a chain of fabricated prev
        // outputs can, and `Amount`'s `Add` would panic on the fold.
        let half = Amount::MAX_MONEY / 2;
        let total = checked_add_amount(half, half, "input total", Amount::MAX_MONEY)
            .expect("half + half fits");
        let msg = checked_add_amount(total, half, "input total", Amount::MAX_MONEY)
            .unwrap_err()
            .to_string();
        assert!(msg.contains("exceeds max money"), "got: {}", msg);
    }

    #[test]
    fn history_output_total_enforces_max_money() {
        let half = Amount::MAX_MONEY / 2;
        let total = history_output_total([half, half], Amount::MAX_MONEY).unwrap();
        assert_eq!(total.to_sat(), Amount::MAX_MONEY.to_sat() as i64);

        let error =
            history_output_total([half, half, Amount::ONE_SAT], Amount::MAX_MONEY).unwrap_err();
        assert!(error.to_string().contains("output total exceeds max money"));
    }

    #[test]
    fn history_marks_a_coinbase_without_confirmations_as_orphan() {
        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        let tx = &genesis.txdata[0];
        let backend = backend_over(&[(tx.clone(), 0)], &[]);
        backend.watch_script(&tx.output[0].script_pubkey, None);

        let rows = backend.list_transactions(None, None, None, None).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].detail.category, Category::Orphan);
    }

    #[test]
    fn history_rejects_an_output_total_above_its_limit() {
        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        let tx = &genesis.txdata[0];
        let output = &tx.output[0];
        let mut backend = backend_over(&[(tx.clone(), 0)], &[]);
        backend.watch_script(&output.script_pubkey, None);
        backend.history_output_limit = output.value;

        let rows = backend.list_transactions(None, None, None, None).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].detail.amount, output.value.to_signed().unwrap());

        backend.history_output_limit = output.value - Amount::ONE_SAT;
        let error = backend
            .list_transactions(None, None, None, None)
            .unwrap_err();
        assert!(error.to_string().contains("output total exceeds max money"));
    }

    #[test]
    fn mined_height_above_the_tip_errors() {
        let err = checked_confirmations(100, 101).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("101") && msg.contains("100"), "got: {}", msg);
        // A tx mined in the tip block itself has one confirmation.
        assert_eq!(checked_confirmations(100, 100).unwrap(), 1);
    }

    #[test]
    fn unreachable_error_names_the_attempt_count() {
        let e = WalletError::ElectrumUnreachable {
            attempts: 4,
            last: electrum_client::Error::Message("no route".into()),
        };
        let msg = e.to_string();
        assert!(msg.contains("unreachable"), "got: {}", msg);
        assert!(msg.contains('4'), "got: {}", msg);
        assert!(msg.contains("no route"), "got: {}", msg);
    }

    /// Mock server that runs the opening handshake on its first connection and
    /// closes every connection after the next request. Returns its address and
    /// the number of connections it accepted.
    fn hang_up_after_handshake() -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock electrum");
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted = connections.clone();
        let header_hex =
            serialize_hex(&bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let first = accepted.fetch_add(1, Ordering::SeqCst) == 0;
                let header_hex = header_hex.clone();
                thread::spawn(move || {
                    let mut writer = stream.try_clone().unwrap();
                    let mut reader = BufReader::new(stream);
                    if first {
                        let features = read_request(&mut reader);
                        serde_json::to_writer(
                            &mut writer,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": features["id"],
                                "error": { "code": -32601, "message": "method not found" }
                            }),
                        )
                        .unwrap();
                        writer.write_all(b"\n").unwrap();
                        let genesis = read_request(&mut reader);
                        write_result(&mut writer, &genesis, json!(header_hex));
                        let subscribe = read_request(&mut reader);
                        write_result(
                            &mut writer,
                            &subscribe,
                            json!({ "height": 0, "hex": header_hex }),
                        );
                    }
                    let mut line = String::new();
                    let _ = reader.read_line(&mut line);
                });
            }
        });
        (addr, connections)
    }

    #[test]
    fn unreachable_keeps_root_cause() {
        let (addr, connections) = hang_up_after_handshake();
        let mut config = cfg(&format!("tcp://{addr}"), None);
        config.max_retries = 1;
        let backend = Electrum::new(&config).expect("connect to mock electrum");

        match backend.get_block_count() {
            Err(WalletError::ElectrumUnreachable { attempts, last }) => {
                assert_eq!(attempts, 2);
                assert!(
                    matches!(&last, Error::JSON(e) if e.is_eof()),
                    "expected the closed connection's EOF, got {:?}",
                    last
                );
            }
            other => panic!("expected ElectrumUnreachable, got {:?}", other),
        }
        assert_eq!(backend.reconnect_count(), 1);
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn not_subscribed_is_terminal() {
        let (addr, connections) = hang_up_after_handshake();
        let mut config = cfg(&format!("tcp://{addr}"), None);
        config.max_retries = 1;
        let backend = Electrum::new(&config).expect("connect to mock electrum");

        let spk = ScriptBuf::new();
        match backend.call(LOCAL, |c| c.script_pop(&spk)) {
            Err(WalletError::Electrum(Error::NotSubscribed(_))) => {}
            other => panic!("expected NotSubscribed, got {:?}", other),
        }
        assert_eq!(backend.reconnect_count(), 0);
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn refreshes_unspents_after_a_broadcast_error_before_the_notification() {
        let funding = deposit(1);
        let script = &funding.output[0].script_pubkey;
        let outpoint = OutPoint::new(funding.compute_txid(), 0);
        let mut spend = spend_of(outpoint);
        spend.output[0].value = Amount::from_sat(900);
        let sent = AtomicBool::new(false);
        let server = mock_electrum(move |method, _| match method {
            SUBSCRIBE => Ok(json!("00".repeat(32))),
            LIST_UNSPENT if sent.load(Ordering::SeqCst) => Ok(json!([])),
            LIST_UNSPENT => Ok(json!([{
                "tx_hash": outpoint.txid, "tx_pos": 0, "value": 1_000, "height": 1,
            }])),
            BROADCAST => {
                sent.store(true, Ordering::SeqCst);
                Err(json!({ "code": 1, "message": "broadcast result unavailable" }))
            }
            method => panic!("unexpected Electrum request: {}", method),
        });
        let backend = Electrum::new(&ElectrumConfig {
            url: server.url.clone(),
            max_retries: 0,
            ..Default::default()
        })
        .unwrap();
        backend.watch_script(script, None);
        let before = backend.list_unspent(None, None).unwrap();
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].txid, outpoint.txid);
        assert!(backend.send_raw_transaction(&spend).is_err());
        assert!(backend.list_unspent(None, None).unwrap().is_empty());

        server.notify(SUBSCRIBE, json!([scripthash(script), "11".repeat(32)]));
        backend.call(PING, |c| c.ping()).unwrap();
        assert!(backend.list_unspent(None, None).unwrap().is_empty());
        let calls = server.calls.lock().unwrap();
        assert_eq!(calls.iter().filter(|m| *m == SUBSCRIBE).count(), 1);
        assert_eq!(calls.iter().filter(|m| *m == LIST_UNSPENT).count(), 3);
        assert_eq!(backend.reconnect_count(), 0);
    }
}
