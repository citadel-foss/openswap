//! Various utility and helper functions for both Taker and Maker.

use bitcoin::{
    hashes::Hash,
    key::{rand::thread_rng, Keypair},
    secp256k1::{All, Secp256k1, SecretKey},
    Address, Amount, Network, PublicKey, ScriptBuf, WitnessProgram, WitnessVersion,
};
use bitcoind::bitcoincore_rpc::json::ListUnspentResultEntry;
#[cfg(not(feature = "integration-test"))]
use bitcoind::bitcoincore_rpc::jsonrpc::base64;
use crossterm::{
    cursor::MoveTo,
    event::{
        read, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, MouseButton, MouseEventKind,
    },
    execute, queue,
    style::Print,
    terminal::{disable_raw_mode, enable_raw_mode, size, Clear, ClearType},
};
use log::LevelFilter;
use log4rs::{
    append::{console::ConsoleAppender, file::FileAppender},
    config::{Appender, Logger, Root},
    Config,
};
use serde::{Deserialize, Serialize};
use std::{
    cmp::max,
    collections::HashMap,
    env, fs,
    io::{self, stdout, BufRead, BufReader, BufWriter, ErrorKind, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    str::FromStr,
    sync::OnceLock,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(unix)]
use std::os::fd::AsFd;

static LOGGER: OnceLock<()> = OnceLock::new();

/// Process-wide `Secp256k1<All>` context. `Secp256k1::new()` allocates a ~1.5 MiB
/// precomputation table; per the upstream secp256k1 docs the recommended
/// pattern is to construct one context per process and share references. We do
/// that here so address-derivation hot paths (which can iterate 2,000+ times
/// per sync at the production gap limit) don't repeatedly allocate.
pub(crate) fn global_secp() -> &'static Secp256k1<All> {
    static SECP: OnceLock<Secp256k1<All>> = OnceLock::new();
    SECP.get_or_init(Secp256k1::new)
}

use crate::{
    atomic_file::write_atomically,
    error::NetError,
    protocol::{
        common_messages::ProtocolVersion, contract::derive_maker_pubkey_and_nonce,
        error::ProtocolError,
    },
    wallet::{UTXOSpendInfo, WalletError},
};

const INPUT_CHARSET: &str =
    "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
const CHECKSUM_CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

const MASK_LOW_35_BITS: u64 = 0x7ffffffff;
const SHIFT_FOR_C0: u64 = 35;
const CHECKSUM_FINAL_XOR_VALUE: u64 = 1;

/// Global heartbeat interval used during waiting periods in critical situations.
pub(crate) const HEART_BEAT_INTERVAL: Duration = Duration::from_secs(3);

/// Never set. Passing this makes "this operation cannot be aborted" explicit
/// for callers that have no shutdown signal to wire in.
pub static NO_SHUTDOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// How long to wait for a peer's tx to reach our mempool. Covers relay propagation
/// and backend lag only. Sized above a full Electrum reconnect cycle so a transport
/// blip does not fail an honest swap.
pub const TX_BROADCAST_TIMEOUT: Duration = Duration::from_secs(300);

/// Total deadline for a batch of watched txs to confirm, however many there are.
/// Without it a low-fee counterparty tx parks a swap thread forever and quietly
/// spends the timelock reaction margin.
pub const TX_CONFIRMATION_TIMEOUT: Duration = Duration::from_secs(7200);

/// How long a maker holds the inputs of a funding tx it has no proof it sent.
/// Outlasts a full relay window plus backend lag, such as an Electrum reconnect.
/// Releasing early is recoverable: the swap's keys are kept and watched.
#[cfg(not(feature = "integration-test"))]
pub const UNBROADCAST_DISCARD_GRACE: Duration = Duration::from_secs(15 * 60);
/// Short so a test can watch it expire. Test recovery starts once the taker's
/// funding wait and the idle timeout pass, so the grace must outlast both.
#[cfg(feature = "integration-test")]
pub const UNBROADCAST_DISCARD_GRACE: Duration = Duration::from_secs(240);
#[cfg(not(feature = "integration-test"))]
const _: () = assert!(UNBROADCAST_DISCARD_GRACE.as_secs() >= 2 * TX_BROADCAST_TIMEOUT.as_secs());
#[cfg(feature = "integration-test")]
const _: () = assert!(
    UNBROADCAST_DISCARD_GRACE.as_secs() >= 2 * crate::taker::api::MAKER_FUNDING_TIMEOUT.as_secs()
);

/// Default fee rate in sats/vb for all transactions, and the absolute floor:
/// Bitcoin Core's default `minrelaytxfee`. Lower rates stop relaying.
pub const MIN_RELAY_FEE_RATE: f64 = 1.0;
/// Smallest supported confirmation requirement for peer-funded transactions.
pub const MIN_REQUIRED_CONFIRM: u32 = 1;

/// True when a caller-supplied fee rate cannot be used: not a real number, or
/// under the floor Bitcoin nodes forward at. Callers word their own refusal.
pub fn is_unusable_fee_rate(rate: f64) -> bool {
    !rate.is_finite() || rate < MIN_RELAY_FEE_RATE
}

/// Largest fee from `rates` whose spend of `value` still leaves `spk` a relayable
/// output. Estimates need not fall with longer targets, so order does not matter.
pub(crate) fn capped_fee(
    rates: &[f64],
    vsize: u64,
    value: Amount,
    spk: &ScriptBuf,
) -> Option<Amount> {
    let max_fee = value.checked_sub(spk.minimal_non_dust())?;
    rates
        .iter()
        .filter_map(|&rate| fee_at_rate_sats(vsize, rate).map(Amount::from_sat))
        .filter(|&fee| fee <= max_fee)
        .max()
}

/// Current time as seconds since UNIX epoch.
pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Maximum split count a peer may request. `tx_count` and the per-split input
/// budget drive peer-controlled allocation and keygen work on both sides;
/// 10 splits is already economically silly.
pub const MAX_TX_COUNT: u32 = 10;

/// Maximum size of a length-prefixed protocol or RPC message.
/// 10 MiB limit
pub const MAX_RPC_MESSAGE_SIZE: usize = 10 * 1024 * 1024;

/// Get the system specific home directory.
/// Uses "/tmp" directory for integration tests
fn get_home_dir() -> io::Result<PathBuf> {
    if cfg!(test) {
        Ok(env::temp_dir())
    } else {
        dirs::home_dir().ok_or_else(|| {
            io::Error::new(ErrorKind::NotFound, "could not determine home directory")
        })
    }
}

/// Get the default data directory. `~/.openswap`.
fn get_data_dir() -> io::Result<PathBuf> {
    Ok(get_home_dir()?.join(".openswap"))
}

/// Get the Maker Directory
pub fn get_maker_dir() -> io::Result<PathBuf> {
    Ok(get_data_dir()?.join("maker"))
}

/// Get the Taker Directory
pub fn get_taker_dir() -> io::Result<PathBuf> {
    Ok(get_data_dir()?.join("taker"))
}

/// P2WSH ECDSA: 2 sigs/sig+preimage + full redeemscript (~149)
pub(crate) const LEGACY_CONTRACT_SPEND_VSIZE: u64 = 150;
/// key-path: one 64B Schnorr sig, no script (~111)
pub(crate) const TAPROOT_KEYPATH_VSIZE: u64 = 112;

/// Vsize model of one forwarding tx: overhead 11 + payment output 43 +
/// P2TR change 43 + 68 per input. Each leg upper-bounds the wallet's real
/// P2TR shapes, so the model fee never underprices the real one.
pub(crate) fn funding_tx_vsize(inputs: usize) -> u64 {
    11 + 43 + 43 + 68 * inputs as u64
}

/// Fee for `vbytes` at `feerate` sats/vB, rounded up after the multiply: a
/// fractional rate is valid and must never underpay. None for unusable rates.
pub(crate) fn fee_at_rate_sats(vbytes: u64, feerate: f64) -> Option<u64> {
    if is_unusable_fee_rate(feerate) {
        return None;
    }
    let fee = feerate * vbytes as f64;
    // `u64::MAX as f64` rounds up to 2^64, so `>` alone would pass a fee of
    // exactly 2^64 and saturate the cast instead of failing it.
    if fee >= u64::MAX as f64 {
        return None;
    }
    Some(fee.ceil() as u64)
}

/// Policy price of one forwarding tx at the negotiated swap feerate: the
/// taker covers at most `max_input_budget` inputs per tx. More inputs are the
/// maker's own cost, never a violation.
pub fn funding_fee_policy_sats(
    input_count: usize,
    max_input_budget: u32,
    feerate: f64,
) -> Option<u64> {
    let priced_inputs = input_count.max(1).min(max_input_budget as usize);
    fee_at_rate_sats(funding_tx_vsize(priced_inputs), feerate)
}

/// Sweep reimbursement per incoming contract at the negotiated swap feerate:
/// the cooperative spend's complete vsize model — the constants already
/// include the transaction overhead and output. Batching gains are the
/// maker's; costs above the model are too.
pub fn sweep_fee_policy_sats(protocol: ProtocolVersion, feerate: f64) -> Option<u64> {
    let spend_vsize = match protocol {
        ProtocolVersion::Legacy => LEGACY_CONTRACT_SPEND_VSIZE,
        ProtocolVersion::Taproot => TAPROOT_KEYPATH_VSIZE,
    };
    fee_at_rate_sats(spend_vsize, feerate)
}

/// Sets up the logger for the taker component.
///
/// This method initializes the logging configuration for the taker, directing logs to both
/// the console and a file. It sets the `RUST_LOG` environment variable to provide default
/// log levels and configures log4rs with the specified filter level for fine-grained control
/// of log verbosity.
pub fn setup_taker_logger(filter: LevelFilter, is_stdout: bool, datadir: Option<PathBuf>) {
    LOGGER.get_or_init(|| {
        // File logging is best-effort: without a data dir or a writable log
        // file we still want stdout logging, not a panic.
        let file_appender = match datadir.map(Ok).unwrap_or_else(get_taker_dir) {
            Ok(dir) => {
                let log_path = dir.join("debug.log");
                match FileAppender::builder().build(&log_path) {
                    Ok(appender) => Some(appender),
                    Err(e) => {
                        eprintln!(
                            "failed to open log file {}: {e}; logging without file appender",
                            log_path.display()
                        );
                        None
                    }
                }
            }
            Err(e) => {
                eprintln!("{e}; logging without file appender");
                None
            }
        };
        let has_file = file_appender.is_some();
        let stdout = ConsoleAppender::builder().build();

        let mut config = Config::builder();
        if let Some(file_appender) = file_appender {
            config = config.appender(Appender::builder().build("file", Box::new(file_appender)));
        }
        if is_stdout {
            config = config.appender(Appender::builder().build("stdout", Box::new(stdout)));
        }

        // Reference only appenders registered above, so config build stays
        // infallible when the file appender is missing.
        let mut root = Root::builder();
        if has_file {
            root = root.appender("file");
        }
        if is_stdout {
            root = root.appender("stdout");
        }

        let config = config
            .logger(Logger::builder().build("bitcoincore_rpc", LevelFilter::Off))
            .build(root.build(filter))
            .unwrap();
        match log4rs::init_config(config) {
            Ok(_) => log::info!("✅ Logger initialized successfully"),
            Err(e) => log::error!("❌ Failed to initialize logger: {e}"),
        }
    });
}

/// Sets up the logger for the Maker component.
///
/// This method initializes the logging configuration for the maker, directing logs to both
/// the console and a file. It sets the `RUST_LOG` environment variable to provide default
/// log levels and configures log4rs with the specified filter level for fine-grained control
/// of log verbosity.
pub fn setup_maker_logger(filter: LevelFilter, data_dir: Option<PathBuf>) {
    LOGGER.get_or_init(|| {
        // File logging is best-effort: without a data dir or a writable log
        // file we still want stdout logging, not a panic.
        let file_appender = match data_dir.map(Ok).unwrap_or_else(get_maker_dir) {
            Ok(dir) => {
                let log_path = dir.join("debug.log");
                match FileAppender::builder().build(&log_path) {
                    Ok(appender) => Some(appender),
                    Err(e) => {
                        eprintln!(
                            "failed to open log file {}: {e}; logging without file appender",
                            log_path.display()
                        );
                        None
                    }
                }
            }
            Err(e) => {
                eprintln!("{e}; logging without file appender");
                None
            }
        };
        let has_file = file_appender.is_some();
        let stdout = ConsoleAppender::builder().build();

        let mut config =
            Config::builder().appender(Appender::builder().build("stdout", Box::new(stdout)));
        if let Some(file_appender) = file_appender {
            config = config.appender(Appender::builder().build("file", Box::new(file_appender)));
        }

        // The additive root logger already echoes maker lines to stdout, so the
        // no-file fallback adds no appender — an own stdout would print twice.
        let maker_logger = if has_file {
            Logger::builder().appender("file")
        } else {
            Logger::builder()
        };

        let config = config
            .logger(Logger::builder().build("bitcoincore_rpc", LevelFilter::Off))
            .logger(maker_logger.build("openswap::maker", filter))
            .build(Root::builder().appender("stdout").build(filter))
            .unwrap();

        match log4rs::init_config(config) {
            Ok(_) => log::info!("✅ Logger initialized successfully"),
            Err(e) => log::error!("❌ Failed to initialize logger: {e}"),
        }
    });
}

/// Setup function that is safe to call multiple times.
/// Takes log level to set the desired logging verbosity
///
/// [`setup_taker_logger`] and [`setup_maker_logger`] share one process-wide
/// guard: whichever runs first in the process installs the logger, and every
/// later call to either is a no-op. This installs the taker logger, so maker
/// lines go to the same `taker/debug.log`.
pub fn setup_logger(filter: LevelFilter, data_dir: Option<PathBuf>) {
    setup_taker_logger(filter, true, data_dir.as_ref().map(|d| d.join("taker")));
}

/// Logs the stable identity used to find a join without a matching completion.
pub(crate) fn log_shutdown_join_start(component: &str, thread: &std::thread::Thread) {
    log::info!(
        "shutdown_join_start pid={} component={} thread={} id={:?}",
        std::process::id(),
        component,
        thread.name().unwrap_or("unknown"),
        thread.id()
    );
}

/// Logs the matching completion and whether the owned thread panicked.
pub(crate) fn log_shutdown_join_done(component: &str, thread: &std::thread::Thread, outcome: &str) {
    log::info!(
        "shutdown_join_done pid={} component={} thread={} id={:?} outcome={}",
        std::process::id(),
        component,
        thread.name().unwrap_or("unknown"),
        thread.id(),
        outcome
    );
}

/// Sends a protocol or RPC message through a stream.
///
/// The wire format is a 4-byte big-endian u32 length prefix followed
/// by the CBOR-serialized message payload.
pub fn send_message(
    socket_writer: &mut TcpStream,
    message: &impl serde::Serialize,
) -> Result<(), NetError> {
    let mut writer = BufWriter::new(socket_writer);
    let msg_bytes = serde_cbor::ser::to_vec(message)?;
    let msg_len = (msg_bytes.len() as u32).to_be_bytes();
    let mut to_send = Vec::with_capacity(msg_bytes.len() + msg_len.len());
    to_send.extend(msg_len);
    to_send.extend(msg_bytes);
    writer.write_all(&to_send)?;
    writer.flush()?;
    Ok(())
}

/// Reads a protocol or RPC message from a stream.
///
/// Expects the same wire format written by [`send_message`]: a 4-byte big-endian u32 length
/// prefix followed by the CBOR-serialized message payload.
pub fn read_message(reader: &mut TcpStream) -> Result<Vec<u8>, NetError> {
    let mut reader = BufReader::new(reader);
    // length of incoming data
    let mut len_buff = [0u8; 4];
    reader.read_exact(&mut len_buff)?; // This can give UnexpectedEOF error if theres no data to read
    let length = u32::from_be_bytes(len_buff);

    if length as usize > MAX_RPC_MESSAGE_SIZE {
        return Err(NetError::MessageTooLarge);
    }

    // the actual data
    let mut buffer = vec![0; length as usize];
    let mut total_read = 0;

    while total_read < length as usize {
        match reader.read(&mut buffer[total_read..]) {
            Ok(0) => return Err(NetError::ReachedEOF), // Connection closed
            Ok(n) => total_read += n,
            // A read timeout also arrives as WouldBlock; looping on it turns a
            // silent peer into a permanent wedge instead of a timed-out read.
            Err(e) if matches!(e.kind(), ErrorKind::Interrupted) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(buffer)
}

/// Longest a peer gets to finish a message once its first byte arrives.
/// The stream's read timeout bounds each read, not the message, so without
/// this a peer sending a started message a byte at a time could hold the
/// read open for as long as it liked. Same limit as the maker's.
pub(crate) const MESSAGE_ASSEMBLY_TIMEOUT: Duration = Duration::from_secs(60);

enum FrameLimit {
    AfterFirstByte(Duration),
    Until(Instant),
}

/// Like [`read_message`], but the rest of a message must arrive within
/// `assembly` of its first byte. The first byte still waits the stream's
/// own read timeout, which is back in place when this returns.
pub(crate) fn read_message_assembled_within(
    stream: &mut TcpStream,
    assembly: Duration,
) -> Result<Vec<u8>, NetError> {
    read_frame(stream, FrameLimit::AfterFirstByte(assembly))
}

/// Reads a whole frame, including its first byte, by the given deadline.
pub(crate) fn read_message_until(
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<Vec<u8>, NetError> {
    read_frame(stream, FrameLimit::Until(deadline))
}

fn read_frame(stream: &mut TcpStream, limit: FrameLimit) -> Result<Vec<u8>, NetError> {
    let timeout = stream.read_timeout()?;
    let message = read_assembled(stream, timeout, limit);
    let restored = stream.set_read_timeout(timeout);
    let message = message?;
    restored?;
    Ok(message)
}

fn read_assembled(
    stream: &mut TcpStream,
    timeout: Option<Duration>,
    limit: FrameLimit,
) -> Result<Vec<u8>, NetError> {
    let mut length = [0u8; 4];
    let (deadline, prefix_read, timeout) = match limit {
        FrameLimit::AfterFirstByte(assembly) => {
            read_exact_by(stream, &mut length[..1], None, timeout)?;
            (Instant::now() + assembly, 1, timeout)
        }
        FrameLimit::Until(deadline) => (deadline, 0, None),
    };
    read_exact_by(stream, &mut length[prefix_read..], Some(deadline), timeout)?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_RPC_MESSAGE_SIZE {
        return Err(NetError::MessageTooLarge);
    }
    let mut message = vec![0; length];
    read_exact_by(stream, &mut message, Some(deadline), timeout)?;
    if matches!(limit, FrameLimit::Until(_)) && Instant::now() >= deadline {
        return Err(io::Error::from(ErrorKind::TimedOut).into());
    }
    Ok(message)
}

/// Fills `buf`. Before a `deadline`, each read waits at most the time left,
/// and never longer than the stream's `timeout`. Reaching the deadline is a
/// `TimedOut` error.
fn read_exact_by(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    deadline: Option<Instant>,
    timeout: Option<Duration>,
) -> Result<(), NetError> {
    let expired = || {
        NetError::IO(io::Error::new(
            ErrorKind::TimedOut,
            "message not finished within its assembly limit",
        ))
    };
    while !buf.is_empty() {
        let mut capped = false;
        if let Some(deadline) = deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(expired());
            }
            capped = timeout.is_none_or(|timeout| left <= timeout);
            let wait = if capped {
                left
            } else {
                timeout.unwrap_or(left)
            };
            stream.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
        }
        match stream.read(buf) {
            Ok(0) => return Err(NetError::ReachedEOF),
            Ok(read) => buf = &mut buf[read..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if capped && matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(expired())
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Generate The Maker's Multisig and HashLock keys and respective nonce values.
/// Nonce values are random integers and resulting Pubkeys are derived by tweaking
///
/// the Maker's advertised Pubkey with these two nonces.
#[allow(clippy::type_complexity)]
/// Generate maker keys from the Maker's advertised Pubkey with nonces.
pub(crate) fn generate_maker_keys(
    tweakable_point: &PublicKey,
    count: u32,
) -> Result<
    (
        Vec<PublicKey>,
        Vec<SecretKey>,
        Vec<PublicKey>,
        Vec<SecretKey>,
    ),
    ProtocolError,
> {
    // Closure to derive public keys and nonces
    let derive_keys = |count: u32| {
        (0..count)
            .map(|_| derive_maker_pubkey_and_nonce(tweakable_point))
            .collect::<Result<Vec<_>, _>>()
    };

    // Generate multisig and hashlock keys.
    let (multisig_pubkeys, multisig_nonces): (Vec<_>, Vec<_>) =
        derive_keys(count)?.into_iter().unzip();
    let (hashlock_pubkeys, hashlock_nonces): (Vec<_>, Vec<_>) =
        derive_keys(count)?.into_iter().unzip();

    Ok((
        multisig_pubkeys,
        multisig_nonces,
        hashlock_pubkeys,
        hashlock_nonces,
    ))
}

/// Extracts hierarchical deterministic (HD) path components from a descriptor.
///
/// Parses an input descriptor string and returns `Some` with a tuple containing the HD path
/// components if it's an HD descriptor. If the descriptor doesn't have path info, it returns `None`.
/// This method only works for single key descriptors.
pub(crate) fn get_hd_path_from_descriptor(descriptor: &str) -> Option<(&str, u32, i32)> {
    let open = descriptor.find('[');
    let close = descriptor.find(']');

    let path = if let (Some(open), Some(close)) = (open, close) {
        &descriptor[open + 1..close]
    } else {
        // Debug log, because if it doesn't have path, its not an error.
        log::error!("Descriptor doesn't have path = {descriptor}");
        return None;
    };

    let path_chunks: Vec<&str> = path.split('/').collect();
    if path_chunks.len() != 3 {
        // Debug log, because if it doesn't have path, its not an error.
        //log::warn!("Path is not a triplet. Path chunks = {:?}", path_chunks);
        return None;
    }

    if let (Ok(addr_type), Ok(index)) =
        (path_chunks[1].parse::<u32>(), path_chunks[2].parse::<i32>())
    {
        Some((path_chunks[0], addr_type, index))
    } else {
        None
    }
}

/// Generates a keypair using the secp256k1 elliptic curve.
pub(crate) fn generate_keypair() -> (PublicKey, SecretKey) {
    let keypair = Keypair::new(&Secp256k1::new(), &mut thread_rng());
    let pubkey = PublicKey {
        compressed: true,
        inner: keypair.public_key(),
    };
    (pubkey, keypair.secret_key())
}

/// Convert a redeemscript into p2wsh scriptpubkey.
pub(crate) fn redeemscript_to_scriptpubkey(
    redeemscript: &ScriptBuf,
) -> Result<ScriptBuf, ProtocolError> {
    let witness_program = WitnessProgram::new(
        WitnessVersion::V0,
        &redeemscript.wscript_hash().to_byte_array(),
    )?;
    Ok(ScriptBuf::new_witness_program(&witness_program))
}

/// Parses a TOML file into a HashMap of key-value pairs.
pub(crate) fn parse_toml<P: AsRef<Path>>(path: P) -> io::Result<HashMap<String, String>> {
    let content = fs::read_to_string(path)?;

    let mut config_map = HashMap::new();

    for line in content.lines().filter(|line| !line.is_empty()) {
        if let Some((key, value)) = line.split_once('=') {
            let value = value.trim();
            // Strip surrounding double quotes for TOML-style string values.
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(value);
            config_map.insert(key.trim().to_string(), value.to_string());
        }
    }

    Ok(config_map)
}

/// Reads `key` from a parsed config as a `T`. A missing key gives `default`.
/// A value that cannot be read is an error: it must not quietly become the
/// default, which could turn a safety or fee setting into something else.
pub(crate) fn parse_field<T: std::str::FromStr>(
    config: &HashMap<String, String>,
    key: &str,
    default: T,
) -> io::Result<T> {
    let Some(value) = config.get(key) else {
        return Ok(default);
    };
    value.parse::<T>().map_err(|_| {
        let hint = if value.contains('#') {
            " Inline comments are not supported; put the comment on its own line."
        } else {
            ""
        };
        io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "{key}: cannot read {value:?} as {}.{hint}",
                std::any::type_name::<T>()
            ),
        )
    })
}

/// Parses a one-line list of quoted names, `["a", "b"]`. Anything else is an
/// error: a list we can't read must not silently become empty.
pub(crate) fn parse_list(value: Option<&String>) -> io::Result<Vec<String>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let malformed = || {
        io::Error::new(
            ErrorKind::InvalidData,
            format!("expected a one-line list like [\"a\", \"b\"], got {value}"),
        )
    };
    if value.contains(['\n', '\r']) {
        return Err(malformed());
    }
    let inner = value
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .ok_or_else(malformed)?
        .trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    inner
        .split(',')
        .map(|item| {
            item.trim()
                .strip_prefix('"')
                .and_then(|i| i.strip_suffix('"'))
                .filter(|i| !i.contains(['"', '\\']))
                .map(str::to_string)
                .ok_or_else(malformed)
        })
        .collect()
}

/// Sets `key = value` in a config file, touching no other line, and appends it
/// if missing. Rewriting the whole file would drop keys this build doesn't know.
pub fn set_config_key(path: &Path, key: &str, value: &str) -> io::Result<()> {
    let content = fs::read_to_string(path)?;
    let new_line = format!("{key} = {value}");
    let (mut found, mut changed) = (false, false);
    let mut updated = String::with_capacity(content.len() + new_line.len() + 1);
    for line in content.split_inclusive('\n') {
        let text = line.trim_end_matches(['\r', '\n']);
        match text.split_once('=') {
            Some((k, v)) if k.trim() == key => {
                found = true;
                changed |= v.trim() != value;
                updated.push_str(&new_line);
                updated.push_str(&line[text.len()..]);
            }
            _ => updated.push_str(line),
        }
    }
    if !found {
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(&new_line);
        updated.push('\n');
    } else if !changed {
        return Ok(());
    }
    write_atomically(path, updated.as_bytes())
}

fn polynomial_modulus(mut checksum: u64, value: u64) -> u64 {
    let upper_bits = checksum >> SHIFT_FOR_C0;
    checksum = ((checksum & MASK_LOW_35_BITS) << 5) ^ value;

    static FEEDBACK_TERMS: [(u64, u64); 5] = [
        (0x1, 0xf5dee51989),
        (0x2, 0xa9fdca3312),
        (0x4, 0x1bab10e32d),
        (0x8, 0x3706b1677a),
        (0x10, 0x644d626ffd),
    ];

    for &(bit, term) in FEEDBACK_TERMS.iter() {
        if (upper_bits & bit) != 0 {
            checksum ^= term;
        }
    }

    checksum
}

/// Represents basic UTXO details, useful for pretty printing in the apps.
#[derive(Debug, Serialize, Deserialize)]
pub struct UTXO {
    addr: String,
    amount: Amount,
    confirmations: u32,
    utxo_type: String,
}

impl UTXO {
    /// Creates an UTXO from detailed internal utxo data
    pub fn from_utxo_data(data: (ListUnspentResultEntry, UTXOSpendInfo)) -> Self {
        let (entry, spend_info) = data;
        let addr = entry
            .address
            .as_ref()
            .map(|addr| addr.clone().assume_checked().to_string())
            .unwrap_or_else(|| format!("script_{}", entry.script_pub_key));
        Self {
            addr,
            amount: entry.amount,
            confirmations: entry.confirmations,
            utxo_type: spend_info.to_string(),
        }
    }
}

/// Parse a user-provided address and enforce the expected network.
pub(crate) fn parse_checked_address(
    address: &str,
    network: Network,
) -> Result<Address, WalletError> {
    let unchecked = Address::from_str(address).map_err(WalletError::InvalidAddress)?;
    unchecked.require_network(network).map_err(|e| {
        WalletError::General(format!(
            "Address Network Mismatch | Expected : {network} | Details: {e}"
        ))
    })
}

/// Compute the checksum of a descriptor
pub(crate) fn compute_checksum(descriptor: &str) -> Result<String, WalletError> {
    let mut checksum = CHECKSUM_FINAL_XOR_VALUE;
    let mut accumulated_value = 0;
    let mut group_count = 0;

    for character in descriptor.chars() {
        let position = INPUT_CHARSET
            .find(character)
            .ok_or(ProtocolError::General("Descriptor invalid"))? as u64;
        checksum = polynomial_modulus(checksum, position & 31);
        accumulated_value = accumulated_value * 3 + (position >> 5);
        group_count += 1;

        if group_count == 3 {
            checksum = polynomial_modulus(checksum, accumulated_value);
            accumulated_value = 0;
            group_count = 0;
        }
    }

    if group_count > 0 {
        checksum = polynomial_modulus(checksum, accumulated_value);
    }

    // Finalize checksum by feeding zeros.
    (0..8).for_each(|_| {
        checksum = polynomial_modulus(checksum, 0);
    });
    checksum ^= CHECKSUM_FINAL_XOR_VALUE;

    // Convert the checksum into a character string.
    let checksum_chars = (0..8)
        .map(|i| {
            CHECKSUM_CHARSET
                .chars()
                .nth(((checksum >> (5 * (7 - i))) & 31) as usize)
                .expect("checksum character expected")
        })
        .collect::<String>();

    Ok(checksum_chars)
}

/// Parse the Bitcoin Core RPC authentication (USER:PASSWORD) argument from the cli input.
///
/// Splits on the first `:` only, like Bitcoin Core does, so the password may contain `:`.
pub fn parse_proxy_auth(s: &str) -> Result<(String, String), NetError> {
    let (user, passwd) = s.split_once(':').ok_or(NetError::InvalidNetworkAddress)?;

    Ok((user.to_string(), passwd.to_string()))
}

/// Tor Error grades
#[derive(Debug)]
pub enum TorError {
    /// Io error
    IO(std::io::Error),
    /// Generic error
    General(String),
    /// Cbor error
    Serde(serde_cbor::Error),
}

impl From<std::io::Error> for TorError {
    fn from(value: std::io::Error) -> Self {
        TorError::IO(value)
    }
}

impl From<serde_cbor::Error> for TorError {
    fn from(value: serde_cbor::Error) -> Self {
        TorError::Serde(value)
    }
}

/// How long to wait for the Tor control port to accept a connection.
const TOR_CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a Tor control command may take, its whole reply included, and how
/// long each write may block. `ADD_ONION` with `Flags=Detach` answers before
/// the descriptor is published, so a healthy Tor replies well within this.
const TOR_CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest control-port reply line accepted, so a misbehaving peer cannot
/// grow a line without bound.
const TOR_CONTROL_MAX_LINE: usize = 64 * 1024;

/// Most lines kept from one control-port reply, so a peer that keeps sending
/// continuation lines cannot grow the reply without bound.
const TOR_CONTROL_MAX_REPLY_LINES: usize = 256;

/// One reply from the Tor control port: its status code and the text of each
/// line, without the code and separator.
struct TorReply {
    code: u16,
    lines: Vec<String>,
}

impl TorReply {
    fn is_ok(&self) -> bool {
        self.code == 250
    }

    fn message(&self) -> String {
        format!("{} {}", self.code, self.lines.join(" / "))
    }
}

/// A Tor control-port connection that sends one command at a time and reads
/// its whole reply before sending the next. Every socket operation is bounded,
/// so a Tor that refuses a command or stops answering fails the caller instead
/// of blocking it.
struct TorControl {
    stream: TcpStream,
    reader: BufReader<TcpStream>,
    io_timeout: Duration,
}

impl TorControl {
    fn connect(
        control_port: u16,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<Self, TorError> {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], control_port));
        let stream = TcpStream::connect_timeout(&addr, connect_timeout).map_err(|e| {
            TorError::General(format!(
                "Cannot connect to Tor control port {control_port}. Is Tor running? Error: {e}"
            ))
        })?;
        stream.set_read_timeout(Some(io_timeout))?;
        stream.set_write_timeout(Some(io_timeout))?;
        let reader = BufReader::new(stream.try_clone()?);
        Ok(Self {
            stream,
            reader,
            io_timeout,
        })
    }

    /// Send `command` and return Tor's reply, whatever its status code.
    fn command(&mut self, command: &str) -> Result<TorReply, TorError> {
        let sent = self
            .stream
            .write_all(command.as_bytes())
            .and_then(|()| self.stream.write_all(b"\r\n"));
        sent.map_err(|e| self.io_error(e))?;
        self.read_reply(Instant::now() + self.io_timeout)
    }

    fn authenticate(&mut self, password: &str) -> Result<(), TorError> {
        let reply = self.command(&format!("AUTHENTICATE {}", quote_control_string(password)))?;
        if !reply.is_ok() {
            return Err(TorError::General(format!(
                "Tor authentication failed: {}",
                reply.message()
            )));
        }
        Ok(())
    }

    /// Read one reply: `NNN-text` lines continue it, `NNN+text` opens a data
    /// block that ends at a lone `.`, and `NNN text` ends it.
    fn read_reply(&mut self, deadline: Instant) -> Result<TorReply, TorError> {
        let mut code = None;
        let mut lines = Vec::new();
        loop {
            let line = self.read_line(deadline)?;
            let bytes = line.as_bytes();
            if bytes.len() < 4 || !bytes[..3].iter().all(u8::is_ascii_digit) || !bytes[3].is_ascii()
            {
                return Err(TorError::General(format!(
                    "malformed Tor control reply line: {line:?}"
                )));
            }
            // The first four bytes are ASCII, so these slices fall on char
            // boundaries.
            let line_code: u16 = line[..3].parse().expect("three ASCII digits");
            if *code.get_or_insert(line_code) != line_code {
                return Err(TorError::General(format!(
                    "Tor control reply changed status code mid-reply: {line:?}"
                )));
            }
            if lines.len() == TOR_CONTROL_MAX_REPLY_LINES {
                return Err(TorError::General(
                    "Tor control reply has too many lines".to_string(),
                ));
            }
            lines.push(line[4..].to_string());
            match bytes[3] {
                b' ' => {
                    return Ok(TorReply {
                        code: line_code,
                        lines,
                    })
                }
                b'-' => {}
                b'+' => loop {
                    if self.read_line(deadline)? == "." {
                        break;
                    }
                },
                _ => {
                    return Err(TorError::General(format!(
                        "malformed Tor control reply line: {line:?}"
                    )))
                }
            }
        }
    }

    /// Read one line by `deadline`. Each socket read waits only for the time
    /// left, so a peer trickling bytes cannot stretch the reply past it.
    fn read_line(&mut self, deadline: Instant) -> Result<String, TorError> {
        let mut line = Vec::new();
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
                .ok_or_else(|| self.io_error(ErrorKind::TimedOut.into()))?;
            self.reader.get_ref().set_read_timeout(Some(remaining))?;
            let buf = match self.reader.fill_buf() {
                Ok(buf) => buf,
                Err(e) => return Err(self.io_error(e)),
            };
            if buf.is_empty() {
                return Err(TorError::General(
                    "Tor control port closed the connection mid-reply".to_string(),
                ));
            }
            let (taken, ended) = match buf.iter().position(|&b| b == b'\n') {
                Some(newline) => (newline + 1, true),
                None => (buf.len(), false),
            };
            if line.len() + taken > TOR_CONTROL_MAX_LINE {
                return Err(TorError::General(
                    "Tor control reply line too long".to_string(),
                ));
            }
            line.extend_from_slice(&buf[..taken]);
            self.reader.consume(taken);
            if ended {
                break;
            }
        }
        let line = String::from_utf8(line)
            .map_err(|_| TorError::General("Tor control reply line is not UTF-8".to_string()))?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }

    /// A timed-out socket reports `WouldBlock` or `TimedOut`, which reads as
    /// a spurious "resource temporarily unavailable"; name the timeout instead.
    fn io_error(&self, e: io::Error) -> TorError {
        match e.kind() {
            ErrorKind::WouldBlock | ErrorKind::TimedOut => TorError::General(format!(
                "Tor control port did not answer within {:?}",
                self.io_timeout
            )),
            _ => TorError::IO(e),
        }
    }
}

/// Quote `s` as a control-protocol QuotedString, so a password holding `"`,
/// `\` or a line break cannot end the argument or the command early.
fn quote_control_string(s: &str) -> String {
    let mut quoted = String::with_capacity(s.len() + 2);
    quoted.push('"');
    for c in s.chars() {
        match c {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\r' => quoted.push_str("\\r"),
            '\n' => quoted.push_str("\\n"),
            _ => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}

/// Authenticate against the Tor control port and report bootstrap progress.
///
/// Returns `Ok(())` once the control connection authenticates. A still-starting
/// Tor is logged as a warning rather than an error, since callers only need the
/// daemon to be reachable.
pub fn check_tor_status(control_port: u16, password: &str) -> Result<(), TorError> {
    let mut control = TorControl::connect(
        control_port,
        TOR_CONTROL_CONNECT_TIMEOUT,
        TOR_CONTROL_IO_TIMEOUT,
    )
    .map_err(|e| {
        log::error!("Failed to connect to Tor control port {control_port}: {e:?}");
        e
    })?;
    control.authenticate(password).map_err(|e| {
        log::error!("{e:?}, please provide correct password");
        e
    })?;

    let reply = control.command("GETINFO status/bootstrap-phase")?;
    if reply.is_ok() && reply.lines.iter().any(|l| l.contains("PROGRESS=100")) {
        log::info!("Tor is fully started and operational!");
    } else {
        log::warn!(
            "Tor is still starting, try again later: {}",
            reply.message()
        );
    }
    Ok(())
}

/// Limits the next read or write on `socket` to what is left of `deadline`.
#[cfg(not(feature = "integration-test"))]
fn limit_to_deadline(socket: &TcpStream, deadline: Instant) -> io::Result<()> {
    let left = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::Error::new(ErrorKind::TimedOut, "socks5 handshake timed out"))?;
    socket.set_read_timeout(Some(left))?;
    socket.set_write_timeout(Some(left))
}

/// `read_exact` that works out the time left before every read. `read_exact`
/// alone would give each partial read the whole remaining time again, so a
/// proxy that sends a reply a byte at a time could outlast the deadline.
#[cfg(not(feature = "integration-test"))]
fn read_socks_bytes_by(
    socket: &mut TcpStream,
    mut buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buf.is_empty() {
        limit_to_deadline(socket, deadline)?;
        match socket.read(buf) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// `write_all` with the same per-write deadline as [`read_socks_bytes_by`].
#[cfg(not(feature = "integration-test"))]
fn write_all_by(socket: &mut TcpStream, mut buf: &[u8], deadline: Instant) -> io::Result<()> {
    while !buf.is_empty() {
        limit_to_deadline(socket, deadline)?;
        match socket.write(buf) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Connect to `target_host:target_port` through the local Tor SOCKS5 proxy,
/// with connect and handshake bounded by `timeout` in total: every step gets
/// only what is left of it, so a proxy that stalls a little at each step
/// cannot add up to more. The `socks` crate does an un-timed connect, so a
/// wedged proxy would hang shutdown joins forever.
#[cfg(not(feature = "integration-test"))]
pub(crate) fn socks5_connect(
    socks_port: u16,
    target_host: &str,
    target_port: u16,
    auth: Option<(&str, &str)>,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let deadline = Instant::now() + timeout;

    let proxy = std::net::SocketAddr::from(([127, 0, 0, 1], socks_port));
    let mut socket = TcpStream::connect_timeout(&proxy, timeout)?;

    // Greeting: always offer no-auth, plus password when credentials exist.
    let mut greeting = vec![5u8];
    match auth {
        Some(_) => greeting.extend_from_slice(&[2, 0, 2]),
        None => greeting.extend_from_slice(&[1, 0]),
    }
    write_all_by(&mut socket, &greeting, deadline)?;

    let mut choice = [0u8; 2];
    read_socks_bytes_by(&mut socket, &mut choice, deadline)?;
    if choice[0] != 5 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid socks version",
        ));
    }
    match choice[1] {
        0 => {}
        2 => {
            let (username, password) = auth.ok_or_else(|| {
                io::Error::new(ErrorKind::PermissionDenied, "proxy demands password auth")
            })?;
            if username.is_empty() || username.len() > 255 || password.len() > 255 {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "bad socks credentials",
                ));
            }
            let mut req = vec![1u8, username.len() as u8];
            req.extend_from_slice(username.as_bytes());
            req.push(password.len() as u8);
            req.extend_from_slice(password.as_bytes());
            write_all_by(&mut socket, &req, deadline)?;
            let mut status = [0u8; 2];
            read_socks_bytes_by(&mut socket, &mut status, deadline)?;
            if status[1] != 0 {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "socks auth failed",
                ));
            }
        }
        m => {
            return Err(io::Error::other(format!(
                "no acceptable socks auth method: {m}"
            )))
        }
    }

    // CONNECT with the target as a domain so .onion names resolve at the proxy.
    let host = target_host.as_bytes();
    if host.len() > 255 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "target host too long",
        ));
    }
    let mut req = vec![5u8, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&target_port.to_be_bytes());
    write_all_by(&mut socket, &req, deadline)?;

    let mut head = [0u8; 4];
    read_socks_bytes_by(&mut socket, &mut head, deadline)?;
    if head[0] != 5 || head[1] != 0 {
        return Err(io::Error::other(format!(
            "socks connect failed, reply code {}",
            head[1]
        )));
    }
    // Drain the bound address; its length depends on the address type.
    match head[3] {
        1 => read_socks_bytes_by(&mut socket, &mut [0u8; 6], deadline)?,
        3 => {
            let mut len = [0u8; 1];
            read_socks_bytes_by(&mut socket, &mut len, deadline)?;
            read_socks_bytes_by(&mut socket, &mut vec![0u8; len[0] as usize + 2], deadline)?;
        }
        4 => read_socks_bytes_by(&mut socket, &mut [0u8; 18], deadline)?,
        t => return Err(io::Error::other(format!("unknown socks address type: {t}"))),
    }
    // The deadline only bounded the handshake. Callers get the socket with the
    // timeouts they asked for, as before.
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    Ok(socket)
}

struct RawModeGuard;

impl RawModeGuard {
    fn new() -> io::Result<Self> {
        enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
    }
}
const PASSWORD_FILE_MAX: usize = 4096;

/// Reads a wallet password from a file, dropping one trailing newline.
/// Keeps the secret off the command line, where `/proc` shows it.
pub fn read_password_file(path: &std::path::Path) -> io::Result<Zeroizing<String>> {
    // Fixed capacity: a growing buffer would leave unwiped copies behind.
    let mut raw = Zeroizing::new(Vec::with_capacity(PASSWORD_FILE_MAX + 1));
    fs::File::open(path)?
        .take(PASSWORD_FILE_MAX as u64 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > PASSWORD_FILE_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "password file is too large",
        ));
    }
    let mut password =
        Zeroizing::new(String::from_utf8(std::mem::take(&mut *raw)).map_err(|e| {
            let mut bytes = e.into_bytes();
            bytes.zeroize();
            io::Error::new(io::ErrorKind::InvalidData, "password file is not UTF-8")
        })?);
    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }
    if password.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "password file is empty",
        ));
    }
    Ok(password)
}

/// Returns the current time as seconds since the Unix epoch.
/// Prompts the user for a password using the given prompt string.
/// Temporarily disables canonical mode and echo to mask each typed
/// character with `*` as feedback.
pub fn prompt_password(message: String) -> io::Result<Zeroizing<String>> {
    let mut stdout = io::stdout();
    // Read the terminal directly: `Stdin`'s buffer would keep a pasted secret unwiped.
    #[cfg(unix)]
    let mut stdin = fs::File::from(io::stdin().as_fd().try_clone_to_owned()?);
    #[cfg(not(unix))]
    let mut stdin = io::stdin();

    print!("{message}");
    stdout.flush()?; // Ensure the prompt is printed

    let guard = RawModeGuard::new()?;

    let mut password = Zeroizing::new(Vec::with_capacity(256));
    let mut buf = Zeroizing::new([0u8; 1]);

    while stdin.read(&mut *buf)? == 1 {
        let c = buf[0] as char;

        match c {
            '\n' | '\r' => {
                // - If the byte is newline (`\n`, ASCII 0x0A) or carriage return (`\r`, ASCII 0x0D),
                //   it signals the end of input, so we break the loop.
                println!();
                break;
            }
            '\x03' => {
                // - Ctrl-C (ASCII 0x03): raw mode turned off SIGINT, so cancel here.
                //   The input is wiped on return; callers pass the `Interrupted`
                //   error up before writing anything, and the CLI exits 130.
                drop(guard);
                println!();
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "passphrase prompt cancelled with Ctrl-C",
                ));
            }
            '\x04' => {
                // - Ctrl-D (ASCII 0x04): end of input on an empty prompt, ignored otherwise.
                if password.is_empty() {
                    drop(guard);
                    println!();
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "passphrase prompt closed with Ctrl-D",
                    ));
                }
            }
            '\x08' | '\x7f' => {
                // - If the byte is Backspace (ASCII 0x08 or 0x7f),
                //   we remove the last character from the password (if any),
                //   and erase the asterisk from the terminal by moving the cursor back,
                //   writing a space to overwrite, then moving the cursor back again.
                if !password.is_empty() {
                    let len = password.len()
                        - if password.last().unwrap() & 0x80 == 0 {
                            1
                        } else {
                            2
                        };
                    password[len..].zeroize();
                    password.truncate(len);
                    print!("\x08 \x08");
                    stdout.flush()?;
                }
            }
            _ => {
                // - Otherwise, for any other character, we append it to the password string
                //   and print an asterisk '*' as a visual placeholder for the typed character.
                let mut encoded = Zeroizing::new([0u8; 4]);
                let bytes = c.encode_utf8(&mut *encoded).as_bytes();
                if password.capacity() < password.len() + bytes.len() {
                    let mut grown = Vec::with_capacity(password.capacity() * 2);
                    grown.extend_from_slice(&password);
                    let old = std::mem::replace(&mut *password, grown);
                    drop(Zeroizing::new(old));
                }
                password.extend_from_slice(bytes);
                print!("*");
                stdout.flush()?;
            }
        }
    }

    println!(); // move to next line after input
    let len = std::str::from_utf8(&password)
        .expect("typed characters are UTF-8")
        .trim_end()
        .len();
    password[len..].zeroize();
    password.truncate(len);
    Ok(Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *password)).expect("typed characters are UTF-8"),
    ))
}

/// Publish `local_port` as an ephemeral Tor onion service via `ADD_ONION`.
///
/// The service listens on [`OPENSWAP_PORT`](crate::protocol::common_messages::OPENSWAP_PORT)
/// and forwards to `127.0.0.1:local_port`. Pass `"NEW:ED25519-V3"` as
/// `private_key_data` for a fresh key, or `"ED25519-V3:<base64>"` to reuse one.
/// When `service_id_data` is set, that service is removed first.
///
/// Created with `Flags=Detach`, so the service outlives the control connection
/// and must be removed explicitly if it should not persist.
///
/// Returns the `<serviceid>.onion` hostname.
pub fn get_ephemeral_address(
    control_port: u16,
    local_port: u16,
    password: &str,
    private_key_data: &str,
    service_id_data: Option<&str>,
) -> Result<String, TorError> {
    publish_ephemeral_onion(
        control_port,
        local_port,
        password,
        private_key_data,
        service_id_data,
        TOR_CONTROL_CONNECT_TIMEOUT,
        TOR_CONTROL_IO_TIMEOUT,
    )
}

/// [`get_ephemeral_address`] with its timeouts as arguments, for tests.
fn publish_ephemeral_onion(
    control_port: u16,
    local_port: u16,
    password: &str,
    private_key_data: &str,
    service_id_data: Option<&str>,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Result<String, TorError> {
    use crate::protocol::common_messages::OPENSWAP_PORT;

    let mut control = TorControl::connect(control_port, connect_timeout, io_timeout)?;
    control.authenticate(password)?;

    if let Some(service_id) = service_id_data {
        let reply = control.command(&format!("DEL_ONION {service_id}"))?;
        // 552: Tor no longer has the service, as after a Tor restart (a
        // detached service does not outlive the daemon). Nothing to remove.
        if !reply.is_ok() && reply.code != 552 {
            return Err(TorError::General(format!(
                "Tor refused DEL_ONION: {}",
                reply.message()
            )));
        }
    }

    let reply = control.command(&format!(
        "ADD_ONION {private_key_data} Flags=Detach Port={OPENSWAP_PORT},127.0.0.1:{local_port}"
    ))?;
    if !reply.is_ok() {
        return Err(TorError::General(format!(
            "Tor refused ADD_ONION: {}",
            reply.message()
        )));
    }
    let service_id = reply
        .lines
        .iter()
        .find_map(|line| line.strip_prefix("ServiceID="))
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            TorError::General("Tor's ADD_ONION reply carried no ServiceID".to_string())
        })?;
    Ok(format!("{service_id}.onion"))
}

#[cfg(not(feature = "integration-test"))]
pub(crate) fn get_tor_hostname(
    data_dir: &Path,
    control_port: u16,
    local_port: u16,
    password: &str,
    tor_key: [u8; 64],
) -> Result<String, TorError> {
    let tor_config_path = data_dir.join("tor/hostname");
    let tor_private_key = format!("ED25519-V3:{}", base64::encode(tor_key));
    if tor_config_path.exists() {
        if let Ok(tor_metadata) = fs::read(&tor_config_path) {
            let hostname_data: String = serde_cbor::de::from_slice(&tor_metadata)?;

            let hostname = get_ephemeral_address(
                control_port,
                local_port,
                password,
                &tor_private_key,
                Some(hostname_data.trim_end_matches(".onion")),
            )?;

            if hostname != hostname_data {
                return Err(TorError::General(
                    "tor hostname mismatch between stored key and ADD_ONION response".to_string(),
                ));
            }

            log::info!("Generated existing Tor Hidden Service Hostname: {hostname}");

            return Ok(hostname);
        }
    }

    let hostname =
        get_ephemeral_address(control_port, local_port, password, &tor_private_key, None)?;

    if let Some(parent) = tor_config_path.parent() {
        fs::create_dir_all(parent)?;
    }

    fs::write(&tor_config_path, serde_cbor::ser::to_vec(&hostname)?)?;

    log::info!("Generated new Tor Hidden Service Hostname: {hostname}");

    Ok(hostname)
}

/// Deserialize any generic type from a CBOR file. The type should impl [serde::de::Deserialize].
pub fn deserialize_from_cbor<T>(reader: &[u8]) -> Result<T, serde_cbor::Error>
where
    T: serde::de::DeserializeOwned,
{
    match serde_cbor::from_slice::<T>(reader) {
        Ok(store) => Ok(store),
        Err(e) => {
            let err_string = format!("{e:?}");
            if err_string.contains("code: TrailingData") {
                // Defensive error handling - monitor logs to confirm wallet files stay clean.
                log::info!("Wallet file has trailing data, trying to restore");
                let mut end = reader.len();
                loop {
                    if end == 0 {
                        break Err(e);
                    }
                    end -= 1;
                    match serde_cbor::from_slice::<T>(&reader[..end]) {
                        Ok(store) => break Ok(store),
                        Err(_) => continue,
                    }
                }
            } else {
                Err(e)
            }
        }
    }
}

/// Interactive Selection by User for Utxos
pub fn interactive_select(
    mut choices: Vec<(ListUnspentResultEntry, UTXOSpendInfo)>,
    required_amount: Amount,
) -> Result<Vec<(ListUnspentResultEntry, UTXOSpendInfo)>, WalletError> {
    if choices.is_empty() {
        return Err(WalletError::General("No UTXOs available".to_string()));
    }

    let total_available: Amount = choices.iter().map(|(utxo, _)| utxo.amount).sum();
    if total_available < required_amount {
        return Err(WalletError::General(format!(
            "Insufficient balance: {} sats available, {} sats required",
            total_available.to_sat(),
            required_amount.to_sat()
        )));
    }

    choices.sort_by_key(|(_, spend_info)| match spend_info {
        UTXOSpendInfo::SeedCoin { .. } => 0,
        UTXOSpendInfo::SweptCoin { .. } => 1,
        _ => 2,
    });
    let mut selected = vec![false; choices.len()];
    let mut stdout = stdout();

    enable_raw_mode()?;
    execute!(
        stdout,
        Clear(ClearType::All),
        EnableMouseCapture,
        MoveTo(0, 0)
    )?;

    let (terminal_width, terminal_height) = size().unwrap_or((100, 30));
    const BOX_WIDTH: usize = 18;
    const COL_SPACING: usize = 20;
    const MIN_MARGIN: usize = 4; // Minimum margin from terminal edges
    const HEADER_LINES: usize = 3; // Header + warning + blank line
    const LINES_PER_ROW: usize = 7; // 7 lines per row (5 for box + 2 spacing)

    let available_width = terminal_width as usize - MIN_MARGIN;
    let cols = max(1, available_width / COL_SPACING);

    let total_rows = (choices.len() + cols - 1).div_ceil(cols);

    let available_height = terminal_height as usize - HEADER_LINES;
    let visible_rows = max(1, available_height / LINES_PER_ROW);

    let mut scroll_offset = 0;
    let max_scroll = total_rows.saturating_sub(visible_rows);

    let render_header = |stdout: &mut io::Stdout| -> Result<(), WalletError> {
        queue!(
            stdout,
            MoveTo(0, 0),
            Print("\x1b[1m👆 CLICK on any UTXO to select/deselect, ↑↓ to scroll, Press ESC/Enter to exit\x1b[0m"),
            MoveTo(0, 1),
            Print("\x1b[1;31m⚠️  WARNING: Pick either Regular Coin OR Swap Coin, or else transaction will fail!\x1b[0m")
        )?;
        stdout.flush()?;
        Ok(())
    };

    // Render only a singular UTXO box (for selection updates)
    // Once this box has been rendered, we will only update those grids triggered by keyboard clicks
    let render_utxo_grid = |stdout: &mut io::Stdout,
                            choices: &[(ListUnspentResultEntry, UTXOSpendInfo)],
                            selected: &[bool],
                            scroll_offset: usize|
     -> Result<(), WalletError> {
        let selected_total = choices
            .iter()
            .zip(selected)
            .filter(|(_, sel)| **sel)
            .map(|((selected_choice, _), _)| selected_choice.amount.to_btc())
            .collect::<Vec<_>>();
        if max_scroll > 0 {
            queue!(
                stdout,
                MoveTo(0, 2),
                Print(format!(
                                "\x1b[90mScrolling: {} / {} (showing rows {}-{})\x1b[0m   Total Selected (In BTC) : {:.8}",
                                scroll_offset + 1,
                                max_scroll + 1,
                                scroll_offset + 1,
                                (scroll_offset + visible_rows).min(total_rows),
                                selected_total.iter().sum::<f64>()
                            ))
            )?;
        }
        // Clear only the grid area, not the entire screen
        let grid_start_row = HEADER_LINES;
        let grid_height = visible_rows * LINES_PER_ROW;

        for row in 0..grid_height {
            queue!(
                stdout,
                MoveTo(0, (grid_start_row + row) as u16),
                Print(" ".repeat(terminal_width as usize))
            )?;
        }

        let end_row = (scroll_offset + visible_rows).min(total_rows);

        for row in scroll_offset..end_row {
            let display_row = row - scroll_offset;
            let row_start = HEADER_LINES + display_row * LINES_PER_ROW;

            for col in 0..cols {
                let i = row * cols + col;
                if i >= choices.len() {
                    break;
                }

                let choice = &choices[i];
                let marker = if selected[i] { "✓" } else { " " };
                let col_offset = col * COL_SPACING;

                let lines = [
                    format!("┌{}┐", "─".repeat(BOX_WIDTH - 2)),
                    format!(
                        "│\x1b[1m[\x1b[32m{marker}\x1b[0m\x1b[1m] UTXO {:<7}\x1b[0m│",
                        i + 1
                    ),
                    match &choice.1 {
                        UTXOSpendInfo::SeedCoin { .. } => {
                            format!("│\x1b[33m Regular Coin \x1b[0m{:<2}│", "")
                        }
                        UTXOSpendInfo::SweptCoin { .. } => {
                            format!("│\x1b[34m Swap Coin \x1b[0m{:<5}│", "")
                        }
                        _ => format!("│{:<15}│", choice.1.to_string()),
                    },
                    format!("│\x1b[31m {:.8} BTC \x1b[0m│", choice.0.amount.to_btc()),
                    format!("│ Conf: {:<9}│", choice.0.confirmations),
                    format!("└{}┘", "─".repeat(BOX_WIDTH - 2)),
                ];

                for (line_idx, line) in lines.iter().enumerate() {
                    queue!(
                        stdout,
                        MoveTo(col_offset as u16, (row_start + line_idx) as u16),
                        Print(line)
                    )?;
                }
            }
        }
        stdout.flush()?;
        Ok(())
    };

    // Initial render
    render_header(&mut stdout)?;
    render_utxo_grid(&mut stdout, &choices, &selected, scroll_offset)?;

    loop {
        match read()? {
            Event::Mouse(mouse_event)
                if mouse_event.kind == MouseEventKind::Down(MouseButton::Left) =>
            {
                let click_row = mouse_event.row;
                let click_col = mouse_event.column;

                if click_row >= HEADER_LINES as u16 {
                    let display_row = (click_row - HEADER_LINES as u16) / LINES_PER_ROW as u16;
                    let actual_row = scroll_offset + display_row as usize;
                    let box_col = click_col / COL_SPACING as u16;
                    let i = actual_row * cols + box_col as usize;

                    if i < choices.len() {
                        selected[i] = !selected[i];

                        render_utxo_grid(&mut stdout, &choices, &selected, scroll_offset)?;
                    }
                }
            }
            Event::Key(key_event) => match key_event.code {
                KeyCode::PageUp if scroll_offset > 0 => {
                    scroll_offset -= 1;
                    render_utxo_grid(&mut stdout, &choices, &selected, scroll_offset)?;
                }
                KeyCode::PageDown if scroll_offset < max_scroll => {
                    scroll_offset += 1;
                    render_utxo_grid(&mut stdout, &choices, &selected, scroll_offset)?;
                }
                // Numlock your keyboard, key 3 is PageDown and key 9 is PageUp
                KeyCode::Up => {
                    scroll_offset = scroll_offset.saturating_sub(visible_rows);
                    render_utxo_grid(&mut stdout, &choices, &selected, scroll_offset)?;
                }
                KeyCode::Down => {
                    scroll_offset = (scroll_offset + visible_rows).min(max_scroll);
                    render_utxo_grid(&mut stdout, &choices, &selected, scroll_offset)?;
                }
                KeyCode::Esc | KeyCode::Enter => break,
                _ => {}
            },
            _ => {}
        }
    }

    execute!(stdout, DisableMouseCapture, Clear(ClearType::All))?;
    disable_raw_mode()?;

    let selected_utxo = choices
        .into_iter()
        .zip(selected)
        .filter(|(_, sel)| *sel)
        .map(|(choice, _)| choice)
        .collect::<Vec<_>>();

    println!("Selected UTXOs:");
    for utxo in selected_utxo.iter() {
        println!("  - {} BTC ({})", utxo.0.amount.to_btc(), utxo.0.txid);
    }

    let total_selected: Amount = selected_utxo.iter().map(|(u, _)| u.amount).sum();
    println!("Total selected amount: {} BTC", total_selected.to_btc());

    Ok(selected_utxo)
}

#[cfg(test)]
mod tests {
    /// A SOCKS5 proxy on a free local port that answers each step of the
    /// handshake after `step`. Returns the port and the proxy thread.
    #[cfg(not(feature = "integration-test"))]
    fn slow_socks_proxy(step: Duration) -> (u16, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let proxy = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // Greeting, then CONNECT for the 4 byte host "abcd".
            let mut greeting = [0u8; 3];
            let mut request = [0u8; 5 + 4 + 2];
            let _ = stream.read_exact(&mut greeting);
            std::thread::sleep(step);
            let _ = stream.write_all(&[5, 0]);
            let _ = stream.read_exact(&mut request);
            std::thread::sleep(step);
            let _ = stream.write_all(&[5, 0, 0, 1]);
            std::thread::sleep(step);
            let _ = stream.write_all(&[0u8; 6]);
        });
        (port, proxy)
    }

    /// Each step of the handshake fits the timeout, but together they do not.
    /// The timeout is for the whole connect, so it must fail.
    #[test]
    #[cfg(not(feature = "integration-test"))]
    fn socks5_connect_bounds_the_whole_handshake() {
        let (port, proxy) = slow_socks_proxy(Duration::from_millis(300));
        let started = Instant::now();
        let error = socks5_connect(port, "abcd", 6102, None, Duration::from_millis(500))
            .expect_err("three 300 ms steps do not fit in 500 ms");
        assert!(
            matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock),
            "unexpected error: {}",
            error
        );
        assert!(
            started.elapsed() < Duration::from_millis(800),
            "took {:?}",
            started.elapsed()
        );
        proxy.join().unwrap();
    }

    /// A proxy that answers a multi-byte reply one byte at a time, each byte
    /// well inside the timeout, still has to finish inside it in total.
    #[test]
    #[cfg(not(feature = "integration-test"))]
    fn socks5_connect_bounds_a_reply_that_trickles_in() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let proxy = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut greeting = [0u8; 3];
            let mut request = [0u8; 5 + 4 + 2];
            let _ = stream.read_exact(&mut greeting);
            let _ = stream.write_all(&[5, 0]);
            let _ = stream.read_exact(&mut request);
            // The 4 byte reply head: 200 ms apart, 800 ms in all.
            for byte in [5u8, 0, 0, 1] {
                std::thread::sleep(Duration::from_millis(200));
                if stream.write_all(&[byte]).is_err() {
                    return;
                }
            }
            let _ = stream.write_all(&[0u8; 6]);
        });
        let started = Instant::now();
        let error = socks5_connect(port, "abcd", 6102, None, Duration::from_millis(500))
            .expect_err("an 800 ms reply does not fit in 500 ms");
        assert!(
            matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock),
            "unexpected error: {}",
            error
        );
        assert!(
            started.elapsed() < Duration::from_millis(700),
            "the timeout was not applied to the whole reply: {:?}",
            started.elapsed()
        );
        proxy.join().unwrap();
    }

    /// A proxy that is quick enough is not affected by the deadline, and the
    /// caller gets the socket with its own `timeout`.
    #[test]
    #[cfg(not(feature = "integration-test"))]
    fn socks5_connect_keeps_the_callers_timeout_after_the_handshake() {
        let (port, proxy) = slow_socks_proxy(Duration::from_millis(10));
        let timeout = Duration::from_secs(5);
        let socket = socks5_connect(port, "abcd", 6102, None, timeout).expect("fast proxy");
        assert_eq!(socket.read_timeout().unwrap(), Some(timeout));
        assert_eq!(socket.write_timeout().unwrap(), Some(timeout));
        proxy.join().unwrap();
    }

    #[cfg(unix)]
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::{net::TcpListener, thread};

    use bitcoin::{
        blockdata::{opcodes::all, script::Builder},
        secp256k1::Scalar,
        PubkeyHash,
    };

    use crate::protocol::common_messages::{Hello, MakerToTakerMessage};

    use super::*;

    #[test]
    fn parse_field_uses_the_default_only_for_a_missing_key() {
        let config = HashMap::from([
            ("port".to_string(), "6102".to_string()),
            ("flag".to_string(), "true".to_string()),
        ]);
        assert_eq!(parse_field(&config, "port", 1u16).unwrap(), 6102);
        assert!(parse_field(&config, "flag", false).unwrap());
        assert_eq!(parse_field(&config, "missing", 7u64).unwrap(), 7);
    }

    #[test]
    fn parse_field_refuses_a_value_it_cannot_read() {
        for (key, value) in [
            ("base_fee", "1000 # sats"),
            ("base_fee", "1_000"),
            ("base_fee", "-5"),
            ("base_fee", ""),
            ("rpc_port", "70000"),
            ("required_confirms", "3 # safer"),
            ("check_blocklist", "True"),
            ("check_blocklist", "yes"),
            ("amount_relative_fee_pct", "0,5"),
        ] {
            let config = HashMap::from([(key.to_string(), value.to_string())]);
            let error = match key {
                "base_fee" => parse_field(&config, key, 500u64).unwrap_err(),
                "rpc_port" => parse_field(&config, key, 6103u16).unwrap_err(),
                "required_confirms" => parse_field(&config, key, 1u32).unwrap_err(),
                "check_blocklist" => parse_field(&config, key, false).unwrap_err(),
                _ => parse_field(&config, key, 0.0025f64).unwrap_err(),
            };
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            let message = error.to_string();
            assert!(message.starts_with(key), "{}", message);
            assert!(message.contains(&format!("{value:?}")), "{}", message);
            assert_eq!(
                message.contains("own line"),
                value.contains('#'),
                "{}",
                message
            );
        }
    }

    #[test]
    fn password_file_drops_one_trailing_newline() {
        let dir = tempfile::tempdir().unwrap();
        let read = |content: &str| {
            let path = dir.path().join("pw");
            fs::write(&path, content).unwrap();
            read_password_file(&path)
        };
        assert_eq!(*read("secret").unwrap(), "secret");
        assert_eq!(*read("secret\n").unwrap(), "secret");
        assert_eq!(*read("secret\r\n").unwrap(), "secret");
        assert_eq!(*read("secret\n\n").unwrap(), "secret\n");
        assert!(read("").is_err());
        assert!(read("\n").is_err());
        assert!(read(&"x".repeat(PASSWORD_FILE_MAX + 1)).is_err());
        assert!(read(&"x".repeat(PASSWORD_FILE_MAX)).is_ok());
        assert!(read_password_file(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn capped_fee_steps_down_until_the_output_relays() {
        // P2TR relays from 330 sats, so a 1000-sat spend of 100 vB affords 670.
        let spk = ScriptBuf::new_witness_program(
            &WitnessProgram::new(WitnessVersion::V1, &[2; 32]).unwrap(),
        );
        let fee = |rates: &[f64], value| capped_fee(rates, 100, Amount::from_sat(value), &spk);
        assert_eq!(fee(&[5.0, 1.0], 1000), Some(Amount::from_sat(500)));
        assert_eq!(
            fee(&[50.0, 9.0, 6.7, 1.0], 1000),
            Some(Amount::from_sat(670))
        );
        assert_eq!(fee(&[6.71, 1.0], 1000), Some(Amount::from_sat(100)));
        assert_eq!(fee(&[2.0, 5.0, 1.0], 1000), Some(Amount::from_sat(500)));
        assert_eq!(fee(&[6.71], 1000), None);
        assert_eq!(fee(&[1.0], 300), None);
    }

    #[test]
    fn fee_at_rate_sats_rounds_fractional_rates_up() {
        // Ceil after the multiply: a fractional rate must never underpay.
        assert_eq!(fee_at_rate_sats(10, 1.01), Some(11));
        assert_eq!(fee_at_rate_sats(150, 1.5), Some(225));
        // Integral rates stay exact; unusable rates return None.
        assert_eq!(fee_at_rate_sats(112, 3.0), Some(336));
        assert_eq!(fee_at_rate_sats(10, f64::NAN), None);
        assert_eq!(fee_at_rate_sats(10, 0.5), None);
        // The product equal to 2^64 must fail, not saturate the cast.
        assert_eq!(fee_at_rate_sats(155, 119011252088448713.0), None);
        assert!(fee_at_rate_sats(155, 119011252088448712.0).is_some());
    }

    #[test]
    fn test_send_message() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let message = MakerToTakerMessage::Hello(Hello {
            features: vec!["legacy".to_string(), "taproot".to_string()],
        });

        let receiver = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let msg_bytes = read_message(&mut socket).unwrap();
            let msg: MakerToTakerMessage = serde_cbor::from_slice(&msg_bytes).unwrap();

            if let MakerToTakerMessage::Hello(hello) = msg {
                assert_eq!(hello.features, ["legacy", "taproot"]);
            } else {
                panic!(
                    "Received Wrong Message: Expected Hello variant, Got: {:?}",
                    msg,
                );
            }
        });

        let mut stream = TcpStream::connect(address).unwrap();
        send_message(&mut stream, &message).unwrap();
        // Join so a failed assertion in the receiver fails this test.
        receiver.join().unwrap();
    }

    #[test]
    fn test_read_message_rejects_oversized_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let sender = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let oversized_length = (MAX_RPC_MESSAGE_SIZE as u32 + 1).to_be_bytes();
            socket.write_all(&oversized_length).unwrap();
        });

        let mut stream = TcpStream::connect(address).unwrap();
        let error = read_message(&mut stream).unwrap_err();

        assert!(matches!(error, NetError::MessageTooLarge));
        sender.join().unwrap();
    }

    /// `body` behind its 4-byte length, as `send_message` frames it.
    fn frame(body: &[u8]) -> Vec<u8> {
        [&(body.len() as u32).to_be_bytes()[..], body].concat()
    }

    /// A peer that waits `first`, then writes `bytes`: all at once for a zero
    /// `gap`, otherwise one byte every `gap`. It stops once the reader hangs
    /// up.
    fn slow_peer(
        bytes: Vec<u8>,
        first: Duration,
        gap: Duration,
    ) -> (TcpStream, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let peer = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            thread::sleep(first);
            if gap.is_zero() {
                let _ = socket.write_all(&bytes);
                return;
            }
            for (i, byte) in bytes.iter().enumerate() {
                if i > 0 {
                    thread::sleep(gap);
                }
                if socket.write_all(&[*byte]).is_err() {
                    return;
                }
            }
        });
        (stream, peer)
    }

    /// Each read gets the stream's timeout afresh, so a peer sending a
    /// started message one byte at a time, each inside that timeout, could
    /// hold the read open for as long as it liked.
    #[test]
    fn assembled_read_stops_a_peer_sending_a_message_slowly() {
        let (mut stream, peer) =
            slow_peer(frame(&[7; 16]), Duration::ZERO, Duration::from_millis(600));
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let start = Instant::now();
        let read = read_message_assembled_within(&mut stream, Duration::from_secs(2));
        let took = start.elapsed();
        drop(stream);
        peer.join().unwrap();
        assert!(
            matches!(&read, Err(NetError::IO(e)) if e.kind() == ErrorKind::TimedOut),
            "{:?}",
            read
        );
        assert!(
            took >= Duration::from_secs(2) && took < Duration::from_secs(4),
            "took {:?}",
            took
        );
    }

    /// Only a started message is capped: the first byte still waits the
    /// stream's own timeout, as a maker may take minutes to answer.
    #[test]
    fn assembled_read_waits_the_stream_timeout_for_the_first_byte() {
        let (mut stream, peer) = slow_peer(frame(&[7; 16]), Duration::from_secs(2), Duration::ZERO);
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let read = read_message_assembled_within(&mut stream, Duration::from_secs(1));
        peer.join().unwrap();
        assert_eq!(read.unwrap(), vec![7; 16]);
    }

    /// The caller's read timeout is back after each message, read or not, so
    /// the next reply's first byte gets the full wait.
    #[test]
    fn assembled_read_restores_the_stream_timeout() {
        let timeout = Some(Duration::from_secs(1));
        let (mut stream, peer) = slow_peer(frame(&[7; 16]), Duration::ZERO, Duration::ZERO);
        stream.set_read_timeout(timeout).unwrap();
        let read = read_message_assembled_within(&mut stream, Duration::from_secs(2));
        assert_eq!(read.unwrap(), vec![7; 16]);
        assert_eq!(stream.read_timeout().unwrap(), timeout);
        peer.join().unwrap();

        let (mut stream, peer) =
            slow_peer(frame(&[7; 16]), Duration::ZERO, Duration::from_millis(600));
        stream.set_read_timeout(timeout).unwrap();
        let read = read_message_assembled_within(&mut stream, Duration::from_secs(2));
        assert!(read.is_err(), "{:?}", read);
        assert_eq!(stream.read_timeout().unwrap(), timeout);
        drop(stream);
        peer.join().unwrap();
    }

    #[test]
    fn assembled_read_rejects_an_oversized_length() {
        let length = (MAX_RPC_MESSAGE_SIZE as u32 + 1).to_be_bytes().to_vec();
        let (mut stream, peer) = slow_peer(length, Duration::ZERO, Duration::ZERO);
        let read = read_message_assembled_within(&mut stream, Duration::from_secs(1));
        assert!(matches!(read, Err(NetError::MessageTooLarge)), "{:?}", read);
        peer.join().unwrap();
    }

    /// A fake Tor control port. Answers each command it reads with the next
    /// scripted reply, stays silent once the script runs out, and keeps the
    /// connection open until the client hangs up. Returns the commands it read.
    fn fake_tor_control(replies: Vec<&'static str>) -> (u16, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut replies = replies.into_iter();
            let mut commands = Vec::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return commands;
                }
                commands.push(line.trim_end().to_string());
                if let Some(reply) = replies.next() {
                    stream.write_all(reply.as_bytes()).unwrap();
                }
            }
        });
        (port, server)
    }

    const TEST_TOR_TIMEOUT: Duration = Duration::from_secs(1);

    fn publish_on_fake(port: u16, service_id: Option<&str>) -> Result<String, TorError> {
        publish_ephemeral_onion(
            port,
            6102,
            "pw",
            "NEW:ED25519-V3",
            service_id,
            TEST_TOR_TIMEOUT,
            TEST_TOR_TIMEOUT,
        )
    }

    fn tor_error_text(e: TorError) -> String {
        match e {
            TorError::General(text) => text,
            other => panic!("expected TorError::General, got {:?}", other),
        }
    }

    #[test]
    fn tor_add_onion_error_on_open_connection_fails_fast() {
        // Tor answers the error and keeps the connection open: the old helper
        // ignored the error and read forever.
        let (port, server) = fake_tor_control(vec!["250 OK\r\n", "512 Bad arguments\r\n"]);
        let started = std::time::Instant::now();
        let error = tor_error_text(publish_on_fake(port, None).unwrap_err());
        assert!(
            started.elapsed() < TEST_TOR_TIMEOUT,
            "waited {:?}",
            started.elapsed()
        );
        assert!(
            error.contains("ADD_ONION") && error.contains("512"),
            "{}",
            error
        );
        let commands = server.join().unwrap();
        assert_eq!(commands.len(), 2);
        assert!(commands[1].starts_with("ADD_ONION NEW:ED25519-V3 Flags=Detach Port="));
    }

    #[test]
    fn tor_silent_control_port_times_out() {
        let (port, server) = fake_tor_control(vec![]);
        let started = std::time::Instant::now();
        let error = tor_error_text(publish_on_fake(port, None).unwrap_err());
        assert!(
            started.elapsed() < 5 * TEST_TOR_TIMEOUT,
            "waited {:?}",
            started.elapsed()
        );
        assert!(error.contains("did not answer"), "{}", error);
        server.join().unwrap();
    }

    #[test]
    fn tor_authentication_failure_stops_before_add_onion() {
        let (port, server) = fake_tor_control(vec![
            "515 Authentication failed: Password did not match HashedControlPassword\r\n",
        ]);
        let error = tor_error_text(publish_on_fake(port, None).unwrap_err());
        assert!(
            error.contains("authentication failed") && error.contains("515"),
            "{}",
            error
        );
        assert_eq!(server.join().unwrap(), [r#"AUTHENTICATE "pw""#]);
    }

    #[test]
    fn tor_del_onion_of_unknown_service_is_not_an_error() {
        // After a Tor restart the detached service is gone and DEL_ONION
        // answers 552; republishing must still go ahead.
        let (port, server) = fake_tor_control(vec![
            "250 OK\r\n",
            "552 Unknown Onion Service id: abcd\r\n",
            "250-ServiceID=abcd\r\n250 OK\r\n",
        ]);
        assert_eq!(publish_on_fake(port, Some("abcd")).unwrap(), "abcd.onion");
        let commands = server.join().unwrap();
        assert_eq!(commands[1], "DEL_ONION abcd");
        assert!(commands[2].starts_with("ADD_ONION "));
    }

    #[test]
    fn tor_del_onion_other_errors_fail() {
        let (port, server) = fake_tor_control(vec!["250 OK\r\n", "551 Internal error\r\n"]);
        let error = tor_error_text(publish_on_fake(port, Some("abcd")).unwrap_err());
        assert!(
            error.contains("DEL_ONION") && error.contains("551"),
            "{}",
            error
        );
        assert_eq!(server.join().unwrap().len(), 2, "ADD_ONION was sent");
    }

    #[test]
    fn tor_add_onion_multi_line_reply() {
        let (port, server) = fake_tor_control(vec![
            "250 OK\r\n",
            "250-ServiceID=xyz\r\n250-PrivateKey=ED25519-V3:AAAA\r\n250 OK\r\n",
        ]);
        assert_eq!(publish_on_fake(port, None).unwrap(), "xyz.onion");
        server.join().unwrap();
    }

    #[test]
    fn tor_add_onion_success_without_service_id_fails() {
        let (port, server) = fake_tor_control(vec!["250 OK\r\n", "250 OK\r\n"]);
        let error = tor_error_text(publish_on_fake(port, None).unwrap_err());
        assert!(error.contains("ServiceID"), "{}", error);
        server.join().unwrap();
    }

    #[test]
    fn tor_reply_data_block_is_skipped() {
        let (port, server) = fake_tor_control(vec![
            "250 OK\r\n",
            "250+extra=\r\nline one\r\n.\r\n250-ServiceID=efgh\r\n250 OK\r\n",
        ]);
        assert_eq!(publish_on_fake(port, None).unwrap(), "efgh.onion");
        server.join().unwrap();
    }

    #[test]
    fn tor_non_ascii_separator_is_malformed_not_a_panic() {
        // Byte 4 falls inside the `é`, so slicing there would panic.
        let (port, server) = fake_tor_control(vec!["250 OK\r\n", "250é\r\n"]);
        let error = tor_error_text(publish_on_fake(port, None).unwrap_err());
        assert!(error.contains("malformed"), "{}", error);
        server.join().unwrap();
    }

    #[test]
    fn tor_reply_line_count_is_capped() {
        let flood = "250-x\r\n".repeat(TOR_CONTROL_MAX_REPLY_LINES + 1);
        let (port, server) = fake_tor_control(vec!["250 OK\r\n", Box::leak(flood.into()) as &str]);
        let error = tor_error_text(publish_on_fake(port, None).unwrap_err());
        assert!(error.contains("too many lines"), "{}", error);
        server.join().unwrap();
    }

    #[test]
    fn tor_reply_line_length_is_capped() {
        let long = format!("250-{}\r\n", "x".repeat(TOR_CONTROL_MAX_LINE));
        let (port, server) = fake_tor_control(vec!["250 OK\r\n", Box::leak(long.into()) as &str]);
        let error = tor_error_text(publish_on_fake(port, None).unwrap_err());
        assert!(error.contains("too long"), "{}", error);
        server.join().unwrap();
    }

    #[test]
    fn tor_trickling_reply_hits_command_deadline() {
        // One byte every 200ms never trips a per-read timeout of 1s; only a
        // deadline for the whole reply stops it.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            stream.write_all(b"250 OK\r\n").unwrap();
            reader.read_line(&mut line).unwrap();
            while stream.write_all(b"2").is_ok() {
                thread::sleep(Duration::from_millis(200));
            }
        });
        let started = std::time::Instant::now();
        let error = tor_error_text(publish_on_fake(port, None).unwrap_err());
        assert!(
            started.elapsed() < 3 * TEST_TOR_TIMEOUT,
            "waited {:?}",
            started.elapsed()
        );
        assert!(error.contains("did not answer"), "{}", error);
        server.join().unwrap();
    }

    #[test]
    fn tor_password_is_quoted() {
        assert_eq!(quote_control_string("plain"), r#""plain""#);
        assert_eq!(quote_control_string(r#"a"b\c"#), r#""a\"b\\c""#);
        assert_eq!(quote_control_string("x\r\ny"), r#""x\r\ny""#);
    }

    #[test]
    fn test_redeemscript_to_scriptpubkey_custom() {
        // Create a custom puzzle script
        let puzzle_script = Builder::new()
            .push_opcode(all::OP_ADD)
            .push_opcode(all::OP_PUSHNUM_2)
            .push_opcode(all::OP_EQUAL)
            .into_script();
        // Compare the redeemscript_to_scriptpubkey output with the expected value in hex
        assert_eq!(
            redeemscript_to_scriptpubkey(&puzzle_script)
                .unwrap()
                .to_hex_string(),
            "0020c856c4dcad54542f34f0889a0c12acf2951f3104c85409d8b70387bbb2e95261"
        );
    }
    #[test]
    fn test_redeemscript_to_scriptpubkey_p2pkh() {
        let pubkeyhash = PubkeyHash::from_str("79fbfc3f34e7745860d76137da68f362380c606c").unwrap();
        let script = Builder::new()
            .push_opcode(all::OP_DUP)
            .push_opcode(all::OP_HASH160)
            .push_slice(pubkeyhash.to_byte_array())
            .push_opcode(all::OP_EQUALVERIFY)
            .push_opcode(all::OP_CHECKSIG)
            .into_script();
        assert_eq!(
            redeemscript_to_scriptpubkey(&script)
                .unwrap()
                .to_hex_string(),
            "0020de4c0f5b48361619b1cf09d5615bc3a2603c412bf4fcbc9acecf6786c854b741"
        );
    }

    #[test]
    fn test_redeemscript_to_scriptpubkey_1of2musig() {
        let pubkey1 = PublicKey::from_str(
            "03cccac45f4521514187be4b5650ecb241d4d898aa41daa7c5384b2d8055fbb509",
        )
        .unwrap();
        let pubkey2 = PublicKey::from_str(
            "0316665712a0b90de0bcf7cac70d3fd3cfd102050e99b5cd41a55f2c92e1d9e6f5",
        )
        .unwrap();
        let script = Builder::new()
            .push_opcode(all::OP_PUSHNUM_1)
            .push_key(&pubkey1)
            .push_key(&pubkey2)
            .push_opcode(all::OP_PUSHNUM_2)
            .push_opcode(all::OP_CHECKMULTISIG)
            .into_script();
        assert_eq!(
            redeemscript_to_scriptpubkey(&script)
                .unwrap()
                .to_hex_string(),
            "0020b5954ef36e6bd532c7e90f41927a3556b0fef6416695dbe50ff40c6a55a6232c"
        );
    }
    #[test]
    fn test_hd_path_from_descriptor() {
        assert_eq!(
            get_hd_path_from_descriptor(
                "wpkh([a945b5ca/1/1]020b77637989868dcd502dbc07d6304dc2150301693ae84a60b379c3b696b289ad)#aq759em9"
            ),
            Some(("a945b5ca", 1, 1))
        );
    }
    #[test]
    fn test_hd_path_from_descriptor_gets_none() {
        assert_eq!(
            get_hd_path_from_descriptor(
                "wsh(multi(2,[f67b69a3]0245ddf535f08a04fd86d794b76f8e3949f27f7ae039b641bf277c6a4552b4c387,[dbcd3c6e]030f781e9d2a6d3a823cee56be2d062ed4269f5a6294b20cb8817eb540c641d9a2))#8f70vn2q"
            ),
            None
        );
    }

    #[test]
    fn test_hd_path_from_descriptor_failure_cases() {
        let test_cases = [
            (
                "wpkh a945b5ca/1/1 029b77637989868dcd502dbc07d6304dc2150301693ae84a60b379c3b696b289ad aq759em9",
                None,
            ), // without brackets
            (
                "wpkh([a945b5ca/invalid/1]029b77637989868dcd502dbc07d6304dc2150301693ae84a60b379c3b696b289ad)#aq759em9",
                None,
            ), // invalid address type
            (
                "wpkh([a945b5ca/1/invalid]029b77637989868dcd502dbc07d6304dc2150301693ae84a60b379c3b696b289ad)#aq759em9",
                None,
            ), // invalid index
        ];

        for (descriptor, expected_output) in test_cases.iter() {
            let result = get_hd_path_from_descriptor(descriptor);
            assert_eq!(result, *expected_output);
        }
    }

    #[test]
    fn test_generate_maker_keys() {
        // generate_maker_keys: test that given a tweakable_point the return values satisfy the equation:
        // tweak_point * returned_nonce = returned_publickey
        let tweak_point = PublicKey::from_str(
            "032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af",
        )
        .unwrap();
        let (multisig_pubkeys, multisig_nonces, hashlock_pubkeys, hashlock_nonces) =
            generate_maker_keys(&tweak_point, 1).unwrap();
        // test returned multisg part
        let returned_nonce = multisig_nonces[0];
        let returned_pubkey = multisig_pubkeys[0];
        let secp = Secp256k1::new();
        let pubkey_secp = bitcoin::secp256k1::PublicKey::from_str(
            "032e58afe51f9ed8ad3cc7897f634d881fdbe49a81564629ded8156bebd2ffd1af",
        )
        .unwrap();
        let scalar_from_nonce: Scalar = Scalar::from(returned_nonce);
        let tweaked_pubkey = pubkey_secp
            .add_exp_tweak(&secp, &scalar_from_nonce)
            .unwrap();
        assert_eq!(returned_pubkey.to_string(), tweaked_pubkey.to_string());

        // test returned hashlock part
        let returned_nonce = hashlock_nonces[0];
        let returned_pubkey = hashlock_pubkeys[0];
        let scalar_from_nonce: Scalar = Scalar::from(returned_nonce);
        let tweaked_pubkey = pubkey_secp
            .add_exp_tweak(&secp, &scalar_from_nonce)
            .unwrap();
        assert_eq!(returned_pubkey.to_string(), tweaked_pubkey.to_string());
    }

    #[test]
    fn test_parse_proxy_auth() {
        assert_eq!(
            parse_proxy_auth("user:password").unwrap(),
            ("user".to_string(), "password".to_string())
        );
        // Only the first ':' separates the user from the password.
        assert_eq!(
            parse_proxy_auth("user:pass:word").unwrap(),
            ("user".to_string(), "pass:word".to_string())
        );
        assert!(parse_proxy_auth("userpassword").is_err());
    }

    // ── parse_checked_address tests ──────────────────────────────────────────

    #[test]
    fn test_parse_checked_address_accepts_valid_mainnet() {
        // Standard P2PKH mainnet address
        let addr = parse_checked_address("1BoatSLRHtKNngkdXEeobR76b53LETtpyT", Network::Bitcoin);
        assert!(addr.is_ok(), "valid mainnet address must be accepted");
    }

    #[test]
    fn test_parse_checked_address_rejects_completely_invalid_string() {
        // Totally garbage input — must fail at the parse step
        let err = parse_checked_address("not-an-address", Network::Bitcoin)
            .expect_err("garbage string should fail");
        assert!(
            matches!(err, WalletError::InvalidAddress(_)),
            "expected InvalidAddress, got: {:?}",
            err
        );
        // Internal parse error detail must be non-empty
        if let WalletError::InvalidAddress(inner) = &err {
            let msg = inner.to_string();
            assert!(!msg.is_empty(), "inner parse error should have a message");
        }
    }

    #[test]
    fn test_parse_checked_address_rejects_empty_string() {
        let err =
            parse_checked_address("", Network::Bitcoin).expect_err("empty string should fail");
        assert!(
            matches!(err, WalletError::InvalidAddress(_)),
            "expected InvalidAddress, got: {:?}",
            err
        );
    }

    #[test]
    fn test_parse_checked_address_rejects_truncated_address() {
        // Valid prefix but truncated — checksum/length mismatch
        let err = parse_checked_address("1BoatSLRHtKNng", Network::Bitcoin)
            .expect_err("truncated address should fail");
        assert!(
            matches!(err, WalletError::InvalidAddress(_)),
            "expected InvalidAddress, got: {:?}",
            err
        );
        if let WalletError::InvalidAddress(inner) = &err {
            assert!(!inner.to_string().is_empty());
        }
    }

    #[test]
    fn test_parse_checked_address_rejects_address_with_invalid_chars() {
        // Base58 doesn't include 0, O, I, l — inserting one corrupts the address
        let err = parse_checked_address("1BoatSLRHtKNngkdXEeobR76b53LET0pyT", Network::Bitcoin)
            .expect_err("address with invalid base58 chars should fail");
        assert!(
            matches!(err, WalletError::InvalidAddress(_)),
            "expected InvalidAddress, got: {:?}",
            err
        );
    }

    #[test]
    fn test_parse_checked_address_rejects_wrong_network_mainnet_on_testnet() {
        // Mainnet address rejected on Testnet — fails at require_network step
        let err = parse_checked_address("1BoatSLRHtKNngkdXEeobR76b53LETtpyT", Network::Testnet)
            .expect_err("mainnet address should fail on testnet");
        assert!(
            matches!(err, WalletError::General(_)),
            "expected General (network mismatch), got: {:?}",
            err
        );
        if let WalletError::General(msg) = &err {
            assert!(
                msg.contains("Address Network Mismatch"),
                "error must mention mismatch, got: {}",
                msg
            );
            assert!(
                msg.contains("Expected"),
                "error must mention expected network, got: {}",
                msg
            );
            assert!(
                msg.contains("Details"),
                "error must contain internal detail, got: {}",
                msg
            );
        }
    }

    #[test]
    fn test_parse_checked_address_rejects_wrong_network_mainnet_on_regtest() {
        let err = parse_checked_address("1BoatSLRHtKNngkdXEeobR76b53LETtpyT", Network::Regtest)
            .expect_err("mainnet address should fail on regtest");
        assert!(matches!(err, WalletError::General(_)));
        if let WalletError::General(msg) = &err {
            assert!(msg.contains("Address Network Mismatch"));
            assert!(msg.contains("Details"));
        }
    }

    #[test]
    fn test_parse_checked_address_rejects_testnet_on_mainnet() {
        // A known testnet bech32 address (tb1q...)
        let err = parse_checked_address(
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            Network::Bitcoin,
        )
        .expect_err("testnet address should fail on mainnet");
        assert!(
            matches!(err, WalletError::General(_)),
            "expected General (network mismatch), got: {:?}",
            err
        );
        if let WalletError::General(msg) = &err {
            assert!(msg.contains("Address Network Mismatch"));
            assert!(msg.contains("Details"));
        }
    }

    #[test]
    fn test_parse_checked_address_invalid_and_wrong_network_produce_different_errors() {
        // The two error arms must be distinguishable — different variants
        let parse_err = parse_checked_address("complete-garbage-!!!", Network::Bitcoin)
            .expect_err("should fail");
        let network_err =
            parse_checked_address("1BoatSLRHtKNngkdXEeobR76b53LETtpyT", Network::Regtest)
                .expect_err("should fail");

        // One is InvalidAddress, the other is General — they must not match each other
        assert!(
            matches!(parse_err, WalletError::InvalidAddress(_)),
            "parse error should be InvalidAddress"
        );
        assert!(
            matches!(network_err, WalletError::General(_)),
            "network mismatch should be General"
        );

        // Their display strings must differ
        assert_ne!(
            parse_err.to_string(),
            network_err.to_string(),
            "the two error cases must produce different messages"
        );
    }

    #[test]
    fn test_parse_checked_address_bech32_valid_mainnet() {
        // P2WPKH mainnet bech32
        let addr = parse_checked_address(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            Network::Bitcoin,
        );
        assert!(
            addr.is_ok(),
            "valid bech32 mainnet address must be accepted"
        );
    }

    #[test]
    fn test_parse_checked_address_bech32_wrong_network() {
        // mainnet bech32 on regtest
        let err = parse_checked_address(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            Network::Regtest,
        )
        .expect_err("mainnet bech32 should fail on regtest");
        assert!(matches!(err, WalletError::General(_)));
        if let WalletError::General(msg) = &err {
            assert!(msg.contains("Address Network Mismatch"));
            assert!(msg.contains("Details"));
        }
    }

    #[test]
    fn list_values_parse_only_on_one_well_formed_line() {
        let read = |v: &str| parse_list(Some(&v.to_string()));
        assert_eq!(read(r#"["a", "b-v2"]"#).unwrap(), ["a", "b-v2"]);
        assert_eq!(read("[ ]").unwrap(), Vec::<String>::new());
        assert_eq!(parse_list(None).unwrap(), Vec::<String>::new());
        for bad in [
            "[",
            r#""a""#,
            r#"["a",]"#,
            r#"["a"] # note"#,
            r#"[a]"#,
            r#"["a,b"]"#,
            r#"["a\"b"]"#,
        ] {
            assert!(read(bad).is_err(), "{}", bad);
        }
    }

    #[test]
    fn compat_list_rejects_line_breaks() {
        for value in [
            "[\n\"taproot\"]",
            "[\"taproot\"\r\n]",
            "[\n]",
            "[\"taproot\",\n\"legacy\"]",
        ] {
            assert!(parse_list(Some(&value.to_string())).is_err(), "{:?}", value);
        }
    }

    #[test]
    fn compat_set_config_key_preserves_unchanged_bytes() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = "# keep\r\n  port  =  1  \r\nfuture_key = [\"x\"]";
        fs::write(&path, original).unwrap();
        // An in-place write would change the bytes seen through this handle.
        // Windows rejects `MoveFileExW` while any handle is open, even with
        // delete sharing, so that proof stays off Windows.
        #[cfg(not(windows))]
        let mut handle = fs::File::open(&path).unwrap();
        set_config_key(&path, "port", "1").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        set_config_key(&path, "port", "2").unwrap();
        #[cfg(not(windows))]
        {
            let mut previous = String::new();
            handle.read_to_string(&mut previous).unwrap();
            assert_eq!(previous, original);
        }
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "# keep\r\nport = 2\r\nfuture_key = [\"x\"]"
        );
    }

    #[test]
    fn compat_set_config_key_appends_after_a_missing_final_newline() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        for (original, expected) in [
            ("", "port = 2\n"),
            ("# keep", "# keep\nport = 2\n"),
            ("# keep\n", "# keep\nport = 2\n"),
        ] {
            fs::write(&path, original).unwrap();
            set_config_key(&path, "port", "2").unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), expected);
        }
    }

    /// Puts directory write permission back so the temp dir can be removed.
    #[cfg(unix)]
    struct RestoreDirectoryMode<'a>(&'a std::path::Path);

    #[cfg(unix)]
    impl Drop for RestoreDirectoryMode<'_> {
        fn drop(&mut self) {
            if let Ok(metadata) = fs::metadata(self.0) {
                let mut perms = metadata.permissions();
                perms.set_mode(0o755);
                let _ = fs::set_permissions(self.0, perms);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn compat_set_config_key_failed_write_keeps_original() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = "port = 1\nfuture_key = keep\n";
        fs::write(&path, original).unwrap();
        // Staging names are unique, so a leftover `*.partial` directory no
        // longer blocks the write. A directory this process cannot create
        // files in still does.
        let _restore = RestoreDirectoryMode(dir.path());
        let mut perms = fs::metadata(dir.path()).unwrap().permissions();
        perms.set_mode(0o555);
        fs::set_permissions(dir.path(), perms).unwrap();
        // Root, or CAP_DAC_OVERRIDE, can still create the staging file.
        // Skip the failure assert then; the bytes check below still runs.
        if fs::File::create(dir.path().join(".write-probe")).is_err() {
            assert!(set_config_key(&path, "port", "2").is_err());
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
    }

    /// Share read and write, but not delete, so `MoveFileExW` cannot replace
    /// the destination. Unix covers the same failure with a non-writable parent.
    #[cfg(windows)]
    #[test]
    fn compat_set_config_key_failed_replace_keeps_original() {
        use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};

        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = "port = 1\nfuture_key = keep\n";
        fs::write(&path, original).unwrap();
        let _guard = OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x2)
            .open(&path)
            .unwrap();
        assert!(set_config_key(&path, "port", "2").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
    }

    #[cfg(unix)]
    #[test]
    fn compat_set_config_key_preserves_permissions() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        for mode in [0o600, 0o640, 0o400] {
            fs::write(&path, "port = 1\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            set_config_key(&path, "port", "2").unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), "port = 2\n");
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                mode
            );
            // Restore write access for the next case, including a read-only original.
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn compat_atomic_write_creates_private_files() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let partial = path.with_extension("partial");
        for stale in [false, true] {
            if path.exists() {
                fs::remove_file(&path).unwrap();
            }
            if stale {
                fs::write(&partial, "stale").unwrap();
                fs::set_permissions(&partial, fs::Permissions::from_mode(0o666)).unwrap();
            }
            write_atomically(&path, b"tor_auth_password = secret\n").unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"tor_auth_password = secret\n");
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            if stale {
                // A predictable staging name is no longer opened, replaced, or removed.
                assert_eq!(fs::read(&partial).unwrap(), b"stale");
                assert_eq!(
                    fs::metadata(&partial).unwrap().permissions().mode() & 0o777,
                    0o666
                );
            } else {
                assert!(!partial.exists());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn compat_set_config_key_replaces_stale_files_and_symlinks() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let partial = path.with_extension("partial");
        let other = dir.path().join("other.toml");
        for linked in [false, true] {
            // The writer no longer consumes `*.partial`, so the previous case
            // would still be sitting there when this one creates a symlink.
            let _ = fs::remove_file(&partial);
            fs::write(&path, "port = 1\nfuture_key = keep\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            if linked {
                fs::write(&other, "unrelated").unwrap();
                symlink(&other, &partial).unwrap();
            } else {
                fs::write(&partial, "stale").unwrap();
            }
            let mut stale_handle = fs::File::open(&partial).unwrap();
            set_config_key(&path, "port", "2").unwrap();
            let mut previous = String::new();
            stale_handle.read_to_string(&mut previous).unwrap();
            assert_eq!(previous, if linked { "unrelated" } else { "stale" });
            if linked {
                assert_eq!(fs::read_to_string(&other).unwrap(), "unrelated");
                assert!(partial.symlink_metadata().unwrap().file_type().is_symlink());
            } else {
                assert_eq!(fs::read(&partial).unwrap(), b"stale");
            }
            assert_eq!(
                fs::read_to_string(&path).unwrap(),
                "port = 2\nfuture_key = keep\n"
            );
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn set_config_key_touches_only_its_line() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = "# note\nfuture_key = [\"x\"]\nport = 1\r\nname = \"m\"";
        fs::write(&path, original).unwrap();
        let written_at = fs::metadata(&path).unwrap().modified().unwrap();

        set_config_key(&path, "port", "1").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), written_at);

        set_config_key(&path, "port", "2").unwrap();
        set_config_key(&path, "new_key", "true").unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "# note\nfuture_key = [\"x\"]\nport = 2\r\nname = \"m\"\nnew_key = true\n"
        );
    }
}
