//! Spawning real `ldk-server` sidecars against the test's own bitcoind.
//!
//! The Lightning suite otherwise runs against [`MockLightningBackend`], which
//! shares a ledger between its nodes and never routes a payment. That covers
//! the swap logic but not the sidecar contract, and the gap is not theoretical:
//! the hold invoice's `min_final_cltv_expiry_delta` floor and the route CLTV
//! cap were both wrong in code that the mock suite passed, and only showed up
//! when the same flow ran against a live node.
//!
//! A sidecar here talks to the bitcoind the test already owns, so the makers'
//! wallets and the Lightning nodes share one chain and the test can mine for
//! both. Each gets its own data directory and a pair of loopback ports.
//!
//! [`MockLightningBackend`]: openswap::lightning::MockLightningBackend

use std::{
    fs,
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use bitcoin::{hashes::sha256, Amount};
use bitcoind::{bitcoincore_rpc::RpcApi, BitcoinD};
use ldk_server_client::{
    client::LdkServerClient,
    ldk_server_grpc::{api::GetBalancesRequest, types::lightning_balance::BalanceType},
};
use openswap::lightning::{LdkServerBackend, LightningBackend, LightningConfig};

use super::{super::ports::free_ports, bitcoind::generate_blocks};

/// How long a sidecar gets to write its credentials and answer a gRPC call.
const READY_TIMEOUT: Duration = Duration::from_secs(60);

/// How long a channel gets to become usable once its funding is mined.
const CHANNEL_TIMEOUT: Duration = Duration::from_secs(120);

/// Confirmations a channel funding needs before Lightning treats it as ready.
const CHANNEL_CONFIRMATIONS: u64 = 6;

/// Path to the `ldk-server` binary, or `None` when it is not configured.
///
/// Returns `None` when the variable is unset, so the live tests skip on a
/// machine that has no sidecar built: they are an addition to the mock
/// suite, not a replacement, and CI without the binary should still go
/// green. A variable that is set but names nothing panics instead: someone
/// asked for the live tests, and a typo must not pass them by skipping.
///
/// Swap-out additionally needs a sidecar that can set a hold invoice's
/// `min_final_cltv_expiry_delta`, which upstream cannot; point this at a
/// build of the patched branch.
pub(crate) fn ldk_server_exe() -> Option<PathBuf> {
    ldk_server_exe_from(std::env::var_os("LDK_SERVER_EXEC"))
}

/// [`ldk_server_exe`] for a given value of `LDK_SERVER_EXEC`, so its rules
/// can be tested without changing the process environment, which the live
/// tests read concurrently under `cargo test`.
fn ldk_server_exe_from(value: Option<std::ffi::OsString>) -> Option<PathBuf> {
    let path = PathBuf::from(value?);
    assert!(
        path.is_file(),
        "LDK_SERVER_EXEC is set to {}, which is not a file; fix the path or unset it to skip \
         the live sidecar tests",
        path.display()
    );
    Some(path)
}

/// A running `ldk-server` child process and the credentials it generated.
///
/// Killed on drop: a leaked sidecar holds its gRPC port and keeps syncing
/// against a bitcoind the test is about to tear down.
pub(crate) struct LdkSidecar {
    child: Child,
    name: String,
    grpc_address: String,
    ln_address: String,
    data_dir: PathBuf,
}

impl LdkSidecar {
    /// A backend wired to this sidecar, as a maker's config would build it.
    pub(crate) fn backend(&self) -> Arc<LdkServerBackend> {
        Arc::new(
            LdkServerBackend::new(&self.config())
                .unwrap_or_else(|e| panic!("backend for sidecar {}: {e:?}", self.name)),
        )
    }

    /// The config a maker would be given to reach this sidecar.
    ///
    /// The key file holds 32 raw bytes, hex-encoded here exactly as the
    /// maker's own config loader does.
    pub(crate) fn config(&self) -> LightningConfig {
        use bitcoin::hashes::hex::DisplayHex;
        LightningConfig {
            base_url: self.grpc_address.clone(),
            api_key: fs::read(self.api_key_path())
                .unwrap_or_else(|e| panic!("api key for sidecar {}: {e}", self.name))
                .to_lower_hex_string(),
            tls_cert_path: Some(self.data_dir.join("tls.crt")),
            timeout_secs: 30,
            network: bitcoin::Network::Regtest,
        }
    }

    /// The sidecar's Lightning listening address, for a peer to connect to.
    ///
    /// Tracked here because `node_info` does not report it.
    pub(crate) fn ln_address(&self) -> &str {
        &self.ln_address
    }

    /// The height the payment held for `payment_hash` expires at, as the node
    /// has it in its channel. `None` when it holds no such payment.
    ///
    /// Asked of the node directly: [`LightningBackend`] has no use for it.
    pub(crate) fn held_payment_expiry(&self, payment_hash: sha256::Hash) -> Option<u32> {
        let config = self.config();
        let cert = fs::read(self.data_dir.join("tls.crt")).unwrap();
        let client = LdkServerClient::new(config.base_url, config.api_key, &cert).unwrap();
        let balances = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(client.get_balances(GetBalancesRequest {}))
            .unwrap_or_else(|e| panic!("balances of sidecar {}: {e:?}", self.name));
        let payment_hash = payment_hash.to_string();
        balances
            .lightning_balances
            .into_iter()
            .find_map(|balance| match balance.balance_type {
                Some(BalanceType::MaybePreimageClaimableHtlc(htlc))
                    if htlc.payment_hash == payment_hash =>
                {
                    Some(htlc.expiry_height)
                }
                _ => None,
            })
    }

    fn api_key_path(&self) -> PathBuf {
        self.data_dir.join("regtest").join("api_key")
    }
}

impl Drop for LdkSidecar {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        log::info!("ldk-server sidecar {} stopped", self.name);
    }
}

/// Starts a sidecar named `name` under `temp_dir`, pointed at `bitcoind`.
///
/// Returns once the server has written its TLS certificate and API key and
/// answered a `node_info` call, so a caller can use the backend immediately.
///
/// Picking ports and spawning is retried as one operation, because
/// [`free_ports`] releases what it hands out — its own docs require this of
/// callers. Without the retry a sidecar died on `AddrInUse` whenever another
/// process in the parallel suite took the port in between.
pub(crate) fn spawn_ldk_sidecar(
    exe: &Path,
    bitcoind: &BitcoinD,
    temp_dir: &Path,
    name: &str,
) -> LdkSidecar {
    const ATTEMPTS: usize = 5;
    let mut failures = Vec::new();
    for attempt in 1..=ATTEMPTS {
        match try_spawn_ldk_sidecar(exe, bitcoind, temp_dir, name) {
            Ok(sidecar) => return sidecar,
            Err(reason) => {
                log::warn!(
                    "ldk-server sidecar {name}: attempt {attempt} of {ATTEMPTS} failed \
                     ({reason}); retrying with fresh ports"
                );
                failures.push(format!("attempt {attempt}: {reason}"));
            }
        }
    }
    panic!(
        "ldk-server sidecar {} did not start in {} attempts:\n  {}",
        name,
        ATTEMPTS,
        failures.join("\n  ")
    );
}

/// One pick-ports-and-spawn attempt. `Err` means this attempt is not worth
/// waiting on — the usual cause being a port taken between the pick and the
/// bind, which a fresh pick fixes.
fn try_spawn_ldk_sidecar(
    exe: &Path,
    bitcoind: &BitcoinD,
    temp_dir: &Path,
    name: &str,
) -> Result<LdkSidecar, String> {
    let ports = free_ports(2);
    let (grpc_port, ln_port) = (ports[0], ports[1]);
    let data_dir = temp_dir.join(format!("ldk-{name}"));
    fs::create_dir_all(&data_dir).expect("sidecar data dir");

    // bitcoind runs with cookie auth, and the cookie's two halves are a
    // usable user/password pair over HTTP basic auth — which is all
    // ldk-server's config can express.
    let cookie = fs::read_to_string(&bitcoind.params.cookie_file).expect("bitcoind cookie");
    let (rpc_user, rpc_password) = cookie
        .trim()
        .split_once(':')
        .expect("bitcoind cookie is user:password");
    let rpc_address = bitcoind.rpc_url().split_at(7).1.to_string();

    let config_path = temp_dir.join(format!("ldk-{name}.toml"));
    fs::write(
        &config_path,
        format!(
            "[node]\n\
             network = \"regtest\"\n\
             listening_addresses = [\"127.0.0.1:{ln_port}\"]\n\
             grpc_service_address = \"127.0.0.1:{grpc_port}\"\n\
             alias = \"openswap-test-{name}\"\n\
             pathfinding_scores_source_url = \"\"\n\
             \n\
             [storage.disk]\n\
             dir_path = \"{data_dir}\"\n\
             \n\
             [log]\n\
             level = \"Debug\"\n\
             log_to_file = true\n\
             \n\
             [bitcoind]\n\
             rpc_address = \"{rpc_address}\"\n\
             rpc_user = \"{rpc_user}\"\n\
             rpc_password = \"{rpc_password}\"\n",
            data_dir = data_dir.display(),
        ),
    )
    .expect("sidecar config");

    // Its own stdout would interleave with the test's; the server also keeps
    // its own log inside the data dir, which the kept-on-failure temp dir
    // preserves.
    let log_file = fs::File::create(data_dir.join("stdout.log")).expect("sidecar log");
    let child = Command::new(exe)
        .arg(&config_path)
        .stdout(Stdio::from(log_file.try_clone().expect("clone log handle")))
        .stderr(Stdio::from(log_file))
        .spawn()
        .unwrap_or_else(|e| panic!("spawning {}: {e}", exe.display()));

    let mut sidecar = LdkSidecar {
        child,
        name: name.to_string(),
        grpc_address: format!("127.0.0.1:{grpc_port}"),
        ln_address: format!("127.0.0.1:{ln_port}"),
        data_dir,
    };
    wait_until_ready(&mut sidecar, grpc_port)?;
    log::info!(
        "ldk-server sidecar {} ready on 127.0.0.1:{} (ln 127.0.0.1:{})",
        sidecar.name,
        grpc_port,
        ln_port
    );
    Ok(sidecar)
}

/// Waits until `sidecar` has its credentials on disk and answers a call.
///
/// `Err` when the process died — which is how a port lost between the pick
/// and the bind shows up — or when it never became usable in time.
fn wait_until_ready(sidecar: &mut LdkSidecar, grpc_port: u16) -> Result<(), String> {
    let deadline = Instant::now() + READY_TIMEOUT;
    let cert = sidecar.data_dir.join("tls.crt");
    let api_key = sidecar.api_key_path();
    let log_path = sidecar.data_dir.join("stdout.log");

    // A sidecar that has exited is never going to become ready; say so at
    // once rather than waiting out the deadline on a dead process.
    let exited = |sidecar: &mut LdkSidecar| -> Option<String> {
        match sidecar.child.try_wait() {
            Ok(Some(status)) => Some(format!(
                "exited with {}; last log line: {}",
                status,
                last_log_line(&log_path).unwrap_or_else(|| "(no log)".to_string())
            )),
            _ => None,
        }
    };

    // The credentials are written during startup, so a backend built before
    // they exist would fail on the certificate read rather than retry.
    loop {
        if cert.exists() && api_key.exists() {
            break;
        }
        if let Some(reason) = exited(sidecar) {
            return Err(reason);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "wrote no credentials within {:?}; see {}",
                READY_TIMEOUT,
                log_path.display()
            ));
        }
        thread::sleep(Duration::from_millis(200));
    }

    // Then the port, then an actual call: a listening socket does not mean
    // the node has finished syncing its chain state.
    let mut last_error = None;
    loop {
        if TcpStream::connect(("127.0.0.1", grpc_port)).is_ok() {
            match LdkServerBackend::new(&sidecar.config()).and_then(|b| b.node_info()) {
                Ok(info) => {
                    log::info!("sidecar {} node id {}", sidecar.name, info.node_id);
                    return Ok(());
                }
                Err(e) => last_error = Some(e),
            }
        }
        if let Some(reason) = exited(sidecar) {
            return Err(reason);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "did not answer node_info within {:?}{}; see {}",
                READY_TIMEOUT,
                match &last_error {
                    Some(e) => format!(", last error: {e:?}"),
                    None => String::new(),
                },
                log_path.display()
            ));
        }
        thread::sleep(Duration::from_millis(500));
    }
}

/// The last non-empty line of `path`, to name the reason a sidecar died.
fn last_log_line(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    text.lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .map(|line| line.trim().to_string())
}

/// Sends `amount` on-chain to `node`'s own wallet and confirms it, so the node
/// has funds of its own to open a channel with.
pub(crate) fn fund_ldk_node(bitcoind: &BitcoinD, node: &dyn LightningBackend, amount: Amount) {
    // Already network-checked by the backend, which verifies what the
    // sidecar returns against the configured network.
    let address = node.new_onchain_address().expect("sidecar funding address");
    bitcoind
        .client
        .send_to_address(&address, amount, None, None, None, None, None, None)
        .expect("funding the sidecar");
    generate_blocks(bitcoind, 1);

    // The node scans the chain on its own schedule, so wait for the balance
    // rather than assuming the next call sees it.
    //
    // Spendable, not total: total counts the funding as soon as the node sees
    // the transaction, while opening a channel draws on confirmed funds less
    // the anchor reserve. Waiting on the total returned while the node still
    // reported zero available, and the channel open then failed with
    // "insufficient funds" — only under load, since normally the node syncs
    // the confirmation before the next call.
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        let balances = node.balances().expect("sidecar balances");
        if balances.spendable_onchain >= amount {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "sidecar did not see {} spendable within {:?} (total {}, spendable {})",
            amount,
            READY_TIMEOUT,
            balances.total_onchain,
            balances.spendable_onchain
        );
        generate_blocks(bitcoind, 1);
        thread::sleep(Duration::from_millis(500));
    }
}

/// Opens a channel from `from` to `to` and waits until `from` can route over
/// it, mining the confirmations Lightning requires.
///
/// `push_msat` moves part of the capacity to the counterparty, which is how a
/// test gives the receiving side inbound liquidity.
pub(crate) fn open_live_channel(
    bitcoind: &BitcoinD,
    from: &dyn LightningBackend,
    to: &dyn LightningBackend,
    to_ln_address: &str,
    capacity: Amount,
    push_msat: Option<u64>,
) {
    let peer = to.node_info().expect("peer node info");
    let request = openswap::lightning::OpenChannelRequest {
        node_pubkey: peer.node_id,
        address: to_ln_address.to_string(),
        channel_amount: capacity,
        push_to_counterparty_msat: push_msat,
        announce_channel: false,
    };
    from.open_channel(request).expect("opening a live channel");
    wait_for_usable_channel(bitcoind, from, &peer.node_id);
}

/// Mines until `from` can route over a channel to `peer`, after the open was
/// requested by whatever means: the backend directly, or `maker-cli`.
pub(crate) fn wait_for_usable_channel(
    bitcoind: &BitcoinD,
    from: &dyn LightningBackend,
    peer: &bitcoin::secp256k1::PublicKey,
) {
    // The funding transaction has to confirm before either side will route,
    // and the framework's miner is paused in some tests, so mine explicitly.
    generate_blocks(bitcoind, CHANNEL_CONFIRMATIONS);
    let deadline = Instant::now() + CHANNEL_TIMEOUT;
    loop {
        let usable = from
            .list_channels()
            .expect("listing channels")
            .iter()
            .any(|c| c.counterparty == *peer && c.is_usable);
        if usable {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "channel to {} did not become usable within {:?}",
            peer,
            CHANNEL_TIMEOUT
        );
        generate_blocks(bitcoind, 1);
        thread::sleep(Duration::from_millis(500));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unset_sidecar_path_skips_the_live_tests() {
        assert_eq!(ldk_server_exe_from(None), None);
    }

    #[test]
    fn a_sidecar_path_naming_a_file_is_used() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let exe = dir.path().join("ldk-server");
        std::fs::write(&exe, b"").unwrap();
        assert_eq!(ldk_server_exe_from(Some(exe.clone().into())), Some(exe));
    }

    /// A typo must fail the run, not pass it by skipping the live tests.
    #[test]
    #[should_panic(expected = "is not a file")]
    fn a_sidecar_path_naming_nothing_fails_loudly() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        ldk_server_exe_from(Some(dir.path().join("missing").into()));
    }

    #[test]
    #[should_panic(expected = "is not a file")]
    fn a_sidecar_path_naming_a_directory_fails_loudly() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        ldk_server_exe_from(Some(dir.path().as_os_str().to_owned()));
    }
}
