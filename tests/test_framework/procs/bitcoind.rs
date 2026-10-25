//! Fetching and starting the regtest bitcoind, plus mining and payment helpers.

use std::{
    env,
    fs::{self, create_dir_all, File},
    io::{BufReader, Read},
    path::{Path, PathBuf},
};

use flate2::read::GzDecoder;
use tar::Archive;

use bitcoind::{bitcoincore_rpc::RpcApi, BitcoinD};

const BITCOIN_VERSION: &str = "28.1";

fn download_bitcoind_tarball(download_url: &str, retries: usize) -> Vec<u8> {
    for attempt in 1..=retries {
        let response = minreq::get(download_url).send();
        match response {
            Ok(res) if res.status_code == 200 => {
                return res.as_bytes().to_vec();
            }
            Ok(res) if res.status_code == 503 => {
                // If the response is 503, log and prepare for retry
                eprintln!(
                    "Attempt {}/{}: URL {} returned status code 503 (Service Unavailable)",
                    attempt, retries, download_url
                );
            }
            Ok(res) => {
                // For other status codes, log and stop retrying
                panic!(
                    "URL {} returned unexpected status code {}. Aborting.",
                    download_url, res.status_code
                );
            }
            Err(err) => {
                eprintln!(
                    "Attempt {attempt}/{retries}: Failed to fetch URL {download_url}: {err:?}"
                );
            }
        }

        if attempt < retries {
            let delay = 1u64 << (attempt - 1);
            eprintln!("Retrying in {delay} seconds (exponential backoff)...");
            std::thread::sleep(std::time::Duration::from_secs(delay));
        }
    }
    // If all retries fail, panic with an error message
    panic!(
        "Cannot reach URL {} after {} attempts",
        download_url, retries
    );
}

fn read_tarball_from_file(path: &str) -> Vec<u8> {
    let file = File::open(path).unwrap_or_else(|_| {
        panic!(
            "Cannot find {:?} specified with env var BITCOIND_TARBALL_FILE",
            path
        )
    });
    let mut reader = BufReader::new(file);
    let mut buffer = Vec::new();
    reader.read_to_end(&mut buffer).unwrap();
    buffer
}

fn bitcoind_binary_name() -> &'static str {
    if cfg!(windows) {
        "bitcoind.exe"
    } else {
        "bitcoind"
    }
}

fn is_bitcoind_entry(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "bitcoind" || name == "bitcoind.exe")
}

fn unpack_tarball(tarball_bytes: &[u8], destination: &Path) {
    let decoder = GzDecoder::new(tarball_bytes);
    let mut archive = Archive::new(decoder);
    let mut unpacked = false;
    for entry in archive
        .entries()
        .unwrap_or_else(|e| panic!("cannot read bitcoind tarball: {:?}", e))
    {
        let mut entry =
            entry.unwrap_or_else(|e| panic!("cannot read bitcoind tarball entry: {:?}", e));
        if let Ok(file) = entry.path() {
            if is_bitcoind_entry(file.as_ref()) {
                // `false` means the entry's path escapes `destination` and was skipped.
                unpacked |= entry
                    .unpack_in(destination)
                    .unwrap_or_else(|e| panic!("cannot unpack bitcoind from tarball: {:?}", e));
            }
        }
    }
    assert!(unpacked, "bitcoind tarball has no bitcoind binary");
    // tar stops reading at its end-of-archive marker, so drain the rest: only at EOF
    // does GzDecoder check the CRC32/size trailer that catches a corrupted payload.
    std::io::copy(&mut archive.into_inner(), &mut std::io::sink())
        .unwrap_or_else(|e| panic!("bitcoind tarball failed its gzip integrity check: {:?}", e));
}

/// Windows releases are zip files. Extract only the bitcoind binary, keeping
/// the `bitcoin-<V>/bin/` layout the installer expects.
fn unpack_zip(zip_bytes: &[u8], destination: &Path) {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes))
        .unwrap_or_else(|e| panic!("cannot read bitcoind zip: {:?}", e));
    let mut unpacked = false;
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .unwrap_or_else(|e| panic!("cannot read bitcoind zip entry: {:?}", e));
        let Some(name) = entry.enclosed_name() else {
            continue;
        };
        if !is_bitcoind_entry(&name) {
            continue;
        }
        let out_path = destination.join(&name);
        if let Some(parent) = out_path.parent() {
            create_dir_all(parent).unwrap();
        }
        let mut output = File::create(&out_path)
            .unwrap_or_else(|e| panic!("cannot unpack bitcoind from zip: {:?}", e));
        std::io::copy(&mut entry, &mut output)
            .unwrap_or_else(|e| panic!("cannot unpack bitcoind from zip: {:?}", e));
        unpacked = true;
    }
    assert!(unpacked, "bitcoind zip has no bitcoind binary");
}

fn unpack_archive(bytes: &[u8], destination: &Path) {
    if bytes.starts_with(b"PK") {
        unpack_zip(bytes, destination);
    } else {
        unpack_tarball(bytes, destination);
    }
}

#[cfg(unix)]
fn ensure_bitcoind_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path)
        .unwrap_or_else(|e| panic!("cannot stat {}: {e}", path.display()))
        .permissions();
    permissions.set_mode(permissions.mode() | 0o755);
    fs::set_permissions(path, permissions)
        .unwrap_or_else(|e| panic!("cannot mark {} executable: {e}", path.display()));
}

#[cfg(not(unix))]
fn ensure_bitcoind_executable(_path: &Path) {}

/// Release tarball for this platform, or `None` when there is no gzipped
/// tarball to download for it.
fn get_bitcoind_filename(os: &str, arch: &str) -> Option<String> {
    match (os, arch) {
        ("macos", "aarch64") => Some(format!(
            "bitcoin-{BITCOIN_VERSION}-arm64-apple-darwin.tar.gz"
        )),
        ("macos", "x86_64") => Some(format!(
            "bitcoin-{BITCOIN_VERSION}-x86_64-apple-darwin.tar.gz"
        )),
        ("linux", "x86_64") => Some(format!("bitcoin-{BITCOIN_VERSION}-x86_64-linux-gnu.tar.gz")),
        ("linux", "aarch64") => Some(format!(
            "bitcoin-{BITCOIN_VERSION}-aarch64-linux-gnu.tar.gz"
        )),
        ("windows", "x86_64") => Some(format!("bitcoin-{BITCOIN_VERSION}-win64.zip")),
        _ => None,
    }
}

/// Install bitcoind into `bin/bitcoin-<V>`, unless another process got there first.
///
/// nextest runs each test in its own process, so several can find the install
/// missing at once. They take turns on a lock file, and the installer unpacks
/// into its own staging dir and renames the finished tree into place, so no
/// process ever sees an install from this function half-written.
fn install_bitcoind(bitcoin_bin_dir: &Path, os: &str, arch: &str) {
    create_dir_all(bitcoin_bin_dir).unwrap();
    let lock_path = bitcoin_bin_dir.join(".bitcoind-install.lock");
    let lock_file = File::create(&lock_path)
        .unwrap_or_else(|e| panic!("cannot create {}: {e}", lock_path.display()));
    // Held until `lock_file` drops at the end of this function.
    lock_file
        .lock()
        .unwrap_or_else(|e| panic!("cannot lock {}: {e}", lock_path.display()));

    let bitcoin_home = bitcoin_bin_dir.join(format!("bitcoin-{BITCOIN_VERSION}"));
    let installed = bitcoin_home.join("bin").join(bitcoind_binary_name());
    if installed.exists() {
        ensure_bitcoind_executable(&installed);
        return; // Installed by another process while this one waited.
    }

    let tarball_bytes = match env::var("BITCOIND_TARBALL_FILE") {
        Ok(path) => read_tarball_from_file(&path),
        Err(_) => {
            let download_filename = get_bitcoind_filename(os, arch).unwrap_or_else(|| {
                panic!(
                    "no bitcoind {} tarball to download for {}/{}; \
                     set BITCOIND_TARBALL_FILE to a bitcoin-{} .tar.gz for it",
                    BITCOIN_VERSION, os, arch, BITCOIN_VERSION
                )
            });
            let download_endpoint = env::var("BITCOIND_DOWNLOAD_ENDPOINT")
                .unwrap_or_else(|_| "http://170.75.166.88/bitcoin-binaries".to_owned());
            let url = format!("{download_endpoint}/{download_filename}");
            download_bitcoind_tarball(&url, 5)
        }
    };

    // Inside `bin/`, so the rename below stays on one filesystem.
    // Holding the lock means no other install is running, so every staging dir here
    // was left by an install that crashed or panicked; clear them all.
    for entry in fs::read_dir(bitcoin_bin_dir).unwrap() {
        let path = entry.unwrap().path();
        let stale = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(".bitcoind-staging-"));
        if stale {
            let _ = fs::remove_dir_all(&path);
        }
    }
    let staging = bitcoin_bin_dir.join(format!(".bitcoind-staging-{}", std::process::id()));
    create_dir_all(&staging).unwrap();
    unpack_archive(&tarball_bytes, &staging);

    let staged_home = staging.join(format!("bitcoin-{BITCOIN_VERSION}"));
    let staged_binary = staged_home.join("bin").join(bitcoind_binary_name());
    assert!(
        staged_binary.exists(),
        "bitcoind archive has no bitcoin-{}/bin/{}",
        BITCOIN_VERSION,
        bitcoind_binary_name()
    );

    ensure_bitcoind_executable(&staged_binary);
    if os == "macos" {
        std::process::Command::new("codesign")
            .arg("--sign")
            .arg("-")
            .arg(&staged_binary)
            .output()
            .expect("Failed to sign bitcoind binary");
    }

    // A crashed install from before this lock can leave `bitcoin-<V>` without
    // its binary, and the rename needs the target gone.
    if bitcoin_home.exists() {
        fs::remove_dir_all(&bitcoin_home).unwrap();
    }
    fs::rename(&staged_home, &bitcoin_home).unwrap_or_else(|e| {
        panic!(
            "cannot move {} to {}: {e}",
            staged_home.display(),
            bitcoin_home.display()
        )
    });
    fs::remove_dir_all(&staging).unwrap();
}

/// Binds RPC to 127.0.0.1 only, the address the `bitcoind` crate polls. By
/// default bitcoind also binds ::1 and keeps running when only the 127.0.0.1
/// bind fails (port taken), so the crate's readiness loop, which has no
/// timeout, polls forever. With one bind address a failed bind exits bitcoind,
/// and the crate and `init_bitcoind`'s callers retry on fresh ports.
pub(crate) const RPC_BIND_ARGS: &[&str] = &["-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1"];

/// The arguments `init_bitcoind` adds to the `bitcoind` crate defaults.
pub(crate) fn init_args(zmq_addr: &str) -> Vec<String> {
    let mut args = vec![
        "-txindex=1".to_string(), // txindex is must, or else wallet sync won't work.
        // Bitcoin Core 28 changed `getblockchaininfo`'s `warnings` field to an array of strings;
        // electrs 0.9.11 (used in the electrum-only test) still expects a string and falls over.
        // The deprecation flag restores the legacy single-string format.
        "-deprecatedrpc=warnings".to_string(),
    ];
    args.extend(RPC_BIND_ARGS.iter().map(|arg| arg.to_string()));
    args.push(format!("-zmqpubrawtx={}", zmq_addr));
    args.push(format!("-zmqpubrawblock={}", zmq_addr));
    args
}

/// Initiate the bitcoind backend. Fallible so the caller can retry on a fresh
/// ZMQ port: a released free-port pick can be sniped before bitcoind binds it.
pub(crate) fn init_bitcoind(
    datadir: &std::path::Path,
    zmq_addr: String,
) -> Result<BitcoinD, bitcoind::anyhow::Error> {
    let args = init_args(&zmq_addr);
    let mut conf = bitcoind::Conf::default();
    conf.args.extend(args.iter().map(String::as_str));
    // P2P always enabled — needed so electrs can attach via `--daemon-p2p-addr` in
    // electrum-only tests; harmless for tests that don't use electrs.
    conf.p2p = bitcoind::P2P::Yes;
    conf.staticdir = Some(datadir.join(".bitcoin"));
    log::info!("bitcoind datadir: {:?}", conf.staticdir.as_ref().unwrap());
    log::info!("bitcoind configuration: {:?}", conf.args);

    let exe_path = bitcoind_exe();

    log::info!("Executable path: {exe_path:?}");

    let bitcoind = BitcoinD::with_conf(exe_path, &conf)?;

    // Generate initial 101 blocks
    generate_blocks(&bitcoind, 101);
    log::info!("bitcoind initiated!!");

    Ok(bitcoind)
}

/// The pinned bitcoind binary, installed on first use, also exported as
/// `BITCOIND_EXE` for the `bitcoind` crate.
fn bitcoind_exe() -> String {
    let os = env::consts::OS;
    let arch = env::consts::ARCH;
    let current_dir: PathBuf = std::env::current_dir().expect("failed to read current dir");
    let bitcoin_bin_dir = current_dir.join("bin");
    let bitcoin_exe_home = bitcoin_bin_dir
        .join(format!("bitcoin-{BITCOIN_VERSION}"))
        .join("bin");

    let bitcoind_path = bitcoin_exe_home.join(bitcoind_binary_name());
    // Unlocked fast path: the binary only ever appears complete, by rename.
    if !bitcoind_path.exists() {
        install_bitcoind(&bitcoin_bin_dir, os, arch);
    } else {
        // A binary extracted by an older copy may already be on disk without
        // the execute bit. Re-applying it is a no-op on Windows.
        ensure_bitcoind_executable(&bitcoind_path);
    }

    env::set_var("BITCOIND_EXE", &bitcoind_path);

    bitcoind::exe_path().unwrap()
}

/// Generate Blocks in regtest node.
///
/// Panics if the chain never grows by `n`, so a node that cannot mine fails here
/// instead of surfacing later as an unrelated timeout.
pub(crate) fn generate_blocks(bitcoind: &BitcoinD, n: u64) {
    // One `generatetoaddress` per few blocks: a loaded node can take longer
    // than jsonrpc's 15 s read timeout to mine a long batch, and the client
    // then resends it, so the node mines the batch twice and overshoots the
    // height a test asked for. Short calls stay well inside the timeout.
    const MAX_BLOCKS_PER_CALL: u64 = 10;
    let mut remaining = n;
    while remaining > 0 {
        let chunk = remaining.min(MAX_BLOCKS_PER_CALL);
        generate_blocks_once(bitcoind, chunk);
        remaining -= chunk;
    }
}

fn generate_blocks_once(bitcoind: &BitcoinD, n: u64) {
    let before = bitcoind.client.get_block_count();
    let Err(e) = try_generate_blocks(bitcoind, n) else {
        return;
    };
    // An RPC error is not proof the blocks are missing: jsonrpc stops waiting after
    // a 15 s read timeout (resending once first) while a loaded node keeps mining,
    // and every such error prints as "Couldn't connect to host". Judge by height.
    let Ok(before) = before else {
        panic!("failed to generate {} blocks: {}", n, e);
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while std::time::Instant::now() < deadline {
        if bitcoind
            .client
            .get_block_count()
            .is_ok_and(|height| height >= before + n)
        {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    panic!("failed to generate {} blocks: {}", n, e);
}

/// [`generate_blocks`] that returns the RPC error instead of panicking, for
/// callers that must survive the node going away.
pub(crate) fn try_generate_blocks(
    bitcoind: &BitcoinD,
    n: u64,
) -> Result<(), bitcoind::bitcoincore_rpc::Error> {
    let mining_address = bitcoind
        .client
        .get_new_address(None, None)?
        .require_network(bitcoind::bitcoincore_rpc::bitcoin::Network::Regtest)
        .unwrap();
    bitcoind.client.generate_to_address(n, &mining_address)?;
    Ok(())
}

/// Send coins to a bitcoin address.
#[allow(dead_code)]
pub(crate) fn send_to_address(
    bitcoind: &BitcoinD,
    addrs: &bitcoin::Address,
    amount: bitcoin::Amount,
) -> bitcoin::Txid {
    bitcoind
        .client
        .send_to_address(addrs, amount, None, None, None, None, None, None)
        .unwrap()
}

/// Waits for a bitcoind that was sent `stop` to exit, so its datadir can be
/// deleted without the shutdown writing it back. Bitcoin Core deletes
/// `<datadir>/regtest/bitcoind.pid` as one of its last shutdown steps.
pub(crate) fn wait_for_bitcoind_exit(datadir: &Path, timeout: std::time::Duration) {
    let pid_file = datadir.join("regtest").join("bitcoind.pid");
    let start = std::time::Instant::now();
    while pid_file.exists() {
        if start.elapsed() > timeout {
            // Returning here used to leave the node running for the rest of
            // the session. Nothing else reaps it: a failing test keeps its
            // datadir deliberately, so there is no later cleanup pass, and
            // every survivor goes on competing for CPU, ports and disk with
            // the tests that follow — which is how one failure turns into a
            // run of unrelated timeouts.
            kill_bitcoind(&pid_file, timeout);
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    log::info!("bitcoind exited {:?} after stop", start.elapsed());
}

/// Kills the bitcoind recorded in `pid_file` after a graceful stop failed to
/// take effect.
///
/// Only ever used on a node this framework started, identified by the pid
/// file inside the datadir it owns, so there is no risk of signalling an
/// unrelated process.
fn kill_bitcoind(pid_file: &Path, waited: std::time::Duration) {
    let pid = std::fs::read_to_string(pid_file)
        .ok()
        .and_then(|text| text.trim().parse::<i32>().ok());
    let Some(pid) = pid else {
        log::warn!(
            "bitcoind still running after {:?} and its pid file is unreadable; \
             it has to be killed by hand",
            waited
        );
        return;
    };
    log::warn!("bitcoind (pid {pid}) ignored stop for {waited:?}; killing it");
    match std::process::Command::new("kill")
        .arg("-9")
        .arg(pid.to_string())
        .status()
    {
        Ok(status) if status.success() => {
            // Core never got to clean up, so the stale pid file would make a
            // later `wait_for_bitcoind_exit` on the same datadir spin for the
            // full timeout against a process that is already gone.
            let _ = std::fs::remove_file(pid_file);
            log::info!("bitcoind (pid {pid}) killed");
        }
        Ok(status) => log::warn!("killing bitcoind (pid {pid}) failed: {status}"),
        Err(e) => log::warn!("could not kill bitcoind (pid {pid}): {e}"),
    }
}

/// Starts bitcoind with `args` while the test holds its RPC port on
/// 127.0.0.1, as another process can between the `bitcoind` crate's free-port
/// pick and the bind, and checks that it exits on the failed RPC bind so the
/// crate retries on a fresh port. With the default binds it keeps running with
/// RPC on ::1 only, where the crate never looks, and this fails at the deadline.
#[cfg(test)]
pub(crate) fn assert_exits_when_rpc_port_taken(args: &[String]) {
    use std::{
        net::TcpListener,
        process::{Child, Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    /// Kills the node if the check fails before it exits on its own.
    struct KillOnDrop(Child);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let held = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc_port = held.local_addr().unwrap().port();
    let datadir = bitcoind::tempfile::tempdir().unwrap();

    let mut node = KillOnDrop(
        Command::new(bitcoind_exe())
            // The crate's defaults (-regtest, -fallbackfee), as the helpers add to them.
            .args(bitcoind::Conf::default().args)
            .arg(format!("-datadir={}", datadir.path().display()))
            .arg(format!("-rpcport={rpc_port}"))
            // No P2P listener, so only the RPC bind can fail.
            .arg("-listen=0")
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = node.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "bitcoind kept running with its RPC port taken"
        );
        thread::sleep(Duration::from_millis(100));
    };
    drop(held);

    assert!(!status.success(), "bitcoind exited cleanly: {}", status);
    let log = fs::read_to_string(datadir.path().join("regtest").join("debug.log")).unwrap();
    assert!(
        log.contains(&format!(
            "Binding RPC on address 127.0.0.1 port {rpc_port} failed"
        )),
        "bitcoind exited for another reason:\n{}",
        log
    );
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::{assert_exits_when_rpc_port_taken, init_args};

    #[test]
    fn init_bitcoind_exits_when_its_rpc_port_is_taken() {
        // A free port for ZMQ, so only the RPC bind can fail.
        let zmq_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        assert_exits_when_rpc_port_taken(&init_args(&format!("tcp://127.0.0.1:{zmq_port}")));
    }
}
