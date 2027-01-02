//! Tests the `taker` binary CLI functionality and wallet operations.
//! This test exercises the taker CLI commands: get-new-address, get-balances, list-utxo,
//! and send-to-address, verifying correct wallet behavior through the command-line interface.

use bitcoin::{address::NetworkChecked, Address, Amount};
use openswap::{protocol::common_messages::MakerToTakerMessage, wallet::Wallet};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use rustix::{
    fs::{open, Mode, OFlags},
    io::{fcntl_setfd, FdFlags},
    pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags},
    termios::{tcgetattr, tcsetattr, OptionalActions},
};
use zeroize::Zeroizing;

use serde_json::{json, Value};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::{fs::File, io::Write, process::Stdio};

use crate::test_framework::*;

use log::info;

/// Runs the `taker` binary against a node, with its data in the node's temp dir.
struct TakerCli<'n> {
    data_dir: PathBuf,
    node: &'n Node,
}

impl<'n> TakerCli<'n> {
    fn new(node: &'n Node) -> Self {
        TakerCli {
            data_dir: node.temp_dir().join("taker"),
            node,
        }
    }

    fn command(&self, wallet_name: &str) -> Command {
        let rpc = &self.node.bitcoind().params;
        let auth = fs::read_to_string(&rpc.cookie_file).expect("read the RPC cookie");
        let mut command = Command::new(env!("CARGO_BIN_EXE_taker"));
        command
            .current_dir(self.node.temp_dir())
            .arg("--data-directory")
            .arg(&self.data_dir)
            .args(["--ADDRESS:PORT", &rpc.rpc_socket.to_string()])
            .args(["--USER:PASSWORD", auth.trim_end()])
            .args(["--ZMQ", self.node.zmq_addr()])
            .args(["--WALLET", wallet_name]);
        command
    }

    fn run(&self, cmd: &[&str]) -> Output {
        self.command("test_wallet")
            .args(["--PASSWORD", "integration-test"])
            .args(cmd)
            .output()
            .expect("Failed to execute taker")
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn run_prompted(&self, wallet_name: &str, cmd: &[&str], passphrases: &[u8]) -> Output {
        let mut master = File::from(openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap());
        fcntl_setfd(&master, FdFlags::CLOEXEC).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = open(
            name.as_c_str(),
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        // The prompts use raw terminal input. Queue the test lines on the
        // terminal, with Ctrl-D in case the command asks for another line.
        let mut mode = tcgetattr(&slave).unwrap();
        mode.make_raw();
        tcsetattr(&slave, OptionalActions::Now, &mode).unwrap();
        master.write_all(passphrases).unwrap();
        master.write_all(b"\x04").unwrap();
        self.command(wallet_name)
            .args(cmd)
            .stdin(Stdio::from(slave))
            .output()
            .expect("Failed to execute taker")
    }

    // Execute a cli-command
    fn execute(&self, cmd: &[&str]) -> String {
        let output = self.run(cmd);

        // Capture the standard output and error from the command execution
        let mut value = output.stdout;
        let error = output.stderr;

        // Panic if there is any error output
        if !error.is_empty() {
            panic!("Error: {:?}", String::from_utf8(error).unwrap());
        }

        // Remove the `\n` at the end of the output
        value.pop();

        // Convert the output bytes to a UTF-8 string
        let output_string = std::str::from_utf8(&value).unwrap().to_string();

        output_string
    }
}

#[world_test(backend = BitcoindBackend)]
fn wallet_commands(node: &mut Node) {
    let taker_cli = TakerCli::new(node);
    info!("TakerCli initialized successfully");

    let bitcoind = node.bitcoind();

    info!("Funding taker with 3 UTXOs of 1 BTC each");
    // Fund the taker with 3 utxos of 1 BTC each.
    for i in 0..3 {
        let output = taker_cli.execute(&["get-new-address"]);
        if i == 0 {
            // The first call created the wallet. Its output is the address
            // alone, with none of the seed words.
            let wallet = Wallet::open_offline(
                &taker_cli.data_dir.join("wallets").join("test_wallet"),
                Zeroizing::new("integration-test".to_string()),
            )
            .unwrap();
            let phrase = wallet
                .get_wallet_mnemonic(Zeroizing::new("integration-test".to_string()))
                .unwrap()
                .words();
            assert_eq!(output.lines().count(), 1, "{output}");
            for word in phrase.split(' ') {
                assert!(!output.split_whitespace().any(|w| w == word));
            }
        }
        let taker_address = output.lines().last().unwrap();

        let taker_address: Address<NetworkChecked> =
            Address::from_str(taker_address).unwrap().assume_checked();

        send_to_address(bitcoind, &taker_address, Amount::ONE_BTC);
    }

    // Confirm balance
    generate_blocks(bitcoind, 10);

    info!("Verifying initial balance - expecting 3 BTC");
    // Assert that total_balance & seed_balance must be 3 BTC
    let balances = taker_cli.execute(&["get-balances"]);
    let balances = serde_json::from_str::<Value>(&balances).unwrap();

    assert_eq!("300000000", balances["regular"].to_string());
    assert_eq!("0", balances["swap"].to_string());
    assert_eq!("0", balances["contract"].to_string());
    assert_eq!("300000000", balances["spendable"].to_string());

    info!("Checking UTXO count - expecting 3 UTXOs");
    // Assert that total no of seed-utxos are 3.
    let all_utxos = taker_cli.execute(&["list-utxo"]);

    let no_of_seed_utxos = all_utxos.matches("addr").count();
    assert_eq!(3, no_of_seed_utxos);
    info!("Initial setup verification successful");

    info!("Testing internal transfer - 100,000 sats with fee rate 2");
    // Send 100,000 sats to a new address within the wallet.

    // Get new external address
    let new_address = taker_cli.execute(&["get-new-address"]);

    let _ = taker_cli.execute(&[
        "send-to-address",
        "-t",
        &new_address,
        "-a",
        "100000",
        "-f",
        "2",
    ]);

    generate_blocks(bitcoind, 10);

    info!("Verifying balance after transfer - expecting only fee deduction");
    // Assert the total_amount & seed_amount must be initial (balance - fee)
    let balances = taker_cli.execute(&["get-balances"]);
    let balances = serde_json::from_str::<Value>(&balances).unwrap();

    // Since the amount is sent back to our wallet, the transaction fee is deducted from the balance.
    assert_eq!("299999692", balances["regular"].to_string());
    assert_eq!("0", balances["swap"].to_string());
    assert_eq!("0", balances["contract"].to_string());
    assert_eq!("299999692", balances["spendable"].to_string());

    info!("Checking final UTXO count - expecting 4 UTXOs");
    // Assert that no of seed utxos are 4
    let all_utxos = taker_cli.execute(&["list-utxo"]);

    let no_of_seed_utxos = all_utxos.matches("addr").count();
    assert_eq!(4, no_of_seed_utxos);
    info!("Transfer verification successful");

    info!("Taker CLI test completed successfully!");
}

#[world_test(backend = BitcoindBackend)]
fn recovery_requires_an_existing_wallet(node: &mut Node) {
    let cli = TakerCli::new(node);
    let commands = [
        "recover",
        #[cfg(feature = "lightning-core")]
        "ln-recover",
    ];
    for command in commands {
        let output = cli.run(&[command]);
        assert!(
            !output.status.success(),
            "{} accepted a missing wallet",
            command
        );
        assert!(!cli.data_dir.join("wallets").exists());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains("no wallet at") && stderr.contains("test_wallet"),
            "{}",
            stderr
        );
    }

    // An existing wallet with no unfinished swaps is a successful no-op.
    cli.execute(&["get-new-address"]);
    for command in commands {
        let output = cli.run(&[command]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[world_test(backend = BitcoindBackend)]
fn backup_refuses_a_missing_wallet(node: &mut Node) {
    let taker_cli = TakerCli::new(node);
    let archive = node.temp_dir().join("test_wallet-backup.json");
    let previous_backup = b"previous backup";
    fs::write(&archive, previous_backup).unwrap();

    let output = taker_cli.run(&["backup"]);

    assert!(!output.status.success());
    let wallet_path = taker_cli.data_dir.join("wallets").join("test_wallet");
    assert!(!wallet_path.exists(), "backup created {:?}", wallet_path);
    assert_eq!(fs::read(&archive).unwrap(), previous_backup);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("no wallet at"), "{}", stderr);
    assert!(stderr.contains("test_wallet"), "{}", stderr);
}

/// Scripts read the exit status, so a proof that was not verified must fail.
#[world_test(backend = BitcoindBackend)]
fn verify_deniability_fails_without_a_proof(node: &mut Node) {
    let taker_cli = TakerCli::new(node);

    let output = taker_cli.run(&["verify-deniability", "--swap-id", "missing"]);

    assert!(!output.status.success(), "{:?}", output);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("no deniability proof found for swap missing"),
        "{}",
        stderr
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[world_test(backend = BitcoindBackend)]
fn backup_prompts_and_restores_an_existing_wallet(node: &mut Node) {
    let taker_cli = TakerCli::new(node);
    taker_cli.execute(&["get-new-address"]);

    let backup = taker_cli.run_prompted(
        "test_wallet",
        &["backup"],
        b"integration-test\nintegration-test\nbackup-test\n",
    );
    assert!(backup.status.success(), "{:?}", backup);
    let stdout = String::from_utf8(backup.stdout).unwrap();
    assert!(stdout.contains("Enter wallet passphrase: "), "{}", stdout);
    assert!(
        stdout.contains("Enter current wallet passphrase: "),
        "{}",
        stdout
    );

    let archive = "test_wallet-backup.json";
    let restored = taker_cli.run_prompted(
        "restored_wallet",
        &["restore", "--backup-file", archive],
        b"integration-test\nbackup-test\n",
    );
    assert!(restored.status.success(), "{:?}", restored);

    let seed = |name: &str| {
        let password = || Zeroizing::new("integration-test".to_string());
        let path = taker_cli.data_dir.join("wallets").join(name);
        Wallet::open_offline(&path, password())
            .unwrap()
            .get_wallet_mnemonic(password())
            .unwrap()
    };
    assert!(
        *seed("test_wallet").words() == *seed("restored_wallet").words(),
        "restored wallet has a different seed"
    );

    let password_file = node.temp_dir().join("wallet-password");
    fs::write(&password_file, b"integration-test\n").unwrap();
    let password_file = password_file.to_str().unwrap();
    for flags in [
        ["-p", "integration-test"],
        ["--password-file", password_file],
    ] {
        let backup = taker_cli.run_prompted(
            "test_wallet",
            &[flags[0], flags[1], "backup"],
            b"integration-test\nbackup-test\n",
        );
        assert!(backup.status.success(), "{:?}", backup);
        let stdout = String::from_utf8(backup.stdout).unwrap();
        assert!(!stdout.contains("Enter wallet passphrase: "), "{}", stdout);
        assert!(
            stdout.contains("Enter current wallet passphrase: "),
            "{}",
            stdout
        );
    }
}

/// `show-seed` is the only way to read the seed, so it must refuse a piped
/// stdout and a passphrase on argv, and leave the wallet file untouched.
#[world_test(backend = BitcoindBackend)]
fn show_seed_refuses_pipes_and_argv_passwords(node: &mut Node) {
    let taker_cli = TakerCli::new(node);
    taker_cli.execute(&["get-new-address"]);
    let data_dir = taker_cli.data_dir.to_str().unwrap();
    let wallet_file = taker_cli.data_dir.join("wallets").join("test_wallet");
    let before = fs::read(&wallet_file).unwrap();

    let refused = |bin: &str, args: &[&str], needle: &str| {
        let output = Command::new(bin).args(args).output().unwrap();
        assert!(!output.status.success(), "{:?}", args);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(needle), "{:?}: {}", args, stderr);
    };

    // Both binaries can read this wallet offline. A pipe is refused, and
    // neither argv passwords nor password files may authorize seed commands.
    let base = ["-d", data_dir, "-w", "test_wallet"];
    for bin in [env!("CARGO_BIN_EXE_taker"), env!("CARGO_BIN_EXE_makerd")] {
        let piped: Vec<&str> = base.iter().copied().chain(["show-seed"]).collect();
        refused(bin, &piped, "terminal");
        for command in ["show-seed", "attach-seed"] {
            for credential in [
                ["--PASSWORD", "integration-test"],
                ["--password-file", "must-not-be-read"],
            ] {
                let argv: Vec<&str> = base
                    .iter()
                    .copied()
                    .chain(credential)
                    .chain([command])
                    .collect();
                refused(bin, &argv, "command line");
            }
        }
    }

    assert_eq!(fs::read(&wallet_file).unwrap(), before);
}

/// The CLI is the only place a maker's standing is put into words, so a state
/// the binary stops printing would go unnoticed everywhere else.
#[world_test(backend = BitcoindBackend)]
fn taker_cli_shows_maker_states(node: &mut Node) {
    let taker_cli = TakerCli::new(node);

    // Creating the wallet also creates the directory the offerbook lives in.
    taker_cli.execute(&["get-new-address"]);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let banned_at = now - 3_600;
    // Recent enough that stale-maker pruning leaves it in the visible book.
    let failing_since = now - 7_200;

    // A ban keeps the maker's last offer even after its bond expires.
    let fixture = include_bytes!("../../fixtures/compat/v0.3.0/wire-maker-offer.cbor");
    let MakerToTakerMessage::Offer(offer) = serde_cbor::from_slice(fixture).unwrap() else {
        panic!("expected a maker offer")
    };
    let mut expired = json!(offer);
    expired["fidelity"]["bond"]["conf_height"] = json!(1);
    expired["fidelity"]["bond"]["lock_time"] = json!(100);

    // Seeded rather than earned: reaching these two states for real needs live
    // makers, which this binary-driven harness does not run.
    let offerbook = json!({
        "makers": [
            {
                "address": "127.0.0.1:6102",
                "fidelity_outpoint": null,
                "fidelity_expiry_height": 100,
                "offer": expired,
                "state": {
                    "Banned": {
                        "reason": "InvalidFidelityProof",
                        "recorded_at_ts": banned_at
                    }
                },
                "protocol": null,
                "last_offer_update_ts": null,
                "first_seen_ts": banned_at,
                "backend_retry_pending": false,
                "next_offer_check_ts": null
            },
            {
                "address": "127.0.0.1:6103",
                "fidelity_outpoint": null,
                "fidelity_expiry_height": null,
                "offer": null,
                "state": {
                    "Unavailable": {
                        "reason": "NoOfferResponse",
                        "since_ts": failing_since,
                        "last_attempt_ts": now,
                        "attempts": 7
                    }
                },
                "protocol": null,
                "last_offer_update_ts": null,
                "first_seen_ts": now,
                "backend_retry_pending": false,
                "next_offer_check_ts": null
            }
        ]
    });
    fs::write(
        taker_cli.data_dir.join("offerbook.json"),
        serde_json::to_string_pretty(&offerbook).unwrap(),
    )
    .unwrap();

    let output = taker_cli.execute(&["list-offers"]);
    info!("list-offers printed:\n{output}");

    assert!(output.contains("Value          : Expired"), "{}", output);

    // Exact ages: the seeded offsets are an hour and two hours, and the run
    // takes seconds, so nothing here can round to a different word.
    assert!(
        output.contains("Banned: an invalid fidelity proof (1 hour ago)"),
        "a ban must name its reason and how long ago, got:\n{}",
        output
    );
    assert!(
        output.contains("Unavailable: no answer to an offer poll (7 tries over 2 hours)"),
        "an unavailable maker must name its reason and the length of the run, got:\n{}",
        output
    );
    assert!(
        output.contains("good: 0, banned: 1, unavailable: 1 (total: 2)"),
        "the summary must count each state, got:\n{}",
        output
    );
}
