//! Reboot and crash recovery, both protocols.
//!
//! A restarted node knows its live swaps only from what it persisted. This
//! file proves each piece of that: funded swapcoins survive a maker reboot
//! using its wallet records, startup rebuilds every contract watch, a
//! crash inside the contract-acceptance window loses nothing, and a coin
//! claim that nothing on disk owns is freed.
//!
//! Route for the reboot case: Taker -> Maker1 (Normal) -> Maker2 (closes at
//! handover) -> Taker. Maker2 broadcasts its funding transaction and persists
//! unfinished swapcoins, then is restarted before idle recovery runs.
//! Startup recovery must not discard the committed swapcoins.

use bitcoind::bitcoincore_rpc::RpcApi;
use openswap::{
    maker::{start_server, MakerBehavior, MakerError, MakerServer},
    protocol::common_messages::ProtocolVersion,
    taker::{SwapParams, Taker, TakerBehavior},
    wallet::{AnyBlockchain, SwapRole, Wallet},
};

use crate::test_framework::*;

use log::info;
use std::{
    collections::HashSet,
    fs,
    net::TcpStream,
    sync::{atomic::Ordering::Relaxed, Arc},
    thread,
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// Waits for a recovery-only maker's own stop, the one `serve` takes once
/// nothing is left to recover, then checks it reported its setup error. A
/// stop by any other path, such as a test-only shutdown when a recovery
/// completes, never logs the line this waits for.
pub(crate) fn join_stopped_on_setup_error(
    log_path: &str,
    port: u16,
    server: JoinHandle<Result<(), MakerError>>,
    expected: &str,
) {
    wait_for_log(
        log_path,
        &format!("[{}] Recovery finished; stopping on the setup error", port),
        Duration::from_secs(300),
    );
    match server.join().unwrap() {
        Err(e) => assert!(
            format!("{:?}", e).contains(expected),
            "the maker stopped with another error: {:?}",
            e
        ),
        Ok(()) => panic!("a maker whose setup failed must report it once recovery is done"),
    }
}

/// How the victim maker comes back in [`run_reboot_recovery`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Restart {
    /// Ready to serve again: recovery runs alongside a normal startup.
    Serving,
    /// With its watcher stopped, so it starts recovery-only.
    WatcherDown,
    /// With fee settings no swap can pay, so it starts recovery-only.
    UnpriceableFees,
    /// With fidelity bond setup failing, so it starts recovery-only.
    BondSetupFails,
    /// With its bond set up but the liquidity check failing, so it starts
    /// recovery-only without announcing the bond.
    LiquidityCheckFails,
}

/// Test: maker reboot recovery preserves funded Taproot swapcoins. Maker2 funds
/// its contracts, then drops at private key handover before idle recovery runs.
/// Startup recovery keeps or hashlock-recovers the committed coins.
///
/// The coins come back via the hashlock path: the still-running taker sweeps
/// Maker2's outgoing contract, revealing the preimage on-chain; the restarted
/// maker's watchtower sees that spend and uses the preimage to sweep its
/// incoming contract from Maker1 — the same end state as a completed swap.
///
/// `watchtower_liveness` runs the same body with the maker's watcher stopped,
/// and `maker_restart_with_unpriceable_fees_still_recovers` with fee settings
/// that cannot price a swap. Both restart the maker recovery-only.
pub(crate) fn run_reboot_recovery(world: &mut World, params: SwapParams, restart: Restart) {
    world.mine(1);

    let summary = world
        .taker_mut()
        .prepare(params)
        .expect("Prepare should succeed");
    let swap_result = world.taker_mut().start(&summary.swap_id);
    assert!(
        swap_result.is_err(),
        "Swap should fail due to Maker2 closing at private key handover"
    );
    info!("Swap failed as expected: {:?}", swap_result.err().unwrap());

    let victim = &world.makers()[1];
    victim.sync();
    let before_outgoing = victim
        .inner()
        .wallet
        .read()
        .unwrap()
        .get_outgoing_swapcoins_count();
    let before_incoming = victim
        .inner()
        .wallet
        .read()
        .unwrap()
        .get_incoming_swapcoins_count();
    assert!(
        before_outgoing > 0,
        "victim maker should have unfinished outgoing swapcoins before reboot"
    );
    assert!(
        before_incoming > 0,
        "victim maker should have unfinished incoming swapcoins before reboot"
    );

    // The first init consumed the passphrase (`config.password.take()`), so
    // re-supply it to simulate the operator re-entering it on restart.
    let mut victim_config = victim.inner().config.clone();
    victim_config.password = Some("integration-test".to_string());
    info!(
        "Restarting Maker2 before idle recovery: incoming={}, outgoing={}",
        before_incoming, before_outgoing
    );

    world.shutdown_makers();

    // Only Maker2 comes back; the world now holds it alone.
    world.drop_makers();
    if restart == Restart::UnpriceableFees {
        // Each pct passes `check_fee_pcts`, but together no swap can be priced.
        victim_config.amount_relative_fee_pct = 50.0;
        victim_config.time_relative_fee_pct = 5.0;
    }
    let mut restarted_server = MakerServer::init(victim_config).unwrap();
    if restart == Restart::WatcherDown {
        restarted_server.behavior = MakerBehavior::StopWatcherOnStartup;
    }
    if restart == Restart::BondSetupFails {
        restarted_server.behavior = MakerBehavior::FailFidelitySetup;
    }
    if restart == Restart::LiquidityCheckFails {
        restarted_server.behavior = MakerBehavior::FailSwapLiquidityCheck;
    }
    // Where the restarted maker's log lines begin.
    let restart_mark = std::fs::metadata(world.taker_log_path()).map_or(0, |m| m.len()) as usize;
    let restarted_server = Arc::new(restarted_server);
    world.adopt_makers([Arc::clone(&restarted_server)]);
    // A maker whose setup fails reports the error once recovery is done, so
    // run it here to read that result; the harness expects every maker to
    // end cleanly.
    let setup_fails = matches!(
        restart,
        Restart::UnpriceableFees | Restart::BondSetupFails | Restart::LiquidityCheckFails
    );
    let failing_maker = if setup_fails {
        Some(thread::spawn(move || start_server(restarted_server)))
    } else {
        world.spawn_makers();
        None
    };

    // Recovery takes longer under parallel load; wait for the markers instead
    // of asserting at a fixed wall-clock point.
    if restart == Restart::Serving {
        world.wait_for_makers_setup(120);
        let restarted = world.makers()[0].inner();
        // The control for the recovery-only cases, which check these lines are
        // absent after `restart_mark`: a maker that set up does log them there.
        let port = restarted.config.network_port;
        for line in [
            format!("[{}] Spawning nostr background task", port),
            format!("[{}] Fidelity bond renewal loop started", port),
        ] {
            wait_until!(
                Duration::from_secs(120),
                every Duration::from_secs(1),
                "the restarted maker to log its bond announce and renewal",
                std::fs::read_to_string(world.taker_log_path()).unwrap()[restart_mark..]
                    .contains(&line)
            );
        }
        wait_logged!(
            world,
            "Incomplete swaps detected on startup",
            Duration::from_secs(120)
        );
        wait_logged!(world, "recover_from_swap started", Duration::from_secs(120));
        wait_logged!(
            world,
            &format!(
                "[{}] Recovered {} incoming swapcoins via hashlock",
                restarted.config.network_port, before_incoming
            ),
            Duration::from_secs(120)
        );
        // The sweep log precedes the atomic cleanup; wait for both sides to finish.
        wait_until!(
            Duration::from_secs(120),
            every Duration::from_secs(2),
            "reboot recovery to finish cleanup",
            {
                let wallet = restarted.wallet.read().unwrap();
                wallet.get_incoming_swapcoins_count() == 0
                    && wallet.get_outgoing_swapcoins_count() == 0
            }
        );

        world.shutdown_makers();
        let wallet = world.makers()[0].inner().wallet.read().unwrap();
        assert!(
            wallet.swap_reports().recovery.iter().any(|report| {
                report.swap_id == summary.swap_id
                    && report.recovery_type == "hashlock"
                    && report.recovery_txids.len() == before_incoming
            }),
            "maker reboot recovery must record the incoming hashlock claims"
        );
    } else {
        let restarted = world.makers()[0].inner();
        wait_logged!(
            world,
            "Incomplete swaps detected on startup",
            Duration::from_secs(120)
        );
        if restart == Restart::UnpriceableFees {
            wait_logged!(
                world,
                "recovery-only mode: no fidelity bond and no new swaps",
                Duration::from_secs(120)
            );
        }
        if matches!(
            restart,
            Restart::BondSetupFails | Restart::LiquidityCheckFails
        ) {
            wait_logged!(
                world,
                "recovery-only mode: not ready for new swaps",
                Duration::from_secs(120)
            );
        }
        assert!(
            TcpStream::connect(("127.0.0.1", restarted.config.network_port)).is_err(),
            "recovery-only maker must not accept swap connections"
        );
        wait_logged!(
            world,
            &format!(
                "[{}] Recovered {} incoming swapcoins via hashlock",
                restarted.config.network_port, before_incoming
            ),
            Duration::from_secs(120)
        );
        assert!(!restarted.is_setup_complete.load(Relaxed));
        let port = restarted.config.network_port;
        // The recovery-only maker exits on its own once recovery is done.
        if let Some(failing_maker) = failing_maker {
            // Its own stop, once nothing is left to recover: test builds no
            // longer end this maker when its recovery completes.
            wait_logged!(
                world,
                &format!("[{}] Recovery finished; stopping on the setup error", port),
                Duration::from_secs(120)
            );
            let expected = match restart {
                Restart::UnpriceableFees => "Fee settings cannot price a minimum swap amount",
                Restart::BondSetupFails => "fidelity bond setup failed",
                _ => "swap liquidity check failed",
            };
            match failing_maker.join().unwrap() {
                Err(e) => assert!(
                    format!("{:?}", e).contains(expected),
                    "the maker stopped with another error: {:?}",
                    e
                ),
                Ok(()) => panic!("a maker whose setup failed must report it once recovery is done"),
            }
            let log = std::fs::read_to_string(world.taker_log_path()).unwrap();
            let since_restart = &log[restart_mark..];
            let announcing = format!("[{}] Spawning nostr background task", port);
            assert!(
                !since_restart.contains(&announcing),
                "a recovery-only maker must not announce its bond"
            );
            let renewing = format!("[{}] Fidelity bond renewal loop started", port);
            assert!(
                !since_restart.contains(&renewing),
                "a recovery-only maker must not renew its bond"
            );
        } else {
            world.join_makers();
        }

        let wallet = world.makers()[0].inner().wallet.read().unwrap();
        assert_eq!(
            wallet.get_incoming_swapcoins_count(),
            0,
            "restarted maker did not sweep its incoming contracts"
        );
        assert_eq!(
            wallet.get_outgoing_swapcoins_count(),
            0,
            "restarted maker did not clean up its spent outgoing contracts"
        );
    }
}

#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, CloseAtPrivateKeyHandover],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120)],
    swap(protocol = Taproot, sats = 500_000, makers = 2, tx_count = 3),
)]
fn taproot_maker_reboot_preserves_funded_swapcoins(world: &mut World, params: SwapParams) {
    run_reboot_recovery(world, params, Restart::Serving);
}

/// Test: a maker restarted with fee settings no swap can pay still recovers
/// the funded swap it left behind. It must not fail startup, which would
/// shut down the recovery it had just started; it serves recovery-only.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, CloseAtPrivateKeyHandover],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120)],
    swap(protocol = Taproot, sats = 500_000, makers = 2, tx_count = 3),
)]
fn maker_restart_with_unpriceable_fees_still_recovers(world: &mut World, params: SwapParams) {
    run_reboot_recovery(world, params, Restart::UnpriceableFees);
}

/// Test: a maker whose fidelity bond setup fails on restart still recovers the
/// funded swap it left behind. The failure comes after recovery has started,
/// so failing startup would shut that recovery down; it serves recovery-only.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, CloseAtPrivateKeyHandover],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120)],
    swap(protocol = Taproot, sats = 500_000, makers = 2, tx_count = 3),
)]
fn maker_restart_with_failing_bond_setup_still_recovers(world: &mut World, params: SwapParams) {
    run_reboot_recovery(world, params, Restart::BondSetupFails);
}

/// Test: a maker whose bond is set up on restart but whose liquidity check
/// fails still recovers its funded swap, and never announces the bond it
/// cannot serve swaps for.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, CloseAtPrivateKeyHandover],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120)],
    swap(protocol = Taproot, sats = 500_000, makers = 2, tx_count = 3),
)]
fn maker_restart_with_failing_liquidity_check_still_recovers(
    world: &mut World,
    params: SwapParams,
) {
    run_reboot_recovery(world, params, Restart::LiquidityCheckFails);
}

/// Test: everyone in the route crashes with funding on chain, then each restarts
/// with an empty watcher and claims its money back through the hashlock cascade.
///
/// The watcher registry is memory-only, so every restart begins with nothing
/// watched. Each party has to re-arm its live contracts from the wallet — on Core
/// by reading blocks back, on Electrum through the per-script history replay —
/// and recover unprompted at startup. Nothing here is triggered by the test.
///
/// The makers are the load-bearing part: only the taker already knows the
/// preimage. Each maker has to read it off the chain, so a missed rebuild costs
/// that maker its incoming amount.
///
/// ```text
/// t=0   funding is on chain; the taker drops without recovering, and neither
///       maker runs its idle recovery -> all three hold unclaimed contracts
/// t~2s  kill all three; every watcher is now gone
/// t~10s restart the taker -> rebuild -> claims via hashlock, which is what
///       first puts the preimage on chain
/// t~20s restart both makers -> rebuild -> each reads the preimage revealed by
///       the party downstream and claims via hashlock in turn
/// ```
#[world_test(
    // All three die holding unclaimed contracts, none of them recovering in
    // process, so only the restarts can settle anything.
    maker_behaviors = [CrashBeforeRecovery, CrashBeforeRecovery],
    takers = [crash_behavior],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120)],
    swap(protocol = protocol, sats = 500_000, makers = 2, tx_count = 3),
    cases = [
        taproot_restart_rebuilds_watches(
            backend = BitcoindBackend,
            protocol = ProtocolVersion::Taproot,
            crash_behavior = TakerBehavior::CrashBeforeRecovery,
        ),
        legacy_electrum_restart_rebuilds_watches(
            backend = ElectrumBackend,
            protocol = ProtocolVersion::Legacy,
            crash_behavior = TakerBehavior::CrashBeforeRecovery,
        ),
        // The taker dies right after the contract exchange — before the old code
        // ever persisted what it was owed. The pre-restart `incoming count > 0`
        // assertion is the proof: red without acceptance-time persistence, green
        // with it.
        taproot_crash_after_contract_exchange(
            backend = BitcoindBackend,
            protocol = ProtocolVersion::Taproot,
            crash_behavior = TakerBehavior::CrashAfterContractExchange,
        ),
        legacy_electrum_crash_after_contract_exchange(
            backend = ElectrumBackend,
            protocol = ProtocolVersion::Legacy,
            crash_behavior = TakerBehavior::CrashAfterContractExchange,
        ),
    ],
)]
fn run_restart_rebuilds_watches(world: &mut World, params: SwapParams) {
    world.mine(1);

    let summary = world
        .taker_mut()
        .prepare(params)
        .expect("Prepare should succeed");
    let swap_result = world.taker_mut().start(&summary.swap_id);
    assert!(
        swap_result.is_err(),
        "Swap should fail because the taker crashes before finalization"
    );
    info!("Swap failed as expected: {:?}", swap_result.err().unwrap());

    // All three are left holding unclaimed contracts, and none of them recovers
    // in process. That holds by construction, not by timing.
    world.taker().sync();
    assert!(
        world
            .taker()
            .inner()
            .get_wallet()
            .read()
            .unwrap()
            .get_incoming_swapcoins_count()
            > 0,
        "taker should still hold an incoming contract before the restart"
    );
    // The first init consumed the passphrases (`config.password.take()`), so
    // re-supply them to simulate the operator re-entering them on restart.
    let mut taker_config = world.taker().inner().config().clone();
    taker_config.password = Some("integration-test".to_string());
    let is_electrum = world
        .taker()
        .inner()
        .get_wallet()
        .read()
        .unwrap()
        .is_electrum();

    let mut maker_configs = Vec::new();
    for (i, maker) in world.makers().iter().enumerate() {
        maker.sync();
        assert!(
            maker
                .inner()
                .wallet
                .read()
                .unwrap()
                .get_incoming_swapcoins_count()
                > 0,
            "maker {} should still hold an incoming contract before the restart",
            i
        );
        let mut config = maker.inner().config.clone();
        config.password = Some("integration-test".to_string());
        maker_configs.push(config);
    }

    // Freeze the chain here. Left running, the miner races past every refund
    // deadline and each party takes the cheaper timelock refund instead of
    // waiting to learn the preimage — the cascade would never happen.
    world.framework().set_block_gen_paused(true);

    // Dropping the taker and stopping the makers leaves every watcher empty, so
    // each restart has to rebuild from its own wallet.
    world.drop_takers();
    world.shutdown_makers();
    world.drop_makers();

    // The claims still need confirmations, so mine by hand — slowly enough that
    // no timelock matures while the cascade runs.
    let mining = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let slow_miner = {
        let mining = mining.clone();
        let tf = world.framework().clone();
        thread::spawn(move || {
            while mining.load(Relaxed) {
                thread::sleep(Duration::from_secs(5));
                generate_blocks(&tf.bitcoind, 1);
            }
        })
    };

    let log_path = world.taker_log_path();

    // Recovery derives all saved incoming coins from the wallet.
    // ---- The taker restarts first: its sweep is what puts the preimage on chain.
    let taker_offset = log_mark(&world);
    info!("Restarting the taker with an empty watcher...");
    world.adopt_taker(Taker::init(taker_config).expect("taker restart should succeed"));

    if !is_electrum {
        // Core has no per-script history, so it must read the blocks back.
        wait_for_log(&log_path, "Rescanning blocks", Duration::from_secs(120));
    }
    assert_log!(world, since taker_offset; {
        // The restarted taker rebuilt its watches from the wallet.
        has "Rebuilding",
        // Startup recovery finishes inside `Taker::init`, so there is nothing to
        // wait for. Its hashlock spend is what first puts the preimage on chain.
        has "hashlock",
    });

    world.taker().sync();
    assert_eq!(
        world
            .taker()
            .inner()
            .get_wallet()
            .read()
            .unwrap()
            .get_incoming_swapcoins_count(),
        0,
        "restarted taker still holds an incoming contract"
    );
    // Its outgoing contract stays open on purpose — Maker1 is the one who takes
    // it, with the preimage the sweep above just published.

    // ---- Now both makers. The preimage is on chain; only a rebuilt watch sees
    // it, and each maker's own claim reveals it to the one upstream.
    let maker_offset = log_mark(&world);
    info!("Restarting both makers with empty watchers...");
    world.adopt_makers(
        maker_configs
            .into_iter()
            .map(|cfg| Arc::new(MakerServer::init(cfg).expect("maker restart should succeed"))),
    );
    world.start_makers_without_sync(120);

    // Each maker must claim its *incoming* side with the preimage. A bare
    // "Recovered" also matches the outgoing timelock line, which proves nothing.
    // The claim line can report a partial sweep (a contract still in the
    // mempool is swept on a later pass), so also wait, with the miner still
    // running, until every incoming contract is swept and confirmed.
    for maker in world.makers() {
        let port = maker.inner().config.network_port;
        let claimed = format!("[{port}] Recovered");
        wait_until!(
            Duration::from_secs(300),
            every Duration::from_secs(5),
            format!(
                "maker {} to claim all its incoming contracts with the preimage",
                port
            ),
            std::fs::read_to_string(&log_path)
                .unwrap_or_default()
                .lines()
                .any(|l| l.contains(&claimed) && l.contains("incoming swapcoins via hashlock"))
                && maker
                    .inner()
                    .wallet
                    .read()
                    .unwrap()
                    .get_incoming_swapcoins_count()
                    == 0
        );
    }
    assert_log!(world, since maker_offset; {
        // The restarted makers rebuilt their watches from the wallet.
        has "Rebuilding",
    });

    // Every claim is in. Let the chain run again so the spends bury.
    mining.store(false, Relaxed);
    slow_miner.join().unwrap();
    world.framework().set_block_gen_paused(false);
    world.mine(2);

    for maker in world.makers() {
        maker.sync();
        let balances = maker.balances();
        let port = maker.inner().config.network_port;
        info!(
            "Restarted maker {} balances: regular: {}, swap: {}, contract: {}",
            port, balances.regular, balances.swap, balances.contract,
        );
        assert_eq!(
            maker
                .inner()
                .wallet
                .read()
                .unwrap()
                .get_incoming_swapcoins_count(),
            0,
            "maker {} still holds an incoming contract",
            port
        );
    }

    // Maker1 took the taker's outgoing contract with the preimage, so nothing is
    // left locked on the taker's side either: the restarted taker (adopted
    // into the world) left no contract unresolved.
    world.taker().sync();
    assert_balances!(world; { taker: { contract: 0 } });
}

/// Test: a maker learns the preimage only after its sender refunded it.
///
/// ```text
/// t=0   funding on chain; the taker drops without recovering, Maker2 never
///       runs its recovery, Maker1 recovers normally
/// t~2m  Maker1 refunds its outgoing: Maker2's incoming is gone
/// then  the taker restarts and claims by hashlock: the preimage is on chain
/// then  Maker2 restarts and reads it, but its incoming can never be swept
/// ```
///
/// Maker2 must still finish the swap instead of retrying the sweep forever. The
/// wallet becomes empty only when the recovery cleanup is saved.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, CrashBeforeRecovery],
    takers = [CrashBeforeRecovery],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120)],
    swap(protocol = Taproot, sats = 500_000, makers = 2, tx_count = 3),
)]
fn taproot_maker_finishes_when_its_incoming_was_refunded(world: &mut World, params: SwapParams) {
    world.mine(1);

    let summary = world
        .taker_mut()
        .prepare(params)
        .expect("Prepare should succeed");
    assert!(
        world.taker_mut().start(&summary.swap_id).is_err(),
        "Swap should fail because the taker crashes before finalization"
    );

    let mut taker_config = world.taker().inner().config().clone();
    taker_config.password = Some("integration-test".to_string());

    info!("Waiting for Maker1 to refund Maker2's incoming...");
    wait_until!(
        Duration::from_secs(400),
        every Duration::from_secs(2),
        "Maker1 to refund its outgoing",
        world.makers()[0]
            .inner()
            .wallet
            .read()
            .unwrap()
            .get_outgoing_swapcoins_count()
            == 0
    );

    // The taker's claim is what first puts the preimage on chain.
    world.drop_takers();
    world.adopt_taker(Taker::init(taker_config).expect("taker restart should succeed"));
    wait_until!(
        Duration::from_secs(120),
        every Duration::from_secs(2),
        "the restarted taker to claim its incoming by hashlock",
        world
            .taker()
            .inner()
            .get_wallet()
            .read()
            .unwrap()
            .get_incoming_swapcoins_count()
            == 0
    );

    let mut victim_config = world.makers()[1].inner().config.clone();
    victim_config.password = Some("integration-test".to_string());
    // Only Maker2 stops; Maker1 keeps running.
    world.shutdown_maker(1);

    info!("Restarting Maker2 after the preimage reached the chain...");
    let restarted = Arc::new(MakerServer::init(victim_config).expect("maker restart"));
    let restarted_thread = {
        let maker_clone = restarted.clone();
        thread::spawn(move || {
            start_server(maker_clone).unwrap();
        })
    };
    wait_for_makers_setup(std::slice::from_ref(&restarted), 120);

    // Not cleaned up in time means Maker2 kept retrying a sweep of an incoming
    // its sender refunded.
    wait_until!(
        Duration::from_secs(180),
        every Duration::from_secs(2),
        "Maker2 to finish the swap whose incoming its sender refunded",
        {
            let wallet = restarted.wallet.read().unwrap();
            wallet.get_incoming_swapcoins_count() == 0
                && wallet.get_outgoing_swapcoins_count() == 0
        }
    );

    restarted.shutdown.store(true, Relaxed);
    restarted_thread.join().unwrap();
}

/// Test: a maker whose bond setup fails on restart still refunds by timelock,
/// then stops with the setup error.
///
/// As in [`taproot_maker_finishes_when_its_incoming_was_refunded`], Maker2
/// crashes before recovery and Maker1 refunds Maker2's incoming. The taker
/// never comes back, so no preimage reaches the chain: the restarted Maker2
/// has only its timelock refund left, and its incoming is the sender's.
/// Its reboot recovery ends on the timelock path, and only then may the maker
/// stop on the setup error.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, CrashBeforeRecovery],
    takers = [CrashBeforeRecovery],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120)],
    swap(protocol = Taproot, sats = 500_000, makers = 2, tx_count = 3),
)]
fn setup_failed_maker_stops_after_its_timelock_recovery(world: &mut World, params: SwapParams) {
    world.mine(1);

    let summary = world
        .taker_mut()
        .prepare(params)
        .expect("Prepare should succeed");
    assert!(
        world.taker_mut().start(&summary.swap_id).is_err(),
        "Swap should fail because the taker crashes before finalization"
    );

    wait_until!(
        Duration::from_secs(400),
        every Duration::from_secs(2),
        "Maker1 to refund its outgoing",
        world.makers()[0]
            .inner()
            .wallet
            .read()
            .unwrap()
            .get_outgoing_swapcoins_count()
            == 0
    );

    let mut victim_config = world.makers()[1].inner().config.clone();
    victim_config.password = Some("integration-test".to_string());
    world.shutdown_maker(1);

    let mut restarted = MakerServer::init(victim_config).expect("maker restart");
    restarted.behavior = MakerBehavior::FailFidelitySetup;
    let port = restarted.config.network_port;
    let restarted = Arc::new(restarted);
    let server = {
        let maker = Arc::clone(&restarted);
        thread::spawn(move || start_server(maker))
    };

    wait_logged!(
        world,
        &format!("[{}] Recovered", port),
        Duration::from_secs(180)
    );
    join_stopped_on_setup_error(
        &world.taker_log_path(),
        port,
        server,
        "fidelity bond setup failed",
    );
    assert_log!(world; {
        has format!("[{}] Timelock expired at", port),
    });
    let wallet = restarted.wallet.read().unwrap();
    assert_eq!(wallet.get_incoming_swapcoins_count(), 0);
    assert_eq!(wallet.get_outgoing_swapcoins_count(), 0);
}

/// Test: a maker restarts with an incoming its own hashlock sweep already spent.
///
/// ```text
/// t=0   funding on chain; the taker drops before finalizing, so Maker2 holds
///       its incoming with no preimage and no handed-over key; its wallet is
///       copied here
/// then  the taker restarts and claims by hashlock; Maker2 learns the
///       preimage, sweeps its incoming and finishes
/// then  Maker2 restarts on the copy: a crash between the sweep and its cleanup
/// then  Maker2 restarts on its settled wallet, keeping the sweep report
/// ```
///
/// Maker2 must settle the swap from its confirmed sweep instead of retrying a
/// sweep with nothing left to spend. Both restarts must retain that sweep
/// exactly once in the wallet's recovery reports.
#[world_test(
    maker_behaviors = [Normal, Normal],
    takers = [CrashBeforeRecovery],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120)],
    swap(protocol = protocol, sats = 500_000, makers = 2, tx_count = 3),
    cases = [
        taproot_maker_settles_an_incoming_its_own_sweep_spent(
            backend = BitcoindBackend,
            protocol = ProtocolVersion::Taproot,
        ),
        /// A Legacy hashlock sweep spends the contract output too, and on
        /// Electrum the settling spend is read from the indexer.
        legacy_electrum_maker_settles_an_incoming_its_own_sweep_spent(
            backend = ElectrumBackend,
            protocol = ProtocolVersion::Legacy,
        ),
    ],
)]
fn run_maker_settles_an_incoming_its_own_sweep_spent(world: &mut World, params: SwapParams) {
    world.mine(1);
    world.framework().wait_for_electrs_tip();

    let summary = world
        .taker_mut()
        .prepare(params)
        .expect("Prepare should succeed");
    assert!(
        world.taker_mut().start(&summary.swap_id).is_err(),
        "Swap should fail because the taker crashes before finalization"
    );

    let mut taker_config = world.taker().inner().config().clone();
    taker_config.password = Some("integration-test".to_string());

    // Nobody knows the preimage yet, so Maker2 has built no sweep. Hold the
    // wallet lock so no save lands mid-copy.
    let victim = world.makers()[1].inner().clone();
    let mut victim_config = victim.config.clone();
    victim_config.password = Some("integration-test".to_string());
    let wallet_path = victim_config
        .data_dir
        .join("wallets")
        .join(&victim_config.wallet_name);
    let snapshot = victim_config.data_dir.join("wallet-before-sweep");
    let before_incoming = {
        let wallet = victim.wallet.read().unwrap();
        assert!(wallet.get_incoming_swapcoins_count() > 0);
        assert!(wallet.get_outgoing_swapcoins_count() > 0);
        fs::copy(&wallet_path, &snapshot).unwrap();
        wallet.get_incoming_swapcoins_count()
    };

    // The taker's claim puts the preimage on chain, and Maker2 sweeps by it.
    world.drop_takers();
    world.adopt_taker(Taker::init(taker_config).expect("taker restart should succeed"));
    let recovery_txids = |maker: &MakerServer| {
        maker
            .wallet
            .read()
            .unwrap()
            .swap_reports()
            .recovery
            .into_iter()
            .filter(|report| {
                report.swap_id == summary.swap_id
                    && report.role == SwapRole::Maker
                    && report.recovery_type == "hashlock"
            })
            .flat_map(|report| report.recovery_txids)
            .collect::<Vec<_>>()
    };
    wait_until!(
        Duration::from_secs(300),
        every Duration::from_secs(2),
        "Maker2 to sweep its incoming by hashlock",
        {
            let wallet = victim.wallet.read().unwrap();
            wallet.get_incoming_swapcoins_count() == 0
                && wallet.get_outgoing_swapcoins_count() == 0
        }
    );
    let mut sweeps = recovery_txids(&victim);
    sweeps.sort();
    assert_eq!(
        sweeps.len(),
        before_incoming,
        "Maker2 must record a hashlock sweep for every incoming contract"
    );
    assert!(
        sweeps.windows(2).all(|pair| pair[0] != pair[1]),
        "Maker2 recorded a hashlock sweep more than once"
    );
    // Test builds stop a maker once its recovery is done.
    world.shutdown_maker(1);
    let settled_snapshot = victim_config.data_dir.join("wallet-after-sweep");
    fs::copy(&wallet_path, &settled_snapshot).unwrap();
    drop(victim);

    // #1137 saves recovery reports and coin removal atomically. A retained
    // report alongside stale coins is no longer a possible crash state; test
    // both the pre-cleanup wallet and an idempotent settled-wallet restart.
    for wallet_snapshot in [&snapshot, &settled_snapshot] {
        info!("Restarting Maker2 on {}", wallet_snapshot.display());
        fs::copy(wallet_snapshot, &wallet_path).unwrap();

        let restarted = Arc::new(MakerServer::init(victim_config.clone()).expect("maker restart"));
        let restarted_thread = {
            let maker_clone = restarted.clone();
            thread::spawn(move || {
                start_server(maker_clone).unwrap();
            })
        };

        if wallet_snapshot == &settled_snapshot {
            // An already empty wallet must still run startup before we check
            // that it kept the reports without recording the sweeps again.
            wait_for_makers_setup(std::slice::from_ref(&restarted), 120);
        }

        // Coin removal and the recovery report share one wallet save, so an
        // empty wallet replaces the old tracker's CleanedUp phase check.
        wait_until!(
            Duration::from_secs(180),
            every Duration::from_secs(2),
            "Maker2 to stop retrying a sweep of an incoming it already swept",
            {
                let wallet = restarted.wallet.read().unwrap();
                wallet.get_incoming_swapcoins_count() == 0
                    && wallet.get_outgoing_swapcoins_count() == 0
            }
        );
        restarted.shutdown.store(true, Relaxed);
        restarted_thread.join().unwrap();

        let mut recorded_sweeps = recovery_txids(&restarted);
        recorded_sweeps.sort();
        assert_eq!(
            recorded_sweeps, sweeps,
            "the wallet reports must name each confirmed sweep, once"
        );
    }
}

/// A maker that reserved inputs for a funding it never sent must still hold
/// them after a restart: that funding can still reach the network, and handing
/// those inputs to another swap would invite a conflicting transaction.
///
/// Route: Taker -> Maker1 (Normal) -> Maker2 (skips its funding broadcast and
/// saves the write-ahead commitment). Maker2 must keep what it reserved.
#[world_test(
    maker_behaviors = [Normal, SkipFundingBroadcast],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120)],
    swap(protocol = Taproot, sats = 500_000, makers = 2, tx_count = 3),
    cases = [
        reservations_survive_a_maker_restart(backend = BitcoindBackend),
        /// Same restart on Electrum: the victim's startup recovery reads the indexer,
        /// not its own node, before it may free a reserved input.
        reservations_survive_a_maker_restart_electrum(backend = ElectrumBackend),
    ],
)]
fn run_reservations_survive_restart(world: &mut World, params: SwapParams) {
    world.mine(1);
    world.framework().wait_for_electrs_tip();

    let summary = world
        .taker_mut()
        .prepare(params)
        .expect("Prepare should succeed");
    let swap_result = world.taker_mut().start(&summary.swap_id);
    assert!(
        swap_result.is_err(),
        "Swap should fail: Maker2 skips its funding broadcast"
    );

    let victim = world.makers()[1].inner();
    let before = victim.reserved_inputs().unwrap();
    assert!(
        before > 0,
        "Maker2 must reserve the inputs of the funding it planned"
    );
    info!("Maker2 holds {} reserved inputs before restart", before);

    // The first init consumed the passphrase, so re-supply it as an operator
    // would on restart.
    let mut victim_config = victim.config.clone();
    victim_config.password = Some("integration-test".to_string());

    world.shutdown_makers();
    world.drop_makers();

    // The marker must come from the restarted maker: the first Maker2's idle
    // recovery can log it before the restart, so only scan past this offset.
    let log_path = world.taker_log_path();
    let log_offset = log_mark(&log_path);

    // Init only reloads state; `start_server` is what runs startup recovery.
    // The reservation has to survive that too, or a maker could reuse an input
    // from a funding transaction that can still be broadcast.
    world.adopt_makers([Arc::new(MakerServer::init(victim_config).unwrap())]);
    world.start_makers_without_sync(120);
    // Startup recovery runs on its own thread, past is_setup_complete: wait
    // until it has started on the unfinished swap before reading the
    // reservation count, or the assertion can pass without recovery running.
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_millis(500),
        "restart recovery to start on the unfinished swap",
        std::fs::read_to_string(&log_path)
            .unwrap_or_default()
            .get(log_offset as usize..)
            .is_some_and(|tail| tail.contains("recover_from_swap started"))
    );

    let after = world.makers()[0].inner().reserved_inputs().unwrap();
    assert_eq!(
        after, before,
        "startup recovery must not free inputs the planned funding can still spend"
    );

    // Absence from the chain never frees a committed transaction's inputs.
    let restarted = world.makers()[0].inner();
    let wallet = restarted.wallet.read().unwrap();
    assert!(wallet.get_outgoing_swapcoins_count() > 0);
    drop(wallet);
    assert_eq!(restarted.reserved_inputs().unwrap(), before);
}

/// A maker restarted inside the grace after its first Legacy funding send
/// failed still holds the inputs, then frees them when the grace ends,
/// counted from its funding claim, not the restart. The keys stay.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [FailFirstBroadcast],
    takers = [CrashBeforeRecovery],
    setup = [fund_taker_default(3), fund_makers_default(), spawn_ready_makers_and_mine()],
    swap(protocol = Legacy, sats = 500_000, makers = 1, tx_count = 1),
)]
fn unsent_funding_grace_survives_a_maker_restart(world: &mut World, params: SwapParams) {
    let summary = world.taker_mut().prepare(params).expect("prepare swap");
    let swap_id = summary.swap_id.clone();
    assert!(
        world.taker_mut().start(&swap_id).is_err(),
        "the swap must fail at the maker's first funding send"
    );
    let held = world.makers()[0].inner().reserved_inputs().unwrap();
    assert!(held > 0, "the failed send must keep its inputs reserved");

    // Restart well inside the grace.
    thread::sleep(Duration::from_secs(30));
    let log_path = world.taker_log_path();
    let mark = log_mark(&log_path);
    world.restart_maker(0, 120);
    let restarted_at = Instant::now();
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_millis(500),
        "restart recovery to start on the unsent swap",
        fs::read_to_string(&log_path)
            .unwrap_or_default()
            .get(mark as usize..)
            .is_some_and(|tail| tail.contains("recover_from_swap started"))
    );
    let maker = world.makers()[0].inner().clone();
    assert_eq!(maker.reserved_inputs().unwrap(), held);

    wait_for_release(&log_path, &swap_id);
    assert!(
        restarted_at.elapsed() < openswap::utill::UNBROADCAST_DISCARD_GRACE,
        "the grace must count from the funding claim, not the restart"
    );
    assert_eq!(maker.reserved_inputs().unwrap(), 0);
    assert!(maker.has_unfinished_outgoing_swapcoin(&swap_id).unwrap());
    assert!(maker.wallet.read().unwrap().get_incoming_swapcoins_count() > 0);
}

/// A maker that dies after claiming its funding coins, before it saves any
/// record of the swap, leaves a reservation nothing owns. The next start
/// frees it instead of holding those coins forever.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [AbandonFundingClaim],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), spawn_ready_makers_and_mine()],
    swap(protocol = Taproot, sats = 500_000, makers = 1, tx_count = 1),
)]
fn orphan_reservation_is_released_on_restart(world: &mut World, params: SwapParams) {
    let summary = world.taker_mut().prepare(params).expect("prepare swap");
    let log_path = world.taker_log_path();
    let mut victim_config = world.makers()[0].inner().config.clone();
    victim_config.password = Some("integration-test".to_string());

    // Stop the maker while it still holds the abandoned claim: its idle drain
    // would otherwise free the coins before the restart.
    let mut taker = world.take_taker();
    let held = thread::scope(|scope| {
        let swap = scope.spawn(|| taker.start(&summary.swap_id));
        wait_for_log(
            &log_path,
            "Test behavior: abandoning the funding claim",
            Duration::from_secs(120),
        );
        let held = world.makers()[0].inner().reserved_inputs().unwrap();
        world.shutdown_makers();
        assert!(swap.join().unwrap().is_err(), "the swap must fail");
        held
    });
    assert!(held > 0, "the abandoned claim must hold the planned coins");

    world.drop_makers();
    world.adopt_makers([Arc::new(MakerServer::init(victim_config).unwrap())]);
    world.start_makers_without_sync(120);
    assert_log!(world; { has "nothing left owns it" });
    assert_eq!(
        world.makers()[0].inner().reserved_inputs().unwrap(),
        0,
        "no swap owns the claim, so the restart must free it"
    );

    world.shutdown_makers();
    drop(taker);
}

/// Test: an operator stop ends a maker whose setup failed cleanly.
///
/// As in [`setup_failed_maker_stops_after_its_timelock_recovery`], Maker2
/// restarts with a failing bond setup and recovers by timelock, which takes
/// many blocks. Stopping it before that recovery is done is an operator stop
/// (SIGTERM, SIGINT or `maker-cli stop` set the same flag), so `start_server`
/// must return `Ok`, as its doc says, and not the saved setup error.
///
/// Mining is paused before the restart: Maker1's refund already matured
/// Maker2's outgoing timelock, so with blocks still coming the restarted
/// Maker2 could refund and finish recovery before the stop is issued. With no
/// new blocks its refund cannot confirm, so recovery stays open until the stop.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, CrashBeforeRecovery],
    takers = [CrashBeforeRecovery],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120)],
    swap(protocol = Taproot, sats = 500_000, makers = 2, tx_count = 3),
)]
fn setup_failed_maker_stopped_by_operator_ends_cleanly(world: &mut World, params: SwapParams) {
    world.mine(1);

    let summary = world
        .taker_mut()
        .prepare(params)
        .expect("Prepare should succeed");
    assert!(
        world.taker_mut().start(&summary.swap_id).is_err(),
        "Swap should fail because the taker crashes before finalization"
    );

    wait_until!(
        Duration::from_secs(400),
        every Duration::from_secs(2),
        "Maker1 to refund its outgoing",
        world.makers()[0]
            .inner()
            .wallet
            .read()
            .unwrap()
            .get_outgoing_swapcoins_count()
            == 0
    );

    let mut victim_config = world.makers()[1].inner().config.clone();
    victim_config.password = Some("integration-test".to_string());
    world.shutdown_maker(1);

    // No new block from here on, so the restarted maker's timelock refund
    // cannot confirm and its recovery cannot finish before the operator stop.
    world.framework().set_block_gen_paused(true);

    let mut restarted = MakerServer::init(victim_config).expect("maker restart");
    restarted.behavior = MakerBehavior::FailFidelitySetup;
    let port = restarted.config.network_port;
    let restarted = Arc::new(restarted);
    let server = {
        let maker = Arc::clone(&restarted);
        thread::spawn(move || start_server(maker))
    };

    wait_for_log(
        &world.taker_log_path(),
        "recovery-only mode: not ready for new swaps",
        Duration::from_secs(120),
    );
    // Scoped to the restarted maker: Maker1 logged the same line earlier.
    wait_for_log(
        &world.taker_log_path(),
        &format!("[{}] recover_from_swap started", port),
        Duration::from_secs(120),
    );
    assert!(
        !server.is_finished(),
        "the maker must still be recovering when the operator stops it"
    );

    // The operator stops the maker while its recovery is still running.
    restarted.shutdown.store(true, Relaxed);
    match server.join().unwrap() {
        Ok(()) => {}
        Err(e) => panic!("an operator stop must end the maker cleanly, got {:?}", e),
    }
    let log = std::fs::read_to_string(world.taker_log_path()).unwrap();
    assert!(
        !log.contains(&format!(
            "[{}] Recovery finished; stopping on the setup error",
            port
        )),
        "the maker stopped on its own before the operator stop"
    );
}

/// Test: a setup-failed maker does not call an incoming-only recovery finished
/// while a claimable incoming contract is still in the mempool.
///
/// ```text
/// t=0   both makers close after the handover response, before sweeping;
///       each keeps its handed-over incoming and its outgoing
/// then  Maker1 restarts alone and refunds its outgoing by timelock, so it
///       keeps only its claimable incoming
/// then  the chain is rewound below those incoming contracts and they are
///       rebroadcast, so they sit unconfirmed in the mempool
/// then  Maker1 restarts with a failing bond setup
/// ```
///
/// The sweep defers a contract still in the mempool, so the incoming-only
/// recovery finds the swap unsettled. It must keep retrying, and the maker
/// must stay up, until the contracts confirm and the sweeps settle them.
/// Only then may it stop on the setup error.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [CloseAfterHandoverResponse, CloseAfterHandoverResponse],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120), mine(1)],
    swap(protocol = Taproot, sats = 500_000, makers = 2),
)]
fn setup_failed_maker_waits_for_an_incoming_contract_in_the_mempool(
    world: &mut World,
    params: SwapParams,
) {
    let summary = world.takers_mut()[0]
        .prepare(params)
        .expect("Prepare should succeed");
    world.takers_mut()[0]
        .start(&summary.swap_id)
        .expect("handover must complete before the makers close");
    wait_until!(
        Duration::from_secs(120),
        every Duration::from_secs(1),
        "the makers to keep their handed-over coins",
        world.makers().iter().all(|maker| {
            let wallet = maker.inner().wallet.read().unwrap();
            wallet.get_incoming_swapcoins_count() > 0 && wallet.get_outgoing_swapcoins_count() > 0
        })
    );

    let configs: Vec<_> = world
        .makers()
        .iter()
        .map(|maker| {
            let mut config = maker.inner().config.clone();
            config.password = Some("integration-test".to_string());
            config
        })
        .collect();
    world.drop_takers();
    world.shutdown_makers();
    world.drop_makers();

    // Maker1 alone refunds its outgoing by timelock and keeps its incoming.
    world.adopt_makers([Arc::new(MakerServer::init(configs[0].clone()).unwrap())]);
    world.start_makers_without_sync(120);
    wait_until!(
        Duration::from_secs(400),
        every Duration::from_secs(2),
        "Maker1 to refund its outgoing by timelock",
        world.makers()[0]
            .inner()
            .wallet
            .read()
            .unwrap()
            .get_outgoing_swapcoins_count()
            == 0
    );
    world.shutdown_makers();
    assert!(
        world.makers()[0]
            .inner()
            .wallet
            .read()
            .unwrap()
            .get_incoming_swapcoins_count()
            > 0,
        "Maker1 must keep its claimable incoming after refunding its outgoing"
    );
    world.drop_makers();

    // Rewind below every contract and put the contracts back unconfirmed.
    let client = &world.bitcoind().client;
    let contracts: Vec<bitcoin::Txid> = std::fs::read_to_string(world.taker_log_path())
        .unwrap()
        .split("Added incoming swapcoin to wallet store: ")
        .skip(1)
        .map(|rest| rest.split_whitespace().next().unwrap().parse().unwrap())
        .collect();
    let mut lowest = u64::MAX;
    let mut hexes = Vec::new();
    for txid in &contracts {
        let info = client.get_raw_transaction_info(txid, None).unwrap();
        let block = info.blockhash.expect("every contract is confirmed");
        lowest = lowest.min(client.get_block_header_info(&block).unwrap().height as u64);
        hexes.push(client.get_raw_transaction_hex(txid, None).unwrap());
    }
    world.framework().set_block_gen_paused(true);
    client
        .invalidate_block(&client.get_block_hash(lowest).unwrap())
        .unwrap();
    for hex in &hexes {
        // Contracts whose parents are still unwound are refused as non-final.
        let _: Result<bitcoin::Txid, _> =
            client.call("sendrawtransaction", &[serde_json::json!(hex)]);
    }

    let mut restarted = MakerServer::init(configs[0].clone()).expect("maker restart");
    restarted.behavior = MakerBehavior::FailFidelitySetup;
    let port = restarted.config.network_port;
    let restarted = Arc::new(restarted);
    let server = {
        let maker = Arc::clone(&restarted);
        thread::spawn(move || start_server(maker))
    };

    wait_for_log(
        &world.taker_log_path(),
        "is in mempool for",
        Duration::from_secs(120),
    );
    wait_for_log(
        &world.taker_log_path(),
        "is not settled yet; retrying on the next block",
        Duration::from_secs(120),
    );
    // Give the accept loop many turns to stop early if it would.
    thread::sleep(Duration::from_secs(5));
    assert!(
        !server.is_finished(),
        "a setup-failed maker must stay up while a claimable incoming contract is unconfirmed"
    );
    let log = std::fs::read_to_string(world.taker_log_path()).unwrap();
    assert!(
        !log.contains(&format!(
            "[{}] Recovery finished; stopping on the setup error",
            port
        )),
        "the maker called recovery finished while its incoming contract was in the mempool"
    );
    assert!(
        restarted
            .wallet
            .read()
            .unwrap()
            .get_incoming_swapcoins_count()
            > 0,
        "the deferred incoming must stay on record"
    );

    // Once the contracts confirm, the retry sweeps them and recovery settles.
    world.mine(1);
    world.framework().set_block_gen_paused(false);
    join_stopped_on_setup_error(
        &world.taker_log_path(),
        port,
        server,
        "fidelity bond setup failed",
    );
    let wallet = restarted.wallet.read().unwrap();
    assert_eq!(wallet.get_incoming_swapcoins_count(), 0);
    assert_eq!(wallet.get_outgoing_swapcoins_count(), 0);
}

/// Test: a setup-failed maker finishes an incoming-only recovery whose
/// incoming the sender already refunded before the restart.
///
/// ```text
/// t=0   all three makers close after the handover response, before
///       sweeping; each keeps its handed-over incoming and its outgoing
/// then  Maker2 restarts alone and refunds its outgoing by timelock, so it
///       keeps only its handed-over incoming
/// then  Maker1 restarts alone and refunds its outgoing by timelock, which
///       is Maker2's incoming
/// then  Maker2 restarts with a failing bond setup: incoming-only recovery,
///       and its incoming is already spent by its sender's refund
/// ```
///
/// The sweep skips the spent incoming and no maker timelock report exists,
/// so the swap must be settled from the confirmed refund instead of being
/// retried forever. Only then may the maker stop on the setup error.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [
        CloseAfterHandoverResponse,
        CloseAfterHandoverResponse,
        CloseAfterHandoverResponse
    ],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120), mine(1)],
    swap(protocol = Taproot, sats = 500_000, makers = 3),
)]
fn setup_failed_maker_stops_after_sender_refunded_its_incoming(
    world: &mut World,
    params: SwapParams,
) {
    let summary = world.takers_mut()[0]
        .prepare(params)
        .expect("Prepare should succeed");
    world.takers_mut()[0]
        .start(&summary.swap_id)
        .expect("handover must complete before the makers close");
    wait_until!(
        Duration::from_secs(120),
        every Duration::from_secs(1),
        "the makers to keep their handed-over coins",
        world.makers().iter().all(|maker| {
            let wallet = maker.inner().wallet.read().unwrap();
            wallet.get_incoming_swapcoins_count() > 0 && wallet.get_outgoing_swapcoins_count() > 0
        })
    );

    let configs: Vec<_> = world
        .makers()
        .iter()
        .map(|maker| {
            let mut config = maker.inner().config.clone();
            config.password = Some("integration-test".to_string());
            config
        })
        .collect();
    world.drop_takers();
    world.shutdown_makers();
    world.drop_makers();

    // Maker2 alone refunds its outgoing by timelock and keeps its incoming:
    // Maker3, its next hop, closed before sweeping.
    world.adopt_makers([Arc::new(MakerServer::init(configs[1].clone()).unwrap())]);
    world.start_makers_without_sync(120);
    wait_until!(
        Duration::from_secs(600),
        every Duration::from_secs(2),
        "Maker2 to refund its outgoing by timelock",
        world.makers()[0]
            .inner()
            .wallet
            .read()
            .unwrap()
            .get_outgoing_swapcoins_count()
            == 0
    );
    world.shutdown_makers();
    assert!(
        world.makers()[0]
            .inner()
            .wallet
            .read()
            .unwrap()
            .get_incoming_swapcoins_count()
            > 0,
        "Maker2 must keep its handed-over incoming after refunding its outgoing"
    );
    world.drop_makers();

    // Maker1 alone refunds its outgoing by timelock: Maker2's incoming is spent.
    world.adopt_makers([Arc::new(MakerServer::init(configs[0].clone()).unwrap())]);
    world.start_makers_without_sync(120);
    wait_until!(
        Duration::from_secs(600),
        every Duration::from_secs(2),
        "Maker1 to refund its outgoing, Maker2's incoming",
        world.makers()[0]
            .inner()
            .wallet
            .read()
            .unwrap()
            .get_outgoing_swapcoins_count()
            == 0
    );
    world.shutdown_makers();
    world.drop_makers();

    let mut restarted = MakerServer::init(configs[1].clone()).expect("maker restart");
    restarted.behavior = MakerBehavior::FailFidelitySetup;
    let port = restarted.config.network_port;
    let restarted = Arc::new(restarted);
    let server = {
        let maker = Arc::clone(&restarted);
        thread::spawn(move || start_server(maker))
    };
    join_stopped_on_setup_error(
        &world.taker_log_path(),
        port,
        server,
        "fidelity bond setup failed",
    );
    let wallet = restarted.wallet.read().unwrap();
    assert_eq!(wallet.get_incoming_swapcoins_count(), 0);
    assert_eq!(wallet.get_outgoing_swapcoins_count(), 0);
}

/// Test: a setup-failed maker finishes an incoming-only recovery whose incoming
/// its own earlier sweep already spent.
///
/// ```text
/// t=0   all three makers close after the handover response, before sweeping;
///       each keeps its handed-over incoming and its outgoing
/// then  Maker2 restarts alone and refunds its outgoing by timelock, so it
///       keeps only its handed-over incoming; its wallet is copied here
/// then  the taker stays stopped, and Maker1, still stopped, never sweeps
/// then  Maker2 restarts on its saved wallet and sweeps that incoming
///       cooperatively with the key it got at the handover, then stops
/// then  Maker2 restarts on the copy with a failing bond setup: incoming-only
///       recovery, and its incoming is already spent by its earlier sweep
/// then  Maker2 restarts on its settled wallet
/// ```
///
/// The sweep skips the spent incoming, so the swap must be settled from the
/// confirmed earlier sweep. A Taproot key-path sweep spends the contract
/// output and is recorded as a hashlock recovery with the cleanup. A Legacy
/// cooperative sweep spends the funding output instead, so it settles the coin
/// without a hashlock report. The settled restart must not change the reports.
#[world_test(
    maker_behaviors = [
        CloseAfterHandoverResponse,
        CloseAfterHandoverResponse,
        CloseAfterHandoverResponse
    ],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120), mine(1)],
    swap(protocol = protocol, sats = 500_000, makers = 3),
    cases = [
        setup_failed_maker_stops_after_its_earlier_sweep_of_its_incoming(
            backend = BitcoindBackend,
            protocol = ProtocolVersion::Taproot,
        ),
        /// Legacy cooperative: the earlier sweep spends the funding output,
        /// not the contract output, and on Electrum the settling spend is
        /// read from the indexer. Maker2's wallet is as an older build saved
        /// it: the handed-over key without the preimage.
        legacy_electrum_setup_failed_maker_stops_after_its_earlier_cooperative_sweep(
            backend = ElectrumBackend,
            protocol = ProtocolVersion::Legacy,
        ),
    ],
)]
fn run_setup_failed_maker_stops_after_its_earlier_sweep_of_its_incoming(
    world: &mut World,
    params: SwapParams,
) {
    let protocol = params.protocol;
    world.framework().wait_for_electrs_tip();

    let summary = world.takers_mut()[0]
        .prepare(params)
        .expect("Prepare should succeed");
    world.takers_mut()[0]
        .start(&summary.swap_id)
        .expect("handover must complete before the makers close");
    wait_until!(
        Duration::from_secs(120),
        every Duration::from_secs(1),
        "the makers to keep their handed-over coins",
        world.makers().iter().all(|maker| {
            let wallet = maker.inner().wallet.read().unwrap();
            wallet.get_incoming_swapcoins_count() > 0 && wallet.get_outgoing_swapcoins_count() > 0
        })
    );

    let victim = world.makers()[1].inner().clone();
    let mut victim_config = victim.config.clone();
    victim_config.password = Some("integration-test".to_string());
    let wallet_path = victim_config
        .data_dir
        .join("wallets")
        .join(&victim_config.wallet_name);
    world.drop_takers();
    world.shutdown_makers();
    if protocol == ProtocolVersion::Legacy {
        // The handover now saves the preimage too, and a restart would sweep at
        // once. Older builds saved only the key, and their wallets still load.
        victim
            .wallet
            .write()
            .unwrap()
            .forget_incoming_preimages_for_test(&summary.swap_id)
            .unwrap();
    }
    world.drop_makers();
    drop(victim);

    // Maker2 alone refunds its outgoing by timelock and keeps its incoming.
    world.adopt_makers([Arc::new(MakerServer::init(victim_config.clone()).unwrap())]);
    world.start_makers_without_sync(120);
    wait_until!(
        Duration::from_secs(600),
        every Duration::from_secs(2),
        "Maker2 to refund its outgoing by timelock",
        world.makers()[0]
            .inner()
            .wallet
            .read()
            .unwrap()
            .get_outgoing_swapcoins_count()
            == 0
    );
    world.shutdown_makers();
    let before_incoming = world.makers()[0]
        .inner()
        .wallet
        .read()
        .unwrap()
        .get_incoming_swapcoins_count();
    assert!(
        before_incoming > 0,
        "Maker2 must keep its handed-over incoming after refunding its outgoing"
    );
    let snapshot = victim_config.data_dir.join("wallet-before-sweep");
    fs::copy(&wallet_path, &snapshot).unwrap();
    world.drop_makers();

    // The taker and Maker1 stay stopped, so nothing refunds Maker2's incoming
    // and Maker2 can still sweep it cooperatively with its handed-over key.

    let recovery_txids = |maker: &MakerServer| {
        let mut txids: Vec<String> = maker
            .wallet
            .read()
            .unwrap()
            .swap_reports()
            .recovery
            .into_iter()
            .filter(|report| {
                report.swap_id == summary.swap_id
                    && report.role == SwapRole::Maker
                    && report.recovery_type == "hashlock"
            })
            .flat_map(|report| report.recovery_txids)
            .collect();
        txids.sort();
        txids
    };

    // Maker2 comes back on the same wallet and sweeps its incoming.
    let sweep_log_start = std::fs::read_to_string(world.taker_log_path())
        .unwrap()
        .lines()
        .count();
    world.adopt_makers([Arc::new(MakerServer::init(victim_config.clone()).unwrap())]);
    world.start_makers_without_sync(120);
    wait_until!(
        Duration::from_secs(300),
        every Duration::from_secs(2),
        "Maker2 to sweep its incoming",
        {
            let wallet = world.makers()[0].inner().wallet.read().unwrap();
            wallet.get_incoming_swapcoins_count() == 0 && wallet.get_outgoing_swapcoins_count() == 0
        }
    );
    world.shutdown_makers();
    // A cooperative sweep writes no recovery report, so take its txids from
    // the log of this run of Maker2.
    let mut sweeps: Vec<String> = std::fs::read_to_string(world.taker_log_path())
        .unwrap()
        .lines()
        .skip(sweep_log_start)
        .filter_map(|line| line.split("Sweep transaction ").nth(1))
        .filter_map(|rest| rest.strip_suffix(" confirmed"))
        .map(str::to_owned)
        .collect();
    sweeps.sort();
    sweeps.dedup();
    assert_eq!(
        sweeps.len(),
        before_incoming,
        "Maker2 must confirm a sweep for every incoming contract"
    );
    world.drop_makers();

    // A crash between that sweep and its cleanup, after the outgoing refund:
    // the copy still holds the incoming, and nothing outgoing is left.
    fs::copy(&snapshot, &wallet_path).unwrap();
    let mut restarted = MakerServer::init(victim_config.clone()).expect("maker restart");
    restarted.behavior = MakerBehavior::FailFidelitySetup;
    let port = restarted.config.network_port;
    let restarted = Arc::new(restarted);
    let server = {
        let maker = Arc::clone(&restarted);
        thread::spawn(move || start_server(maker))
    };
    join_stopped_on_setup_error(
        &world.taker_log_path(),
        port,
        server,
        "fidelity bond setup failed",
    );
    {
        let wallet = restarted.wallet.read().unwrap();
        assert_eq!(wallet.get_incoming_swapcoins_count(), 0);
        assert_eq!(wallet.get_outgoing_swapcoins_count(), 0);
    }
    // A Legacy cooperative sweep spends the funding output, which the contract
    // tx also spends, so it is not a hashlock recovery and is not recorded.
    let expected = if protocol == ProtocolVersion::Legacy {
        Vec::new()
    } else {
        sweeps.clone()
    };
    assert_eq!(
        recovery_txids(&restarted),
        expected,
        "the earlier sweep must be recorded with the cleanup exactly when it spent the contract"
    );
    let settled_snapshot = victim_config.data_dir.join("wallet-after-settlement");
    fs::copy(&wallet_path, &settled_snapshot).unwrap();
    drop(restarted);

    // The settled wallet keeps its reports and does not record the sweep again.
    let again = Arc::new(MakerServer::init(victim_config.clone()).expect("maker restart"));
    let again_thread = {
        let maker = Arc::clone(&again);
        thread::spawn(move || start_server(maker).unwrap())
    };
    wait_for_makers_setup(std::slice::from_ref(&again), 120);
    again.shutdown.store(true, Relaxed);
    again_thread.join().unwrap();
    assert_eq!(
        recovery_txids(&again),
        expected,
        "a settled restart must keep the recovery reports unchanged"
    );
}

/// Test: a maker that refunded one outgoing coin still sweeps its incoming
/// coins once the next hop claims the other outgoing coin.
///
/// ```text
/// t=0   both makers close after the handover response, before sweeping
/// then  Maker1 restarts on a wallet as an older build saved it: the
///       handed-over key without the preimage
/// then  only its first contract is mined; Maker1 refunds that coin by
///       timelock while its second contract waits in the mempool
/// then  the second contract confirms and Maker2 claims it by hashlock
/// then  Maker1 reads the preimage from that claim and sweeps its incoming
/// ```
///
/// The claimed coin is lost to Maker1. If its mined refund still held the
/// sweep back, the sender could take the incoming coins back too.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [CloseAfterHandoverResponse, CloseAfterHandoverResponse],
    takers = [Normal],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120), mine(1)],
    swap(protocol = Legacy, sats = 500_000, makers = 2, tx_count = 2),
)]
fn legacy_maker_sweeps_after_one_refund_and_one_downstream_claim(
    world: &mut World,
    params: SwapParams,
) {
    let summary = world.takers_mut()[0]
        .prepare(params)
        .expect("Prepare should succeed");
    world.takers_mut()[0]
        .start(&summary.swap_id)
        .expect("handover must complete before the makers close");
    wait_until!(
        Duration::from_secs(120),
        every Duration::from_secs(1),
        "the makers to keep their handed-over coins",
        world.makers().iter().all(|maker| {
            let wallet = maker.inner().wallet.read().unwrap();
            wallet.get_incoming_swapcoins_count() == 2
                && wallet.get_outgoing_swapcoins_count() == 2
        })
    );

    let configs: Vec<_> = world
        .makers()
        .iter()
        .map(|maker| {
            let mut config = maker.inner().config.clone();
            config.password = Some("integration-test".to_string());
            config
        })
        .collect();
    world.drop_takers();
    world.shutdown_makers();
    world.makers()[0]
        .inner()
        .wallet
        .write()
        .unwrap()
        .forget_incoming_preimages_for_test(&summary.swap_id)
        .unwrap();
    world.drop_makers();

    world.framework().set_block_gen_paused(true);
    let maker1 = Arc::new(MakerServer::init(configs[0].clone()).unwrap());
    let claimed = maker1.outgoing_contract_txs(&summary.swap_id).unwrap()[1].compute_txid();
    world.adopt_makers([maker1.clone()]);
    world.start_makers_without_sync(120);

    // Mine everything but the second contract until the first coin is refunded.
    wait_until!(
        Duration::from_secs(600),
        every Duration::from_millis(200),
        "Maker1 to refund its first outgoing by timelock",
        {
            let client = &world.bitcoind().client;
            let mut txids = client.get_raw_mempool().unwrap();
            txids.retain(|txid| *txid != claimed);
            let miner = client.get_new_address(None, None).unwrap().assume_checked();
            let _: serde_json::Value = client
                .call(
                    "generateblock",
                    &[
                        serde_json::json!(miner.to_string()),
                        serde_json::json!(txids),
                    ],
                )
                .unwrap();
            maker1.wallet.read().unwrap().get_outgoing_swapcoins_count() == 1
        }
    );
    assert_eq!(
        maker1.wallet.read().unwrap().get_incoming_swapcoins_count(),
        2,
        "Maker1 must keep its incoming coins while no claim shows the preimage"
    );

    // The second contract confirms far from its timelock, and Maker2 claims it.
    world.mine(1);
    world.framework().set_block_gen_paused(false);
    let maker2 = MakerServer::init(configs[1].clone()).unwrap();
    let swept = Wallet::sweep_incoming_swapcoins(
        &maker2.wallet,
        &AnyBlockchain::from_config(&configs[1].backend).unwrap(),
        &maker2.shutdown,
        Some(&HashSet::from([claimed])),
    )
    .unwrap();
    assert_eq!(swept.len(), 1, "Maker2 must claim the second contract");

    wait_until!(
        Duration::from_secs(300),
        every Duration::from_secs(2),
        "Maker1 to sweep its incoming coins and settle",
        {
            let wallet = maker1.wallet.read().unwrap();
            wallet.get_incoming_swapcoins_count() == 0 && wallet.get_outgoing_swapcoins_count() == 0
        }
    );
    let log = fs::read_to_string(world.taker_log_path()).unwrap();
    assert!(
        log.contains(&format!(
            "[{}] Recovered 2 incoming swapcoins via hashlock",
            maker1.config.network_port
        )),
        "Maker1 must sweep both incoming coins"
    );
}
