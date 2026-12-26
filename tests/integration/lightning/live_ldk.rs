//! The routed swap driven against real `ldk-server` sidecars.
//!
//! Every other Lightning test here runs against `MockLightningBackend`, which
//! shares a ledger between its nodes and never routes a payment. That is
//! enough to exercise the swap logic, and not enough to catch anything the
//! sidecar contract imposes: a hold invoice's `min_final_cltv_expiry_delta`
//! has a floor LDK enforces, and a route carries a total CLTV the payer caps.
//! Both were wrong in code this suite passed, and only running against a live
//! node showed it.
//!
//! Routed is the direction worth spending a live test on. Its second hop is a
//! swap-out, so it needs the maker authorization secret and the widened hold
//! window; its first hop is a swap-in whose Lightning payment the first maker
//! must bound; and the preimage has to travel three legs — the taker's
//! on-chain claim, the second maker's Lightning settlement, the first maker's
//! on-chain sweep. Nothing in the mock can tell us whether a real node agrees
//! that those windows fit together.
//!
//! Skipped unless `LDK_SERVER_EXEC` names an `ldk-server` binary that can set
//! a hold invoice's `min_final_cltv_expiry_delta` (upstream cannot; see
//! `docs/lightning.md`):
//!
//! ```bash
//! LDK_SERVER_EXEC=../ldk-server/target/debug/ldk-server \
//!   cargo nextest run --all-features --test integration -E 'test(live_ldk)'
//! ```

use std::{
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
    thread,
    time::Duration,
};

use bitcoin::Amount;
use bitcoind::bitcoincore_rpc::RpcApi;
use openswap::{
    lightning::LightningBackend,
    maker::{
        lightning_handlers::ln_watchdog_tick_now, AuthenticatedRpcRequest, MakerServer, RpcMsgReq,
        RpcMsgResp,
    },
    taker::lightning_swap::LnRoutedSwapParams,
    utill::{read_message, send_message},
    wallet::AddressType,
};

use crate::test_framework::*;

/// Capacity of the channel between the two makers' nodes. Comfortably above
/// the swap so neither hop is refused for capacity, which is a different
/// test's job.
const CHANNEL_CAPACITY: Amount = Amount::from_sat(1_000_000);

/// On-chain funding for a sidecar, enough to open the channel above and pay
/// its fees.
const SIDECAR_FUNDING: Amount = Amount::from_sat(5_000_000);

/// What the taker receives on-chain from the second maker.
const SWAP_AMOUNT: Amount = Amount::from_sat(40_000);

/// Second hop's refund locktime. The second maker's hold scales with it
/// (`hold_cltv_delta(60)` = 147, encoded as 150 by LDK), and the taker sets
/// the first hop's locktime past that hold rather than past this value.
const LOCKTIME: u16 = 60;

#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, Normal],
    // No `taker_lightning`: a routed swap must work for a taker with no
    // Lightning node, which is the whole point of the topology.
    takers = [Normal],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
    ],
)]
fn lightning_routed_swap_against_live_ldk_servers(world: &mut World) {
    let Some(exe) = ldk_server_exe() else {
        log::warn!(
            "LDK_SERVER_EXEC is unset; skipping the live routed swap. \
             Set it to a patched ldk-server build to run this test."
        );
        return;
    };

    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let temp_dir = world.temp_dir().to_path_buf();

    // ---- Two real sidecars on the test's own chain ----
    let sidecar1 = spawn_ldk_sidecar(&exe, bitcoind, &temp_dir, "maker1");
    let sidecar2 = spawn_ldk_sidecar(&exe, bitcoind, &temp_dir, "maker2");
    let ln1 = sidecar1.backend();
    let ln2 = sidecar2.backend();

    // The first maker's node pays over Lightning, so it is the side that
    // funds the channel and holds the outbound capacity; the second maker
    // receives, so the same channel is its inbound.
    fund_ldk_node(bitcoind, ln1.as_ref(), SIDECAR_FUNDING);
    open_live_channel(
        bitcoind,
        ln1.as_ref(),
        ln2.as_ref(),
        sidecar2.ln_address(),
        CHANNEL_CAPACITY,
        None,
    );
    let ln1_before = ln1.balances().expect("first node balances").total_lightning;
    let ln2_before = ln2
        .balances()
        .expect("second node balances")
        .total_lightning;

    // ---- Re-open the makers with those sidecars as their backends ----
    // The harness binds Lightning nodes before bitcoind exists, which a real
    // sidecar cannot be, so the makers are rebuilt here from their own
    // configs — the same path a restart takes, wallets and funding included.
    let configs: Vec<_> = world
        .makers()
        .iter()
        .map(|maker| {
            let mut config = maker.inner().config.clone();
            // `init` consumes the passphrase, so rebuilding supplies it again.
            config.password = Some("integration-test".to_string());
            config
        })
        .collect();
    world.drop_makers();

    let backends: Vec<Arc<dyn LightningBackend>> = vec![ln1.clone(), ln2.clone()];
    let rebuilt: Vec<Arc<MakerServer>> = configs
        .into_iter()
        .zip(backends)
        .map(|(config, backend)| {
            let mut server = MakerServer::init(config).expect("maker rebuilds");
            server.set_lightning_backend(backend);
            Arc::new(server)
        })
        .collect();
    world.adopt_makers(rebuilt);
    world.start_makers(120);

    // Slow the chain down for the rest of the test.
    //
    // The maker authorizes a claim only if its funding confirmed within
    // `FUNDING_CONF_BUDGET` (24) blocks of the held payment arriving, and
    // while the refund branch is still more than `CLAIM_CONF_BUDGET` blocks
    // away. The framework mines 5 blocks every 3 seconds, which turns those
    // budgets into seconds of wall-clock, and under parallel load the swap
    // does not always get there in time. The maker then refuses to authorize,
    // correctly: its own protection, triggered by a chain running roughly a
    // thousand times faster than the one the budgets are sized for.
    //
    // Blocks still have to come, since each hop's funding needs a
    // confirmation before the swap moves on, so this replaces the burst with
    // one block every two seconds.
    framework.set_block_gen_paused(true);
    let slow_mining = Arc::new(AtomicBool::new(true));
    let slow_miner = {
        // A `Weak`, like the framework's own block thread holds: on a panic
        // path nothing clears the flag below, and a thread keeping the
        // framework alive would stop its bitcoind from ever being torn down
        // — which hangs the whole test binary rather than failing one test.
        // Losing the upgrade is the signal that the test is over.
        let framework = Arc::downgrade(&framework);
        let mining = slow_mining.clone();
        thread::spawn(move || {
            while mining.load(Relaxed) {
                thread::sleep(Duration::from_secs(2));
                let Some(framework) = framework.upgrade() else {
                    return;
                };
                // The framework stops bitcoind on teardown, so a failed mine
                // here is a shutdown race rather than a test failure: the
                // fallible helper, not the panicking one.
                let _ = try_generate_blocks(&framework.bitcoind, 1);
            }
        })
    };
    /// Stops the slow miner and hands pacing back to the framework.
    ///
    /// Only reached when the test passes; a panic leaves the flag set and the
    /// thread exits on its own once the framework goes away.
    macro_rules! stop_slow_mining {
        () => {{
            slow_mining.store(false, Relaxed);
            let _ = slow_miner.join();
            framework.set_block_gen_paused(false);
        }};
    }

    let first_maker = world.makers()[0].address();
    let second_maker = world.makers()[1].address();
    // Handles of their own, so the waits below can drive each maker's
    // watchdog instead of waiting out its 30-second timer. Two makers have to
    // act in sequence here — the second settles its held payment off the
    // taker's on-chain claim, then the first sweeps hop 1 with the preimage
    // that releases — so waiting on cadence alone needs several ticks to line
    // up and loses that race under parallel load.
    let makers: Vec<_> = world
        .makers()
        .iter()
        .map(|maker| maker.inner().clone())
        .collect();
    let tick_watchdogs = || makers.iter().for_each(ln_watchdog_tick_now);

    // ---- The routed swap itself ----
    let taker = world.taker_mut().inner_mut();
    let report = taker
        .lightning_swap_routed(LnRoutedSwapParams {
            amount: SWAP_AMOUNT,
            first_maker: Some(first_maker),
            second_maker: Some(second_maker),
            locktime: Some(LOCKTIME),
            min_confirmations: 1,
        })
        .expect("the routed swap must complete against live sidecars");
    log::info!("live routed swap report: {report:?}");

    assert_eq!(report.received, SWAP_AMOUNT);
    assert_eq!(
        report.sent,
        report.received + report.first_fee + report.second_fee,
        "funded amount must be the payout plus both makers' fees"
    );

    // The taker's claim of hop 2 confirms: it holds the preimage and, now,
    // the second maker's authorization secret.
    wait_until!(
        Duration::from_secs(120),
        every Duration::from_secs(1),
        "the taker's hop-2 claim to confirm",
        {
            tick_watchdogs();
            bitcoind
                .client
                .get_raw_transaction_info(&report.claim_txid, None)
                .ok()
                .and_then(|info| info.confirmations)
                .unwrap_or(0)
                >= 1
        }
    );

    // The first maker learned the preimage over Lightning — which required
    // the second maker to settle a real held HTLC off the taker's on-chain
    // claim — and swept hop 1 with it. This is the proof the three legs
    // shared one preimage through a real node.
    wait_until!(
        Duration::from_secs(180),
        every Duration::from_secs(2),
        "the first maker to sweep hop 1 with the learned preimage",
        {
            tick_watchdogs();
            bitcoind
                .client
                .get_tx_out(
                    &report.funding_outpoint.txid,
                    report.funding_outpoint.vout,
                    Some(false),
                )
                .unwrap()
                .is_none()
        }
    );

    // The Lightning leg really moved: the payer is down the middle amount and
    // the receiver up by it. Settled rather than failed back, which is the
    // part a mock cannot vouch for.
    let middle = SWAP_AMOUNT + report.second_fee;
    wait_until!(
        Duration::from_secs(120),
        every Duration::from_secs(2),
        "the Lightning balances to reflect a settled payment",
        {
            tick_watchdogs();
            let after1 = ln1.balances().expect("first node balances").total_lightning;
            let after2 = ln2.balances().expect("second node balances").total_lightning;
            after1 + middle <= ln1_before && after2 >= ln2_before + middle
        }
    );

    // Both hops resolved, so recovery has nothing left to do.
    let outcomes = world
        .taker_mut()
        .inner_mut()
        .recover_lightning_swaps()
        .unwrap();
    assert!(
        outcomes.is_empty(),
        "no pending lightning swaps should remain, got: {:?}",
        outcomes
    );

    stop_slow_mining!();
}

/// The operator-facing Lightning commands, against a real node.
///
/// These are what an operator reaches for when their maker serves one
/// direction and not the other, so the values have to be real: a channel
/// list reporting zero capacity, or capacity on the wrong side, would send
/// someone looking in the wrong place. A mock answers all of them without
/// ever having opened a channel.
///
/// Driven over the RPC socket rather than by calling the handlers, because
/// the socket is the part an operator uses — `maker-cli` does exactly this,
/// one connection per request.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
    setup = [fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH)],
)]
fn maker_lightning_commands_report_a_live_node(world: &mut World) {
    let Some(exe) = ldk_server_exe() else {
        log::warn!("LDK_SERVER_EXEC is unset; skipping the live maker-API test");
        return;
    };

    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let temp_dir = world.temp_dir().to_path_buf();

    let sidecar = spawn_ldk_sidecar(&exe, bitcoind, &temp_dir, "operator");
    let peer = spawn_ldk_sidecar(&exe, bitcoind, &temp_dir, "peer");
    let ln = sidecar.backend();
    let peer_ln = peer.backend();

    let config = {
        let mut config = world.makers()[0].inner().config.clone();
        config.password = Some("integration-test".to_string());
        config
    };
    world.drop_makers();
    let mut server = MakerServer::init(config).expect("maker rebuilds");
    server.set_lightning_backend(ln.clone() as Arc<dyn LightningBackend>);
    world.adopt_makers([Arc::new(server)]);
    world.start_makers(120);

    let maker = world.makers()[0].inner().clone();
    let cookie = std::fs::read_to_string(maker.config.data_dir.join("rpc_cookie"))
        .expect("makerd writes an RPC cookie");
    let port = maker.config.rpc_port;
    let call = |request: RpcMsgReq| -> RpcMsgResp {
        let mut stream =
            std::net::TcpStream::connect(("127.0.0.1", port)).expect("maker RPC is listening");
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        send_message(
            &mut stream,
            &AuthenticatedRpcRequest {
                token: cookie.clone(),
                request,
            },
        )
        .expect("sending the RPC request");
        serde_cbor::from_slice(&read_message(&mut stream).expect("reading the RPC response"))
            .expect("decoding the RPC response")
    };

    // ---- ln-node, before the node holds anything ----
    let status = match call(RpcMsgReq::LnNode) {
        RpcMsgResp::LnNodeResp(status) => status,
        other => panic!("expected a node status, got {:?}", other),
    };
    assert_eq!(
        status.node_id,
        ln.node_info().unwrap().node_id.to_string(),
        "the reported node id must be the node's own"
    );
    assert!(
        status.block_height > 0,
        "a synced node reports a height: {:?}",
        status
    );
    assert_eq!(
        status.onchain_total_sat, 0,
        "an unfunded node reports no balance; the maker's wallet is separate"
    );

    // ---- ln-new-address, and the balance that follows funding it ----
    let address = match call(RpcMsgReq::LnNewAddress) {
        RpcMsgResp::LnNewAddressResp(address) => address,
        other => panic!("expected an address, got {:?}", other),
    };
    assert!(
        address.starts_with("bcrt1"),
        "a regtest node returns a regtest address, got {}",
        address
    );
    fund_ldk_node(bitcoind, ln.as_ref(), SIDECAR_FUNDING);
    let funded = match call(RpcMsgReq::LnNode) {
        RpcMsgResp::LnNodeResp(status) => status,
        other => panic!("expected a node status, got {:?}", other),
    };
    assert!(
        funded.onchain_total_sat >= SIDECAR_FUNDING.to_sat(),
        "the node's funding must show up: {:?}",
        funded
    );

    // ---- ln-channels, with none and then with one ----
    match call(RpcMsgReq::LnChannels) {
        RpcMsgResp::LnChannelsResp(channels) => {
            assert!(channels.is_empty(), "no channels yet, got {:?}", channels)
        }
        other => panic!("expected a channel list, got {:?}", other),
    }
    // ---- ln-open-channel ----
    // Opened through the RPC, not the backend: a handler that refused every
    // open would otherwise pass, since the only other open test is the
    // no-backend one, which accepts any Lightning error.
    let peer_id = peer_ln.node_info().unwrap().node_id;
    match call(RpcMsgReq::LnOpenChannel {
        node_id: peer_id.to_string(),
        address: peer.ln_address().to_string(),
        amount: CHANNEL_CAPACITY.to_sat(),
        push_msat: None,
        announce: false,
    }) {
        RpcMsgResp::LnOpenChannelResp(id) => {
            assert!(!id.is_empty(), "the open must name its channel")
        }
        other => panic!("expected the channel to open, got {:?}", other),
    }
    wait_for_usable_channel(bitcoind, ln.as_ref(), &peer_id);
    let channels = match call(RpcMsgReq::LnChannels) {
        RpcMsgResp::LnChannelsResp(channels) => channels,
        other => panic!("expected a channel list, got {:?}", other),
    };
    let channel = match channels.as_slice() {
        [channel] => channel.clone(),
        other => panic!("expected exactly one channel, got {:?}", other),
    };
    assert_eq!(
        channel.counterparty,
        peer_ln.node_info().unwrap().node_id.to_string()
    );
    assert_eq!(channel.capacity_sat, CHANNEL_CAPACITY.to_sat());
    assert!(channel.is_outbound, "this node funded the channel");
    assert!(
        channel.is_usable,
        "wait_for_usable_channel waits for usable"
    );
    // The funder holds the outbound capacity, which is what bounds this
    // maker's swap-ins. Reporting the two the wrong way round would point an
    // operator at the wrong direction, which is the whole use of this list.
    assert!(
        channel.outbound_msat > channel.inbound_msat,
        "the funder's capacity must read as outbound: {:?}",
        channel
    );

    // ---- ln-swaps, with none in flight ----
    match call(RpcMsgReq::LnSwaps) {
        RpcMsgResp::LnSwapsResp(swaps) => {
            assert!(swaps.is_empty(), "no swaps in flight, got {:?}", swaps)
        }
        other => panic!("expected a swap list, got {:?}", other),
    }

    // ---- ln-recover, with nothing to recover ----
    // The count is what tells an operator the pass ran at all; a maker with
    // no swaps on record must still answer rather than erroring, since "is
    // anything stuck?" is exactly what this is asked to find out.
    match call(RpcMsgReq::LnRecover) {
        RpcMsgResp::LnRecoverResp(examined) => {
            assert_eq!(examined, 0, "no swaps on record to examine")
        }
        other => panic!("expected a recovery count, got {:?}", other),
    }

    // ---- ln-close-channel, cooperatively ----
    match call(RpcMsgReq::LnCloseChannel {
        user_channel_id: channel.user_channel_id.clone(),
        counterparty: channel.counterparty.clone(),
        force: false,
    }) {
        RpcMsgResp::LnCloseChannelResp => {}
        other => panic!("expected a close acknowledgement, got {:?}", other),
    }
    // The close has to reach the chain before the channel stops being usable.
    wait_until!(
        Duration::from_secs(120),
        every Duration::from_secs(2),
        "the closed channel to stop being usable",
        {
            generate_blocks(bitcoind, 1);
            match call(RpcMsgReq::LnChannels) {
                RpcMsgResp::LnChannelsResp(channels) => channels.iter().all(|c| !c.is_usable),
                other => panic!("expected a channel list, got {:?}", other),
            }
        }
    );

    maker.shutdown.store(true, Relaxed);
    maker.watch_service.shutdown();
}

/// Funding a channel with a swap, against real sidecars.
///
/// The mock cannot answer the one question this flow turns on: whether a
/// node counts a payment someone else made to an address it handed out as
/// spendable, and opens a channel from it. `MockLightningBackend` scans no
/// chain, so the end-to-end test credits its balance by hand. Here nothing
/// is credited — the swap pays the node's address, and the node's own scan
/// is what the maker waits for.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, Normal],
    takers = [Normal],
    setup = [fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH)],
)]
fn lightning_maker_funds_a_channel_against_a_live_ldk_server(world: &mut World) {
    use openswap::{
        maker::fund_channel::{spawn_fund_channel, FundChannelRequest},
        protocol::common_messages::ProtocolVersion,
        taker::api::ConnectionType,
    };

    let Some(exe) = ldk_server_exe() else {
        log::warn!("LDK_SERVER_EXEC is unset; skipping the live channel-funding test");
        return;
    };

    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let temp_dir = world.temp_dir().to_path_buf();

    // The funding maker's node, and the peer it opens towards. Neither is
    // funded here: paying the first one is the swap's job.
    let sidecar = spawn_ldk_sidecar(&exe, bitcoind, &temp_dir, "funder");
    let peer = spawn_ldk_sidecar(&exe, bitcoind, &temp_dir, "peer");
    let ln = sidecar.backend();
    let peer_ln = peer.backend();
    assert_eq!(
        ln.balances().unwrap().spendable_onchain,
        Amount::ZERO,
        "the funding node starts with nothing, so the channel can only come \
         from what the swap pays it"
    );

    // Rebuild both makers, the first carrying the live node. The second is
    // the route: the funding maker selects from no offer book of its own, so
    // its swap client is given this one and polls it for the offer.
    let configs: Vec<_> = world
        .makers()
        .iter()
        .map(|maker| {
            let mut config = maker.inner().config.clone();
            config.password = Some("integration-test".to_string());
            config
        })
        .collect();
    world.drop_makers();
    let servers: Vec<_> = configs
        .into_iter()
        .enumerate()
        .map(|(i, config)| {
            let mut server = MakerServer::init(config).expect("maker rebuilds");
            if i == 0 {
                server.set_lightning_backend(ln.clone() as Arc<dyn LightningBackend>);
            }
            Arc::new(server)
        })
        .collect();
    world.adopt_makers(servers);
    world.start_makers(120);

    let funder = world.makers()[0].inner().clone();
    let route = world.makers()[1].address();
    let peer_id = peer_ln.node_info().unwrap().node_id;
    let capacity = Amount::from_sat(300_000);
    // Covers the funding transaction's fee and any anchor reserve the node
    // holds back once the channel exists.
    let headroom = Amount::from_sat(100_000);

    let started = spawn_fund_channel(
        &funder,
        FundChannelRequest {
            node_id: peer_id.to_string(),
            peer_address: peer.ln_address().to_string(),
            capacity,
            headroom,
            makers: vec![route],
            push_msat: None,
            announce: false,
            connection_type: ConnectionType::Clearnet,
            protocol: ProtocolVersion::Taproot,
        },
    )
    .expect("the request must be accepted");
    assert_eq!(started.swap_amount, capacity + headroom);

    // Nothing credits the node here. The swap settles to the address it gave
    // out, the node finds that payment itself, and the maker opens the
    // channel from it.
    wait_until!(
        Duration::from_secs(900),
        every Duration::from_secs(5),
        "the live node to see the swap's payment and the channel to open",
        !ln.list_channels().unwrap().is_empty()
    );

    let channels = ln.list_channels().unwrap();
    assert_eq!(channels.len(), 1, "{:?}", channels);
    assert_eq!(channels[0].value, capacity, "{:?}", channels[0]);
    assert_eq!(channels[0].counterparty, peer_id, "{:?}", channels[0]);
    wait_for_usable_channel(bitcoind, ln.as_ref(), &peer_id);
}
