//! Lightning swaps driven against real `ldk-server` sidecars.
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
//! The other two swap tests check when an unclaimed held payment goes back:
//! when LDK returns it, and that a maker's final refund comes first.
//!
//! Skipped unless `LDK_SERVER_EXEC` names an `ldk-server` binary that can set
//! a hold invoice's `min_final_cltv_expiry_delta` (upstream cannot; see
//! `docs/lightning.md`):
//!
//! ```bash
//! export LDK_SERVER_EXEC="$(tests/build_ldk_server.sh)"
//! cargo nextest run --all-features --test integration -E 'test(live_ldk)'
//! ```

use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
    thread,
    time::Duration,
};

use bitcoin::{hashes::sha256, Amount};
use bitcoind::{bitcoincore_rpc::RpcApi, BitcoinD};
use openswap::{
    lightning::{
        invoice::verify_invoice,
        swap_out::{
            hold_cltv_delta, swap_out_route_cltv_bound, LDK_HTLC_FAIL_BACK_BUFFER,
            REFUND_FINALITY_DEPTH,
        },
        InvoiceParams, LdkServerBackend, LightningBackend, LnEvent, PaymentOutcome, Preimage,
    },
    maker::{
        handlers::{ConnectionState, Maker},
        lightning_handlers::ln_watchdog_tick_now,
        AuthenticatedRpcRequest, MakerServer, RpcMsgReq, RpcMsgResp,
    },
    protocol::lightning_messages::LightningMakerMessage,
    taker::lightning_swap::LnRoutedSwapParams,
    utill::{read_message, send_message},
    wallet::AddressType,
    watch_tower::watcher::WatcherEvent,
};

use super::maker_restart::{mine_to, pause_block_generation, request_swap_out, send_swap_out_paid};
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

/// A sidecar that pays and one that holds, with a channel from the first to
/// the second that both can use. Mines, so nothing else should be.
fn payer_and_holder(bitcoind: &BitcoinD, temp_dir: &Path) -> [LdkSidecar; 2] {
    let exe = ldk_server_exe().expect("the test is skipped without a sidecar");
    let payer = spawn_ldk_sidecar(&exe, bitcoind, temp_dir, "payer");
    let holder = spawn_ldk_sidecar(&exe, bitcoind, temp_dir, "holder");
    let (payer_ln, holder_ln) = (payer.backend(), holder.backend());
    fund_ldk_node(bitcoind, payer_ln.as_ref(), SIDECAR_FUNDING);
    open_live_channel(
        bitcoind,
        payer_ln.as_ref(),
        holder_ln.as_ref(),
        holder.ln_address(),
        CHANNEL_CAPACITY,
        None,
    );
    // That waited for the payer's side only.
    let payer_id = payer_ln.node_info().unwrap().node_id;
    wait_for_usable_channel(bitcoind, holder_ln.as_ref(), &payer_id);
    [payer, holder]
}

fn tip(bitcoind: &BitcoinD) -> u32 {
    bitcoind.client.get_block_count().unwrap() as u32
}

fn wait_for_sync(bitcoind: &BitcoinD, nodes: [&LdkServerBackend; 2]) {
    let tip = tip(bitcoind);
    wait_until!(
        Duration::from_secs(120),
        every Duration::from_millis(500),
        "both nodes to reach the tip",
        nodes
            .iter()
            .all(|ln| ln.node_info().is_ok_and(|info| info.block_height == tip))
    );
}

fn assert_channel_usable(nodes: [&LdkServerBackend; 2], when: &str) {
    for ln in nodes {
        let channels = ln.list_channels().unwrap();
        assert!(
            matches!(channels.as_slice(), [channel] if channel.is_usable),
            "{}: {:?}",
            when,
            channels
        );
    }
}

/// The payer's payment is still held once both nodes are at the tip and have
/// had time to act on it.
fn assert_still_held(
    bitcoind: &BitcoinD,
    [payer, holder]: [&LdkServerBackend; 2],
    payment_hash: sha256::Hash,
    when: &str,
) {
    wait_for_sync(bitcoind, [payer, holder]);
    thread::sleep(Duration::from_secs(5));
    assert_eq!(
        payer.payment_outcome(payment_hash).unwrap(),
        PaymentOutcome::Pending,
        "failed back {}",
        when
    );
}

fn wait_for_fail_back(payer: &LdkServerBackend, payment_hash: sha256::Hash) {
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_millis(500),
        "the held payment to be failed back",
        payer.payment_outcome(payment_hash).unwrap() == PaymentOutcome::Failed
    );
}

/// The timing a swap-out hold is sized on, checked against a real node: a held
/// payment nobody claims is failed back [`LDK_HTLC_FAIL_BACK_BUFFER`] blocks
/// before it expires, at the `claim_deadline` the node reported and not a
/// block sooner, and the channel survives it.
///
/// Failed back any earlier, a taker could still claim on-chain after its
/// payment had returned, and the maker would lose the swap amount. The mock
/// cannot check this: its deadline is whatever a test sets.
#[world_test(backend = BitcoindBackend, skip_unless = ldk_server_exe().is_some())]
fn an_unclaimed_held_payment_fails_back_at_its_claim_deadline(node: &mut Node) {
    let bitcoind = node.bitcoind();
    let sidecars = payer_and_holder(bitcoind, node.temp_dir());
    let [payer, holder] = sidecars.each_ref().map(LdkSidecar::backend);
    let nodes = [payer.as_ref(), holder.as_ref()];

    // ---- Hold a payment, as a swap-out maker does ----
    let payment_hash = Preimage([0x5c; 32]).payment_hash();
    let amount_msat = SWAP_AMOUNT.to_sat() * 1000;
    let invoice = holder
        .create_hold_invoice(
            payment_hash,
            InvoiceParams {
                amount_msat: Some(amount_msat),
                min_final_cltv_expiry_delta: Some(hold_cltv_delta(LOCKTIME)),
                ..Default::default()
            },
        )
        .unwrap();
    let delta = verify_invoice(&invoice.invoice, &payment_hash, amount_msat)
        .unwrap()
        .min_final_cltv_expiry_delta;
    let route_bound = swap_out_route_cltv_bound(delta, LOCKTIME).unwrap();
    wait_for_sync(bitcoind, nodes);
    let paid_at = tip(bitcoind);
    payer
        .pay_invoice(&invoice.invoice, None, Some(route_bound))
        .unwrap();
    let mut reported = None;
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_millis(500),
        "the payment to be held",
        {
            while let Some(event) = holder.poll_event().unwrap() {
                if let LnEvent::PaymentClaimable { claim_deadline, .. } = event {
                    reported = claim_deadline;
                }
            }
            reported.is_some()
        }
    );
    let deadline = reported.unwrap();

    // Read from the channel, not worked out from the route: LDK pads a
    // payment's expiry by an amount of its own choosing.
    let expiry = sidecars[1]
        .held_payment_expiry(payment_hash)
        .expect("the holder has the payment in its channel");
    assert_eq!(
        deadline,
        expiry - LDK_HTLC_FAIL_BACK_BUFFER,
        "expires at {}: the hold is sized on a different margin than LDK keeps",
        expiry
    );
    let hold = u32::from(hold_cltv_delta(LOCKTIME));
    assert!(
        expiry >= paid_at + hold,
        "paid at {}, expires at {}: held for less than the {} blocks asked for",
        paid_at,
        expiry,
        hold
    );

    // ---- One block short of the deadline it is still held ----
    mine_to(bitcoind, u64::from(deadline - 1));
    assert_still_held(bitcoind, nodes, payment_hash, "before its deadline");

    // ---- At the deadline it goes back ----
    mine_to(bitcoind, u64::from(deadline));
    wait_for_fail_back(&payer, payment_hash);
    assert_eq!(tip(bitcoind), deadline, "a block came in meanwhile");
    assert_channel_usable(nodes, "after the payment failed back");

    // ---- Past the expiry nothing is left to force the channel closed ----
    mine_to(bitcoind, u64::from(expiry + 1));
    wait_for_sync(bitcoind, nodes);
    assert_channel_usable(nodes, "past the payment's expiry");
}

/// A maker returns a real held payment itself, once its refund of an unclaimed
/// swap-out is [`REFUND_FINALITY_DEPTH`] deep, and that comes before LDK would.
///
/// Were LDK first, the payment would go back while a reorg could still swap
/// the refund for the taker's claim, and the maker would lose both sides.
#[world_test(
    backend = BitcoindBackend,
    skip_unless = ldk_server_exe().is_some(),
    maker_behaviors = [Normal],
    takers = [Normal],
    setup = [fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH)],
)]
fn a_maker_fails_a_held_payment_back_once_its_refund_is_final(world: &mut World) {
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    pause_block_generation(&framework);
    let sidecars = payer_and_holder(bitcoind, world.temp_dir());
    let [payer, holder] = sidecars.each_ref().map(LdkSidecar::backend);
    let nodes = [payer.as_ref(), holder.as_ref()];

    // The maker is rebuilt on its sidecar, which had to wait for bitcoind. Its
    // handlers and watchdog are driven from here, so it runs no threads that
    // would act on their own.
    let mut config = world.makers()[0].inner().config.clone();
    config.password = Some("integration-test".to_string());
    world.drop_makers();
    let mut server = MakerServer::init(config).expect("maker rebuilds");
    server.set_lightning_backend(holder.clone());
    world.adopt_makers([Arc::new(server)]);
    let maker = world.makers()[0].inner().clone();

    // ---- The taker pays, the maker funds, and nobody claims ----
    let payment_hash = Preimage([0x5d; 32]).payment_hash();
    let swap_id = payment_hash.to_string();
    let mut state = ConnectionState::default();
    let accept = request_swap_out(&maker, &mut state, payment_hash, SWAP_AMOUNT, LOCKTIME);
    let amount_msat = (SWAP_AMOUNT + accept.fee).to_sat() * 1000;
    let delta = verify_invoice(&accept.invoice, &payment_hash, amount_msat)
        .unwrap()
        .min_final_cltv_expiry_delta;
    let route_bound = swap_out_route_cltv_bound(delta, LOCKTIME).unwrap();
    wait_for_sync(bitcoind, nodes);
    payer
        .pay_invoice(&accept.invoice, None, Some(route_bound))
        .unwrap();
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_millis(500),
        "the held payment to reach the maker",
        maker.ln_router.as_ref().unwrap().pump_once() > 0
    );
    let funded = match send_swap_out_paid(&maker, &mut state, payment_hash) {
        LightningMakerMessage::SwapOutFunded(funded) => funded,
        other => panic!("expected SwapOutFunded, got {}", other),
    };
    let claim_deadline = maker
        .get_ln_swap(&swap_id)
        .unwrap()
        .and_then(|swap| swap.claim_deadline)
        .expect("the node reported a claim deadline");

    // ---- The CSV opens and the watchdog refunds ----
    generate_blocks(bitcoind, 1);
    let funded_at = tip(bitcoind);
    mine_to(bitcoind, u64::from(funded_at) + u64::from(LOCKTIME));
    ln_watchdog_tick_now(&maker);
    let refund_txid = maker
        .get_ln_swap(&swap_id)
        .unwrap()
        .and_then(|swap| swap.refund_txid)
        .expect("the watchdog broadcast a refund");

    // ---- One block short of final, the swap stays open and the payment held ----
    generate_blocks(bitcoind, u64::from(REFUND_FINALITY_DEPTH - 1));
    assert_eq!(
        maker.tx_confirmations(&refund_txid).unwrap(),
        Some(REFUND_FINALITY_DEPTH - 1)
    );
    // Only once the watcher holds the refund does a pass reach the depth check.
    wait_until!(
        Duration::from_secs(30),
        every Duration::from_millis(200),
        "the watcher to record the refund",
        matches!(
            maker.watch_service.watch_request(funded.outpoint),
            Ok(WatcherEvent::UtxoSpent { spending_tx: Some(tx), .. })
                if tx.compute_txid() == refund_txid
        )
    );
    ln_watchdog_tick_now(&maker);
    assert!(
        maker.get_ln_swap(&swap_id).unwrap().is_some(),
        "the maker closed the swap before its refund was final"
    );
    assert_still_held(bitcoind, nodes, payment_hash, "before the refund was final");

    // ---- At the finality depth the maker returns it, ahead of LDK ----
    generate_blocks(bitcoind, 1);
    let final_at = tip(bitcoind);
    assert!(
        final_at < claim_deadline,
        "the refund was final at {}, but LDK fails the payment back at {}",
        final_at,
        claim_deadline
    );
    // At this tip it is still held until the maker acts, so what follows is
    // the maker's doing.
    assert_still_held(bitcoind, nodes, payment_hash, "before the maker acted");
    assert_eq!(
        maker.tx_confirmations(&refund_txid).unwrap(),
        Some(REFUND_FINALITY_DEPTH)
    );
    ln_watchdog_tick_now(&maker);
    assert!(
        maker.get_ln_swap(&swap_id).unwrap().is_none(),
        "the maker kept the swap after its refund was final"
    );
    wait_for_fail_back(&payer, payment_hash);
    assert_eq!(tip(bitcoind), final_at, "a block came in meanwhile");
    assert_channel_usable(nodes, "after the maker failed the payment back");
    framework.set_block_gen_paused(false);
}
