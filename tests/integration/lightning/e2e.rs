//! End-to-end Lightning submarine swaps through the real maker server and
//! taker client: real regtest bitcoind, real wire messages over TCP, real
//! wallet funding and HTLC spends. Only the Lightning nodes are mocked — a
//! paired `MockLightningBackend` whose two handles behave like two separate
//! nodes sharing a payment network.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
    thread,
    time::Duration,
};

use bitcoin::{
    hashes::{sha256, Hash},
    Amount, Network, OutPoint, TxOut, Txid,
};
use bitcoind::bitcoincore_rpc::{json::ScanTxOutRequest, RpcApi};
use openswap::{
    blocklist::BlocklistError,
    lightning::{LightningBackend, MockLightningBackend, PaymentOutcome},
    maker::{
        handlers::Maker,
        lightning_handlers::{ln_watchdog_tick_now, LnMakerPhase, ADMIT_NEW_SWAP_OUTS},
        MakerServer,
    },
    taker::{
        error::TakerError,
        lightning_swap::{LnSwapParams, FAIL_RECOVERY_LOOKUP},
    },
    wallet::AddressType,
};

use super::{
    maker_restart::{node_script, pause_block_generation, record_refund},
    mempool_spend_of, mine_empty_to, mine_only, stop_maker_at_claim_notice, tx_fee,
    MinerSkippingHtlcSpends, SpendFeerate,
};
use crate::test_framework::*;

/// Two mock Lightning nodes over one shared ledger: the maker's first, the
/// taker's second. The maker serves both directions, so its channel needs
/// outbound capacity (to pay swap-in invoices) and inbound capacity (to receive
/// swap-out payments) — different sides of the same channel.
fn maker_and_taker_nodes() -> (Arc<MockLightningBackend>, Arc<MockLightningBackend>) {
    let (maker_ln, taker_ln) = MockLightningBackend::new_pair();
    open_ready_channel(
        &maker_ln,
        taker_ln.node_info().unwrap().node_id,
        Some(500_000_000),
    );
    (maker_ln, taker_ln)
}

/// The txid of the spend a recovery pass broadcast, from its outcome lines.
fn recovery_txid(history: &[String]) -> Option<Txid> {
    history.iter().find_map(|line| {
        let (_, outcome) = line.split_once(": ")?;
        let txid = match outcome.strip_prefix("recovered via ") {
            Some(txid) => txid,
            None => outcome.strip_prefix("recovery ")?.split_once(' ')?.0,
        };
        txid.parse().ok()
    })
}

/// One maker, one taker; a swap-in followed by a swap-out over the same
/// maker, asserting both layers settle and no recovery records remain on
/// either side.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [Normal],
    maker_lightning = [maker_ln],
    taker_lightning = [taker_ln.clone()],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_submarine_swaps_e2e(world: &mut World, taker_ln: Arc<MockLightningBackend>) {
    // A handle of its own, so the node stays reachable while the taker is borrowed.
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let maker = world.makers()[0].inner().clone();
    let maker_address = world.makers()[0].address();
    let taker = world.taker_mut().inner_mut();
    let _market = SpendFeerate::set(10.0);

    // ---- Swap-in: taker pays on-chain, gains Lightning balance ----
    let swap_in = taker
        .lightning_swap_in(LnSwapParams {
            amount: Amount::from_sat(50_000),
            maker_address: Some(maker_address.clone()),
            locktime: None,
            min_confirmations: 1,
        })
        .expect("swap-in must complete");
    log::info!("swap-in report: {swap_in:?}");
    assert!(
        swap_in.fee.to_sat() >= 500,
        "fee must include the maker's base fee"
    );
    // The taker funded the HTLC at the market rate, not the relay floor.
    let funding_txid = swap_in.funding_outpoint.txid;
    let funding_vsize = bitcoind
        .client
        .get_raw_transaction(&funding_txid, None)
        .unwrap()
        .vsize();
    let funding_rate = tx_fee(bitcoind, &funding_txid).to_sat() as f64 / funding_vsize as f64;
    assert!(
        funding_rate >= 10.0,
        "the taker must fund the HTLC at the 10 sat/vB market rate, paid {:.2}",
        funding_rate
    );

    // The maker learned the preimage and swept the HTLC: its claim spends
    // the funding outpoint. Give the sweep a moment to reach the chain.
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_secs(1),
        "the maker to sweep the swap-in HTLC via the hashlock",
        bitcoind
            .client
            .get_tx_out(
                &swap_in.funding_outpoint.txid,
                swap_in.funding_outpoint.vout,
                Some(false),
            )
            .unwrap()
            .is_none()
    );

    // ---- Swap-out: taker pays Lightning, gains on-chain BTC ----
    // The swap-in above ran with swap-out admission closed (#1239), as every
    // maker now runs. The swap-out needs it open; the settlement and cleanup
    // checks after it run closed again.
    let admitted = Switch::on(&ADMIT_NEW_SWAP_OUTS);
    let swap_out = taker
        .lightning_swap_out(LnSwapParams {
            amount: Amount::from_sat(40_000),
            maker_address: Some(maker_address),
            locktime: Some(30),
            min_confirmations: 1,
        })
        .expect("swap-out must complete");
    drop(admitted);
    log::info!("swap-out report: {swap_out:?}");
    let claim_txid = swap_out.claim_txid.expect("swap-out produces a claim tx");

    // The taker's claim must confirm (the framework mines continuously).
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_secs(1),
        "the taker's swap-out claim to confirm",
        bitcoind
            .client
            .get_raw_transaction_info(&claim_txid, None)
            .ok()
            .and_then(|info| info.confirmations)
            .unwrap_or(0)
            >= 1
    );
    assert_eq!(
        tx_fee(bitcoind, &claim_txid),
        Amount::from_sat(1_500),
        "the taker's claim must pay the market rate, 10 sat/vB for 150 vB"
    );

    // Both swaps fully resolved: no taker-side recovery records remain.
    let outcomes = taker.recover_lightning_swaps().unwrap();
    assert!(
        outcomes.is_empty(),
        "no pending lightning swaps should remain, got: {:?}",
        outcomes
    );

    // The maker read the preimage from the taker's claim and settled the held
    // payment: the taker's node reports it settled with the swap's preimage.
    let out_hash: sha256::Hash = swap_out.swap_id.parse().unwrap();
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_secs(1),
        "the maker to settle the swap-out's held payment",
        matches!(
            taker_ln.payment_outcome(out_hash).unwrap(),
            PaymentOutcome::Settled(preimage) if preimage.payment_hash() == out_hash
        )
    );

    // Nor do maker-side ones: the live map empties once each swap resolves.
    // The swap-in stays held until a watchdog pass sees its sweep confirm,
    // and the server's watchdog skips swaps idle under five minutes, so
    // force the passes here.
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_secs(1),
        "the maker to forget both resolved swaps",
        {
            ln_watchdog_tick_now(&maker);
            maker.ln_swaps.lock().unwrap().is_empty()
        }
    );
    // So does the wallet store, which a restart restores the live map
    // from.
    world.shutdown_makers();
    let mut config = maker.config.clone();
    // `init` consumes the passphrase, so a restart has to supply it again.
    config.password = Some("integration-test".to_string());
    drop(maker);
    world.drop_makers();
    let restarted = Arc::new(MakerServer::init(config).expect("maker restarts"));
    let restored = restarted.ln_swaps.lock().unwrap().clone();
    assert!(
        restored.is_empty(),
        "resolved swaps left durable maker records: {:?}",
        restored.keys().collect::<Vec<_>>()
    );
    world.adopt_makers([restarted]);
}

/// With screening on, a maker must refuse a swap-in whose on-chain funding
/// spends from a listed address, and must never pay the taker's invoice.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [Normal],
    check_blocklist,
    maker_lightning = [maker_ln.clone()],
    taker_lightning = [taker_ln],
)]
fn lightning_swap_in_refuses_blocklisted_funding(
    world: &mut World,
    maker_ln: Arc<MockLightningBackend>,
) {
    // Every taker coin comes from this address, so whichever coins fund the
    // HTLC trip the maker's source-address check.
    let blocked_address = world
        .taker()
        .inner()
        .get_wallet()
        .write()
        .unwrap()
        .get_next_external_address(AddressType::P2WPKH)
        .unwrap();
    for _ in 0..3 {
        send_to_address(
            world.bitcoind(),
            &blocked_address,
            Amount::from_btc(0.05).unwrap(),
        );
    }
    world.mine(1);
    world.taker().sync();
    world
        .taker()
        .inner()
        .add_blocklist_entry(
            blocked_address.to_string(),
            Some("swap-in source".to_string()),
        )
        .unwrap();

    world.fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH);
    world.start_makers(120);

    // Maker and taker share the process logger, so the maker's lines land in
    // the taker's debug.log. Only lines past this mark belong to the swap.
    let log_path = world.taker_log_path();
    let mark = log_mark(&log_path);
    let maker = world.makers()[0].inner().clone();
    let maker_address = world.makers()[0].address();
    let taker = world.taker_mut().inner_mut();
    let result = taker.lightning_swap_in(LnSwapParams {
        amount: Amount::from_sat(50_000),
        maker_address: Some(maker_address),
        locktime: None,
        min_confirmations: 1,
    });
    assert!(
        result.is_err(),
        "the maker completed a swap-in funded from a blocked address: {:?}",
        result
    );
    assert_eq!(
        maker_ln.last_pay_cltv_bound(),
        None,
        "the maker paid the invoice of a refused swap-in"
    );
    // The maker forgets the swap before it replies. The watchdog only looks
    // at swaps idle for minutes, so a record left here would still be held.
    assert!(
        maker.ln_swaps.lock().unwrap().is_empty(),
        "the refused swap-in still holds a maker swap slot"
    );

    // The maker never paid, so it never learned the preimage: only the
    // taker's refund branch can resolve the HTLC.
    let _market = SpendFeerate::set(10.0);
    let history = recover_all_lightning_swaps(taker, Duration::from_secs(300));
    assert!(
        history
            .iter()
            .any(|line| line.contains("recovered via") || line.contains("already resolved")),
        "the taker must refund its swap-in HTLC, got: {:?}",
        history
    );
    let refund_txid = recovery_txid(&history).expect("recovery reports its refund txid");
    assert_eq!(
        tx_fee(world.bitcoind(), &refund_txid),
        Amount::from_sat(1_500),
        "the recovered refund must pay the market rate, 10 sat/vB for 150 vB"
    );

    // The swap failing is not enough: the maker must have refused this swap's
    // funding because its blocklist matched the listed address. Recovery
    // outcomes start with the swap id, which the maker logs too.
    let swap_id = history
        .iter()
        .find_map(|line| line.split_once(": ").map(|(id, _)| id.to_string()))
        .expect("recovery reports the swap id");
    let needle = format!("Swap-in {swap_id}: funding refused: Blocklist(BlockedAddress");
    let listed = blocked_address.to_string();
    let refusals = || {
        std::fs::read_to_string(&log_path)
            .unwrap_or_default()
            .get(mark as usize..)
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains(&needle) && line.contains(&listed))
            .count()
    };
    wait_until!(
        Duration::from_secs(30),
        "the maker's blocklist refusal in the log",
        refusals() > 0
    );
    assert_eq!(
        refusals(),
        1,
        "the maker must refuse swap-in {} once, for the listed address {}",
        swap_id,
        blocked_address
    );
}

/// A maker must refuse a swap-in whose funding message announces a value the
/// funded output does not hold. Until the output is validated the message
/// could come from anyone who knows the swap id, so the maker must keep the
/// accepted swap rather than forget it.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [ForgeSwapInFundedValue],
    maker_lightning = [maker_ln.clone()],
    taker_lightning = [taker_ln],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_in_refuses_announced_value_mismatch(
    world: &mut World,
    maker_ln: Arc<MockLightningBackend>,
) {
    // A handle of its own, so the node stays reachable while the taker is borrowed.
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    // Maker and taker share the process logger, so the maker's lines land in
    // the taker's debug.log. Only lines past this mark belong to the swap.
    let log_path = world.taker_log_path();
    let mark = log_mark(&log_path);
    let maker = world.makers()[0].inner().clone();
    let maker_address = world.makers()[0].address();
    let taker = world.taker_mut().inner_mut();

    // The funding itself is honest: only the announced value is one sat off,
    // so the value check is the one that refuses.
    //
    // The taker announces only once its funding has confirmed, so the maker
    // checks the value as soon as the message arrives. The taker then waits
    // minutes for a payment that never comes, long enough for the watchdog
    // to expire the swap the maker kept. Stop the blocks once the message
    // is in, so the record checked below is the one the refusal left.
    let dispatched = "Dispatching Lightning message: SwapInFunded";
    let swap_done = AtomicBool::new(false);
    let (result, paused) = thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            while !swap_done.load(Relaxed) {
                let contents = std::fs::read_to_string(&log_path).unwrap_or_default();
                if contents
                    .get(mark as usize..)
                    .is_some_and(|new| new.contains(dispatched))
                {
                    framework.set_block_gen_paused(true);
                    return true;
                }
                thread::sleep(Duration::from_millis(200));
            }
            false
        });
        let result = taker.lightning_swap_in(LnSwapParams {
            amount: Amount::from_sat(50_000),
            maker_address: Some(maker_address),
            locktime: None,
            min_confirmations: 1,
        });
        swap_done.store(true, Relaxed);
        (result, watcher.join().unwrap())
    });
    assert!(paused, "the maker never received the funding message");
    assert!(
        result.is_err(),
        "the maker completed a swap-in with a misannounced value: {:?}",
        result
    );
    assert_eq!(
        maker_ln.last_pay_cltv_bound(),
        None,
        "the maker paid the invoice of a refused swap-in"
    );
    let kept: Vec<_> = maker.ln_swaps.lock().unwrap().values().cloned().collect();
    assert_eq!(
        kept.len(),
        1,
        "the refusal of an unvalidated announcement deleted the accepted swap"
    );
    let kept = &kept[0];
    assert_eq!(kept.phase, LnMakerPhase::InAccepted);
    assert_eq!(kept.funding, None);

    // Only the value check can have refused: the funding the taker
    // broadcast passes the maker's own output check for this swap, and no
    // check after it refused.
    // The HTLC remains unspent: the maker has not paid the invoice
    // or learned the preimage needed to sweep, and paused blocks
    // prevent the taker's CSV refund from becoming spendable.
    let htlc_address = kept.htlc.address(Network::Regtest).unwrap();
    let scan = bitcoind
        .client
        .scan_tx_out_set_blocking(&[ScanTxOutRequest::Single(format!("addr({htlc_address})"))])
        .unwrap();
    let [funding] = scan.unspents.as_slice() else {
        panic!("expected one funded HTLC output, found {:?}", scan.unspents);
    };
    kept.htlc
        .validate_funding_output(
            &TxOut {
                value: funding.amount,
                script_pubkey: funding.script_pub_key.clone(),
            },
            kept.amount + kept.fee,
        )
        .expect("the taker's funding is valid for this swap");
    // The value-mismatch `reject` logs no ": refused: " line, so none is expected.
    assert_log!(log_path, since mark; { lacks ": refused: " });

    framework.set_block_gen_paused(false);
}

/// With screening on, a taker must refuse to claim a swap-out HTLC whose
/// funding spends from a listed address, and keep nothing that could claim
/// it later.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [Normal],
    check_blocklist,
    maker_lightning = [maker_ln],
    taker_lightning = [taker_ln],
    setup = [
        fund_maker_from_one_address(0, 4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_out_refuses_blocklisted_funding(world: &mut World) {
    // The taker still screens swap-outs from makers that admit them.
    let _admitted = Switch::on(&ADMIT_NEW_SWAP_OUTS);
    let blocked_address = world.sole_regular_utxo_address(0);
    world
        .taker()
        .inner()
        .add_blocklist_entry(
            blocked_address.to_string(),
            Some("swap-out source".to_string()),
        )
        .unwrap();

    let maker_address = world.makers()[0].address();
    let taker = world.taker_mut().inner_mut();
    match taker.lightning_swap_out(LnSwapParams {
        amount: Amount::from_sat(40_000),
        maker_address: Some(maker_address),
        locktime: Some(30),
        min_confirmations: 1,
    }) {
        Err(TakerError::Blocklist(BlocklistError::BlockedAddress { entry, .. })) => {
            assert_eq!(entry.address, blocked_address.to_string());
        }
        Err(other) => panic!("expected blocked-address error, got {:?}", other),
        Ok(report) => panic!(
            "the taker claimed swap-out funding from a blocked address: {:?}",
            report
        ),
    }

    // Refused before the outpoint was recorded, so recovery holds nothing
    // that could claim the listed coins later.
    let outcomes = taker.recover_lightning_swaps().unwrap();
    assert_eq!(outcomes.len(), 1, "{:?}", outcomes);
    assert!(
        outcomes[0].contains("no on-chain commitment"),
        "{:?}",
        outcomes
    );
}

/// A taker that stops once the maker has funded its swap-out, before its
/// claim goes out, leaves the HTLC to recovery. Recovery claims it with the
/// preimage, priced from the market like the direct claim, and a later pass
/// at a higher rate does not replace that claim while it is pending.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [StopBeforeSwapOutClaim],
    maker_lightning = [maker_ln],
    taker_lightning = [taker_ln],
    setup = [
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_out_recovery_claims_at_the_market_rate(world: &mut World) {
    // A new swap-out needs admission open (#1239).
    let _admitted = Switch::on(&ADMIT_NEW_SWAP_OUTS);
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let maker_address = world.makers()[0].address();
    let taker = world.taker_mut().inner_mut();
    let market = SpendFeerate::set(10.0);

    let result = taker.lightning_swap_out(LnSwapParams {
        amount: Amount::from_sat(40_000),
        maker_address: Some(maker_address),
        locktime: Some(30),
        min_confirmations: 1,
    });
    assert!(
        result.is_err(),
        "the taker must stop before its claim, got: {:?}",
        result
    );

    // The chain holds still, so the claim is still in the mempool when
    // recovery runs again after the market moves.
    pause_block_generation(&framework);

    // A funding the node does not have is reported, and nothing is sent or
    // marked for it.
    let unknown = OutPoint::new(Txid::from_byte_array([0x5d; 32]), 0);
    let funding = taker.set_ln_outpoints_for_test(unknown).unwrap()[0].expect("a funded record");
    let lost = taker.recover_lightning_swaps().unwrap();
    assert!(
        lost.len() == 1 && lost[0].contains("not found"),
        "an unknown funding must be reported: {:?}",
        lost
    );
    assert_eq!(
        taker.set_ln_claims_sent_for_test(false).unwrap(),
        vec![false],
        "no claim may go out for a funding that is not there"
    );
    taker.set_ln_outpoints_for_test(funding).unwrap();

    let first = taker.recover_lightning_swaps().unwrap();
    let claim_txid = recovery_txid(&first).expect("recovery reports its claim txid");
    assert_eq!(
        tx_fee(bitcoind, &claim_txid),
        Amount::from_sat(1_500),
        "the recovered claim must pay the market rate, 10 sat/vB for 150 vB"
    );
    // Unmarked, as a claim an older build sent: the next pass learns it.
    assert_eq!(
        taker.set_ln_claims_sent_for_test(false).unwrap(),
        vec![true],
        "recovery must record that its claim went out"
    );

    // A second pass at a higher rate leaves the pending claim alone. A
    // rebuild would replace it, and evict anything spending its output.
    market.set_rate(40.0);
    let second = taker.recover_lightning_swaps().unwrap();
    assert_eq!(
        recovery_txid(&second),
        None,
        "recovery sent another spend: {:?}",
        second
    );
    assert!(
        bitcoind.client.get_mempool_entry(&claim_txid).is_ok(),
        "the first claim left the mempool: {:?}",
        second
    );

    assert_eq!(
        taker.set_ln_claims_sent_for_test(true).unwrap(),
        vec![true],
        "a claim seen pending must be recorded as sent"
    );

    // Either lookup failing keeps the record and sends nothing, until a
    // later pass can read the chain again.
    for lookup in [1, 2] {
        FAIL_RECOVERY_LOOKUP.store(lookup, std::sync::atomic::Ordering::SeqCst);
        let failed = taker.recover_lightning_swaps().unwrap();
        FAIL_RECOVERY_LOOKUP.store(0, std::sync::atomic::Ordering::SeqCst);
        assert!(
            failed.len() == 1 && failed[0].contains("spend status unknown"),
            "lookup {lookup} failing must keep the record: {:?}",
            failed
        );
        assert!(
            bitcoind.client.get_mempool_entry(&claim_txid).is_ok(),
            "lookup {} failing replaced the claim",
            lookup
        );
    }

    framework.set_block_gen_paused(false);
    recover_all_lightning_swaps(taker, Duration::from_secs(300));
    assert!(
        bitcoind
            .client
            .get_raw_transaction_info(&claim_txid, None)
            .ok()
            .and_then(|info| info.confirmations)
            .unwrap_or(0)
            >= 1,
        "the first claim must be the spend that confirms"
    );
}

/// The maker's refund can reach the mempool before the taker's recovery runs.
/// A claim never sent leaves it alone, so the preimage stays private. Once a
/// claim went out, the refund is not taken for it: the claim outbids it, and a
/// later pass leaves that claim alone.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [StopBeforeSwapOutClaim],
    maker_lightning = [maker_ln],
    taker_lightning = [taker_ln],
    setup = [
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_out_recovery_outbids_the_makers_pending_refund(world: &mut World) {
    // A new swap-out needs admission open (#1239).
    let _admitted = Switch::on(&ADMIT_NEW_SWAP_OUTS);
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let maker = world.makers()[0].inner().clone();
    let maker_address = world.makers()[0].address();
    let taker = world.taker_mut().inner_mut();
    let market = SpendFeerate::set(10.0);

    let result = taker.lightning_swap_out(LnSwapParams {
        amount: Amount::from_sat(40_000),
        maker_address: Some(maker_address),
        locktime: Some(30),
        min_confirmations: 1,
    });
    assert!(
        result.is_err(),
        "the taker must stop before its claim, got: {:?}",
        result
    );

    // The refund window passes and the maker refunds, unconfirmed.
    pause_block_generation(&framework);
    generate_blocks(bitcoind, 32);
    ln_watchdog_tick_now(&maker);
    let pending = bitcoind.client.get_raw_mempool().unwrap();
    let [refund] = pending.as_slice() else {
        panic!("expected the maker's refund alone, found {:?}", pending);
    };

    market.set_rate(40.0);
    let held = taker.recover_lightning_swaps().unwrap();
    assert_eq!(
        recovery_txid(&held),
        None,
        "recovery published a preimage never sent: {:?}",
        held
    );
    assert!(
        bitcoind.client.get_mempool_entry(refund).is_ok(),
        "the maker's refund left the mempool: {:?}",
        held
    );

    // As after a claim that went out and was then lost.
    assert_eq!(
        taker.set_ln_claims_sent_for_test(true).unwrap(),
        vec![false]
    );
    let first = taker.recover_lightning_swaps().unwrap();
    let claim_txid =
        recovery_txid(&first).unwrap_or_else(|| panic!("recovery sent no claim: {:?}", first));
    assert!(
        bitcoind.client.get_mempool_entry(&claim_txid).is_ok(),
        "the claim is not in the mempool"
    );
    assert!(
        bitcoind.client.get_mempool_entry(refund).is_err(),
        "the maker's refund is still in the mempool"
    );
    assert!(
        tx_fee(bitcoind, &claim_txid) >= Amount::from_sat(6_000),
        "the claim must pay at least the market rate"
    );

    let second = taker.recover_lightning_swaps().unwrap();
    assert_eq!(
        recovery_txid(&second),
        None,
        "recovery replaced its own claim: {:?}",
        second
    );

    framework.set_block_gen_paused(false);
    recover_all_lightning_swaps(taker, Duration::from_secs(300));
}

/// A swap-out marks its record when it sends its claim, so a taker that stops
/// right after can still contest a refund that displaces it.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [StopAfterSwapOutClaim],
    maker_lightning = [maker_ln],
    taker_lightning = [taker_ln],
    setup = [
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_out_records_the_claim_it_sent(world: &mut World) {
    // A new swap-out needs admission open (#1239).
    let _admitted = Switch::on(&ADMIT_NEW_SWAP_OUTS);
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let maker_address = world.makers()[0].address();
    let taker = world.taker_mut().inner_mut();

    let stopped = taker
        .lightning_swap_out(LnSwapParams {
            amount: Amount::from_sat(40_000),
            maker_address: Some(maker_address),
            locktime: Some(30),
            min_confirmations: 1,
        })
        .expect_err("the taker must stop after its claim");
    let message = format!("{:?}", stopped);
    let claim: Txid = message
        .split_once("Test: stopped after the swap-out claim ")
        .and_then(|(_, rest)| rest.get(..64)?.parse().ok())
        .unwrap_or_else(|| panic!("the taker stopped elsewhere: {}", message));
    // The record's funding, read and put back.
    let funding =
        taker.set_ln_outpoints_for_test(OutPoint::null()).unwrap()[0].expect("a funded record");
    taker.set_ln_outpoints_for_test(funding).unwrap();
    let sent = bitcoind
        .client
        .get_raw_transaction(&claim, None)
        .expect("the claim reached the node");
    assert_eq!(
        sent.input[0].previous_output, funding,
        "the claim must spend the funded HTLC"
    );
    assert_eq!(
        taker.set_ln_claims_sent_for_test(true).unwrap(),
        vec![true],
        "the record must be marked once the claim went out"
    );

    recover_all_lightning_swaps(taker, Duration::from_secs(300));
}

/// The only swap `maker` has on record, by id.
fn sole_swap_id(maker: &MakerServer) -> String {
    let swaps = maker.ln_swaps.lock().unwrap();
    assert_eq!(swaps.len(), 1, "expected one swap on record");
    swaps.keys().next().unwrap().clone()
}

/// The swap-out call's error, which must say that the maker did not confirm
/// settlement and that recovery finishes the swap.
fn assert_left_to_recovery(result: Result<impl std::fmt::Debug, TakerError>) {
    let message = format!(
        "{:?}",
        result.expect_err("a swap the maker never confirmed must not report success")
    );
    assert!(
        message.contains("did not confirm settlement")
            && message.contains("recover_lightning_swaps"),
        "the error must leave the swap to recovery: {}",
        message
    );
}

/// The maker goes down as the taker's claim reaches it: no
/// `SwapOutComplete`, and the held payment is not settled while the taker
/// waits. The swap-out call returns an error saying recovery finishes the
/// swap and keeps the record, the taker's only key to the HTLC. The claim
/// confirms and recovery closes the record; back up, the maker settles the
/// held payment from the claim.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [Normal],
    maker_lightning = [maker_ln.clone()],
    taker_lightning = [taker_ln.clone()],
    setup = [
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn direct_keeps_record_without_completion(
    world: &mut World,
    maker_ln: Arc<MockLightningBackend>,
    taker_ln: Arc<MockLightningBackend>,
) {
    let _admitted = Switch::on(&ADMIT_NEW_SWAP_OUTS);
    let maker = world.makers()[0].inner().clone();
    let maker_address = world.makers()[0].address();
    let _market = SpendFeerate::set(10.0);
    let stopping = stop_maker_at_claim_notice(maker.clone());

    let taker = world.taker_mut().inner_mut();
    assert_left_to_recovery(taker.lightning_swap_out(LnSwapParams {
        amount: Amount::from_sat(40_000),
        maker_address: Some(maker_address),
        locktime: Some(30),
        min_confirmations: 1,
    }));
    assert!(
        !openswap::maker::lightning_handlers::DROP_SWAP_OUT_CLAIMED
            .load(std::sync::atomic::Ordering::SeqCst),
        "the maker never got the claim notice"
    );
    stopping.join().unwrap();
    let swap_id = sole_swap_id(&maker);
    let hash: sha256::Hash = swap_id.parse().unwrap();
    assert_eq!(
        taker.set_ln_claims_sent_for_test(true).unwrap(),
        vec![true],
        "the record must be kept, marked with the claim that went out"
    );
    assert_eq!(
        taker_ln.payment_outcome(hash).unwrap(),
        PaymentOutcome::Pending,
        "nothing settled the payment yet"
    );

    // The claim confirms, and only then does recovery close the record.
    let history = recover_all_lightning_swaps(taker, Duration::from_secs(300));
    assert!(
        history.contains(&format!("{swap_id}: already resolved on-chain")),
        "recovery must close the record on the confirmed claim: {:?}",
        history
    );

    // Back up, the maker reads the claim's preimage and settles.
    world.shutdown_makers();
    maker.watch_service.shutdown();
    let mut config = maker.config.clone();
    config.password = Some("integration-test".to_string());
    drop(maker);
    world.drop_makers();
    let mut restarted = MakerServer::init(config).expect("maker restarts");
    restarted.set_lightning_backend(maker_ln.clone() as Arc<dyn LightningBackend>);
    world.adopt_makers([Arc::new(restarted)]);
    let maker = world.makers()[0].inner().clone();
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_secs(1),
        "the restarted maker to settle from the claim",
        {
            ln_watchdog_tick_now(&maker);
            maker.get_ln_swap(&swap_id).unwrap().is_none()
        }
    );
    assert!(
        matches!(
            taker_ln.payment_outcome(hash).unwrap(),
            PaymentOutcome::Settled(preimage) if preimage.payment_hash() == hash
        ),
        "the claim's preimage must settle the taker's payment"
    );
    maker.shutdown.store(true, Relaxed);
    maker.watch_service.shutdown();
}

/// As in [`direct_keeps_record_without_completion`], but the
/// claim stays in the mempool, and the maker's refund replaces it past the
/// CSV and is mined. The record survives the error, recovery closes it on
/// the refund, and the maker fails the held payment back, so the taker's
/// Lightning funds return.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [Normal],
    maker_lightning = [maker_ln.clone()],
    taker_lightning = [taker_ln.clone()],
    setup = [
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn direct_record_survives_a_refund(
    world: &mut World,
    maker_ln: Arc<MockLightningBackend>,
    taker_ln: Arc<MockLightningBackend>,
) {
    let _admitted = Switch::on(&ADMIT_NEW_SWAP_OUTS);
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let maker = world.makers()[0].inner().clone();
    let maker_address = world.makers()[0].address();
    let _market = SpendFeerate::set(10.0);
    pause_block_generation(&framework);
    let miner = MinerSkippingHtlcSpends::start(framework.clone(), maker.clone());
    let stopping = stop_maker_at_claim_notice(maker.clone());

    let taker = world.taker_mut().inner_mut();
    assert_left_to_recovery(taker.lightning_swap_out(LnSwapParams {
        amount: Amount::from_sat(40_000),
        maker_address: Some(maker_address),
        locktime: Some(30),
        min_confirmations: 1,
    }));
    assert!(
        !openswap::maker::lightning_handlers::DROP_SWAP_OUT_CLAIMED
            .load(std::sync::atomic::Ordering::SeqCst),
        "the maker never got the claim notice"
    );
    stopping.join().unwrap();
    drop(miner);
    let swap_id = sole_swap_id(&maker);
    let hash: sha256::Hash = swap_id.parse().unwrap();
    let swap = maker
        .get_ln_swap(&swap_id)
        .unwrap()
        .expect("the swap is open");
    let (funding, _) = swap.funding.expect("the swap is funded");
    let claim = mempool_spend_of(bitcoind, funding).expect("the taker's claim is pending");
    assert!(swap.htlc.extract_preimage(&claim).is_some());
    assert_eq!(
        taker.set_ln_claims_sent_for_test(true).unwrap(),
        vec![true],
        "the record must be kept, marked with the claim that went out"
    );
    assert_eq!(
        taker_ln.payment_outcome(hash).unwrap(),
        PaymentOutcome::Pending
    );

    // Back up past the CSV, the maker's refund replaces the pending claim.
    world.shutdown_makers();
    maker.watch_service.shutdown();
    let mut config = maker.config.clone();
    config.password = Some("integration-test".to_string());
    drop(maker);
    world.drop_makers();
    let mut restarted = MakerServer::init(config).expect("maker restarts");
    restarted.set_lightning_backend(maker_ln.clone() as Arc<dyn LightningBackend>);
    world.adopt_makers([Arc::new(restarted)]);
    let maker = world.makers()[0].inner().clone();
    let funded_at = bitcoind.client.get_block_count().unwrap()
        - confirmations(bitcoind, &funding.txid) as u64
        + 1;
    mine_empty_to(bitcoind, funded_at + swap.locktime as u64 + 1);
    let refund = record_refund(&maker, &swap_id, node_script(bitcoind), 50.0);
    mine_only(
        bitcoind,
        &[bitcoin::consensus::encode::serialize_hex(&refund)],
    )
    .unwrap();
    assert_eq!(confirmations(bitcoind, &refund.compute_txid()), 1);
    assert!(
        bitcoind
            .client
            .get_mempool_entry(&claim.compute_txid())
            .is_err(),
        "the refund must have replaced the claim"
    );

    // Final, the refund closes the swap and fails the payment back.
    framework.set_block_gen_paused(false);
    wait_until!(
        Duration::from_secs(120),
        every Duration::from_secs(1),
        "the maker to close the refunded swap",
        {
            ln_watchdog_tick_now(&maker);
            maker.get_ln_swap(&swap_id).unwrap().is_none()
        }
    );
    assert_eq!(
        taker_ln.payment_outcome(hash).unwrap(),
        PaymentOutcome::Failed,
        "the refunded swap's payment must fail back to the taker"
    );

    let taker = world.taker_mut().inner_mut();
    let history = recover_all_lightning_swaps(taker, Duration::from_secs(300));
    assert!(
        history.contains(&format!("{swap_id}: already resolved on-chain")),
        "recovery must close the record on the confirmed refund: {:?}",
        history
    );
    maker.shutdown.store(true, Relaxed);
    maker.watch_service.shutdown();
}
