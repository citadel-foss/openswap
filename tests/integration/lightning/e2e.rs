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
    time::{Duration, Instant},
};

use bitcoin::{hashes::sha256, Amount, Network, TxOut};
use bitcoind::bitcoincore_rpc::{json::ScanTxOutRequest, RpcApi};
use openswap::{
    blocklist::BlocklistError,
    lightning::{LightningBackend, MockLightningBackend, PaymentOutcome, Preimage, SwapHtlc},
    maker::{
        lightning_handlers::{ln_watchdog_tick_now, LnMakerPhase},
        MakerServer,
    },
    protocol::features::BIP324,
    taker::{error::TakerError, lightning_swap::LnSwapParams},
    wallet::{AddressType, LnPendingSwap},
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
    let swap_out = taker
        .lightning_swap_out(LnSwapParams {
            amount: Amount::from_sat(40_000),
            maker_address: Some(maker_address),
            // Room for the taker's refund-proximity rule: the claim goes out
            // only while the refund opens over 18 blocks after the tip, and
            // the request comes at about 6 to 12 blocks deep.
            locktime: Some(60),
            min_confirmations: 1,
        })
        .expect("swap-out must complete");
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
/// A maker whose offer carries its real key but whose Hello signs the BIP324
/// session with another key is refused before the taker sends any Lightning
/// request: whoever answered has not proved it holds the offer's key.
/// [`lightning_submarine_swaps_e2e`] is the control with a valid signature.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [SignSessionWithForeignKey],
    takers = [Normal],
    maker_lightning = [maker_ln.clone()],
    taker_lightning = [taker_ln],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_in_refuses_a_maker_that_signs_its_session_with_another_key(
    world: &mut World,
    maker_ln: Arc<MockLightningBackend>,
) {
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
        matches!(&result, Err(TakerError::General(msg)) if msg.contains("channel authentication")),
        "expected a channel authentication failure, got {:?}",
        result
    );
    assert!(
        maker.ln_swaps.lock().unwrap().is_empty(),
        "the maker received a Lightning swap request"
    );
    assert_eq!(maker_ln.last_pay_cltv_bound(), None);
    assert!(taker.recover_lightning_swaps().unwrap().is_empty());
}

/// A banned maker's stored key still binds its address. With the key on
/// record, a swap-in to it by explicit address completes; once the record
/// names another key, whoever answers there is refused before any Lightning
/// request, as it would be for a maker in good standing.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [Normal],
    maker_lightning = [maker_ln.clone()],
    taker_lightning = [taker_ln],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_in_checks_the_stored_key_of_a_banned_maker(
    world: &mut World,
    maker_ln: Arc<MockLightningBackend>,
) {
    let maker = world.makers()[0].inner().clone();
    let maker_address = world.makers()[0].address();
    let params = || LnSwapParams {
        amount: Amount::from_sat(50_000),
        maker_address: Some(maker_address.clone()),
        locktime: None,
        min_confirmations: 1,
    };
    world
        .taker()
        .wait_for_good_makers(1, Duration::from_secs(120));
    let taker = world.taker_mut().inner_mut();
    taker.test_ban_maker(&maker_address).unwrap();
    let banned = taker
        .fetch_offers()
        .unwrap()
        .all_makers()
        .into_iter()
        .find(|m| m.address.to_string() == maker_address)
        .expect("the banned maker is in the offerbook");
    assert!(
        banned.offer.is_some(),
        "the banned maker's offer key is on record"
    );
    taker
        .lightning_swap_in(params())
        .expect("a banned maker presenting its stored key passes the key check");

    let secp = bitcoin::secp256k1::Secp256k1::new();
    let other_key = bitcoin::secp256k1::SecretKey::from_slice(&[9; 32]).unwrap();
    let other_point = bitcoin::PublicKey::new(other_key.public_key(&secp));
    assert!(taker
        .test_set_offerbook_tweakable_point(&maker_address, other_point)
        .unwrap());
    let swaps_before = maker.ln_swaps.lock().unwrap().len();
    let paid_before = maker_ln.last_pay_cltv_bound();
    let result = taker.lightning_swap_in(params());
    assert!(
        matches!(&result, Err(TakerError::General(msg)) if msg.contains("differs from the offerbook")),
        "expected the stored key to be enforced, got {:?}",
        result
    );
    assert_eq!(
        maker.ln_swaps.lock().unwrap().len(),
        swaps_before,
        "the maker received a Lightning swap request"
    );
    assert_eq!(maker_ln.last_pay_cltv_bound(), paid_before);
}

/// A taker that requires BIP324 runs a Lightning swap-in with a maker that
/// serves it: the encrypted session meets the requirement.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [Normal],
    maker_lightning = [maker_ln],
    taker_lightning = [taker_ln],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_in_requiring_bip324_completes_over_bip324(world: &mut World) {
    let maker_address = world.makers()[0].address();
    world.taker_mut().require_features(&[BIP324]);
    let taker = world.taker_mut().inner_mut();
    taker
        .lightning_swap_in(LnSwapParams {
            amount: Amount::from_sat(50_000),
            maker_address: Some(maker_address),
            locktime: None,
            min_confirmations: 1,
        })
        .expect("a taker requiring BIP324 completes a swap-in over BIP324");
}

/// A taker that requires BIP324 refuses a maker that serves only plaintext
/// before sending it any Lightning request.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [PlaintextOnly],
    takers = [Normal],
    maker_lightning = [maker_ln.clone()],
    taker_lightning = [taker_ln],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_in_requiring_bip324_refuses_a_plaintext_maker(
    world: &mut World,
    maker_ln: Arc<MockLightningBackend>,
) {
    let maker = world.makers()[0].inner().clone();
    let maker_address = world.makers()[0].address();
    world.taker_mut().require_features(&[BIP324]);
    let taker = world.taker_mut().inner_mut();
    let result = taker.lightning_swap_in(LnSwapParams {
        amount: Amount::from_sat(50_000),
        maker_address: Some(maker_address),
        locktime: None,
        min_confirmations: 1,
    });
    assert!(
        result.is_err(),
        "the plaintext maker was used: {:?}",
        result
    );
    assert!(
        maker.ln_swaps.lock().unwrap().is_empty(),
        "the maker received a Lightning swap request"
    );
    assert_eq!(maker_ln.last_pay_cltv_bound(), None);
    assert!(taker.recover_lightning_swaps().unwrap().is_empty());
}

/// A taker that requires BIP324 but reaches a maker in plaintext refuses it
/// at the session check, naming the missing transport, before sending it any
/// Lightning request. The maker itself is normal, so the Hello succeeds and
/// only that check stands in the way.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [PlaintextOnly],
    maker_lightning = [maker_ln.clone()],
    taker_lightning = [taker_ln],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_in_requiring_bip324_refuses_a_plaintext_session(
    world: &mut World,
    maker_ln: Arc<MockLightningBackend>,
) {
    let maker = world.makers()[0].inner().clone();
    let maker_address = world.makers()[0].address();
    world.taker_mut().require_features(&[BIP324]);
    let taker = world.taker_mut().inner_mut();
    let err = taker
        .lightning_swap_in(LnSwapParams {
            amount: Amount::from_sat(50_000),
            maker_address: Some(maker_address),
            locktime: None,
            min_confirmations: 1,
        })
        .expect_err("a plaintext session must not meet a BIP324 requirement");
    assert!(
        format!("{err:?}").contains("cannot meet required features")
            && format!("{err:?}").contains(BIP324),
        "{:?}",
        err
    );
    assert!(
        maker.ln_swaps.lock().unwrap().is_empty(),
        "the maker received a Lightning swap request"
    );
    assert_eq!(maker_ln.last_pay_cltv_bound(), None);
    assert!(taker.recover_lightning_swaps().unwrap().is_empty());
}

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
    let history = recover_all_lightning_swaps(taker, Duration::from_secs(300));
    assert!(
        history
            .iter()
            .any(|line| line.contains("recovered via") || line.contains("already resolved")),
        "the taker must refund its swap-in HTLC, got: {:?}",
        history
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

/// A swap-out whose claim branch needs the maker's secret cannot be claimed
/// with the preimage alone, and trying hands `P` to the wallet backend in a
/// spend consensus rejects. So when the maker never released its secret,
/// recovery must send nothing, keep the record, and forget it only once the
/// maker's refund has confirmed.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
)]
fn lightning_taker_recovery_never_claims_without_authorization(world: &mut World) {
    use bitcoin::{
        hashes::{hash160, Hash as _},
        secp256k1::{Secp256k1, SecretKey},
        OutPoint, PublicKey,
    };
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let secp = Secp256k1::new();
    let key = |byte: u8| {
        let secret = SecretKey::from_slice(&[byte; 32]).unwrap();
        (secret, PublicKey::new(secret.public_key(&secp)))
    };
    let (taker_sk, taker_pk) = key(0x21);
    let (maker_sk, maker_pk) = key(0x22);
    let preimage = Preimage([0x23; 32]);
    let auth_hash = hash160::Hash::hash(&[0x24; 32]);
    let locktime: u16 = 10;
    let amount = Amount::from_sat(50_000);
    let htlc = SwapHtlc::new_swap_out(
        &taker_pk,
        &maker_pk,
        &preimage.payment_hash(),
        &auth_hash,
        locktime,
    );

    framework.set_block_gen_paused(true);
    let txid = send_to_address(bitcoind, &htlc.address(Network::Regtest).unwrap(), amount);
    generate_blocks(bitcoind, 1);
    let funding = raw_tx_with_retry(bitcoind, &txid);
    let spk = htlc.script_pubkey().unwrap();
    let vout = funding
        .output
        .iter()
        .position(|o| o.script_pubkey == spk)
        .expect("the HTLC output") as u32;
    let outpoint = OutPoint { txid, vout };

    let taker = world.taker_mut().inner_mut();
    taker
        .plant_pending_swap(
            "unauthorized",
            LnPendingSwap {
                is_swap_in: false,
                preimage: Some(preimage.0),
                redeemscript: htlc.redeemscript().clone(),
                locktime,
                privkey: taker_sk,
                outpoint: Some(outpoint),
                value: Some(amount),
                auth_secret: None,
                claim: None,
            },
        )
        .unwrap();

    let outcomes = taker.recover_lightning_swaps().unwrap();
    // No claim was handed to the backend at all, accepted or not: a refused
    // preimage-only claim would still have carried `P` there. Counted at the
    // `send_tx` call itself, so the check holds at any log level.
    assert_eq!(
        taker.ln_recovery_submissions(),
        0,
        "recovery submitted a claim without the maker's secret"
    );
    assert!(
        outcomes.len() == 1 && outcomes[0].contains("never authorized"),
        "{:?}",
        outcomes
    );
    // Nothing reached the node: the output is unspent even counting the
    // mempool, so no claim carrying the preimage was accepted or relayed.
    assert!(
        bitcoind
            .client
            .get_tx_out(&txid, vout, Some(true))
            .unwrap()
            .is_some(),
        "recovery spent the HTLC without the maker's secret"
    );
    assert_eq!(taker.list_lightning_swaps().unwrap().len(), 1);

    // The maker refunds once the CSV matures; then the record goes.
    generate_blocks(bitcoind, locktime as u64);
    let destination = bitcoind
        .client
        .get_new_address(None, None)
        .unwrap()
        .assume_checked()
        .script_pubkey();
    let refund = htlc
        .create_timelock_spend(outpoint, amount, &maker_sk, destination)
        .unwrap();
    bitcoind.client.send_raw_transaction(&refund).unwrap();
    generate_blocks(bitcoind, 1);

    // The record goes, and recovery says the refund took the HTLC: that is
    // no payout, and must not read as one.
    let outcomes = taker.recover_lightning_swaps().unwrap();
    assert!(
        outcomes.len() == 1 && outcomes[0].contains("the maker's refund confirmed, not our claim"),
        "{:?}",
        outcomes
    );
    assert!(taker.list_lightning_swaps().unwrap().is_empty());
    framework.set_block_gen_paused(false);
}

/// The taker waits for the maker's funding to reach `AUTH_FUNDING_DEPTH`
/// before asking for the authorization secret, which on mainnet is about an
/// hour with nothing sent. A maker drops a Lightning connection that quiet,
/// so the request must not rely on it. The chain stalls here past the
/// maker's idle cutoff (60 s in test builds) while the taker waits; the swap
/// must still complete.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [Normal],
    maker_lightning = [maker_ln],
    taker_lightning = [taker_ln],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_out_survives_the_maker_dropping_a_quiet_connection(world: &mut World) {
    let framework = world.framework().clone();
    let maker = world.makers()[0].inner().clone();
    let maker_address = world.makers()[0].address();
    let taker = world.taker_mut().inner_mut();

    let report = thread::scope(|scope| {
        let swap = scope.spawn(|| {
            taker.lightning_swap_out(LnSwapParams {
                amount: Amount::from_sat(40_000),
                maker_address: Some(maker_address),
                locktime: Some(60),
                min_confirmations: 1,
            })
        });
        wait_until!(
            Duration::from_secs(120),
            every Duration::from_millis(200),
            "the maker to fund the swap-out",
            maker
                .ln_swaps
                .lock()
                .unwrap()
                .values()
                .any(|swap| swap.phase == LnMakerPhase::OutFunded)
        );
        // No blocks, so the taker sits in its depth wait with nothing to
        // send, past the point the maker gives up on the connection.
        framework.set_block_gen_paused(true);
        thread::sleep(Duration::from_secs(75));
        framework.set_block_gen_paused(false);
        swap.join().unwrap()
    });
    let report = report.expect("the swap-out must complete after the maker hung up");
    assert!(report.claim_txid.is_some(), "{:?}", report);
}

/// A swap-out HTLC funded straight from the node, with the taker's record
/// planted as a swap would leave it once the maker's secret arrived.
/// Returns the funding outpoint.
fn plant_authorized_swap_out(
    bitcoind: &bitcoind::BitcoinD,
    taker: &openswap::taker::Taker,
    swap_id: &str,
    locktime: u16,
    amount: Amount,
) -> bitcoin::OutPoint {
    use bitcoin::{
        hashes::{hash160, Hash as _},
        secp256k1::{Secp256k1, SecretKey},
        OutPoint, PublicKey,
    };
    let secp = Secp256k1::new();
    let key = |byte: u8| {
        let secret = SecretKey::from_slice(&[byte; 32]).unwrap();
        (secret, PublicKey::new(secret.public_key(&secp)))
    };
    let (taker_sk, taker_pk) = key(0x31);
    let (_, maker_pk) = key(0x32);
    let preimage = Preimage([0x33; 32]);
    let auth_secret = [0x34; 32];
    let htlc = SwapHtlc::new_swap_out(
        &taker_pk,
        &maker_pk,
        &preimage.payment_hash(),
        &hash160::Hash::hash(&auth_secret),
        locktime,
    );
    let txid = send_to_address(bitcoind, &htlc.address(Network::Regtest).unwrap(), amount);
    generate_blocks(bitcoind, 1);
    let spk = htlc.script_pubkey().unwrap();
    let vout = raw_tx_with_retry(bitcoind, &txid)
        .output
        .iter()
        .position(|o| o.script_pubkey == spk)
        .expect("the HTLC output") as u32;
    let outpoint = OutPoint { txid, vout };
    taker
        .plant_pending_swap(
            swap_id,
            LnPendingSwap {
                is_swap_in: false,
                preimage: Some(preimage.0),
                redeemscript: htlc.redeemscript().clone(),
                locktime,
                privkey: taker_sk,
                outpoint: Some(outpoint),
                value: Some(amount),
                auth_secret: Some(auth_secret),
                claim: None,
            },
        )
        .unwrap();
    outpoint
}

/// The claim of a swap-out planted by [`plant_authorized_swap_out`] to
/// `destination` at `rate`, built from its record.
fn authorized_claim_at(
    record: &LnPendingSwap,
    destination: bitcoin::ScriptBuf,
    rate: f64,
) -> bitcoin::Transaction {
    SwapHtlc::from_redeemscript(record.redeemscript.clone(), record.locktime)
        .create_authorized_hashlock_spend_at(
            record.outpoint.unwrap(),
            record.value.unwrap(),
            &record.privkey,
            &Preimage(record.preimage.unwrap()),
            &record.auth_secret.unwrap(),
            destination,
            rate,
        )
        .unwrap()
}

/// A first swap-out claim is priced at the backend's estimate, and the
/// record names that rate, so a claim that lingers is replaced at double
/// it.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
)]
fn lightning_taker_first_claim_is_priced_at_the_estimate(world: &mut World) {
    use super::maker_restart::{mine_empty_blocks, SpendFeerate};
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    framework.set_block_gen_paused(true);
    let _market = SpendFeerate::set(10.0);
    let taker = world.taker_mut().inner_mut();
    plant_authorized_swap_out(
        bitcoind,
        taker,
        "at-estimate",
        100,
        Amount::from_sat(50_000),
    );
    let record = |taker: &openswap::taker::Taker| {
        taker
            .pending_swap_record("at-estimate")
            .unwrap()
            .expect("the record is kept")
    };

    taker.recover_lightning_swaps().unwrap();
    let first = record(taker).claim.expect("the claim is on record");
    assert_eq!(first.fee_rate, 10.0);
    assert!(bitcoind
        .client
        .get_mempool_entry(&first.tx.compute_txid())
        .is_ok());
    let destination = first.tx.output[0].script_pubkey.clone();
    assert_eq!(
        first.tx,
        authorized_claim_at(&record(taker), destination.clone(), 10.0)
    );

    mine_empty_blocks(bitcoind, 3);
    taker.recover_lightning_swaps().unwrap();
    let bumped = record(taker).claim.expect("the claim is on record");
    assert_eq!(bumped.fee_rate, 20.0);
    assert_eq!(
        bumped.tx,
        authorized_claim_at(&record(taker), destination, 20.0)
    );
    framework.set_block_gen_paused(false);
}

/// A first claim never asks more than the 500 sat/vB a replacement stops
/// at, and an estimate whose fee would pass half the HTLC is lowered to the
/// highest rate within half: at 200 sat/vB a 40,000 sat HTLC's claim would
/// pay 30,000 sat, and goes out at 133.3 sat/vB.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
)]
fn lightning_taker_first_claim_stays_under_the_replacement_caps(world: &mut World) {
    use super::maker_restart::SpendFeerate;
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    framework.set_block_gen_paused(true);
    let market = SpendFeerate::set(700.0);
    let taker = world.taker_mut().inner_mut();
    let record = |taker: &openswap::taker::Taker, swap_id: &str| {
        taker
            .pending_swap_record(swap_id)
            .unwrap()
            .expect("the record is kept")
    };

    plant_authorized_swap_out(bitcoind, taker, "ceiling", 100, Amount::from_sat(1_000_000));
    taker.recover_lightning_swaps().unwrap();
    let claim = record(taker, "ceiling")
        .claim
        .expect("the claim is on record");
    assert_eq!(claim.fee_rate, 500.0);
    assert!(bitcoind
        .client
        .get_mempool_entry(&claim.tx.compute_txid())
        .is_ok());
    assert_eq!(
        claim.tx,
        authorized_claim_at(
            &record(taker, "ceiling"),
            claim.tx.output[0].script_pubkey.clone(),
            500.0
        )
    );

    market.set_rate(200.0);
    plant_authorized_swap_out(bitcoind, taker, "half", 100, Amount::from_sat(40_000));
    taker.recover_lightning_swaps().unwrap();
    let claim = record(taker, "half").claim.expect("the claim is on record");
    assert_eq!(claim.fee_rate, 133.3);
    assert!(bitcoind
        .client
        .get_mempool_entry(&claim.tx.compute_txid())
        .is_ok());
    assert_eq!(
        claim.tx,
        authorized_claim_at(
            &record(taker, "half"),
            claim.tx.output[0].script_pubkey.clone(),
            133.3
        )
    );
    assert_eq!(
        Amount::from_sat(40_000) - claim.tx.output[0].value,
        Amount::from_sat(19_995)
    );
    framework.set_block_gen_paused(false);
}

/// A swap-in HTLC funded straight from the node with a 10-block refund, and
/// the taker's record planted as a funded swap-in leaves it. Returns the
/// HTLC, its funding, and the maker's key and preimage to sweep it with.
fn plant_funded_swap_in(
    bitcoind: &bitcoind::BitcoinD,
    taker: &openswap::taker::Taker,
    swap_id: &str,
) -> (
    SwapHtlc,
    bitcoin::OutPoint,
    bitcoin::secp256k1::SecretKey,
    Preimage,
) {
    use bitcoin::{
        secp256k1::{Secp256k1, SecretKey},
        OutPoint, PublicKey,
    };
    let secp = Secp256k1::new();
    let key = |byte: u8| {
        let secret = SecretKey::from_slice(&[byte; 32]).unwrap();
        (secret, PublicKey::new(secret.public_key(&secp)))
    };
    let (maker_sk, maker_pk) = key(0x41);
    let (taker_sk, taker_pk) = key(0x42);
    let preimage = Preimage([0x43; 32]);
    let amount = Amount::from_sat(50_000);
    let htlc = SwapHtlc::new(&maker_pk, &taker_pk, &preimage.payment_hash(), 10);
    let txid = send_to_address(bitcoind, &htlc.address(Network::Regtest).unwrap(), amount);
    generate_blocks(bitcoind, 1);
    let spk = htlc.script_pubkey().unwrap();
    let vout = raw_tx_with_retry(bitcoind, &txid)
        .output
        .iter()
        .position(|o| o.script_pubkey == spk)
        .expect("the HTLC output") as u32;
    let outpoint = OutPoint { txid, vout };
    taker
        .plant_pending_swap(
            swap_id,
            LnPendingSwap {
                is_swap_in: true,
                preimage: None,
                redeemscript: htlc.redeemscript().clone(),
                locktime: 10,
                privkey: taker_sk,
                outpoint: Some(outpoint),
                value: Some(amount),
                auth_secret: None,
                claim: None,
            },
        )
        .unwrap();
    (htlc, outpoint, maker_sk, preimage)
}

/// Swap-in recovery leaves a spend the node already holds alone: priced at
/// a newer rate, a refund could replace the maker's sweep. Here the
/// maker's sweep is pending past the 10-block refund, where a refund would
/// be valid, and still nothing is sent and the record stays.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
)]
fn lightning_swap_in_recovery_leaves_a_pending_sweep_alone(world: &mut World) {
    use super::maker_restart::mine_empty_blocks;
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    framework.set_block_gen_paused(true);
    let taker = world.taker_mut().inner_mut();
    let (htlc, outpoint, maker_sk, preimage) = plant_funded_swap_in(bitcoind, taker, "swept");
    let destination = bitcoind
        .client
        .get_new_address(None, None)
        .unwrap()
        .assume_checked()
        .script_pubkey();
    let sweep = htlc
        .create_hashlock_spend(
            outpoint,
            Amount::from_sat(50_000),
            &maker_sk,
            &preimage,
            destination,
        )
        .unwrap();
    let sweep_txid = bitcoind.client.send_raw_transaction(&sweep).unwrap();
    mine_empty_blocks(bitcoind, 10);

    let outcomes = taker.recover_lightning_swaps().unwrap();
    assert!(
        outcomes.len() == 1 && outcomes[0].contains("spend pending"),
        "{:?}",
        outcomes
    );
    assert_eq!(taker.ln_recovery_submissions(), 0, "a refund was submitted");
    assert!(bitcoind.client.get_mempool_entry(&sweep_txid).is_ok());
    assert!(taker.pending_swap_record("swept").unwrap().is_some());
    framework.set_block_gen_paused(false);
}

/// While what spends a swap-in HTLC cannot be read, recovery sends no
/// refund, which could replace a spend it cannot see, and keeps the record
/// for the next run.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
)]
fn lightning_swap_in_recovery_sends_nothing_while_the_spend_is_unknown(world: &mut World) {
    use openswap::maker::lightning_handlers::FAIL_PENDING_SPEND_LOOKUP;
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    framework.set_block_gen_paused(true);
    let taker = world.taker_mut().inner_mut();
    let (_, outpoint, ..) = plant_funded_swap_in(bitcoind, taker, "unknown");
    // Past the 10-block refund, so a refund sent now would be valid.
    generate_blocks(bitcoind, 10);

    let outcomes = {
        let _failing = SwapOn::on(&FAIL_PENDING_SPEND_LOOKUP, "unknown");
        taker.recover_lightning_swaps().unwrap()
    };
    assert!(
        outcomes.len() == 1 && outcomes[0].contains("spend status unknown"),
        "{:?}",
        outcomes
    );
    assert_eq!(taker.ln_recovery_submissions(), 0, "a refund was submitted");
    assert!(bitcoind
        .client
        .get_tx_out(&outpoint.txid, outpoint.vout, Some(true))
        .unwrap()
        .is_some());
    assert!(taker.pending_swap_record("unknown").unwrap().is_some());
    framework.set_block_gen_paused(false);
}

/// A mature swap-in refund priced at an estimate whose fee would pass half
/// the HTLC goes out at the highest rate within half: at 700 sat/vB the
/// 50,000 sat HTLC's refund would pay 105,000 sat, and pays 24,990 at
/// 166.6 sat/vB.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
)]
fn lightning_swap_in_recovery_refund_stays_within_half_the_htlc(world: &mut World) {
    use super::maker_restart::{mine_empty_blocks, SpendFeerate};
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    framework.set_block_gen_paused(true);
    let _market = SpendFeerate::set(700.0);
    let taker = world.taker_mut().inner_mut();
    let (_, outpoint, ..) = plant_funded_swap_in(bitcoind, taker, "refund-cap");
    mine_empty_blocks(bitcoind, 10);

    let outcomes = taker.recover_lightning_swaps().unwrap();
    assert!(
        outcomes.len() == 1 && outcomes[0].contains("broadcast"),
        "{:?}",
        outcomes
    );
    assert_eq!(taker.ln_recovery_submissions(), 1);
    let refund = bitcoind
        .client
        .get_raw_mempool()
        .unwrap()
        .into_iter()
        .map(|txid| raw_tx_with_retry(bitcoind, &txid))
        .find(|tx| {
            tx.input
                .iter()
                .any(|input| input.previous_output == outpoint)
        })
        .expect("the refund is in the mempool");
    assert_eq!(
        Amount::from_sat(50_000) - refund.output[0].value,
        Amount::from_sat(24_990)
    );
    framework.set_block_gen_paused(false);
}

/// A taker funds its swap-in HTLC at the backend's estimate, and refuses a
/// swap-in whose funding fee at the estimate would pass half the HTLC
/// before it records the swap or moves a coin.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [Normal],
    maker_lightning = [maker_ln],
    taker_lightning = [taker_ln],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_in_funds_at_the_estimate_within_half_the_htlc(world: &mut World) {
    use super::maker_restart::SpendFeerate;
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let maker_address = world.makers()[0].address();
    let taker = world.taker_mut().inner_mut();
    // Fee and vsize of the funding of the swap-in `taker` runs.
    let funded = |taker: &mut openswap::taker::Taker| {
        let report = taker
            .lightning_swap_in(LnSwapParams {
                amount: Amount::from_sat(50_000),
                maker_address: Some(maker_address.clone()),
                locktime: None,
                min_confirmations: 1,
            })
            .expect("swap-in must complete");
        let funding = raw_tx_with_retry(bitcoind, &report.funding_outpoint.txid);
        let inputs: Amount = funding
            .input
            .iter()
            .map(|input| {
                let spent = input.previous_output;
                raw_tx_with_retry(bitcoind, &spent.txid).output[spent.vout as usize].value
            })
            .sum();
        let outputs: Amount = funding.output.iter().map(|output| output.value).sum();
        ((inputs - outputs).to_sat(), funding.vsize() as u64)
    };

    let market = SpendFeerate::set(25.0);
    let (fee, vsize) = funded(taker);
    assert!(
        25 * vsize <= fee && fee < 26 * vsize,
        "{} sat for {} vB",
        fee,
        vsize
    );

    // The HTLC holds 50,502 sat with the maker's fee. At 160 sat/vB it clears
    // the 48,330 sat contract floor, but a one-input funding, 165 vB by the
    // code's `funding_tx_vsize`, costs 26,400 sat, over half of it.
    market.set_rate(160.0);
    let coins: Vec<_> = taker
        .get_wallet()
        .read()
        .unwrap()
        .list_descriptor_utxo_spend_info()
        .into_iter()
        .map(|(utxo, _)| (utxo.txid, utxo.vout))
        .filter(|(txid, vout)| {
            bitcoind
                .client
                .get_tx_out(txid, *vout, Some(true))
                .unwrap()
                .is_some()
        })
        .collect();
    assert!(!coins.is_empty());
    let refused = taker
        .lightning_swap_in(LnSwapParams {
            amount: Amount::from_sat(50_000),
            maker_address: Some(maker_address.clone()),
            locktime: None,
            min_confirmations: 1,
        })
        .expect_err("the swap-in must be refused");
    assert!(
        format!("{refused:?}").contains("refusing the swap-in"),
        "{:?}",
        refused
    );
    assert!(taker.list_lightning_swaps().unwrap().is_empty());
    for (txid, vout) in coins {
        assert!(
            bitcoind
                .client
                .get_tx_out(&txid, vout, Some(true))
                .unwrap()
                .is_some(),
            "{}:{} was spent",
            txid,
            vout
        );
    }
}

/// A broadcast claim is not a resolved swap-out: evicted, it would leave the
/// maker free to refund after the preimage went public. The record must
/// stay, recovery must send its claim again and replace one that lingers at
/// a higher fee, and the record may go only once a claim confirms.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
)]
fn lightning_taker_keeps_a_swap_out_claim_alive_until_it_confirms(world: &mut World) {
    use super::maker_restart::mine_empty_blocks;
    use bitcoin::Txid;

    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    framework.set_block_gen_paused(true);
    let amount = Amount::from_sat(50_000);
    let taker = world.taker_mut().inner_mut();
    let outpoint = plant_authorized_swap_out(bitcoind, taker, "claim-alive", 100, amount);
    let in_mempool = |txid: &Txid| bitcoind.client.get_mempool_entry(txid).is_ok();
    let claim = |taker: &openswap::taker::Taker| {
        taker
            .pending_swap_record("claim-alive")
            .unwrap()
            .expect("the record is kept")
            .claim
            .expect("the claim is on record")
    };

    // ---- First claim: broadcast and recorded, the record kept ----
    let outcomes = taker.recover_lightning_swaps().unwrap();
    assert!(
        outcomes.len() == 1 && outcomes[0].contains("awaiting confirmation"),
        "{:?}",
        outcomes
    );
    let first = claim(taker);
    let first_txid = first.tx.compute_txid();
    assert!(in_mempool(&first_txid));
    assert!(first.tx.is_explicitly_rbf(), "the claim must signal RBF");

    // ---- Lingering: replaced at a higher fee, to the same destination ----
    mine_empty_blocks(bitcoind, 3);
    let outcomes = taker.recover_lightning_swaps().unwrap();
    let bumped = claim(taker);
    let bumped_txid = bumped.tx.compute_txid();
    assert_ne!(bumped_txid, first_txid, "{:?}", outcomes);
    assert!(bumped.fee_rate > first.fee_rate);
    assert!(bumped.tx.output[0].value < first.tx.output[0].value);
    assert_eq!(
        bumped.tx.output[0].script_pubkey,
        first.tx.output[0].script_pubkey
    );
    assert!(in_mempool(&bumped_txid) && !in_mempool(&first_txid));

    // ---- A recorded claim missing from the mempool is sent again ----
    // Stands in for an eviction: a valid claim on record that the node does
    // not hold.
    let mut record = taker.pending_swap_record("claim-alive").unwrap().unwrap();
    let mut missing = bumped.clone();
    missing.fee_rate = bumped.fee_rate * 2.0;
    missing.broadcast_height = bitcoind.client.get_block_count().unwrap();
    missing.tx = SwapHtlc::from_redeemscript(record.redeemscript.clone(), record.locktime)
        .create_authorized_hashlock_spend_at(
            outpoint,
            amount,
            &record.privkey,
            &Preimage(record.preimage.unwrap()),
            &record.auth_secret.unwrap(),
            bumped.tx.output[0].script_pubkey.clone(),
            missing.fee_rate,
        )
        .unwrap();
    let missing_txid = missing.tx.compute_txid();
    assert!(!in_mempool(&missing_txid));
    record.claim = Some(missing);
    taker.plant_pending_swap("claim-alive", record).unwrap();
    taker.recover_lightning_swaps().unwrap();
    assert!(
        in_mempool(&missing_txid),
        "the recorded claim was not sent again"
    );
    assert_eq!(claim(taker).tx.compute_txid(), missing_txid);

    // ---- Confirmed: only now does the record go ----
    generate_blocks(bitcoind, 1);
    assert!(confirmations(bitcoind, &missing_txid) >= 1);
    let outcomes = taker.recover_lightning_swaps().unwrap();
    assert!(
        outcomes.len() == 1
            && (outcomes[0].contains("recovered via") || outcomes[0].contains("already resolved")),
        "{:?}",
        outcomes
    );
    assert!(taker.list_lightning_swaps().unwrap().is_empty());
    framework.set_block_gen_paused(false);
}

/// Recovery sends no first claim once the maker's refund is too close: the
/// claim would race the refund with the preimage public. It keeps the record
/// and the secret, and hands nothing to the backend.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
)]
fn lightning_taker_recovery_withholds_a_claim_near_the_refund(world: &mut World) {
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    framework.set_block_gen_paused(true);
    let taker = world.taker_mut().inner_mut();
    // Locktime 10: the refund opens 10 blocks after the funding, inside the
    // 18-block headroom from the start.
    let outpoint =
        plant_authorized_swap_out(bitcoind, taker, "too-late", 10, Amount::from_sat(50_000));

    let outcomes = taker.recover_lightning_swaps().unwrap();
    assert!(
        outcomes.len() == 1 && outcomes[0].contains("claim withheld"),
        "{:?}",
        outcomes
    );
    assert_eq!(taker.ln_recovery_submissions(), 0, "a claim was submitted");
    assert!(
        bitcoind
            .client
            .get_tx_out(&outpoint.txid, outpoint.vout, Some(true))
            .unwrap()
            .is_some(),
        "the HTLC was spent"
    );
    let record = taker.pending_swap_record("too-late").unwrap().unwrap();
    assert!(record.auth_secret.is_some() && record.claim.is_none());
    framework.set_block_gen_paused(false);
}

/// A claim recorded before its send but never accepted by the backend (the
/// send failed, or we crashed in between) may never have published the
/// preimage, so near the refund recovery must withhold it, as it would a
/// first claim, and keep it on record. Once accepted, the same claim is
/// sent whatever the window: the preimage may then be public.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
)]
fn lightning_taker_recovery_withholds_an_unsent_claim_near_the_refund(world: &mut World) {
    use openswap::wallet::LnClaimBroadcast;

    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    framework.set_block_gen_paused(true);
    let amount = Amount::from_sat(50_000);
    let taker = world.taker_mut().inner_mut();
    // Locktime 10: the refund opens inside the 18-block headroom.
    let outpoint = plant_authorized_swap_out(bitcoind, taker, "unsent", 10, amount);
    let mut record = taker.pending_swap_record("unsent").unwrap().unwrap();
    let tx = SwapHtlc::from_redeemscript(record.redeemscript.clone(), record.locktime)
        .create_authorized_hashlock_spend_at(
            outpoint,
            amount,
            &record.privkey,
            &Preimage(record.preimage.unwrap()),
            &record.auth_secret.unwrap(),
            miner_spk(bitcoind),
            2.0,
        )
        .unwrap();
    let txid = tx.compute_txid();
    record.claim = Some(LnClaimBroadcast {
        tx,
        fee_rate: 2.0,
        broadcast_height: bitcoind.client.get_block_count().unwrap(),
        replaced: Vec::new(),
        attempted: None,
        unrecognized_spend_at: None,
        sent: false,
    });
    taker.plant_pending_swap("unsent", record.clone()).unwrap();
    let in_mempool = || bitcoind.client.get_mempool_entry(&txid).is_ok();

    // ---- Never accepted: withheld, kept on record, nothing submitted ----
    let outcomes = taker.recover_lightning_swaps().unwrap();
    assert!(
        outcomes.len() == 1 && outcomes[0].contains("claim withheld"),
        "{:?}",
        outcomes
    );
    assert_eq!(
        taker.ln_recovery_submissions(),
        0,
        "an unsent claim was submitted near the refund"
    );
    assert!(!in_mempool());
    let kept = taker
        .pending_swap_record("unsent")
        .unwrap()
        .expect("the record is kept")
        .claim
        .expect("the claim stays on record");
    assert!(!kept.sent && kept.tx.compute_txid() == txid);

    // ---- Accepted before: kept alive whatever the window ----
    record.claim.as_mut().unwrap().sent = true;
    taker.plant_pending_swap("unsent", record).unwrap();
    taker.recover_lightning_swaps().unwrap();
    assert!(in_mempool(), "an accepted claim was not sent again");
    framework.set_block_gen_paused(false);
}

/// A first claim the backend never accepted and that has sat unmined for
/// `CLAIM_BUMP_INTERVAL` blocks is raised by recovery, not sent again at the
/// rate the node already refused. Without the raise it would never become
/// `sent`, so `keep_claim_alive` would never reach it, its fee would never
/// move, and the window would eventually close on it for good.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
)]
fn lightning_taker_recovery_raises_a_lingering_unsent_claim(world: &mut World) {
    use openswap::wallet::LnClaimBroadcast;

    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    framework.set_block_gen_paused(true);
    let amount = Amount::from_sat(50_000);
    let taker = world.taker_mut().inner_mut();
    // Locktime 60: the refund opens far outside the claim headroom, so the
    // rule admits this claim and the fee is all the test is watching.
    let outpoint = plant_authorized_swap_out(bitcoind, taker, "lingering", 60, amount);
    let mut record = taker.pending_swap_record("lingering").unwrap().unwrap();
    let tx = SwapHtlc::from_redeemscript(record.redeemscript.clone(), record.locktime)
        .create_authorized_hashlock_spend_at(
            outpoint,
            amount,
            &record.privkey,
            &Preimage(record.preimage.unwrap()),
            &record.auth_secret.unwrap(),
            miner_spk(bitcoind),
            2.0,
        )
        .unwrap();
    let refused = tx.compute_txid();
    let tip = bitcoind.client.get_block_count().unwrap();
    record.claim = Some(LnClaimBroadcast {
        tx,
        fee_rate: 2.0,
        // Three blocks old: `CLAIM_BUMP_INTERVAL`, the wait before a claim
        // the backend never took is offered at a higher rate.
        broadcast_height: tip - 3,
        replaced: Vec::new(),
        attempted: None,
        unrecognized_spend_at: None,
        sent: false,
    });
    taker.plant_pending_swap("lingering", record).unwrap();

    taker.recover_lightning_swaps().unwrap();

    let claim = taker
        .pending_swap_record("lingering")
        .unwrap()
        .expect("the record is kept")
        .claim
        .expect("a claim stays on record");
    assert!(
        claim.fee_rate > 2.0,
        "the claim was sent again at the refused rate: {:?}",
        claim.fee_rate
    );
    let raised = claim.tx.compute_txid();
    assert_ne!(raised, refused, "the same transaction was sent again");
    assert!(
        claim.replaced.contains(&refused),
        "the refused txid left the record: {:?}",
        claim.replaced
    );
    assert!(
        claim.sent,
        "the raised claim is not marked accepted, so the node refused it"
    );
    assert!(
        bitcoind.client.get_mempool_entry(&raised).is_ok(),
        "the node did not take the raised claim"
    );
    assert!(
        bitcoind.client.get_mempool_entry(&refused).is_err(),
        "the claim the node had refused reached the network"
    );
    framework.set_block_gen_paused(false);
}

/// The maker's closing notice is a courtesy and its Lightning settlement is
/// its own business: the claim's outcome is settled on-chain, so a maker
/// that goes quiet after the claim must cost the swap nothing. Here its
/// handler answers nothing — no completion message, and no settlement of
/// the held payment from that path — and the swap-out must still finish
/// with its claim confirmed and its record cleared.
///
/// What the handler withholds is what this pins. The watchdog settles from
/// a spend it finds on-chain whether or not the notice was answered, which
/// is its job, so nothing here requires the payment to stay unsettled.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [SilentAfterSwapOutClaim],
    takers = [Normal],
    maker_lightning = [maker_ln],
    taker_lightning = [taker_ln],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_out_completes_without_the_makers_last_word(world: &mut World) {
    use openswap::maker::lightning_handlers::SILENT_AFTER_CLAIM;

    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let maker_address = world.makers()[0].address();
    let taker = world.taker_mut().inner_mut();
    let report = taker
        .lightning_swap_out(LnSwapParams {
            amount: Amount::from_sat(40_000),
            maker_address: Some(maker_address),
            locktime: Some(60),
            min_confirmations: 1,
        })
        .expect("the claim's outcome is on-chain, so the swap must finish");
    let claim_txid = report.claim_txid.expect("a claim confirmed");
    assert!(
        taker.list_lightning_swaps().unwrap().is_empty(),
        "the record outlived a confirmed claim"
    );
    // Without this the test would pass against a maker that answered
    // normally, and prove nothing about a silent one.
    assert!(
        SILENT_AFTER_CLAIM.is_on_for(&report.swap_id),
        "the maker answered the claim notice, so nothing was withheld"
    );
    SILENT_AFTER_CLAIM.turn_off(&report.swap_id);

    // What this holds the code to: a maker that says nothing after the claim
    // costs the swap neither its claim nor its record. The bounded closing
    // read is what makes that true — unbound it and this test hangs, on a
    // connection that stays open with nothing ever coming back on it.
    //
    // It does not pin the order of the claim wait and the settlement wait.
    // Under continuous mining the claim confirms on its own during the
    // settlement's full `LN_STEP_TIMEOUT`, so it is buried by the time the
    // call returns whichever of the two ran first; separating them needs a
    // claim that cannot confirm without being bumped.
    let confirmations = bitcoind
        .client
        .get_raw_transaction_info(&claim_txid, None)
        .unwrap()
        .confirmations
        .unwrap_or(0);
    assert!(
        confirmations >= 1,
        "the reported claim never confirmed: {} confirmations",
        confirmations
    );
}

/// Recording a claim takes the wallet lock, and a block mined while it is
/// held closes the refund-proximity window on a claim the gate admitted. The
/// check between persistence and submission is what catches that, so here
/// the chain moves in exactly that gap: the raised claim must stay on
/// record, unsent, with nothing handed to the backend.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [HoldRecordedClaimBeforeSending],
)]
fn lightning_taker_recovery_withholds_a_claim_the_window_closes_on(world: &mut World) {
    use openswap::{
        taker::lightning_swap::{held_recorded_claim, release_recorded_claim},
        wallet::LnClaimBroadcast,
    };

    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    framework.set_block_gen_paused(true);
    let amount = Amount::from_sat(50_000);
    let taker = world.taker_mut().inner_mut();
    // Locktime 60: the window is open when the pass starts, and forty-five
    // blocks close it without opening the refund at F+60.
    let outpoint = plant_authorized_swap_out(bitcoind, taker, "mid-send", 60, amount);
    let mut record = taker.pending_swap_record("mid-send").unwrap().unwrap();
    let tx = SwapHtlc::from_redeemscript(record.redeemscript.clone(), record.locktime)
        .create_authorized_hashlock_spend_at(
            outpoint,
            amount,
            &record.privkey,
            &Preimage(record.preimage.unwrap()),
            &record.auth_secret.unwrap(),
            miner_spk(bitcoind),
            2.0,
        )
        .unwrap();
    let first = tx.compute_txid();
    let tip = bitcoind.client.get_block_count().unwrap();
    // Three blocks old, so this pass raises the fee and records the raise:
    // the hold lands between that record and the send.
    record.claim = Some(LnClaimBroadcast {
        tx,
        fee_rate: 2.0,
        broadcast_height: tip - 3,
        replaced: Vec::new(),
        attempted: None,
        unrecognized_spend_at: None,
        sent: false,
    });
    taker.plant_pending_swap("mid-send", record).unwrap();

    let miner = framework.clone();
    let moved_chain = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if held_recorded_claim().is_some() {
                generate_blocks(&miner.bitcoind, 45);
                release_recorded_claim();
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    });

    let outcomes = taker.recover_lightning_swaps().unwrap();
    assert!(
        moved_chain.join().unwrap(),
        "the taker never held the recorded claim, so the chain never moved"
    );
    assert!(
        outcomes.len() == 1 && outcomes[0].contains("claim withheld"),
        "{:?}",
        outcomes
    );
    assert_eq!(
        taker.ln_recovery_submissions(),
        0,
        "a claim went out after the window closed on it"
    );

    let claim = taker
        .pending_swap_record("mid-send")
        .unwrap()
        .expect("the record is kept")
        .claim
        .expect("the claim stays on record");
    assert!(claim.fee_rate > 2.0, "the raise was not recorded first");
    assert!(!claim.sent, "the withheld claim is marked accepted");
    assert!(
        bitcoind
            .client
            .get_mempool_entry(&claim.tx.compute_txid())
            .is_err(),
        "the raised claim reached the network"
    );
    assert!(
        bitcoind.client.get_mempool_entry(&first).is_err(),
        "the first claim reached the network"
    );
    framework.set_block_gen_paused(false);
}

/// A maker that releases its secret only once its refund is close leaves a
/// claim racing that refund with the preimage already public. The taker
/// must refuse to claim, keep the record and the secret, and reveal
/// nothing. The relay mines blocks before passing the secret on, as a
/// maker stalling its reply would.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [DelaySwapOutAuthorization],
    takers = [Normal],
    maker_lightning = [maker_ln],
    taker_lightning = [taker_ln],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_out_withholds_a_claim_authorized_too_late(world: &mut World) {
    use openswap::maker::lightning_handlers::{
        held_swap_out_auth, release_swap_out_auth, swap_out_auth_requests,
    };
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let miner = framework.clone();
    let maker_address = world.makers()[0].address();
    // Locktime 60: the maker authorizes while the refund opens more than
    // 12 blocks out, and the request comes at about 6 to 12 blocks deep.
    // Forty more blocks leave the refund within the taker's 18-block
    // headroom, but not yet open.
    //
    // The maker records the authorization, then holds the reply while those
    // blocks are mined here, so the secret reaches the taker only once its
    // own cutoff has closed. Mining from this side keeps the count exact
    // rather than leaving it to how long a wait happens to take.
    let moved_chain = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        while std::time::Instant::now() < deadline {
            if held_swap_out_auth().is_some() {
                // Stop the framework's own mining before moving the chain.
                // The scenario leaves one block between the taker's closed
                // window and the refund opening (funding at F, locktime 60,
                // so the refund opens at F+60 and these forty land at F+59),
                // and a block mined alongside them would open the refund and
                // test a different thing.
                miner.set_block_gen_paused(true);
                generate_blocks(&miner.bitcoind, 40);
                release_swap_out_auth();
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    });
    let taker = world.taker_mut().inner_mut();
    // A backend can refuse a spend after it has seen the witness, so an
    // unspent HTLC alone does not show the preimage stayed home: nothing may
    // be handed to the backend at all.
    let submitted_before = taker.ln_recovery_submissions();
    let err = taker
        .lightning_swap_out(LnSwapParams {
            amount: Amount::from_sat(40_000),
            maker_address: Some(maker_address),
            locktime: Some(60),
            min_confirmations: 1,
        })
        .expect_err("a claim authorized this late must be withheld");
    assert!(
        moved_chain.join().unwrap(),
        "the maker never held its authorization reply, so the chain never moved"
    );
    assert_eq!(
        taker.ln_recovery_submissions(),
        submitted_before,
        "the live swap handed a claim to the backend"
    );
    assert!(
        format!("{err:?}").contains("refusing to claim"),
        "{:?}",
        err
    );

    let swaps = taker.list_lightning_swaps().unwrap();
    assert_eq!(swaps.len(), 1, "{:?}", swaps);
    assert_eq!(
        swap_out_auth_requests(&swaps[0].swap_id),
        1,
        "the taker asked for authorization more than once"
    );
    let record = taker
        .pending_swap_record(&swaps[0].swap_id)
        .unwrap()
        .expect("the record is kept");
    assert!(record.auth_secret.is_some(), "the secret must be kept");
    assert!(record.claim.is_none(), "no claim may be on record");
    let funding = record.outpoint.expect("the funding is on record");
    assert!(
        bitcoind
            .client
            .get_tx_out(&funding.txid, funding.vout, Some(true))
            .unwrap()
            .is_some(),
        "the HTLC was spent: a claim revealed the preimage"
    );

    // Recovery holds to the same rule.
    let outcomes = taker.recover_lightning_swaps().unwrap();
    assert!(
        outcomes.len() == 1 && outcomes[0].contains("claim withheld"),
        "{:?}",
        outcomes
    );
    assert_eq!(
        taker.ln_recovery_submissions(),
        submitted_before,
        "recovery handed a claim to the backend"
    );
}

/// A maker whose chain view moved while it checked the funding refuses the
/// authorization with "ask again". The taker must repeat the request on the
/// same swap rather than abandon a funded swap-out; here the relay answers
/// the first request with that refusal, and the maker authorizes the next.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [Normal],
    takers = [PlaintextOnly],
    maker_lightning = [maker_ln],
    taker_lightning = [taker_ln],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_out_retries_an_ask_again_refusal(world: &mut World) {
    use openswap::protocol::lightning_messages::SWAP_OUT_AUTH_RETRY_REASON;
    let proxy = LnAuthProxy::start(
        world.makers()[0].address(),
        AuthProxyRule::RefuseFirstRequest(SWAP_OUT_AUTH_RETRY_REASON.to_string()),
    );
    let taker = world.taker_mut().inner_mut();
    let report = taker
        .lightning_swap_out(LnSwapParams {
            amount: Amount::from_sat(40_000),
            maker_address: Some(proxy.address.clone()),
            locktime: Some(60),
            min_confirmations: 1,
        })
        .expect("the swap-out must complete after a retryable refusal");
    assert!(report.claim_txid.is_some(), "{:?}", report);
    assert!(
        proxy.auth_requests.load(Relaxed) >= 2,
        "the taker never asked again"
    );
    assert!(taker.list_lightning_swaps().unwrap().is_empty());
}

/// The "ask again" retry over BIP324: a maker that refuses the first
/// authorization request that way gets a second one, and the swap-out
/// completes. The relay test above can only watch it in plaintext.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, taker_ln) = maker_and_taker_nodes()],
    maker_behaviors = [AskAgainOnFirstSwapOutAuth],
    takers = [Normal],
    maker_lightning = [maker_ln],
    taker_lightning = [taker_ln],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_swap_out_retries_an_ask_again_refusal_over_bip324(world: &mut World) {
    use openswap::maker::lightning_handlers::ASKED_AGAIN;
    let maker_address = world.makers()[0].address();
    world.taker_mut().require_features(&[BIP324]);
    let taker = world.taker_mut().inner_mut();
    let report = taker
        .lightning_swap_out(LnSwapParams {
            amount: Amount::from_sat(40_000),
            maker_address: Some(maker_address),
            locktime: Some(60),
            min_confirmations: 1,
        })
        .expect("the swap-out must complete over BIP324 after a retryable refusal");
    assert!(
        ASKED_AGAIN.is_on_for(&report.swap_id),
        "the maker never refused the first request"
    );
    ASKED_AGAIN.turn_off(&report.swap_id);
    assert!(report.claim_txid.is_some(), "{:?}", report);
    assert!(taker.list_lightning_swaps().unwrap().is_empty());
}

/// Nothing but recovery resolves a Lightning record, so a taker must run it
/// when it starts: here a swap-out claim never sent before a restart goes
/// out on startup, and the record goes once it confirms and the taker
/// starts again.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
)]
fn lightning_taker_recovers_swaps_on_startup(world: &mut World) {
    use openswap::taker::Taker;
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    framework.set_block_gen_paused(true);
    let outpoint = plant_authorized_swap_out(
        bitcoind,
        world.taker_mut().inner_mut(),
        "on-startup",
        100,
        Amount::from_sat(50_000),
    );
    let restart = |world: &mut World| {
        world.drop_takers();
        let taker = Taker::init(framework.taker_init_config::<BitcoindBackend>(0))
            .expect("the taker restarts");
        world.adopt_taker(taker);
    };

    restart(world);
    let claim = world
        .taker_mut()
        .inner_mut()
        .pending_swap_record("on-startup")
        .unwrap()
        .expect("the record stays until the claim confirms")
        .claim
        .expect("startup recovery claimed");
    let claim_txid = claim.tx.compute_txid();
    assert!(bitcoind.client.get_mempool_entry(&claim_txid).is_ok());
    assert_eq!(claim.tx.input[0].previous_output, outpoint);

    generate_blocks(bitcoind, 1);
    restart(world);
    assert!(world
        .taker_mut()
        .inner_mut()
        .list_lightning_swaps()
        .unwrap()
        .is_empty());
    framework.set_block_gen_paused(false);
}
