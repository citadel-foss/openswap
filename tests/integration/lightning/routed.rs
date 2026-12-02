//! End-to-end routed Lightning swap: the taker pays on-chain to maker 1,
//! maker 1 forwards over Lightning to maker 2, and maker 2 pays the taker
//! back on-chain.
//!
//! The taker is deliberately given **no Lightning backend** — the whole point
//! of the routed topology is that Lightning is the makers' settlement rail,
//! not something the taker needs to run. Both makers get one node of a paired
//! `MockLightningBackend`, so maker 1's payment really parks at maker 2 and
//! its settlement really releases the preimage back to maker 1.

use std::{sync::Arc, time::Duration};

use bitcoin::Amount;
use bitcoind::bitcoincore_rpc::RpcApi;
use openswap::{
    blocklist::BlocklistError,
    lightning::{LightningBackend, MockLightningBackend},
    maker::lightning_handlers::ADMIT_NEW_SWAP_OUTS,
    taker::{error::TakerError, lightning_swap::LnRoutedSwapParams},
    wallet::AddressType,
};

use super::pause_block_generation;
use crate::test_framework::*;

/// One node per maker over a shared ledger, each with a ready channel to the
/// other: maker 0's node pays over Lightning, maker 1's receives.
fn routed_nodes() -> (Arc<MockLightningBackend>, Arc<MockLightningBackend>) {
    let (ln1, ln2) = MockLightningBackend::new_pair();
    open_ready_channel(&ln1, ln2.node_info().unwrap().node_id, Some(500_000_000));
    open_ready_channel(&ln2, ln1.node_info().unwrap().node_id, Some(500_000_000));
    (ln1, ln2)
}

#[world_test(
    backend = BitcoindBackend,
    bind = [(ln1, ln2) = routed_nodes()],
    maker_behaviors = [Normal, Normal],
    // No `taker_lightning` on purpose: a routed swap must work with a taker
    // that has no Lightning node.
    takers = [Normal],
    maker_lightning = [ln1.clone(), ln2],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_routed_swap_e2e(world: &mut World, ln1: Arc<MockLightningBackend>) {
    // Hop 2 is a swap-out, so it needs the second maker to admit one.
    let _admitted = Switch::on(&ADMIT_NEW_SWAP_OUTS);
    // A handle of its own, so the node stays reachable while the taker is borrowed.
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let first_maker = world.makers()[0].address();
    let second_maker = world.makers()[1].address();
    let taker = world.taker_mut().inner_mut();

    let report = taker
        .lightning_swap_routed(LnRoutedSwapParams {
            amount: Amount::from_sat(40_000),
            first_maker: Some(first_maker),
            second_maker: Some(second_maker),
            locktime: Some(60),
            min_confirmations: 1,
        })
        .expect("routed swap must complete");
    log::info!("routed swap report: {report:?}");

    // The taker funded amount + both fees and received exactly `amount`.
    assert_eq!(report.received, Amount::from_sat(40_000));
    assert_eq!(
        report.sent,
        report.received + report.first_fee + report.second_fee,
        "funded amount must be the payout plus both makers' fees"
    );
    assert!(report.first_fee.to_sat() >= 500 && report.second_fee.to_sat() >= 500);

    // The taker's claim of hop 2 must confirm.
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_secs(1),
        "the taker's hop-2 claim to confirm",
        bitcoind
            .client
            .get_raw_transaction_info(&report.claim_txid, None)
            .ok()
            .and_then(|info| info.confirmations)
            .unwrap_or(0)
            >= 1
    );

    // Maker 1 learned the preimage over Lightning and swept hop 1: its
    // funding outpoint stops being spendable. This is the proof the three
    // legs shared one preimage.
    wait_until!(
        Duration::from_secs(90),
        every Duration::from_secs(1),
        "the first maker to sweep hop 1 with the learned preimage",
        bitcoind
            .client
            .get_tx_out(
                &report.funding_outpoint.txid,
                report.funding_outpoint.vout,
                Some(false),
            )
            .unwrap()
            .is_none()
    );

    // Maker 1 must have bounded the Lightning route's CLTV budget rather
    // than paying with LDK's 1008-block default: its own refund window is
    // only `locktime` blocks away. Hop 1's locktime is the requested 60 plus
    // the taker's 48-block routed-hop margin, and the maker budgets what is
    // left of it after the funding's age, minus its 12-block safety margin.
    // The age at payment time lies between zero and the funding's age now.
    let bound = ln1
        .last_pay_cltv_bound()
        .expect("first maker must bound its route CLTV");
    let funding_info = bitcoind
        .client
        .get_raw_transaction_info(&report.funding_outpoint.txid, None)
        .unwrap();
    let funding_height = bitcoind
        .client
        .get_block_header_info(&funding_info.blockhash.expect("hop 1 funding confirmed"))
        .unwrap()
        .height as u32;
    let age_now = bitcoind.client.get_block_count().unwrap() as u32 - funding_height;
    let max_bound = 60 + 48 - 12;
    assert!(
        bound <= max_bound && bound >= max_bound.saturating_sub(age_now),
        "route CLTV bound {} must be hop 1's remaining locktime minus the margin \
         (between {} and {})",
        bound,
        max_bound.saturating_sub(age_now),
        max_bound
    );

    // Hop 1's record went with the swap. Hop 2's stays until its claim is 6
    // deep, so once it is, recovery finds that spend and drops it. Hold the
    // chain still and bury the claim with blocks mined here: a block landing
    // between recovery's tip reads would leave the spend status unknown for
    // this pass.
    pause_block_generation(&framework);
    let confirmations = |txid| {
        bitcoind
            .client
            .get_raw_transaction_info(txid, None)
            .ok()
            .and_then(|info| info.confirmations)
            .unwrap_or(0)
    };
    generate_blocks(
        bitcoind,
        6u32.saturating_sub(confirmations(&report.claim_txid))
            .into(),
    );
    assert!(
        confirmations(&report.claim_txid) >= 6,
        "the claim must be 6 deep"
    );
    let outcomes = taker.recover_lightning_swaps().unwrap();
    assert_eq!(outcomes.len(), 1, "{:?}", outcomes);
    assert!(
        outcomes[0].starts_with(&format!("{}-out: ", report.swap_id))
            && (outcomes[0].contains("already resolved") || outcomes[0].contains("recovered via")),
        "the kept hop-2 record must resolve on its confirmed claim, got: {:?}",
        outcomes
    );
    assert!(taker.recover_lightning_swaps().unwrap().is_empty());
}

/// With screening on, the taker must refuse to claim hop 2 when the second
/// maker funds it from a listed address. Not claiming keeps the preimage
/// private, so hop 1 can only come back to the taker through its refund.
#[world_test(
    backend = BitcoindBackend,
    bind = [(ln1, ln2) = routed_nodes()],
    maker_behaviors = [Normal, Normal],
    takers = [Normal],
    check_blocklist,
    maker_lightning = [ln1, ln2],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        // Only the second maker's source is listed; the first's funding is
        // the same shape so both makers start alike.
        fund_maker_from_one_address(0, 4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_maker_from_one_address(1, 4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_routed_swap_refuses_blocklisted_second_hop(world: &mut World) {
    // Hop 2 is a swap-out, so it needs the second maker to admit one.
    let _admitted = Switch::on(&ADMIT_NEW_SWAP_OUTS);
    let blocked_address = world.sole_regular_utxo_address(1);
    world
        .taker()
        .inner()
        .add_blocklist_entry(
            blocked_address.to_string(),
            Some("second hop source".to_string()),
        )
        .unwrap();

    let first_maker = world.makers()[0].address();
    let second_maker = world.makers()[1].address();
    let taker = world.taker_mut().inner_mut();
    match taker.lightning_swap_routed(LnRoutedSwapParams {
        amount: Amount::from_sat(40_000),
        first_maker: Some(first_maker),
        second_maker: Some(second_maker),
        locktime: Some(60),
        min_confirmations: 1,
    }) {
        Err(TakerError::Blocklist(BlocklistError::BlockedAddress { entry, .. })) => {
            assert_eq!(entry.address, blocked_address.to_string());
        }
        Err(other) => panic!("expected blocked-address error, got {:?}", other),
        Ok(report) => panic!(
            "the taker claimed hop 2 funded from a blocked address: {:?}",
            report
        ),
    }

    // Hop 2 was refused before its outpoint was recorded. Recovery asks the
    // second maker again, screens the funding the same way, and drops hop 2
    // unclaimed. Hop 1 refunds once its timelock matures.
    let history = recover_all_lightning_swaps(taker, Duration::from_secs(300));
    assert!(
        history
            .iter()
            .any(|line| line.ends_with("-out: funding refused by screening; forgotten")),
        "hop 2 must be dropped unclaimed, got: {:?}",
        history
    );
    assert!(
        history.iter().any(|line| line.contains("-in: ")
            && (line.contains("recovered via") || line.contains("already resolved"))),
        "hop 1 must be refunded, got: {:?}",
        history
    );
}

/// With swap-out admission closed (#1239), a routed swap stops at its second
/// hop, before the taker funds the first: hop 2 is a swap-out, which the
/// second maker no longer offers. The taker never asks the first maker for
/// an HTLC, so nothing is funded, recorded or left to recover on any side.
#[world_test(
    backend = BitcoindBackend,
    bind = [(ln1, ln2) = routed_nodes()],
    maker_behaviors = [Normal, Normal],
    takers = [Normal],
    maker_lightning = [ln1, ln2],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_routed_swap_is_refused_before_hop_one_funding(world: &mut World) {
    let first = world.makers()[0].inner().clone();
    let second = world.makers()[1].inner().clone();
    let first_maker = world.makers()[0].address();
    let second_maker = world.makers()[1].address();
    let taker = world.taker_mut().inner_mut();

    match taker.lightning_swap_routed(LnRoutedSwapParams {
        amount: Amount::from_sat(40_000),
        first_maker: Some(first_maker),
        second_maker: Some(second_maker),
        locktime: Some(60),
        min_confirmations: 1,
    }) {
        Err(TakerError::General(reason)) => assert_eq!(
            reason, "maker does not offer this swap direction",
            "the second maker's offer must refuse hop 2"
        ),
        Err(other) => panic!("expected the second hop to be refused, got {:?}", other),
        Ok(report) => panic!(
            "a routed swap completed with admission closed: {:?}",
            report
        ),
    }

    // The taker writes its recovery records just before funding hop 1, so
    // none existing means it funded nothing.
    let outcomes = taker.recover_lightning_swaps().unwrap();
    assert!(
        outcomes.is_empty(),
        "no lightning swap may be on record, got: {:?}",
        outcomes
    );
    assert!(
        first.ln_swaps.lock().unwrap().is_empty(),
        "the first maker must never have been asked for hop 1"
    );
    assert!(
        second.ln_swaps.lock().unwrap().is_empty(),
        "the second maker must not have taken on hop 2"
    );
}
