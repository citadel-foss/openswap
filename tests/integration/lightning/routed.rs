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
    lightning::{
        swap_out::{hold_cltv_delta, LDK_INVOICE_DELTA_SLACK, ROUTE_HOPS_CLTV_ALLOWANCE},
        LightningBackend, MockLightningBackend,
    },
    taker::{error::TakerError, lightning_swap::LnRoutedSwapParams},
    wallet::AddressType,
};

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
    // A handle of its own, so the node stays reachable while the taker is borrowed.
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let first_maker = world.makers()[0].address();
    let second_maker = world.makers()[1].address();
    let taker = world.taker_mut().inner_mut();

    let unreachable = "127.0.0.1:1".to_string();
    match taker.lightning_swap_routed(LnRoutedSwapParams {
        amount: Amount::from_sat(40_000),
        first_maker: Some(unreachable.clone()),
        second_maker: Some(unreachable),
        locktime: Some(60),
        min_confirmations: 1,
    }) {
        Err(TakerError::General(msg)) if msg.contains("two distinct makers") => {}
        other => panic!(
            "expected the same-maker refusal before any connect, got {:?}",
            other
        ),
    }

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
    // only `locktime` blocks away. Hop 1's locktime must clear the route
    // maker 1 pays over: maker 2's hold (which outlasts hop 2's 60-block
    // refund window) plus the forwarding allowance, plus the taker's
    // 12-block safety margin and its 48-block routed-hop margin. The maker budgets what is left of that
    // after the funding's age, minus its own 12-block safety margin. The age
    // at payment time lies between zero and the funding's age now.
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
    let invoice_delta = u32::from(hold_cltv_delta(60)) + LDK_INVOICE_DELTA_SLACK;
    // The whole route maker 1 pays over: the hold plus the forwarding
    // allowance for nodes between the makers.
    let in_locktime = invoice_delta + ROUTE_HOPS_CLTV_ALLOWANCE + 12 + 48;
    assert!(
        in_locktime > 60 + 48,
        "hop 1 must outlast the hold, not just hop 2"
    );
    let max_bound = in_locktime - 12;
    assert!(
        bound <= max_bound && bound >= max_bound.saturating_sub(age_now),
        "route CLTV bound {} must be hop 1's remaining locktime minus the margin \
         (between {} and {})",
        bound,
        max_bound.saturating_sub(age_now),
        max_bound
    );

    // Both hops resolved: no recovery records left behind.
    let outcomes = taker.recover_lightning_swaps().unwrap();
    assert!(
        outcomes.is_empty(),
        "no pending lightning swaps should remain, got: {:?}",
        outcomes
    );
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

    // Hop 2 was refused before its outpoint was recorded, so recovery drops
    // it unclaimed. Hop 1 refunds once its timelock matures.
    let history = recover_all_lightning_swaps(taker, Duration::from_secs(300));
    assert!(
        history
            .iter()
            .any(|line| line.ends_with("-out: no on-chain commitment; forgotten")),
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
