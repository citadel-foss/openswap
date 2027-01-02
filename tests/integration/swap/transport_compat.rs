//! BIP324 is opt-in. Current makers and takers use it with each other and the
//! plaintext framing with releases from before it, and nobody can strip it
//! from a maker that serves it.
//!
//! `PlaintextOnly` makers and takers stand in for the transport of those
//! releases: they speak only plaintext and never list BIP324.

use bitcoin::Amount;
use openswap::{
    protocol::{common_messages::ProtocolVersion, features::BIP324},
    taker::{error::TakerError, MakerOfferCandidate, SwapParams},
};

use crate::test_framework::*;

fn lists_bip324(record: &MakerOfferCandidate) -> bool {
    record.features().iter().any(|name| name == BIP324)
}

/// A current taker runs a whole Legacy swap with current makers in plaintext.
/// Only the transport is old: Legacy swaps now need the handover preimage, so
/// a release from before BIP324 cannot run one. The balances are those of the
/// standard Legacy swap: the transport changes nothing on-chain.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, Normal],
    takers = [PlaintextOnly],
    setup = [
        fund_taker_default(3),
        fund_makers_default(),
        start_makers(120),
        verify_maker_pre_swap_balances(),
    ],
)]
fn a_current_legacy_swap_completes_over_plaintext(world: &mut World) {
    let before = world.balances();
    let params = SwapParams::new(ProtocolVersion::Legacy, Amount::from_sat(500_000), 2)
        .with_tx_count(3)
        .with_required_confirms(1);
    world.mine(1);

    let report = world
        .taker_mut()
        .swap(params)
        .expect("a plaintext taker completes a swap with current makers");

    world.taker().sync();
    world.mine(1);
    world.sync_makers();
    assert_balances!(world, since before; {
        taker: { regular: 14_500_000, swap: 495_952, contract: 0, fidelity: 0, loss: 4_048 },
        makers: {
            regular: [14_501_360, 14_502_893],
            swap: [499_055, 497_485],
            contract: 0,
            fidelity: BOND,
            gain: [658, 621],
        },
    });
    assert_taker_report_exact(&report, Amount::from_sat(500_000), Amount::from_sat(4_048));
}

/// New taker, new and old makers: one route through a current maker, over
/// BIP324, and a maker from before it, in plaintext. The balances are those
/// of the standard Taproot swap. The offerbook keeps BIP324 for the current
/// maker only, so that maker is never offered plaintext again.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, PlaintextOnly],
    takers = [Normal],
    setup = [
        fund_taker_default(3),
        fund_makers_default(),
        start_makers(120),
        verify_maker_pre_swap_balances(),
    ],
    swap(protocol = Taproot, sats = 500_000, makers = 2, tx_count = 3),
)]
fn a_route_mixes_current_makers_and_makers_from_before_bip324(
    world: &mut World,
    params: SwapParams,
) {
    let before = world.balances();
    world.mine(1);

    let report = world
        .taker_mut()
        .swap(params)
        .expect("a route through a current and an old maker completes");

    world.taker().sync();
    world.mine(1);
    world.sync_makers();
    assert_balances!(world, since before; {
        taker: { regular: 14_500_000, swap: 496_294, contract: 0, fidelity: 0, loss: 3_706 },
        makers: {
            regular: [14_501_246, 14_502_665],
            swap: [499_169, 497_713],
            contract: 0,
            fidelity: BOND,
            gain: [658, 621],
        },
    });
    assert_taker_report_exact(&report, Amount::from_sat(500_000), Amount::from_sat(3_706));
    assert!(lists_bip324(&world.maker_record(0)));
    assert!(!lists_bip324(&world.maker_record(1)));
}

/// Downgrade: someone strips BIP324 from a maker that serves it, so the maker
/// answers in plaintext while its Hello still lists BIP324. The taker refuses
/// that plaintext session, never records the maker's offer, and cannot route
/// a swap through it.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, StripBip324],
    takers = [Normal],
    setup = [
        fund_taker_default(3),
        fund_makers_default(),
        start_makers(120),
        verify_maker_pre_swap_balances(),
    ],
)]
fn a_maker_whose_bip324_is_stripped_is_never_used(world: &mut World) {
    let before = world.balances();
    let params = SwapParams::new(ProtocolVersion::Taproot, Amount::from_sat(500_000), 2)
        .with_tx_count(3)
        .with_required_confirms(1);
    world.mine(1);

    let err = world
        .taker_mut()
        .prepare(params)
        .expect_err("a maker that only answers in plaintext while listing BIP324 is refused");
    assert!(
        matches!(err, TakerError::NotEnoughMakersInOfferBook),
        "Expected NotEnoughMakersInOfferBook, got: {:?}",
        err
    );
    assert!(lists_bip324(&world.maker_record(0)));
    let stripped = world.maker_record(1);
    assert!(
        stripped.offer.is_none(),
        "the stripped maker's offer was recorded: {:?}",
        stripped
    );
    let log = std::fs::read_to_string(world.taker_log_path()).unwrap();
    assert!(
        log.contains("refusing the downgrade"),
        "the taker did not refuse the plaintext session"
    );

    world.taker().sync();
    assert_balances!(world, since before; { taker: { contract: 0, loss: 0 } });
}

/// A taker that requires BIP324 swaps with current makers: the requirement is
/// met by the encrypted session, not by a swap's pins. The balances are those
/// of the standard Legacy swap.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, Normal],
    takers = [Normal],
    setup = [
        fund_taker_default(3),
        fund_makers_default(),
        start_makers(120),
        verify_maker_pre_swap_balances(),
    ],
)]
fn a_taker_requiring_bip324_swaps_with_current_makers(world: &mut World) {
    let before = world.balances();
    let params = SwapParams::new(ProtocolVersion::Legacy, Amount::from_sat(500_000), 2)
        .with_tx_count(3)
        .with_required_confirms(1);
    world.taker_mut().require_features(&[BIP324]);
    world.mine(1);

    let report = world
        .taker_mut()
        .swap(params)
        .expect("a taker requiring BIP324 completes a swap with current makers");

    world.taker().sync();
    world.mine(1);
    world.sync_makers();
    assert_balances!(world, since before; {
        taker: { regular: 14_500_000, swap: 495_952, contract: 0, fidelity: 0, loss: 4_048 },
        makers: {
            regular: [14_501_360, 14_502_893],
            swap: [499_055, 497_485],
            contract: 0,
            fidelity: BOND,
            gain: [658, 621],
        },
    });
    assert_taker_report_exact(&report, Amount::from_sat(500_000), Amount::from_sat(4_048));
}

/// A taker that requires BIP324 does not swap with a maker it can reach only
/// in plaintext, and loses nothing: it never retries in plaintext, so the
/// maker's refused handshake is where the route ends.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, PlaintextOnly],
    takers = [Normal],
    setup = [
        fund_taker_default(3),
        fund_makers_default(),
        start_makers(120),
        verify_maker_pre_swap_balances(),
    ],
)]
fn a_taker_requiring_bip324_refuses_a_plaintext_maker(world: &mut World) {
    let before = world.balances();
    let params = SwapParams::new(ProtocolVersion::Legacy, Amount::from_sat(500_000), 2)
        .with_tx_count(3)
        .with_required_confirms(1);
    world.taker_mut().require_features(&[BIP324]);
    world.mine(1);

    let err = world
        .taker_mut()
        .swap(params)
        .expect_err("a route needs the plaintext maker, which the taker refuses");
    assert!(
        format!("{:?}", err).contains("Maker 1 failed")
            && format!("{:?}", err).contains("ConnectionClosed"),
        "the taker did not refuse the plaintext maker at its handshake: {:?}",
        err
    );

    world.taker().sync();
    assert_balances!(world, since before; { taker: { contract: 0, loss: 0 } });
}
