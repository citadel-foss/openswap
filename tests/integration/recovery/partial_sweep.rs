//! The taker's post-finalization sweep claims only some incoming coins (a
//! contract a reorg put back in the mempool, a failed broadcast), so the
//! completed swap fails into recovery. Recovery must claim the rest and
//! finish without bringing back the coins already swept: a swept Legacy coin
//! spent its funding output, so its contract output never gets a spend to
//! wait for.

use openswap::{protocol::common_messages::ProtocolVersion, taker::SwapParams};

use crate::test_framework::*;

use std::time::Duration;

/// The taker sweeps 2 of its 3 incoming coins, then recovery sweeps the third
/// and must finish with nothing left in the wallet. The balances are the
/// clean swap's.
#[world_test(
    maker_behaviors = [Normal, Normal],
    takers = [DeferLastIncomingSweep],
    setup = [fund_taker_default(3), fund_makers_default(), start_makers(120), mine(1)],
    swap(protocol = protocol, sats = 500_000, makers = 2, tx_count = 3),
    cases = [
        legacy_taker_recovers_rest_of_partial_sweep(
            backend = BitcoindBackend,
            protocol = ProtocolVersion::Legacy,
            expected_loss = 4_048,
        ),
        legacy_taker_recovers_rest_of_partial_sweep_electrum(
            backend = ElectrumBackend,
            protocol = ProtocolVersion::Legacy,
            expected_loss = 4_048,
        ),
        taproot_taker_recovers_rest_of_partial_sweep(
            backend = BitcoindBackend,
            protocol = ProtocolVersion::Taproot,
            expected_loss = 3_706,
        ),
    ],
)]
fn run_partial_sweep_recovery(world: &mut World, params: SwapParams, expected_loss: u64) {
    let before = world.balances();

    let err = world
        .taker_mut()
        .swap_fails(params, "a deferred incoming coin must fail the swap");
    assert!(
        format!("{err:?}").contains("swept 2/3 incoming swapcoins"),
        "unexpected swap error: {:?}",
        err
    );

    world.taker().await_recovery(Duration::from_secs(180));
    let wallet = world.taker().inner().get_wallet().read().unwrap();
    assert_eq!(
        (
            wallet.get_incoming_swapcoins_count(),
            wallet.get_outgoing_swapcoins_count()
        ),
        (0, 0),
        "recovery must leave no swapcoin behind"
    );
    drop(wallet);

    world.taker().sync();
    assert_balances!(world, since before; {
        taker: { regular: 14_500_000, contract: 0, loss: expected_loss },
    });
    // Recovery never saw the swept coins again.
    assert_log!(world; { lacks "UTXO not available on chain" });
}
