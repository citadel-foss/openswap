//! Swaps with funding confirmation waits.
//!
//! Exercise both multiple confirmations and a first confirmation delayed beyond
//! the maker admission deadline. Route heartbeats must preserve swap activity
//! throughout these waits, and protocol sockets must not expire before use.
//!
//! Both protocols are covered: the wait sites differ (`src/taker/legacy_swap.rs`
//! vs `src/taker/taproot_swap.rs`) even though the keepalive message is shared.

use bitcoin::Amount;
use bitcoind::bitcoincore_rpc::RpcApi;
use openswap::{
    protocol::common_messages::ProtocolVersion,
    taker::{api::MAX_ONCHAIN_REQUIRED_CONFIRMS, SwapParams},
};

use crate::test_framework::*;

use log::info;
use std::{fs, thread, time::Duration};

/// Confirmations to wait for on every funding tx: the most the taker accepts.
///
/// The paused-mining case below separately forces a wall-clock wait beyond the
/// maker's pending-connection deadline.
const REQUIRED_CONFIRMS: u32 = MAX_ONCHAIN_REQUIRED_CONFIRMS;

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
    cases = [
        legacy_multi_confirm_swap(
            protocol = ProtocolVersion::Legacy,
            delay_first_confirmation = false,
        ),
        taproot_multi_confirm_swap(
            protocol = ProtocolVersion::Taproot,
            delay_first_confirmation = false,
        ),
        legacy_confirmation_wait_exceeds_admission_deadline(
            protocol = ProtocolVersion::Legacy,
            delay_first_confirmation = true,
        ),
        taproot_confirmation_wait_exceeds_admission_deadline(
            protocol = ProtocolVersion::Taproot,
            delay_first_confirmation = true,
        ),
    ],
)]
fn run_multi_confirm_swap(
    world: &mut World,
    protocol: ProtocolVersion,
    delay_first_confirmation: bool,
) {
    let before = world.balances();
    let required_confirms = if delay_first_confirmation {
        1
    } else {
        REQUIRED_CONFIRMS
    };
    let swap_params = SwapParams::new(protocol, Amount::from_sat(500000), 2)
        .with_tx_count(3)
        .with_required_confirms(required_confirms);

    world.mine(1);

    let summary = world
        .taker_mut()
        .prepare(swap_params)
        .expect("Failed to prepare openswap");
    let swap_result = if delay_first_confirmation {
        // The miner thread holds its own handle on the framework, so the swap
        // below can borrow the taker mutably.
        let test_framework = world.framework().clone();
        let bitcoind = &test_framework.bitcoind;
        test_framework.set_block_gen_paused(true);
        // Let any in-flight mining tick finish before broadcasting funding.
        thread::sleep(Duration::from_secs(4));
        let mempool_before = bitcoind.client.get_raw_mempool().unwrap();
        thread::scope(|scope| {
            let miner = scope.spawn(|| {
                // Resume mining even if an assertion fails, so the swap thread
                // cannot remain blocked in its confirmation wait during unwind.
                struct ResumeMining<'a>(&'a TestFramework);
                impl Drop for ResumeMining<'_> {
                    fn drop(&mut self) {
                        self.0.set_block_gen_paused(false);
                    }
                }
                let _resume = ResumeMining(&test_framework);
                let funding_txids = wait_for!(
                    Duration::from_secs(120),
                    every Duration::from_millis(100),
                    "the 3 funding txs in the mempool",
                    {
                        let new_txids: Vec<_> = bitcoind
                            .client
                            .get_raw_mempool()
                            .unwrap()
                            .into_iter()
                            .filter(|txid| !mempool_before.contains(txid))
                            .collect();
                        (new_txids.len() == 3).then_some(new_txids)
                    }
                );
                let height = bitcoind.client.get_block_count().unwrap();
                info!("Holding taker funding unconfirmed for 30 seconds at height {height}");
                // The maker's pending connection deadline is 20 seconds in
                // both production and tests. Cross it with funding unconfirmed.
                thread::sleep(Duration::from_secs(30));
                assert_eq!(bitcoind.client.get_block_count().unwrap(), height);
                let mempool = bitcoind.client.get_raw_mempool().unwrap();
                assert!(funding_txids.iter().all(|txid| mempool.contains(txid)));
            });
            let result = world.taker_mut().start(&summary.swap_id);
            miner.join().expect("delayed miner panicked");
            result
        })
    } else {
        world.taker_mut().start(&summary.swap_id)
    };
    swap_result.expect("OpenSwap should complete successfully despite the longer funding wait");

    info!("OpenSwap completed with required_confirms = {required_confirms}");

    world.shutdown_makers();

    world.taker().sync();
    world.mine(1);
    world.sync_makers();

    // Verify the requested confirmation count and that route heartbeats ran.
    assert_log!(world; {
        has format!("Waiting for {required_confirms} confirmation(s)"),
        has "Taker is waiting for funding confirmation",
    });

    // Waiting longer must not change what the swap costs.
    let (taker_swap, taker_loss, maker_regular, maker_swap) = match protocol {
        ProtocolVersion::Legacy => (495_952, 4_048, [14_501_360, 14_502_893], [499_055, 497_485]),
        ProtocolVersion::Taproot => (496_294, 3_706, [14_501_246, 14_502_665], [499_169, 497_713]),
    };
    assert_balances!(world, since before; {
        taker: { regular: 14_500_000, swap: taker_swap, contract: 0, fidelity: 0, loss: taker_loss },
        makers: {
            regular: maker_regular,
            swap: maker_swap,
            contract: 0,
            fidelity: BOND,
            gain: [658, 621],
        },
    });

    info!("Multi-confirmation swap test completed successfully!");
}

/// Each funding batch waits for the depth of the maker that receives it, and
/// the last one, which pays the taker, for the taker's own.
#[world_test(
    backend = BitcoindBackend,
    makers = 2,
    maker_confirms = [2, 3],
    takers = [Normal],
    setup = [
        fund_taker_default(3),
        fund_makers_default(),
        start_makers(120),
        mine(1),
    ],
    swap(protocol = protocol, sats = 500_000, makers = 2, tx_count = 3, confirms = 1),
    cases = [
        legacy_waits_for_each_receiving_makers_depth(protocol = ProtocolVersion::Legacy),
        taproot_waits_for_each_receiving_makers_depth(protocol = ProtocolVersion::Taproot),
    ],
)]
fn run_maker_depth_swap(world: &mut World, params: SwapParams) {
    let summary = world
        .taker_mut()
        .prepare(params)
        .expect("Failed to prepare openswap");
    let mark = log_mark(&*world) as usize;
    world
        .taker_mut()
        .start(&summary.swap_id)
        .expect("OpenSwap should complete with makers deeper than the taker");

    // Each maker repeats the wait on the batch it is handed, in the same log,
    // so the taker's 2, 3, 1 has the makers' own 2 and 3 in between.
    let log = fs::read_to_string(world.taker_log_path()).unwrap();
    let waits: Vec<_> = log[mark..]
        .lines()
        .filter(|line| line.contains("confirmation(s) on 3 transaction(s)"))
        .filter_map(|line| line.split("Waiting for ").nth(1)?.split(' ').next())
        .take(5)
        .collect();
    assert_eq!(waits, ["2", "2", "3", "3", "1"]);
}
