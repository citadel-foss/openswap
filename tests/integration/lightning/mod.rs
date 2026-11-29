//! Lightning swaps against mock Lightning nodes, behind the `lightning`
//! feature.

mod draining_maker;
mod e2e;
mod maker_restart;
mod offer_limits;
mod routed;
mod swap_in;
mod swap_out;

use std::{thread, time::Duration};

use bitcoind::bitcoincore_rpc::RpcApi;

use crate::test_framework::TestFramework;

/// Stops the framework's block generation and waits out a round that may
/// already be mining, so the heights a test reads stay put.
fn pause_block_generation(framework: &TestFramework) {
    framework.set_block_gen_paused(true);
    let bitcoind = &framework.bitcoind;
    let mut height = bitcoind.client.get_block_count().unwrap();
    loop {
        thread::sleep(Duration::from_secs(1));
        let now = bitcoind.client.get_block_count().unwrap();
        if now == height {
            return;
        }
        height = now;
    }
}
