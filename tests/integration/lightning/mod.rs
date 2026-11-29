//! Lightning swaps against mock Lightning nodes, behind the `lightning`
//! feature.

mod draining_maker;
mod e2e;
mod maker_restart;
mod offer_limits;
mod routed;
mod swap_in;
mod swap_out;

use crate::test_framework::TestFramework;

/// Stops the framework's block generation. It returns once no background
/// round is in flight, so the heights a test reads stay put.
fn pause_block_generation(framework: &TestFramework) {
    framework.set_block_gen_paused(true);
}
