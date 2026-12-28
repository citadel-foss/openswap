//! Lightning swaps against mock Lightning nodes, behind the `lightning`
//! feature.

mod close_channel;
mod draining_maker;
mod e2e;
mod fund_channel;
mod live_ldk;
mod maker_restart;
mod offer_limits;
mod payswap;
mod routed;
mod swap_in;
mod swap_out;
