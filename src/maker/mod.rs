//! The OpenSwap Maker.
//!
//! A Maker server that acts as a swap service provider.
//! It can be run in an unix/mac system with local access to Bitcoin Core RPC.
//!
//! Maker server responds to RPC requests via `maker-cli` app, which is used as an
//! operating tool for the server.
//!
//! Default Ports:
//! 6102: Client connection for swaps.
//! 6103: RPC Connection for operations.

mod error;
mod rpc;

pub mod legacy_handlers;
mod legacy_verification;
#[cfg(feature = "lightning")]
pub mod lightning_handlers;
pub mod taproot_handlers;
mod taproot_verification;

pub mod api;
#[cfg(feature = "lightning")]
pub mod close_channel;
#[cfg(feature = "lightning")]
pub mod fund_channel;
pub mod handlers;
pub mod nostr;
pub mod server;

pub use error::MakerError;
pub use rpc::{
    AuthenticatedRpcRequest, LnChannelSummary, LnNodeStatus, LnSwapSummary, RpcMsgReq, RpcMsgResp,
};

#[cfg(feature = "integration-test")]
pub use api::MakerBehavior;
pub use api::{MakerServer, MakerServerConfig, ShutdownSignal};
pub use handlers::{
    handle_message, ConnectionState, Maker as MakerTrait, MakerConfig as HandlerConfig, SwapPhase,
};
pub use server::{bind_port_retry, start_server};

pub use legacy_handlers::handle_legacy_message;
pub use taproot_handlers::handle_taproot_message;
