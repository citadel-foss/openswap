//! Lightning backend layer.
//!
//! This module defines a synchronous, backend-agnostic interface
//! ([`LightningBackend`]) to a Lightning node, together with:
//!
//! - `LdkServerBackend` (with the `lightning` feature): an implementation
//!   backed by an [LDK Server](https://github.com/lightningdevkit/ldk-server)
//!   sidecar, reached over gRPC. The async client is bridged to the crate's
//!   synchronous world through a private tokio runtime that never leaks
//!   outside the implementation. A `lightning-core` build has the swap
//!   protocol (scripts, invoice checks, records) but no node backend.
//! - `MockLightningBackend`: a deterministic in-memory implementation for
//!   tests (available under `cfg(test)` or the `integration-test` feature).
//!
//! Higher layers share a backend as `Arc<dyn LightningBackend>` and consume
//! node events by periodically calling [`LightningBackend::poll_event`].

mod backend;
mod config;
mod error;
pub mod invoice;
#[cfg(feature = "lightning")]
mod ldk_server;
#[cfg(any(test, feature = "integration-test"))]
mod mock;
pub mod swap;
pub mod swap_out;
mod types;

pub use backend::LightningBackend;
#[cfg(feature = "lightning")]
pub use config::{backend_from_settings, try_backend_from_settings};
pub use config::{
    default_cert_path, LightningConfig, DEFAULT_LDK_SERVER_URL, DEFAULT_TIMEOUT_SECS,
};
pub use error::LightningError;
#[cfg(feature = "lightning")]
pub use ldk_server::LdkServerBackend;
#[cfg(any(test, feature = "integration-test"))]
pub use mock::MockLightningBackend;
pub use swap::{
    HtlcFunded, SwapError, SwapHtlc, SwapInAccept, SwapInMaker, SwapInParams, SwapInRequest,
    SwapInTaker,
};
pub use swap_out::{SwapOutAccept, SwapOutMaker, SwapOutParams, SwapOutRequest, SwapOutTaker};
pub use types::{
    Balances, Bolt11Invoice, ChannelId, ChannelInfo, ChannelState, InvoiceParams, LnEvent,
    NodeInfo, OpenChannelRequest, PaymentId, PaymentOutcome, Preimage,
};
