//! External processes the tests drive: bitcoind, electrs, ldk-server, the
//! nostr relay and Tor.

pub(super) mod bitcoind;
pub(super) mod electrs;
#[cfg(feature = "lightning")]
pub(super) mod ldk_server;
pub(super) mod nostr;
pub(super) mod tor;
