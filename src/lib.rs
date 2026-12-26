#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
pub extern crate bitcoin;
pub extern crate bitcoind;

pub(crate) mod atomic_file;
pub mod bip324_stream;
pub mod blocklist;
#[cfg(test)]
mod compat_fixtures;
pub mod error;
#[cfg(feature = "lightning-core")]
pub mod lightning;
pub mod maker;
pub(crate) mod nostr_tunnel;
pub mod protocol;
pub mod security;
pub mod taker;
pub mod utill;
pub mod wallet;
pub mod watch_tower;

/// Logs before and after a blocking lock acquisition.
#[macro_export]
macro_rules! lock_debug {
    ($acquire:expr) => {{
        log::debug!(
            target: "lock",
            "WAIT {:?} {}:{} {}",
            std::thread::current().id(),
            file!(),
            line!(),
            stringify!($acquire)
        );
        let guard = $acquire;
        log::debug!(
            target: "lock",
            "GOT  {:?} {}:{} {}",
            std::thread::current().id(),
            file!(),
            line!(),
            stringify!($acquire)
        );
        guard
    }};
}
