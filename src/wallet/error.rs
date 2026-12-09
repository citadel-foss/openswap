//! All Wallet-related errors.

use crate::{protocol::error::ProtocolError, security::SecurityError};

use super::fidelity::FidelityError;

/// Represents various errors that can occur within a wallet.
///
/// This enum consolidates errors from multiple sources such as I/O, CBOR parsing,
/// and custom application logic.
#[derive(Debug)]
pub enum WalletError {
    /// Represents a standard I/O error.
    ///
    /// Typically occurs during file or network operations.
    IO(std::io::Error),

    /// Represents an error during CBOR (Concise Binary Object Representation) serialization or deserialization.
    ///
    /// This is used for encoding/decoding data structures.
    Cbor(serde_cbor::Error),

    /// Represents an error during JSON serialization or deserialization.
    ///
    /// This is used for encoding/decoding the wallet backup.
    Json(serde_json::Error),

    /// Represents an error while loading or decrypting sensitive wallet data.
    Security(SecurityError),

    /// Represents an error returned by the Bitcoin Core RPC client.
    ///
    /// Typically occurs during communication with a Bitcoin node.
    Rpc(bitcoind::bitcoincore_rpc::Error),

    /// Represents an error returned by the Electrum client.
    ///
    /// Typically occurs during communication with an Electrum server.
    /// Backend-side conditions without a client error (unexpected responses,
    /// poisoned locks) are wrapped as [`electrum_client::Error::Message`].
    Electrum(electrum_client::Error),

    /// The Electrum backend could not be reached after exhausting every
    /// reconnect attempt.
    ///
    /// Distinct from [`WalletError::Electrum`], which is a single failed call:
    /// this means the transport itself is down (e.g. a Tor circuit that never
    /// came back), so retrying at the call site will not help.
    ElectrumUnreachable {
        /// Connection attempts made before giving up.
        attempts: u8,
        /// Last transport error seen.
        last: electrum_client::Error,
    },

    /// Represents an error from the ZMQ notification transport of the Bitcoin
    /// Core backend (socket setup, connect, or subscription failures).
    Zmq(String),

    /// Represents an error related to BIP32 (Hierarchical Deterministic Wallets).
    ///
    /// This may occur during key derivation or wallet operations involving BIP32 paths.
    BIP32(bitcoin::bip32::Error),

    /// Represents an error related to BIP39 (Mnemonic Codes for Generating Deterministic Keys).
    ///
    /// Typically occurs when handling mnemonic phrases for seed generation.
    BIP39(bip39::Error),

    /// Represents a general error with a descriptive message.
    ///
    /// Use this variant for errors that do not fall under any specific category.
    General(String),

    /// A transaction failed to confirm within its deadline (never reached the
    /// mempool, vanished from it, or outlasted the confirmation timeout).
    /// Distinct from backend failures so callers can decide whether giving up
    /// on the wait is recoverable for them.
    TxConfirmationTimeout(String),

    /// Transactions that never reached our mempool, and whose absence the
    /// backend confirmed for every one of them. Separate from
    /// `TxConfirmationTimeout` because only this one names a withheld
    /// broadcast rather than a wait we gave up on.
    TxNeverBroadcast(Vec<bitcoin::Txid>),

    /// Waiting was interrupted by an external signal (shutdown/abort).
    Interrupted(&'static str),

    /// A wallet or sync coordination lock was poisoned.
    SyncLockPoisoned,

    /// Address allocation must wait for the Core wallet scan to be applied.
    CoreScanPending,

    /// The maker's funding handler reached its wallet scan wait limit.
    CoreScanTimeout,

    /// The address window to watch ends past the absolute cap.
    /// Fixed by the counters and gap, so retrying cannot help.
    WatchWindowCap {
        /// Last index the window would watch.
        window: u32,
        /// Highest index any window may reach.
        cap: u32,
    },

    /// Bitcoin Core is older than v22.0, the first with `listdescriptors`
    /// and `tr()` descriptors. Retrying cannot help.
    CoreTooOld,

    /// The wallet stores no seed phrase: it predates sealed phrases or was
    /// restored from a backup without one.
    MnemonicUnavailable,

    /// The password is not this wallet's password.
    WrongPassword,

    /// The seed phrase does not derive this wallet's master key.
    MnemonicMismatch,

    /// The wallet already stores a seed phrase; it is never replaced.
    MnemonicAlreadyStored,

    /// Represents an error related to protocol violations or unexpected protocol behavior.
    Protocol(ProtocolError),

    /// Represents an error related to fidelity operations.
    ///
    /// Typically specific to application-defined fidelity processes.
    Fidelity(FidelityError),

    /// Represents an error with Bitcoin's locktime conversion.
    ///
    /// This occurs when converting between absolute and relative locktime representations.
    Locktime(bitcoin::blockdata::locktime::absolute::ConversionError),

    /// Represents an error from the Secp256k1 cryptographic library.
    ///
    /// Typically occurs during signature generation or verification.
    Secp(bitcoin::secp256k1::Error),

    /// Represents an error related to Bitcoin consensus rules.
    ///
    /// Use this variant to indicate issues related to transaction or block validation.
    Consensus(String),

    /// Represents an error when the wallet has insufficient funds to complete an operation.
    ///
    /// - `available`: The amount of funds available in the wallet.
    /// - `required`: The amount of funds needed to complete the operation.
    InsufficientFund {
        /// The amount of funds available in the wallet.
        available: u64,
        /// The amount of funds needed to complete the operation.
        required: u64,
    },

    /// Represents an error from the rust-coinselect library.
    ///
    /// Typically occurs during fee calculation or coin selection operations.
    Selection(rust_coinselect::types::SelectionError),

    /// Represents an error caused by an invalid Bitcoin address
    ///
    /// wraps the internal [`bitcoin::address::ParseError`] directly so callers
    /// retain full detail about why parsing failed (bad checksums, wrong prefix,
    /// invalid characters, etc.) without losing information by converting to a
    /// plain string
    InvalidAddress(bitcoin::address::ParseError),

    /// The wallet holds records that need these feature names, which this
    /// build can't serve. The file is left untouched; open it with a newer build.
    NeedsUpgrade(Vec<String>),
}

impl WalletError {
    /// Wraps a failed passphrase prompt as `General`, except a prompt
    /// cancelled with Ctrl-C, which keeps its error so the CLI can exit 130.
    pub(crate) fn prompt_failed(
        context: &str,
        e: impl std::fmt::Display + Into<WalletError>,
    ) -> Self {
        let message = format!("{context}: {e}");
        let e = e.into();
        if e.is_prompt_cancelled() {
            e
        } else {
            Self::General(message)
        }
    }

    /// True when a passphrase prompt was cancelled with Ctrl-C.
    pub fn is_prompt_cancelled(&self) -> bool {
        match self {
            Self::IO(e) | Self::Security(SecurityError::Io(e)) => {
                e.kind() == std::io::ErrorKind::Interrupted
            }
            _ => false,
        }
    }
}

impl From<std::io::Error> for WalletError {
    fn from(e: std::io::Error) -> Self {
        Self::IO(e)
    }
}

impl From<bitcoind::bitcoincore_rpc::Error> for WalletError {
    fn from(value: bitcoind::bitcoincore_rpc::Error) -> Self {
        Self::Rpc(value)
    }
}

impl From<electrum_client::Error> for WalletError {
    fn from(value: electrum_client::Error) -> Self {
        Self::Electrum(value)
    }
}

impl From<bitcoin::bip32::Error> for WalletError {
    fn from(value: bitcoin::bip32::Error) -> Self {
        Self::BIP32(value)
    }
}

impl From<bip39::Error> for WalletError {
    fn from(value: bip39::Error) -> Self {
        Self::BIP39(value)
    }
}

impl From<ProtocolError> for WalletError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

impl From<serde_cbor::Error> for WalletError {
    fn from(value: serde_cbor::Error) -> Self {
        Self::Cbor(value)
    }
}

impl From<serde_json::Error> for WalletError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

impl From<SecurityError> for WalletError {
    fn from(value: SecurityError) -> Self {
        match value {
            SecurityError::NeedsUpgrade(names) => Self::NeedsUpgrade(names),
            other => Self::Security(other),
        }
    }
}

impl From<FidelityError> for WalletError {
    fn from(value: FidelityError) -> Self {
        Self::Fidelity(value)
    }
}

impl From<bitcoin::blockdata::locktime::absolute::ConversionError> for WalletError {
    fn from(value: bitcoin::blockdata::locktime::absolute::ConversionError) -> Self {
        Self::Locktime(value)
    }
}

impl From<bitcoin::secp256k1::Error> for WalletError {
    fn from(value: bitcoin::secp256k1::Error) -> Self {
        Self::Secp(value)
    }
}

impl From<bitcoin::sighash::P2wpkhError> for WalletError {
    fn from(value: bitcoin::sighash::P2wpkhError) -> Self {
        Self::Consensus(value.to_string())
    }
}

impl From<bitcoin::sighash::TaprootError> for WalletError {
    fn from(value: bitcoin::sighash::TaprootError) -> Self {
        Self::Consensus(value.to_string())
    }
}

impl From<bitcoin::key::UncompressedPublicKeyError> for WalletError {
    fn from(value: bitcoin::key::UncompressedPublicKeyError) -> Self {
        Self::Consensus(value.to_string())
    }
}

impl From<bitcoin::transaction::InputsIndexError> for WalletError {
    fn from(value: bitcoin::transaction::InputsIndexError) -> Self {
        Self::Consensus(value.to_string())
    }
}

impl From<bitcoin::consensus::encode::Error> for WalletError {
    fn from(value: bitcoin::consensus::encode::Error) -> Self {
        Self::Consensus(value.to_string())
    }
}

impl From<rust_coinselect::types::SelectionError> for WalletError {
    fn from(value: rust_coinselect::types::SelectionError) -> Self {
        Self::Selection(value)
    }
}

impl From<bitcoin::address::ParseError> for WalletError {
    fn from(value: bitcoin::address::ParseError) -> Self {
        Self::InvalidAddress(value)
    }
}

impl std::fmt::Display for WalletError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalletError::IO(e) => write!(f, "I/O error: {}", e),
            WalletError::Cbor(e) => write!(f, "CBOR error: {}", e),
            WalletError::Json(e) => write!(f, "JSON error: {}", e),
            WalletError::Security(e) => write!(f, "Security error: {}", e),
            WalletError::Rpc(e) => write!(f, "Bitcoin RPC error: {}", e),
            WalletError::Electrum(e) => write!(f, "Electrum error: {}", e),
            WalletError::ElectrumUnreachable { attempts, last } => write!(
                f,
                "Electrum backend unreachable after {} attempt(s), last error: {}",
                attempts, last
            ),
            WalletError::Zmq(msg) => write!(f, "ZMQ error: {}", msg),
            WalletError::BIP32(e) => write!(f, "BIP32 error: {}", e),
            WalletError::BIP39(e) => write!(f, "BIP39 error: {}", e),
            WalletError::General(msg) => write!(f, "{}", msg),
            WalletError::TxConfirmationTimeout(msg) => write!(f, "{}", msg),
            WalletError::TxNeverBroadcast(txids) => {
                write!(f, "Transactions never broadcast: {txids:?}")
            }
            WalletError::Interrupted(reason) => write!(f, "Interrupted: {}", reason),
            WalletError::SyncLockPoisoned => write!(f, "Wallet sync lock poisoned"),
            WalletError::CoreScanPending => write!(f, "Wallet scan pending, retry address allocation after sync"),
            WalletError::CoreScanTimeout => write!(f, "Timed out waiting for the wallet scan during funding"),
            WalletError::WatchWindowCap { window, cap } => write!(
                f,
                "watch window ends at index {window}, past the cap {cap}; if restoring, lower --address-gap"
            ),
            WalletError::CoreTooOld => write!(f, "Bitcoin Core v22.0 or newer is required"),
            WalletError::MnemonicUnavailable => write!(
                f,
                "this wallet has no stored seed phrase; attach your original phrase, \
                 keep an encrypted wallet backup, or sweep the funds to a new wallet"
            ),
            WalletError::WrongPassword => write!(f, "wrong wallet password"),
            WalletError::MnemonicMismatch => {
                write!(f, "the seed phrase does not match this wallet's master key")
            }
            WalletError::MnemonicAlreadyStored => write!(
                f,
                "this wallet already stores a seed phrase; it is never replaced"
            ),
            WalletError::Protocol(e) => write!(f, "Protocol error: {}", e),
            WalletError::Fidelity(e) => write!(f, "Fidelity error: {}", e),
            WalletError::Locktime(e) => write!(f, "Locktime conversion error: {}", e),
            WalletError::Secp(e) => write!(f, "Secp256k1 error: {}", e),
            WalletError::Consensus(msg) => write!(f, "Consensus error: {}", msg),
            WalletError::InsufficientFund {
                available,
                required,
            } => {
                write!(
                    f,
                    "Insufficient funds: available {} sats, required {} sats",
                    available, required
                )
            }
            WalletError::Selection(e) => write!(f, "Coin selection error: {:?}", e),
            WalletError::InvalidAddress(e) => write!(f, "Invalid Bitcoin address: {}", e),
            WalletError::NeedsUpgrade(names) => write!(
                f,
                "this wallet needs a newer build: it uses {names:?}, which this build can't serve"
            ),
        }
    }
}

impl std::error::Error for WalletError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            WalletError::IO(e) => Some(e),
            WalletError::Cbor(e) => Some(e),
            WalletError::Json(e) => Some(e),
            WalletError::Security(e) => Some(e),
            WalletError::Rpc(e) => Some(e),
            WalletError::Electrum(e) => Some(e),
            WalletError::BIP32(e) => Some(e),
            WalletError::BIP39(e) => Some(e),
            WalletError::Locktime(e) => Some(e),
            WalletError::Secp(e) => Some(e),
            WalletError::InvalidAddress(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn prompt_failed_keeps_only_a_cancelled_prompt() {
        let cancelled = || io::Error::new(io::ErrorKind::Interrupted, "Ctrl-C");
        assert!(WalletError::prompt_failed("ctx", cancelled()).is_prompt_cancelled());
        assert!(
            WalletError::prompt_failed("ctx", SecurityError::Io(cancelled())).is_prompt_cancelled()
        );

        let eof = io::Error::new(io::ErrorKind::UnexpectedEof, "Ctrl-D");
        let err = WalletError::prompt_failed("ctx", eof);
        assert!(!err.is_prompt_cancelled());
        assert!(matches!(err, WalletError::General(m) if m == "ctx: Ctrl-D"));
    }
}
