//! The Wallet API.
//!
//! Currently, wallet synchronization is exclusively performed through RPC for makers.
//! In the future, takers might adopt alternative synchronization methods, such as lightweight wallet solutions.

use std::{
    cmp::max,
    fmt::Display,
    path::PathBuf,
    str::FromStr,
    thread,
    time::{Duration, Instant},
};

use std::collections::{HashMap, HashSet};

use crate::security::{KeyMaterial, SecurityError};

use bip39::Mnemonic;
#[cfg(not(feature = "integration-test"))]
use bitcoin::hashes::{sha512, Hash};
use bitcoin::{
    address::NetworkUnchecked,
    bip32::{ChainCode, ChildNumber, DerivationPath, Xpriv, Xpub},
    block::Header,
    blockdata::constants::COINBASE_MATURITY,
    key::TapTweak,
    secp256k1,
    secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey},
    sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType},
    Address, Amount, Network, OutPoint, PublicKey, Script, ScriptBuf, Transaction, TxOut, Txid,
    Weight, WitnessProgram, WitnessVersion,
};
use bitcoind::bitcoincore_rpc::bitcoincore_rpc_json::{ListUnspentResultEntry, ScanningDetails};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use zeroize::Zeroizing;

use crate::{
    lock_debug,
    protocol::{contract::create_multisig_redeemscript, ProtocolVersion},
    utill::{
        capped_fee, compute_checksum, fee_at_rate_sats, generate_keypair,
        get_hd_path_from_descriptor, now_secs, redeemscript_to_scriptpubkey, HEART_BEAT_INTERVAL,
        LEGACY_CONTRACT_SPEND_VSIZE, MIN_RELAY_FEE_RATE, TAPROOT_KEYPATH_VSIZE,
        TX_BROADCAST_TIMEOUT, TX_CONFIRMATION_TIMEOUT,
    },
};

use rust_coinselect::{
    selectcoin::select_coin,
    types::{CoinSelectionOpt, ExcessStrategy, OutputGroup, SelectionError},
    utils::calculate_fee,
};

use super::{
    backup::RestoreOptions,
    blockchain::{AnyBlockchain, BackendConfig, Blockchain, HdOrigin},
    deniability::verify_swap_proof,
    error::WalletError,
    report::{RecoveryReport, SwapRole},
    seed::{seal_mnemonic, SEED_NOT_BACKED_UP},
    seed_cli::{WalletInUse, IN_USE_MESSAGE},
    storage::{AddressType, SecretXpriv, SwapReservation, WalletStore},
    swapcoin::{contract_timelock, WatchOnlySwapCoin},
};

// these subroutines are coded so that as much as possible they keep all their
// data in the bitcoin core wallet
// for example which privkey corresponds to a scriptpubkey is stored in hd paths

/// Address gap limit of 20 from [BIP-44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki#address-gap-limit):
/// the rolling watch/import window always extends this many unused addresses
/// beyond the last used one per keychain (see [`Wallet::max_watch_index`]).
pub(crate) const ADDRESS_IMPORT_COUNT: u32 = 20;
/// Default gap used while syncing a wallet restored from backup. A seed phrase
/// carries no hand-out counters, so index gaps left by aborted multi-tx
/// funding (see [`Wallet::get_next_internal_addresses`]) must be bridged by
/// scanning alone; a run of unused indices longer than the gap would otherwise
/// end discovery early and strand funds past it. Only costs restore-time
/// queries — syncs after the first completed scan stay at [`ADDRESS_IMPORT_COUNT`].
pub(crate) const RESTORE_ADDRESS_GAP: u32 = 100;
/// Hard caps on the rolling-gap sync loop: a server inventing UTXOs at ever
/// higher indices must not keep the loop or the watch window growing forever.
const MAX_SYNC_PASSES: u32 = 100;
pub(crate) const MAX_WATCH_WINDOW: u32 = 100_000;
/// script-path: sig+preimage+script+control_block (618 WU with the
/// size-checked hashlock leaf and a SIGHASH_ALL signature)
const TAPROOT_SCRIPTPATH_VSIZE: u64 = 155;
/// ≈141 + 1 (growing block-height)
const LEGACY_TIMELOCK_VSIZE: u64 = 142;
/// ≈138 + 2 (growing block-height)
const TAPROOT_TIMELOCK_VSIZE: u64 = 140;

/// Represents a Bitcoin wallet with associated functionality and data.
pub struct Wallet {
    pub(crate) blockchain: AnyBlockchain,
    pub(crate) wallet_file_path: PathBuf,
    pub(crate) store: WalletStore,
    /// Encryption material derived from the user’s passphrase. Wallet files
    /// are always encrypted; this key encrypts the store on disk and seals
    /// the master key in memory. The original passphrase is never stored —
    /// only the derived key is kept in memory.
    pub(crate) store_enc_material: KeyMaterial,
    /// Wallet-side set of outpoints excluded from coin selection.
    pub(crate) locked_utxos: HashSet<OutPoint>,
    /// Outputs of spends a replacement took the place of. A backend can still
    /// list one for a while, as Electrum does from a script answer it keeps
    /// until the server's notification, so [`Self::update_utxo_cache`] keeps
    /// each out of the wallet while a listing shows it unconfirmed.
    pub(crate) retired_outputs: HashSet<OutPoint>,
    /// Validated transaction classes for the last Electrum UTXO snapshot.
    pub(super) electrum_coinbase: HashMap<OutPoint, bool>,
    /// Shared for library wallets, exclusive for daemons, held for the
    /// wallet's lifetime. `None` only offline.
    pub(crate) _in_use: Option<WalletInUse>,
}

/// Manual impl: `AnyBlockchain` (and the encryption material) carry no useful
/// or safe-to-print state, so only the file path and store are shown.
impl std::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wallet")
            .field("wallet_file_path", &self.wallet_file_path)
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

/// Compares two wallets for cryptographic equivalence.
///
/// This comparison checks fields relevant to the cryptographic and functional
/// state of the wallet, intentionally excluding fields that are:
/// - related to file metadata (like `file_name`),
/// - transient or runtime-only (e.g., swap coins, sync height),
/// - dynamic (e.g., `prevout_to_contract_map`).
///
/// The fields checked include:
/// - `network`
/// - `master_key`
/// - `external_index`
/// - `offer_maxsize`
/// - `fidelity_bond`
/// - `wallet_birthday`
/// - `utxo_cache`
///
/// This allows comparing whether two wallets represent the same core cryptographic
/// identity and logic state, regardless of runtime or file system differences.
impl PartialEq for Wallet {
    fn eq(&self, other: &Self) -> bool {
        //self.store == other.store
        //avoided filename
        self.store.network == other.store.network &&
        // Compare the unsealed keys inside their wipe-on-return scopes.
        self.with_master_key(|a| other.with_master_key(|b| Ok(a == b)))
            .unwrap_or(false) &&
        self.store.external_index == other.store.external_index &&
        self.store.internal_index == other.store.internal_index &&
        self.store.offer_maxsize == other.store.offer_maxsize &&
        //avoided incoming_swapcoins
        //avoided outgoing_swapcoins
        //avoided prevout_to_contract_map
        self.store.fidelity_bond == other.store.fidelity_bond &&
        //avoided last_synced_height
        self.store.wallet_birthday == other.store.wallet_birthday &&
        self.store.utxo_cache == other.store.utxo_cache
    }
}

/// Specify the keychain derivation path from [`Wallet::get_derivation_path`]
/// Each kind represents an unhardened index value. Starting with External = 0.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Copy)]
pub(crate) enum KeychainKind {
    External = 0isize,
    Internal,
}

impl KeychainKind {
    fn index_num(&self) -> u32 {
        match self {
            Self::External => 0,
            Self::Internal => 1,
        }
    }
}

/// Enum representing additional data needed to spend a UTXO, in addition to `ListUnspentResultEntry`.
// data needed to find information  in addition to ListUnspentResultEntry
// about a UTXO required to spend it
#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
pub enum UTXOSpendInfo {
    /// Seed Coin (regular wallet UTXO from HD derivation)
    SeedCoin {
        /// HD derivation path for the private key
        path: String,
        /// UTXO value in satoshis
        input_value: Amount,
        /// Address type (P2WPKH or P2TR)
        #[serde(default)]
        address_type: AddressType,
    },
    /// Coins that we have received in a swap
    IncomingSwapCoin {
        /// Multisig redeem script for spending (2-OF-2 MSIG)
        multisig_redeemscript: ScriptBuf,
    },
    /// Coins that we have sent in a swap
    OutgoingSwapCoin {
        /// Multisig redeem script for spending (2-OF-2 MSIG)
        multisig_redeemscript: ScriptBuf,
    },
    /// Timelock contract UTXO (can be claimed after locktime expiry)
    TimelockContract {
        /// Original swap multisig redeem script
        swapcoin_multisig_redeemscript: ScriptBuf,
        /// UTXO value in satoshis
        input_value: Amount,
    },
    /// Hashlock contract UTXO (requires hash preimage to spend)
    HashlockContract {
        /// Original swap multisig redeem script
        swapcoin_multisig_redeemscript: ScriptBuf,
        /// UTXO value in satoshis
        input_value: Amount,
    },
    /// Fidelity Bond Coin (time-locked)
    FidelityBondCoin {
        /// Bond index in wallet's fidelity bond list
        index: u32,
        /// UTXO value in satoshis
        input_value: Amount,
    },
    /// Swept incoming swap coin (recovered to regular wallet address at the end of the Swap)
    SweptCoin {
        /// HD derivation path for the swept address
        path: String,
        /// UTXO value in satoshis
        input_value: Amount,
        /// Address type (P2WPKH or P2TR)
        #[serde(default)]
        address_type: AddressType,
    },
}

impl UTXOSpendInfo {
    /// Estimates Witness Size for different types of UTXOs in the context of OpenSwap
    pub fn estimate_witness_size(&self) -> usize {
        const P2WPKH_WITNESS_SIZE: usize = 107; // 1 + 72 (sig) + 33 (pubkey) + 1 (count)
        const P2TR_WITNESS_SIZE: usize = 66; // 1 (witness items) + 1 (Signature length) + 64 (Schnorr sig)
        const P2WSH_MULTISIG_2OF2_WITNESS_SIZE: usize = 218; //1 + 1 + 72 + 72 + 72
        const FIDELITY_BOND_WITNESS_SIZE: usize = 115; // 1 (count) + 1 (sig len) + 71 (sig) + 1 (script len) + 40 (script) = ~114
        match self {
            Self::SeedCoin { address_type, .. } | Self::SweptCoin { address_type, .. } => {
                match address_type {
                    AddressType::P2WPKH => P2WPKH_WITNESS_SIZE,
                    AddressType::P2TR => P2TR_WITNESS_SIZE,
                }
            }
            Self::IncomingSwapCoin { .. } | Self::OutgoingSwapCoin { .. } => {
                P2WSH_MULTISIG_2OF2_WITNESS_SIZE
            }
            Self::TimelockContract { .. } => 179,
            Self::HashlockContract { .. } => 211,
            Self::FidelityBondCoin { .. } => FIDELITY_BOND_WITNESS_SIZE,
        }
    }
}

/// Spend path of a swap transaction, for protocol-aware vsize estimation.
#[derive(Debug, Clone, Copy)]
pub(crate) enum SpendKind {
    /// Incoming swapcoin spend; `cooperative` = key-path/2-of-2 vs hashlock path.
    ContractSpend { cooperative: bool },
    /// Timelock recovery of an outgoing swapcoin.
    Timelock,
}

/// Per-swapcoin fee budget a PaySwap taker reserves on the final hop, priced
/// at the negotiated feerate and sized for the most expensive settlement
/// path: legacy publishes the contract tx and spends via hashlock; taproot is
/// the script-path spend. Cheaper paths pay the surplus as extra miner fee —
/// a change output back to the taker would link it to the settlement.
/// On the common cooperative path the taker
/// loses the worst-vs-cheap vsize gap per swapcoin: 43 vB for taproot
/// (key-path, 43 sats at the relay floor) and 150 vB for legacy
/// (2-of-2 spend, 150 sats).
pub(crate) fn payment_settlement_budget_sats(
    protocol: crate::protocol::ProtocolVersion,
    feerate: f64,
) -> Option<u64> {
    match protocol {
        crate::protocol::ProtocolVersion::Legacy => {
            fee_at_rate_sats(crate::protocol::contract::CONTRACT_TX_VSIZE, feerate).and_then(
                |contract_fee| {
                    fee_at_rate_sats(LEGACY_CONTRACT_SPEND_VSIZE, feerate)
                        .and_then(|spend_fee| contract_fee.checked_add(spend_fee))
                },
            )
        }
        crate::protocol::ProtocolVersion::Taproot => {
            fee_at_rate_sats(TAPROOT_SCRIPTPATH_VSIZE, feerate)
        }
    }
}

/// Smallest P2TR output value that is not dust: P2TR is the wallet's
/// highest-dust script and its change type.
pub(crate) fn p2tr_min_non_dust_sats() -> u64 {
    let p2tr = ScriptBuf::new_witness_program(
        &WitnessProgram::new(WitnessVersion::V1, &[0; 32]).expect("a 32-byte v1 program is valid"),
    );
    p2tr.minimal_non_dust().to_sat()
}

/// Smallest contract worth creating: it pays the costliest spend path at `feerate`
/// and still leaves a P2TR output, the wallet's highest-dust script, above dust.
pub fn min_contract_value_sats(protocol: ProtocolVersion, feerate: f64) -> Option<u64> {
    payment_settlement_budget_sats(protocol, feerate)?.checked_add(p2tr_min_non_dust_sats())
}

/// Returns the estimated vsize (virtual bytes) for cooperative keypath, preimage (hashlock),
/// and timelock recovery spend transactions only.
pub(crate) fn contract_and_timelock_vsize(
    protocol: crate::protocol::ProtocolVersion,
    kind: SpendKind,
) -> u64 {
    use crate::protocol::ProtocolVersion::{Legacy, Taproot};
    use SpendKind::{ContractSpend, Timelock};

    match (protocol, kind) {
        (Legacy, ContractSpend { .. }) => LEGACY_CONTRACT_SPEND_VSIZE,
        (Taproot, ContractSpend { cooperative: true }) => TAPROOT_KEYPATH_VSIZE,
        (Taproot, ContractSpend { cooperative: false }) => TAPROOT_SCRIPTPATH_VSIZE,
        (Legacy, Timelock) => LEGACY_TIMELOCK_VSIZE,
        (Taproot, Timelock) => TAPROOT_TIMELOCK_VSIZE,
    }
}

impl Display for UTXOSpendInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self {
            UTXOSpendInfo::SeedCoin { .. } => {
                write!(f, "regular")
            }
            UTXOSpendInfo::SweptCoin { .. } => write!(f, "swept-incoming-swap"),
            UTXOSpendInfo::FidelityBondCoin { .. } => write!(f, "fidelity-bond"),
            UTXOSpendInfo::HashlockContract { .. } => write!(f, "hashlock-contract"),
            UTXOSpendInfo::TimelockContract { .. } => write!(f, "timelock-contract"),
            UTXOSpendInfo::IncomingSwapCoin { .. } => write!(f, "incoming-swap"),
            UTXOSpendInfo::OutgoingSwapCoin { .. } => write!(f, "outgoing-swap"),
        }
    }
}

pub(crate) fn infer_address_type(script_pubkey: &Script) -> AddressType {
    if script_pubkey.is_p2wpkh() {
        AddressType::P2WPKH
    } else {
        // P2TR and P2WSH both have 34-byte scriptpubkeys; default non-P2WPKH to P2TR.
        AddressType::P2TR
    }
}

/// Results of sweep/recovery operations with per-contract detail.
#[derive(Debug, Default, Clone)]
pub struct RecoveryOutcome {
    /// (contract_txid, spending_txid) for contracts we successfully spent.
    pub resolved: Vec<(Txid, Txid)>,
    /// Contract txids that were discarded (never broadcast, or their funding is gone).
    pub discarded: Vec<Txid>,
}

/// A spend sent by a recovery pass: (swapcoin key, contract txid, spending txid).
type SentSpend = (String, Txid, Txid);

/// What one [`Wallet::settle_unsent_funding`] pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct UnsentPass {
    /// Unsent funding still holds reserved inputs, waiting out the grace.
    pub(crate) waiting: bool,
    /// This pass gave reserved inputs back to the wallet.
    pub(crate) released: bool,
    /// Every outgoing coin was dead, so the swap was dropped.
    pub(crate) finished: bool,
}

/// Chain state of one swapcoin's contract output on a recovery pass.
#[derive(Debug, PartialEq, Eq)]
enum ContractChainState {
    /// The output is on-chain or was just broadcast; recovery can proceed.
    OnChain,
    /// The output is gone for good; the swapcoin can be dropped.
    Discarded,
    /// Our own timelock recovery already confirmed; record it as resolved.
    RecoveredByTimelock(Txid),
    /// Our own timelock recovery is out but unconfirmed; it can be replaced at
    /// a higher fee.
    RecoveryPending(Transaction),
    /// Nothing decided this pass; the next recovery run retries.
    NotYet,
}

/// True when `replacement_fee` beats `pending_fee` by what a node asks of a
/// replacement: `increment_rate` sat/vB over the replacement's own size.
fn outbids(
    pending_fee: Amount,
    replacement_fee: Amount,
    replacement_vsize: u64,
    increment_rate: f64,
) -> bool {
    fee_at_rate_sats(replacement_vsize, increment_rate)
        .and_then(|increment| pending_fee.checked_add(Amount::from_sat(increment)))
        .is_some_and(|needed| replacement_fee >= needed)
}

fn recovery_address_or_else<F>(
    stored: Option<Address<NetworkUnchecked>>,
    create: F,
) -> Result<(Address<NetworkUnchecked>, bool), WalletError>
where
    F: FnOnce() -> Result<Address<NetworkUnchecked>, WalletError>,
{
    match stored {
        Some(address) => Ok((address, false)),
        None => Ok((create()?, true)),
    }
}

impl RecoveryOutcome {
    /// Returns true if no contracts were resolved or discarded.
    pub fn is_empty(&self) -> bool {
        self.resolved.is_empty() && self.discarded.is_empty()
    }

    /// Total number of contracts handled (resolved + discarded).
    pub fn len(&self) -> usize {
        self.resolved.len() + self.discarded.len()
    }
}

/// Represents total wallet balances of different categories.
#[derive(Serialize, Deserialize, Debug)]
pub struct Balances {
    /// All single signature regular wallet coins (seed balance).
    pub regular: Amount,
    /// All 2of2 multisig coins received in swaps.
    pub swap: Amount,
    /// All live contract transaction balance locked in timelocks.
    pub contract: Amount,
    /// All coins locked in fidelity bonds.
    pub fidelity: Amount,
    /// Spendable amount in wallet (regular + swap balance).
    pub spendable: Amount,
}

impl Wallet {
    /// Initialize the wallet at a given path.
    ///
    /// The path should include the full path for a wallet file.
    /// If the wallet file doesn't exist it will create a new wallet file.
    /// `password` encrypts the file and seals the new seed phrase in it; read
    /// the phrase back with [`Wallet::get_wallet_mnemonic`].
    pub fn init(
        path: &Path,
        blockchain: AnyBlockchain,
        password: Zeroizing<String>,
    ) -> Result<Self, WalletError> {
        Self::init_with_lock(path, blockchain, password, WalletInUse::shared(path)?)
    }

    fn init_with_lock(
        path: &Path,
        blockchain: AnyBlockchain,
        password: Zeroizing<String>,
        in_use: WalletInUse,
    ) -> Result<Self, WalletError> {
        if password.is_empty() {
            return Err(WalletError::General(
                "a passphrase is required to create a wallet; \
                 cleartext wallet files are not supported"
                    .to_string(),
            ));
        }
        let network = blockchain.get_blockchain_info()?.chain;
        // Refuse old Core before a seed is generated or a wallet file is
        // written, whichever caller creates the wallet.
        if let AnyBlockchain::CoreRPC(core) = &blockchain {
            core.require_v22()?;
        }

        // Initialise wallet
        let file_name = path
            .file_name()
            .and_then(|f| f.to_str())
            .ok_or_else(|| {
                WalletError::General("wallet path has no valid UTF-8 file name".to_string())
            })?
            .to_string();

        // Network and key derivation come first: none of it runs while the phrase exists.
        let wallet_birthday = blockchain.get_block_count()?;
        let store_enc_material = KeyMaterial::new_from_password(Some(password.to_string()))
            .expect("a passphrase always yields key material");
        let mnemonic = Mnemonic::generate(12)?;
        let master_key = SecretXpriv(Self::master_key_from_mnemonic(&mnemonic, network)?);
        let sealed_mnemonic = seal_mnemonic(&mnemonic, &master_key.0, network, &password)?;
        drop(mnemonic);
        drop(password);
        // WalletStore::init seals the master key before the first write, so
        // the plaintext key never reaches disk. The phrase is in that write.
        let store = WalletStore::init_with(
            file_name,
            path,
            network,
            master_key.0,
            Some(wallet_birthday),
            None,
            &store_enc_material,
            |store| store.sealed_mnemonic = Some(sealed_mnemonic),
        )?;
        drop(master_key);
        log::info!(
            "Wallet birth_height = {wallet_birthday}, last_synced_height = {:?}",
            store.last_synced_height
        );
        log::warn!("{SEED_NOT_BACKED_UP}");
        Ok(Self {
            blockchain,
            wallet_file_path: path.to_path_buf(),
            store,
            store_enc_material,
            locked_utxos: HashSet::new(),
            retired_outputs: HashSet::new(),
            electrum_coinbase: Default::default(),
            _in_use: Some(in_use),
        })
    }

    /// BIP39 seed to BIP32 master key, without the optional BIP39 passphrase
    pub(super) fn master_key_from_mnemonic(
        mnemonic: &Mnemonic,
        network: Network,
    ) -> Result<Xpriv, WalletError> {
        let seed = zeroize::Zeroizing::new(mnemonic.to_seed(""));
        Ok(Xpriv::new_master(network, seed.as_slice())?)
    }

    /// Get the wallet name
    pub fn get_name(&self) -> &str {
        &self.store.file_name
    }

    /// Verify the deniability proof for a specific swap stored in this wallet.
    pub fn verify_deniability(&self, swap_id: &str) -> Result<bool, std::io::Error> {
        verify_swap_proof(
            self.swap_reports().deniability_proofs,
            &self.blockchain,
            swap_id,
        )
    }

    /// Load wallet data from file and connect to a blockchain backend.
    /// In case of core rpc, core wallet name, and wallet_id field in the file should match.
    ///
    /// Wallet files are always written encrypted. Older files, including
    /// legacy plaintext, migrate under the supplied lock before backend setup.
    /// Opening an encrypted file requires the passphrase it was written with.
    pub(crate) fn load(
        path: &Path,
        blockchain: AnyBlockchain,
        password: Option<String>,
    ) -> Result<Self, WalletError> {
        let password = password.map(Zeroizing::new);
        let in_use = Self::shared_after_migration(path, password.as_ref())?;
        Self::load_with_lock(path, blockchain, password, in_use)
    }

    /// Takes the shared lock for a library load. An older file rewrites on
    /// first read, which no running process may overlap, so it migrates
    /// first under the exclusive lock, as `open_offline` does.
    fn shared_after_migration(
        path: &Path,
        password: Option<&Zeroizing<String>>,
    ) -> Result<WalletInUse, WalletError> {
        // Each reader takes its own copy and wipes it.
        let password = || password.filter(|p| !p.is_empty()).map(|p| p.to_string());
        if path.exists()
            && matches!(
                WalletStore::read_without_upgrade(path, password()),
                Ok(None)
            )
        {
            let Some(_owner) = WalletInUse::exclusive_if_idle(path)? else {
                return Err(WalletError::General(IN_USE_MESSAGE.to_string()));
            };
            match WalletStore::read_from_disk(path, password()) {
                // No passphrase: nothing was written, and the load reports it.
                Err(WalletError::Security(SecurityError::PasswordRequired)) => {}
                other => {
                    other?;
                }
            }
        }
        WalletInUse::shared(path)
    }

    pub(super) fn load_with_lock(
        path: &Path,
        blockchain: AnyBlockchain,
        mut password: Option<Zeroizing<String>>,
        in_use: WalletInUse,
    ) -> Result<Self, WalletError> {
        if password.as_ref().is_some_and(|p| p.is_empty()) {
            password = None;
        }

        // The supplied guard is already held before reading or migrating.
        let (mut store, store_enc_material) =
            Self::read_store(path, password.as_mut().map(|p| std::mem::take(&mut **p)))?;
        // An older file may hold the key in plaintext; seal it before any backend call.
        store.master_key.seal(&store_enc_material)?;
        if let AnyBlockchain::CoreRPC(core) = &blockchain {
            if core.wallet_name() != store.file_name {
                return Err(WalletError::General(format!(
                    "Wallet name of database file and core mismatch, expected {}, found {}",
                    core.wallet_name(),
                    store.file_name
                )));
            }
        }
        let network = blockchain.get_blockchain_info()?.chain;

        // Check if the backend node is running on correct network. Or else hard error.
        if store.network != network {
            log::error!(
                "Wallet file is created for {}, backend is running on {}",
                store.network,
                network
            );
            return Err(WalletError::General("Wrong Bitcoin Network".to_string()));
        }
        log::debug!(
            "Loaded wallet file {} | External Index = {} | Incoming = {} | Outgoing = {}",
            store.file_name,
            store.external_index,
            store.incoming_swapcoins.len(),
            store.outgoing_swapcoins.len()
        );
        // The first restore writes the encrypted file before its scan. A file
        // without a saved tip must finish that scan before it is usable.
        if store.last_synced_height.is_none() {
            store
                .pending_restore
                .get_or_insert_with(RestoreOptions::default);
        }
        let retired_outputs = store.retired_outputs.clone();
        let wallet = Self {
            blockchain,
            wallet_file_path: path.to_path_buf(),
            store,
            store_enc_material,
            locked_utxos: HashSet::new(),
            retired_outputs,
            electrum_coinbase: Default::default(),
            _in_use: Some(in_use),
        };
        wallet.warn_if_seed_not_backed_up();
        Ok(wallet)
    }

    /// Reads and decrypts the wallet file at `path`, refusing a missing
    /// passphrase. Does not touch the backend.
    fn read_store(
        path: &Path,
        password: Option<String>,
    ) -> Result<(WalletStore, KeyMaterial), WalletError> {
        match WalletStore::read_from_disk(path, password) {
            Ok(loaded) => Ok(loaded),
            // Encrypted file, no passphrase supplied. Report how to supply
            // one instead of failing decryption with an empty passphrase.
            Err(WalletError::Security(SecurityError::PasswordRequired)) => {
                Err(WalletError::General(format!(
                    "wallet file {path:?} is encrypted; \
                     provide the wallet passphrase via --password-file or -p"
                )))
            }
            Err(e) => Err(e),
        }
    }

    /// Loads an existing wallet from the given path or initializes a new one if none exists.
    ///
    /// Wallet files are always encrypted, so a passphrase is required both to
    /// open an existing wallet and to create a new one.
    pub(crate) fn load_or_init(
        path: &Path,
        blockchain: AnyBlockchain,
        password: Option<String>,
    ) -> Result<Wallet, WalletError> {
        let password = password.map(Zeroizing::new);
        let in_use = Self::shared_after_migration(path, password.as_ref())?;
        Self::load_or_init_with_lock(
            path,
            blockchain,
            password,
            in_use,
            &crate::utill::NO_SHUTDOWN,
        )
    }

    /// Consumes an already-held guard, so daemon startup reads, migrates and
    /// creates wallets under its one owner lock without taking a second fd.
    pub(crate) fn load_or_init_with_lock(
        path: &Path,
        blockchain: AnyBlockchain,
        password: Option<Zeroizing<String>>,
        in_use: WalletInUse,
        shutdown: &std::sync::atomic::AtomicBool,
    ) -> Result<Wallet, WalletError> {
        let wallet = if path.exists() {
            // wallet already exists, load the wallet. Refuse old Core first,
            // as `Wallet::init` does for a new wallet, so callers that start
            // without syncing get the minimum-version error up front.
            if let AnyBlockchain::CoreRPC(core) = &blockchain {
                core.require_v22()?;
            }
            let mut wallet = Self::load_with_lock(path, blockchain, password, in_use)?;
            if wallet.store.pending_restore.is_some()
                || (wallet.store.pending_core_rescan.is_some() && !wallet.blockchain.is_electrum())
            {
                log::warn!("Wallet at {path:?} has an unfinished scan; resuming it");
                wallet.sync_and_save(shutdown)?;
            }
            log::info!("Wallet file at {path:?} successfully loaded.");
            wallet
        } else {
            // wallet doesn't exists at the given path, create a new one
            let wallet =
                Self::init_with_lock(path, blockchain, password.unwrap_or_default(), in_use)?;

            log::info!("New Wallet created at : {path:?}");
            wallet
        };

        Ok(wallet)
    }

    /// Creates a missing wallet for the CLI and saves its first tip. The seed
    /// phrase is sealed in the file; only a notice to back it up is logged.
    pub fn init_interactive(
        path: &Path,
        backend: &BackendConfig,
        password: Option<String>,
    ) -> Result<(), WalletError> {
        let mut password = password.map(Zeroizing::new);
        if path.exists() {
            // Check a given passphrase now, not on the next start. An older
            // file upgrades on that read, so only under the exclusive lock.
            if let Some(p) = password.as_ref().filter(|p| !p.is_empty()) {
                let check = || -> Result<(), WalletError> {
                    if WalletStore::read_without_upgrade(path, Some(p.to_string()))?.is_none() {
                        let Some(_owner) = WalletInUse::exclusive_if_idle(path)? else {
                            return Err(WalletError::General(IN_USE_MESSAGE.to_string()));
                        };
                        WalletStore::read_from_disk(path, Some(p.to_string()))?;
                    }
                    Ok(())
                };
                check().map_err(|e| {
                    WalletError::General(format!(
                        "wallet {path:?} already exists and could not be opened \
                         with the given passphrase: {e}"
                    ))
                })?;
            }
            return Ok(());
        }
        // `Wallet::init` refuses old Core before a wallet file and seed are written.
        let mut wallet = Self::load_or_init(
            path,
            AnyBlockchain::from_config(backend)?,
            password.as_mut().map(|p| std::mem::take(&mut **p)),
        )?;
        // Save a tip, or the next load resumes this wallet as an unfinished restore.
        wallet.sync_and_save(&crate::utill::NO_SHUTDOWN)
    }

    /// Persist wallet data to disk, creating missing parent directories and file as needed.
    pub(crate) fn save_to_disk(&self) -> Result<(), WalletError> {
        self.store
            .write_to_disk(&self.wallet_file_path, &self.store_enc_material)
    }

    /// Runs `f` with the plaintext master key, unsealing the in-memory key
    /// first and erasing the plaintext copy afterwards. The plaintext key
    /// must not escape the closure; derive whatever is needed inside it.
    pub(crate) fn with_master_key<T>(
        &self,
        f: impl FnOnce(&Xpriv) -> Result<T, WalletError>,
    ) -> Result<T, WalletError> {
        self.store
            .master_key
            .with_unlocked(&self.store_enc_material, f)
    }

    /// Runs `f` with the account-level Xpriv for `address_type`
    /// (`m/purpose'/coin_type'/0'`), erasing the account key afterwards.
    /// Prefer this over [`Wallet::with_master_key`] whenever an account key
    /// suffices — it shortens the master key's exposure and wipes the
    /// derived key too.
    pub(crate) fn with_account_key<T>(
        &self,
        address_type: AddressType,
        f: impl FnOnce(&Xpriv) -> Result<T, WalletError>,
    ) -> Result<T, WalletError> {
        let secp = crate::utill::global_secp();
        self.with_master_key(|master_key| {
            let account = SecretXpriv(master_key.derive_priv(
                secp,
                &Self::get_derivation_path(address_type, self.store.network),
            )?);
            f(&account.0)
        })
    }

    /// Adds a incoming swap coin to the wallet.
    pub(crate) fn add_incoming_swapcoin(&mut self, coin: &super::swapcoin::IncomingSwapCoin) {
        // Use contract txid as key to ensure each swapcoin has a unique entry,
        // even when multiple incoming swapcoins share the same swap_id.
        let key = coin.contract_tx.compute_txid().to_string();
        let mut coin = coin.clone();
        // A stale copy re-inserted must not forget a sweep already sent: a
        // second sweep would conflict with it.
        if coin.spending_tx.is_none() {
            coin.spending_tx = self
                .store
                .incoming_swapcoins
                .get(&key)
                .and_then(|stored| stored.spending_tx.clone());
        }
        self.store.incoming_swapcoins.insert(key.clone(), coin);
        log::info!(
            "Added incoming swapcoin to wallet store: {} (total: {})",
            key,
            self.store.incoming_swapcoins.len()
        );
    }

    /// Adds a outgoing swap coin to the wallet.
    pub(crate) fn add_outgoing_swapcoin(&mut self, coin: &super::swapcoin::OutgoingSwapCoin) {
        // Use contract txid as key to ensure each swapcoin has a unique entry,
        // even when multiple outgoing swapcoins share the same swap_id.
        let key = coin.contract_tx.compute_txid().to_string();
        let mut coin = coin.clone();
        // Both flags only ever go to `true`: a stale copy re-inserted must not
        // make a committed coin look unsent or forget a claimed incoming.
        if let Some(stored) = self.store.outgoing_swapcoins.get(&key) {
            coin.committed |= stored.committed;
            coin.incoming_claimed |= stored.incoming_claimed;
        }
        self.store.outgoing_swapcoins.insert(key.clone(), coin);
        log::info!(
            "Added outgoing swapcoin to wallet store: {} (total: {})",
            key,
            self.store.outgoing_swapcoins.len()
        );
    }

    /// Restarts the swap's unbroadcast grace and saves it, just before a
    /// funding send: a send that may still be in flight after a crash must get
    /// the whole grace, however long the sends before it took.
    pub(crate) fn restart_funding_grace(&mut self, swap_id: &str) -> Result<(), WalletError> {
        if let Some(locks) = self.store.swap_locks.get_mut(swap_id) {
            locks.reserved_at = now_secs();
            self.save_to_disk()?;
        }
        Ok(())
    }

    /// Saves a funding batch's swapcoins in one write: a crash must not leave
    /// half a batch. A failed save leaves none of it.
    pub(crate) fn save_funding_batch(
        &mut self,
        incoming: &[super::swapcoin::IncomingSwapCoin],
        outgoing: &[super::swapcoin::OutgoingSwapCoin],
    ) -> Result<(), WalletError> {
        let key = |tx: &Transaction| tx.compute_txid().to_string();
        let previous_incoming: Vec<_> = incoming
            .iter()
            .map(|coin| key(&coin.contract_tx))
            .map(|k| (k.clone(), self.store.incoming_swapcoins.get(&k).cloned()))
            .collect();
        let previous_outgoing: Vec<_> = outgoing
            .iter()
            .map(|coin| key(&coin.contract_tx))
            .map(|k| (k.clone(), self.store.outgoing_swapcoins.get(&k).cloned()))
            .collect();
        incoming
            .iter()
            .for_each(|coin| self.add_incoming_swapcoin(coin));
        outgoing
            .iter()
            .for_each(|coin| self.add_outgoing_swapcoin(coin));
        let saved = self.save_to_disk();
        if saved.is_err() {
            for (k, coin) in previous_incoming {
                match coin {
                    Some(coin) => self.store.incoming_swapcoins.insert(k, coin),
                    None => self.store.incoming_swapcoins.remove(&k),
                };
            }
            for (k, coin) in previous_outgoing {
                match coin {
                    Some(coin) => self.store.outgoing_swapcoins.insert(k, coin),
                    None => self.store.outgoing_swapcoins.remove(&k),
                };
            }
        }
        saved
    }

    /// Finds a incoming swap coin by swap_id.
    #[allow(dead_code)]
    pub(crate) fn find_incoming_swapcoin(
        &self,
        contract_txid: &str,
    ) -> Option<&super::swapcoin::IncomingSwapCoin> {
        self.store.incoming_swapcoins.get(contract_txid)
    }

    /// Finds a incoming swap coin by contract txid (mutable).
    pub(crate) fn find_incoming_swapcoin_mut(
        &mut self,
        contract_txid: &str,
    ) -> Option<&mut super::swapcoin::IncomingSwapCoin> {
        self.store.incoming_swapcoins.get_mut(contract_txid)
    }

    /// Finds a outgoing swap coin by multisig redeemscript.
    pub(crate) fn find_outgoing_swapcoin_by_multisig(
        &self,
        multisig_redeemscript: &ScriptBuf,
    ) -> Option<&super::swapcoin::OutgoingSwapCoin> {
        for swapcoin in self.store.outgoing_swapcoins.values() {
            // Only check Legacy swapcoins which have my_pubkey and other_pubkey
            if swapcoin.protocol == crate::protocol::ProtocolVersion::Legacy {
                if let (Some(my_pubkey), Some(other_pubkey)) =
                    (swapcoin.my_pubkey, swapcoin.other_pubkey)
                {
                    let computed_script = create_multisig_redeemscript(&my_pubkey, &other_pubkey);
                    if &computed_script == multisig_redeemscript {
                        return Some(swapcoin);
                    }
                }
            }
        }
        None
    }

    /// Finds a incoming swap coin by multisig redeemscript.
    pub(crate) fn find_incoming_swapcoin_by_multisig(
        &self,
        multisig_redeemscript: &ScriptBuf,
    ) -> Option<&super::swapcoin::IncomingSwapCoin> {
        for swapcoin in self.store.incoming_swapcoins.values() {
            if swapcoin.protocol == crate::protocol::ProtocolVersion::Legacy {
                if let (Some(my_pubkey), Some(other_pubkey)) =
                    (swapcoin.my_pubkey, swapcoin.other_pubkey)
                {
                    let computed_script = create_multisig_redeemscript(&my_pubkey, &other_pubkey);
                    if &computed_script == multisig_redeemscript {
                        return Some(swapcoin);
                    }
                }
            }
        }
        None
    }

    /// Removes a incoming swap coin by contract txid.
    pub(crate) fn remove_incoming_swapcoin(
        &mut self,
        contract_txid: &str,
    ) -> Option<super::swapcoin::IncomingSwapCoin> {
        let removed = self.store.incoming_swapcoins.remove(contract_txid);
        if removed.is_some() {
            log::info!(
                "Removed incoming swapcoin from wallet store: {} (remaining: {})",
                contract_txid,
                self.store.incoming_swapcoins.len()
            );
        }
        removed
    }

    /// Adds watch-only swapcoins for a given swap.
    pub(crate) fn add_watchonly_swapcoins(
        &mut self,
        swap_id: &str,
        coins: Vec<super::swapcoin::WatchOnlySwapCoin>,
    ) {
        let count = coins.len();
        self.store
            .watchonly_swapcoins
            .entry(swap_id.to_string())
            .or_default()
            .extend(coins);
        log::info!("Added {} watch-only swapcoins for swap {}", count, swap_id);
    }

    /// True when this wallet talks to an Electrum server rather than Bitcoin Core.
    pub fn is_electrum(&self) -> bool {
        self.blockchain.is_electrum()
    }

    /// Gets the count of incoming swap coins.
    pub fn get_incoming_swapcoins_count(&self) -> usize {
        self.store.incoming_swapcoins.len()
    }

    /// Contract outpoint, timelock and saved refund address of each outgoing
    /// swapcoin, so an integration test can follow a refund on chain.
    #[cfg(feature = "integration-test")]
    pub fn outgoing_refund_targets(
        &self,
    ) -> Vec<(OutPoint, Option<u32>, Option<Address<NetworkUnchecked>>)> {
        self.store
            .outgoing_swapcoins
            .values()
            .map(|coin| {
                (
                    OutPoint::new(
                        coin.contract_tx.compute_txid(),
                        coin.get_contract_output_vout(),
                    ),
                    coin.get_timelock(),
                    coin.recovery_address.clone(),
                )
            })
            .collect()
    }

    /// Gets the count of outgoing swap coins.
    pub fn get_outgoing_swapcoins_count(&self) -> usize {
        self.store.outgoing_swapcoins.len()
    }

    /// Outgoing swap coins of `swap_id` recorded as funded: one per accepted
    /// or seen funding send, plus the taker's first coin, committed before its send.
    #[cfg(feature = "integration-test")]
    pub fn committed_outgoing_swapcoins_count(&self, swap_id: &str) -> usize {
        self.store
            .outgoing_swapcoins
            .values()
            .filter(|coin| coin.swap_id.as_deref() == Some(swap_id) && coin.committed)
            .count()
    }

    /// Returns persisted outgoing contract outpoints, optionally restricted to
    /// the supplied swaps.
    pub(crate) fn outgoing_contract_outpoints(
        &self,
        swap_scope: Option<&HashSet<String>>,
    ) -> Vec<(OutPoint, ScriptBuf)> {
        self.store
            .outgoing_swapcoins
            .values()
            .filter(|sc| {
                swap_scope.is_none_or(|ids| {
                    sc.swap_id
                        .as_ref()
                        .is_some_and(|swap_id| ids.contains(swap_id))
                })
            })
            .map(|sc| {
                let vout = sc.get_contract_output_vout();
                (
                    OutPoint {
                        txid: sc.contract_tx.compute_txid(),
                        vout,
                    },
                    sc.contract_tx.output[vout as usize].script_pubkey.clone(),
                )
            })
            .collect()
    }

    /// Returns persisted incoming contract outpoints, optionally restricted to
    /// the supplied swaps.
    pub(crate) fn incoming_contract_outpoints(
        &self,
        swap_scope: Option<&HashSet<String>>,
    ) -> Vec<(OutPoint, ScriptBuf)> {
        self.store
            .incoming_swapcoins
            .values()
            .filter(|sc| {
                swap_scope.is_none_or(|ids| {
                    sc.swap_id
                        .as_ref()
                        .is_some_and(|swap_id| ids.contains(swap_id))
                })
            })
            .map(|sc| {
                let vout = sc.get_contract_output_vout();
                (
                    OutPoint {
                        txid: sc.contract_tx.compute_txid(),
                        vout,
                    },
                    sc.contract_tx.output[vout as usize].script_pubkey.clone(),
                )
            })
            .collect()
    }

    /// Returns contract outpoints and their scriptPubKeys for all persisted
    /// watchonly swapcoins.
    pub(crate) fn watchonly_contract_outpoints(&self) -> Vec<(OutPoint, ScriptBuf)> {
        self.store
            .watchonly_swapcoins
            .values()
            .flatten()
            .filter_map(|sc| {
                let outpoint = sc.contract_outpoint();
                let output = sc.contract_tx.output.get(outpoint.vout as usize)?;
                Some((outpoint, output.script_pubkey.clone()))
            })
            .collect()
    }

    /// Remove a outgoing swapcoin by contract txid.
    pub(crate) fn remove_outgoing_swapcoin(
        &mut self,
        contract_txid: &str,
    ) -> Option<super::swapcoin::OutgoingSwapCoin> {
        let coin = self.store.outgoing_swapcoins.remove(contract_txid);
        if coin.is_some() {
            log::info!(
                "Removed outgoing swapcoin: {} (remaining: {})",
                contract_txid,
                self.store.outgoing_swapcoins.len()
            );
        }
        coin
    }

    /// Returns contract_txid keys of outgoing swapcoins matching a swap_id.
    pub(crate) fn outgoing_keys_for_swap(&self, swap_id: &str) -> Vec<String> {
        self.store
            .outgoing_swapcoins
            .iter()
            .filter(|(_, sc)| sc.swap_id.as_deref() == Some(swap_id))
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// Whether `swap_id` has an outgoing coin whose funding is not known sent.
    pub(crate) fn has_unsent_funding(&self, swap_id: &str) -> bool {
        self.store
            .outgoing_swapcoins
            .values()
            .any(|coin| coin.swap_id.as_deref() == Some(swap_id) && !coin.committed)
    }

    /// Keep retry state in memory when cleanup cannot be saved.
    pub(crate) fn remove_swap_coins_and_save(
        &mut self,
        swap_id: &str,
        remove_incoming: bool,
        remove_outgoing: bool,
    ) -> Result<(), WalletError> {
        let incoming: Vec<_> = if remove_incoming {
            self.incoming_keys_for_swap(swap_id)
                .into_iter()
                .filter_map(|key| {
                    self.store
                        .incoming_swapcoins
                        .remove(&key)
                        .map(|coin| (key, coin))
                })
                .collect()
        } else {
            Vec::new()
        };
        let outgoing: Vec<_> = if remove_outgoing {
            self.outgoing_keys_for_swap(swap_id)
                .into_iter()
                .filter_map(|key| {
                    self.store
                        .outgoing_swapcoins
                        .remove(&key)
                        .map(|coin| (key, coin))
                })
                .collect()
        } else {
            Vec::new()
        };
        let watchonly = if remove_outgoing {
            self.store.watchonly_swapcoins.remove(swap_id)
        } else {
            None
        };
        let reservation = self.store.swap_locks.remove(swap_id);
        if let Err(error) = self.save_to_disk() {
            self.store.incoming_swapcoins.extend(incoming);
            self.store.outgoing_swapcoins.extend(outgoing);
            if let Some(coins) = watchonly {
                self.store
                    .watchonly_swapcoins
                    .insert(swap_id.to_owned(), coins);
            }
            if let Some(reservation) = reservation {
                self.store
                    .swap_locks
                    .insert(swap_id.to_owned(), reservation);
            }
            return Err(error);
        }
        let mut remaining = self.store.outgoing_swapcoins.len() + outgoing.len();
        for (key, _) in &outgoing {
            remaining -= 1;
            log::info!(
                "Removed outgoing swapcoin: {} (remaining: {})",
                key,
                remaining
            );
        }
        Ok(())
    }

    /// Whether a confirmed transaction other than `tx` spends one of its
    /// inputs, so `tx` can never confirm.
    fn inputs_spent_elsewhere(
        chain: &AnyBlockchain,
        tx: &Transaction,
    ) -> Result<bool, WalletError> {
        for input in &tx.input {
            let outpoint = input.previous_output;
            let parent = match chain.get_raw_transaction(&outpoint.txid, None) {
                Ok(tx) => tx,
                Err(_) if chain.is_tx_unknown(&outpoint.txid)? => continue,
                Err(e) => return Err(e),
            };
            if parent.compute_txid() != outpoint.txid {
                continue;
            }
            if let Some(output) = parent.output.get(outpoint.vout as usize) {
                if chain
                    .confirmed_spending_transaction(&outpoint, &output.script_pubkey)?
                    .is_some_and(|spender| spender.compute_txid() != tx.compute_txid())
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// On-chain swaps with stored recovery or watch-only coins.
    pub(crate) fn onchain_swap_ids(&self) -> HashSet<String> {
        self.store
            .incoming_swapcoins
            .values()
            .filter_map(|coin| coin.swap_id.clone())
            .chain(
                self.store
                    .outgoing_swapcoins
                    .values()
                    .filter_map(|coin| coin.swap_id.clone()),
            )
            .chain(self.store.watchonly_swapcoins.keys().cloned())
            .collect()
    }

    /// All persisted swaps that still own reservations.
    pub(crate) fn swap_ids(&self) -> HashSet<String> {
        let mut ids = self.onchain_swap_ids();
        ids.extend(self.store.ln_pending_swaps.keys().cloned());
        ids.extend(self.store.ln_maker_swaps.keys().cloned());
        ids
    }

    /// Returns contract_txid keys of incoming swapcoins matching a swap_id.
    pub(crate) fn incoming_keys_for_swap(&self, swap_id: &str) -> Vec<String> {
        self.store
            .incoming_swapcoins
            .iter()
            .filter(|(_, sc)| sc.swap_id.as_deref() == Some(swap_id))
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// Ensure a swapcoin's contract tx is on-chain, broadcasting it when needed.
    ///
    /// Every answer comes from a chain query, never from parsing backend error
    /// strings; a transport failure reaches the caller instead of reading as
    /// "output spent".
    fn ensure_contract_on_chain(
        chain: &AnyBlockchain,
        swap_id: &str,
        swapcoin: &super::swapcoin::OutgoingSwapCoin,
    ) -> Result<ContractChainState, WalletError> {
        // An uncommitted coin's funding never went out, or its send failed.
        // Recovery never sends it, but a failed send can still propagate:
        // funding the backend has seen is treated as sent.
        if !swapcoin.committed && !Self::funding_seen(chain, swapcoin)? {
            return Self::unsent_funding_state(chain, swap_id, swapcoin);
        }
        let contract_txid = swapcoin.contract_tx.compute_txid();
        let contract_vout = swapcoin.get_contract_output_vout();
        if chain
            .get_tx_out(&contract_txid, contract_vout, Some(false))?
            .is_some()
        {
            // Core's confirmed view keeps an output that a mempool tx spends.
            // Electrum's drops it, and reaches the same lookup below.
            if chain
                .get_tx_out(&contract_txid, contract_vout, Some(true))?
                .is_none()
            {
                return Ok(match Self::pending_own_recovery(chain, swapcoin)? {
                    Some(pending) => ContractChainState::RecoveryPending(pending),
                    // The other side's claim is in the mempool. A refund would
                    // conflict with it, and would give up our incoming claim
                    // for a swap that is settling by hashlock.
                    None => ContractChainState::NotYet,
                });
            }
            return Ok(ContractChainState::OnChain);
        }
        if chain.tx_block_height(&contract_txid)?.is_some() {
            let outpoint = OutPoint::new(contract_txid, contract_vout);
            let script = &swapcoin.contract_tx.output[contract_vout as usize].script_pubkey;
            // Look only at the mined spender: Electrum history can list an
            // unconfirmed conflict, such as a replaced recovery, ahead of it.
            match chain.confirmed_spending_transaction(&outpoint, script)? {
                // Our own timelock recovery whose bookkeeping was lost to a
                // crash or a failed confirmation wait.
                Some(recovery) if swapcoin.is_own_timelock_spend(&recovery) => {
                    let recovery_txid = recovery.compute_txid();
                    log::info!(
                        "Contract output for {} already spent by our confirmed timelock recovery {} — recording as resolved",
                        swap_id,
                        recovery_txid
                    );
                    return Ok(ContractChainState::RecoveredByTimelock(recovery_txid));
                }
                // The other side claimed it, and that spend may carry the preimage
                // we still need. Keep the coin until the swap settles.
                Some(_) => {
                    log::info!(
                        "Contract output for {} claimed by a confirmed tx — keeping swapcoin",
                        swap_id
                    );
                }
                None => {
                    if let Some(pending) = Self::pending_own_recovery(chain, swapcoin)? {
                        return Ok(ContractChainState::RecoveryPending(pending));
                    }
                }
            }
            return Ok(ContractChainState::NotYet);
        }
        let funding = if swapcoin.protocol == ProtocolVersion::Taproot {
            Some(&swapcoin.contract_tx)
        } else {
            swapcoin.funding_tx.as_ref()
        };
        // An absent committed funding tx may still confirm from another node.
        // Only a confirmed conflicting spend proves it cannot return: of a
        // funding input, or of the funding output a legacy contract spends.
        let funding_dead = match funding {
            Some(funding) => {
                chain.tx_block_height(&funding.compute_txid())?.is_none()
                    && Self::inputs_spent_elsewhere(chain, funding)?
            }
            None => false,
        };
        if funding_dead
            || (swapcoin.protocol == ProtocolVersion::Legacy
                && Self::inputs_spent_elsewhere(chain, &swapcoin.contract_tx)?)
        {
            log::info!(
                "Funding for {} was confirmed spent elsewhere, discarding swapcoin",
                swap_id
            );
            return Ok(ContractChainState::Discarded);
        }
        let signed_contract = match swapcoin.create_signed_contract_tx() {
            Ok(tx) => tx,
            Err(e) => {
                log::warn!(
                    "Failed to sign contract tx for {}: {:?} — keeping committed coin",
                    swap_id,
                    e
                );
                return Ok(ContractChainState::NotYet);
            }
        };
        // Eviction, or a crash before the batch's first send, leaves committed
        // legacy funding unknown, and its contract can't go out without it.
        // An uncommitted coin's funding is known by now. Only sent once
        // the contract is signed, so the funds can always come back.
        if let Some(funding) = funding.filter(|_| swapcoin.protocol == ProtocolVersion::Legacy) {
            if chain.is_tx_unknown(&funding.compute_txid())? {
                if let Err(e) = chain.send_raw_transaction(funding) {
                    log::warn!("Failed to resend funding tx for {}: {:?}", swap_id, e);
                }
            }
        }
        if let Err(e) = chain.send_raw_transaction(&signed_contract) {
            if chain
                .get_tx_out(&contract_txid, contract_vout, Some(true))?
                .is_some()
            {
                return Ok(ContractChainState::OnChain);
            }
            log::warn!(
                "Failed to broadcast contract tx for {}: {:?} — retrying next cycle",
                swap_id,
                e
            );
            return Ok(ContractChainState::NotYet);
        }
        Ok(ContractChainState::OnChain)
    }

    /// Whether the backend knows this coin's funding (mempool or chain): the
    /// contract tx itself, or for Legacy the funding tx its contract spends.
    fn funding_seen(
        chain: &AnyBlockchain,
        swapcoin: &super::swapcoin::OutgoingSwapCoin,
    ) -> Result<bool, WalletError> {
        if !chain.is_tx_unknown(&swapcoin.contract_tx.compute_txid())? {
            return Ok(true);
        }
        if swapcoin.protocol == ProtocolVersion::Legacy {
            if let Some(input) = swapcoin.contract_tx.input.first() {
                return Ok(!chain.is_tx_unknown(&input.previous_output.txid)?);
            }
        }
        Ok(false)
    }

    /// An uncommitted coin whose funding the backend has not seen. No peer
    /// holds that funding signed: Legacy hands it out without witnesses, and
    /// Taproot sends its contract data after the batch. So, as for master's
    /// unshared funding, the coin is dropped once its funding is dead, or
    /// while every input it spends is unspent: then only we could send it,
    /// and we never will. An input spent by a tx the backend cannot name
    /// keeps the coin, unsent, until that resolves.
    fn unsent_funding_state(
        chain: &AnyBlockchain,
        swap_id: &str,
        swapcoin: &super::swapcoin::OutgoingSwapCoin,
    ) -> Result<ContractChainState, WalletError> {
        if let Some(funding) = Self::own_funding(swapcoin) {
            if Self::inputs_spent_elsewhere(chain, funding)? {
                log::info!(
                    "Unsent funding for {} was confirmed spent elsewhere, discarding swapcoin",
                    swap_id
                );
                return Ok(ContractChainState::Discarded);
            }
            for input in &funding.input {
                let prev = input.previous_output;
                if chain
                    .get_tx_out(&prev.txid, prev.vout, Some(true))?
                    .is_none()
                {
                    log::info!(
                        "Unsent funding for {} has an input spent by an unknown tx, keeping swapcoin",
                        swap_id
                    );
                    return Ok(ContractChainState::NotYet);
                }
            }
        }
        log::info!(
            "Funding for {} was never broadcast and its inputs are unspent, discarding swapcoin",
            swap_id
        );
        Ok(ContractChainState::Discarded)
    }

    /// The tx our own wallet sends for this coin: Legacy's funding tx, or
    /// Taproot's contract tx, which is its funding.
    fn own_funding(swapcoin: &super::swapcoin::OutgoingSwapCoin) -> Option<&Transaction> {
        match swapcoin.protocol {
            ProtocolVersion::Taproot => Some(&swapcoin.contract_tx),
            ProtocolVersion::Legacy => swapcoin.funding_tx.as_ref(),
        }
    }

    /// One maker pass over the uncommitted outgoing coins of `swap_id`: their
    /// funding was never sent, or its send failed. Seen funding is recorded as
    /// sent. Funding whose input a named tx spent in a block can never confirm,
    /// so its coin is dropped, and the whole swap once no outgoing coin is
    /// left. Any other coin is kept and watched; past the grace its inputs go
    /// back to the wallet. Nothing is ever broadcast here.
    pub(crate) fn settle_unsent_funding(
        wallet: &std::sync::RwLock<Wallet>,
        chain: &AnyBlockchain,
        swap_id: &str,
        grace_over: bool,
    ) -> Result<UnsentPass, WalletError> {
        let unsent: Vec<(String, super::swapcoin::OutgoingSwapCoin)> = lock_debug!(wallet.read())
            .map_err(|_| WalletError::General("wallet lock poisoned".to_string()))?
            .store
            .outgoing_swapcoins
            .iter()
            .filter(|(_, coin)| coin.swap_id.as_deref() == Some(swap_id) && !coin.committed)
            .map(|(key, coin)| (key.clone(), coin.clone()))
            .collect();
        // A failed query is no proof of absence: it frees nothing this pass,
        // but what the other queries proved is still saved, so a seen funding
        // evicted later is never taken for unsent.
        let mut seen = Vec::new();
        let mut dead = Vec::new();
        let mut unknown = Vec::new();
        let mut failure = None;
        for (key, coin) in unsent {
            let funding = Self::own_funding(&coin);
            let inputs: Vec<OutPoint> = funding
                .map(|tx| tx.input.iter().map(|input| input.previous_output).collect())
                .unwrap_or_default();
            let dead_funding =
                || funding.map_or(Ok(false), |tx| Self::inputs_spent_elsewhere(chain, tx));
            match Self::funding_seen(chain, &coin) {
                Ok(true) => seen.push(key),
                Ok(false) => match dead_funding() {
                    Ok(true) => dead.push((key, inputs)),
                    Ok(false) => unknown.extend(inputs),
                    Err(e) => failure = Some(e),
                },
                Err(e) => failure = Some(e),
            }
        }

        let mut w = lock_debug!(wallet.write())
            .map_err(|_| WalletError::General("wallet lock poisoned".to_string()))?;
        let mut pass = UnsentPass::default();
        if !dead.is_empty() && w.outgoing_keys_for_swap(swap_id).len() == dead.len() {
            log::info!(
                "Funding for {} was confirmed spent elsewhere, dropping the kept swap",
                swap_id
            );
            w.remove_swap_coins_and_save(swap_id, true, true)?;
            pass.finished = true;
            return Ok(pass);
        }
        let previous_outgoing = w.store.outgoing_swapcoins.clone();
        let previous_locks = w
            .store
            .swap_locks
            .get(swap_id)
            .map(|locks| (locks.outpoints.clone(), locks.reserved_at));
        for key in &seen {
            if let Some(coin) = w.store.outgoing_swapcoins.get_mut(key) {
                log::info!(
                    "Funding of {} for {} was seen; recording it as sent",
                    key,
                    swap_id
                );
                coin.committed = true;
            }
        }
        for (key, inputs) in &dead {
            log::info!(
                "Funding of {} for {} was confirmed spent elsewhere, dropping its swapcoin",
                key,
                swap_id
            );
            w.store.outgoing_swapcoins.remove(key);
            w.release_swap_locks(swap_id, Some(inputs));
        }
        let holding = w
            .store
            .swap_locks
            .get(swap_id)
            .is_some_and(|locks| unknown.iter().any(|input| locks.outpoints.contains(input)));
        if holding && grace_over && failure.is_none() {
            pass.released = w.release_swap_locks(swap_id, Some(&unknown));
        } else {
            pass.waiting = holding;
        }
        if !seen.is_empty() || !dead.is_empty() || pass.released {
            if let Err(e) = w.save_to_disk() {
                w.store.outgoing_swapcoins = previous_outgoing;
                match previous_locks {
                    Some((outpoints, reserved_at)) => {
                        w.store.swap_locks.insert(
                            swap_id.to_owned(),
                            SwapReservation {
                                outpoints,
                                reserved_at,
                            },
                        );
                    }
                    None => {
                        w.store.swap_locks.remove(swap_id);
                    }
                }
                return Err(e);
            }
        }
        match failure {
            Some(e) => Err(e),
            None => Ok(pass),
        }
    }

    /// Our own timelock recovery spending the contract output from the mempool.
    ///
    /// Read from the backend on every pass rather than stored with the coin: a
    /// stored txid goes stale once the tx is evicted or replaced.
    fn pending_own_recovery(
        chain: &AnyBlockchain,
        swapcoin: &super::swapcoin::OutgoingSwapCoin,
    ) -> Result<Option<Transaction>, WalletError> {
        let outpoint = OutPoint::new(
            swapcoin.contract_tx.compute_txid(),
            swapcoin.get_contract_output_vout(),
        );
        let Some(output) = swapcoin.contract_tx.output.get(outpoint.vout as usize) else {
            return Ok(None);
        };
        Ok(chain
            .spending_transaction(&outpoint, &output.script_pubkey, None)?
            .filter(|tx| swapcoin.is_own_timelock_spend(tx)))
    }

    /// Attempt to recover timelocked outgoing swapcoins.
    ///
    /// The caller supplies the backend connection: the confirmation wait runs
    /// on it with no wallet guard held, so a slow tx cannot wedge the wallet.
    /// Without `swap_scope` every eligible outgoing swapcoin is considered.
    /// The callback is ignored and kept so callers still compile; each coin's
    /// saved `committed` flag now decides.
    pub fn recover_timelocked_swapcoins(
        wallet: &std::sync::RwLock<Wallet>,
        chain: &AnyBlockchain,
        shutdown: &std::sync::atomic::AtomicBool,
        swap_scope: Option<&HashSet<String>>,
        _funding_shared_with_peer: &dyn Fn(Option<&str>) -> bool,
    ) -> Result<RecoveryOutcome, WalletError> {
        let (refunds, discarded) = Self::broadcast_timelock_recoveries(
            wallet,
            chain,
            shutdown,
            swap_scope,
            &|_| false,
            &|_| false,
            &mut false,
            true,
        )?;
        Ok(Self::finish_recoveries(
            wallet,
            chain,
            shutdown,
            Vec::new(),
            refunds,
            discarded,
            Some(SwapRole::Maker),
        )?
        .1)
    }

    /// Broadcasts every ready timelock refund without waiting on any of them.
    /// Returns the refunds sent and the outgoing swapcoins to discard.
    ///
    /// Feerates come from our own backend: the peer that abandoned the swap
    /// does not get to price our refund.
    ///
    /// `claimed_by_hashlock` names swaps whose incoming coin we claimed. Their
    /// outgoing coins are the first maker's to claim with the preimage, so they
    /// are refunded only once that can provably never happen. `claim_proven`
    /// is the part of those with real evidence of a claim; only such a swap
    /// keeps its preimage when it is refunded.
    ///
    /// `synced` skips the wallet sync when the pass already ran one, and is set
    /// once this call syncs.
    ///
    /// `keep_unsent` leaves an unsent coin to [`Self::settle_unsent_funding`]:
    /// the maker keeps its keys in case that funding still confirms.
    #[allow(clippy::too_many_arguments)]
    fn broadcast_timelock_recoveries(
        wallet: &std::sync::RwLock<Wallet>,
        chain: &AnyBlockchain,
        shutdown: &std::sync::atomic::AtomicBool,
        swap_scope: Option<&HashSet<String>>,
        claimed_by_hashlock: &dyn Fn(&str) -> bool,
        claim_proven: &dyn Fn(&str) -> bool,
        synced: &mut bool,
        keep_unsent: bool,
    ) -> Result<(Vec<SentSpend>, Vec<String>), WalletError> {
        // Snapshot everything the recovery needs, then drop the guard before any backend call.
        let candidates = {
            let mut w = lock_debug!(wallet.write())
                .map_err(|_| WalletError::General("wallet lock poisoned".to_string()))?;

            let candidates: Vec<_> = w
                .store
                .outgoing_swapcoins
                .iter()
                .filter(|(_, sc)| sc.my_privkey.is_some())
                .filter(|(_, sc)| {
                    swap_scope.is_none_or(|ids| {
                        sc.swap_id
                            .as_ref()
                            .is_some_and(|swap_id| ids.contains(swap_id))
                    })
                })
                .filter_map(|(swap_id, sc)| {
                    sc.get_timelock()
                        .map(|timelock| (swap_id.clone(), sc.clone(), timelock))
                })
                .collect();

            if candidates.is_empty() {
                return Ok((Vec::new(), Vec::new()));
            }

            if !*synced {
                w.sync_and_save(shutdown)?;
                *synced = true;
            }

            candidates
        };

        let current_height = chain.get_block_count()? as u32;

        log::info!(
            "recover_timelocked: {} outgoing swapcoins in store at height {}",
            candidates.len(),
            current_height
        );

        let mut to_recover = Vec::new();

        for (swap_id, swapcoin, timelock) in candidates {
            if !swapcoin.committed {
                to_recover.push((swap_id, swapcoin, timelock));
            } else if swapcoin.protocol == crate::protocol::ProtocolVersion::Taproot {
                // Taproot uses CLTV (absolute height).
                if current_height >= timelock {
                    log::info!(
                        "Outgoing swapcoin {} ready for timelock recovery (current: {}, CLTV: {})",
                        swap_id,
                        current_height,
                        timelock
                    );
                    to_recover.push((swap_id, swapcoin, timelock));
                } else {
                    log::debug!(
                        "Outgoing swapcoin {} not yet ready (current: {}, CLTV: {})",
                        swap_id,
                        current_height,
                        timelock
                    );
                }
            } else {
                // Legacy uses CSV (relative to contract tx confirmation).
                // Can't filter by height alone — the confirmation count
                // check below is the real gate.
                log::debug!(
                    "Outgoing swapcoin {} queued for timelock recovery (CSV: {} blocks)",
                    swap_id,
                    timelock
                );
                to_recover.push((swap_id, swapcoin, timelock));
            }
        }

        let mut discarded = Vec::new();
        let mut refunds = Vec::new();
        let mut fee_rates = None;

        for (swap_id, mut swapcoin, timelock) in to_recover {
            // One failing coin must not hold back the other coins' refunds.
            if let Err(e) = (|| -> Result<(), WalletError> {
                // Funding the backend has seen was sent. Commit the coin for
                // good, so a later eviction cannot make it look unsent.
                let commit_seen = |swapcoin: &mut super::swapcoin::OutgoingSwapCoin| {
                    let mut w = lock_debug!(wallet.write())
                        .map_err(|_| WalletError::General("wallet lock poisoned".to_string()))?;
                    if let Some(stored) = w.store.outgoing_swapcoins.get_mut(&swap_id) {
                        stored.committed = true;
                    }
                    w.save_to_disk()?;
                    swapcoin.committed = true;
                    Ok::<_, WalletError>(())
                };
                // One classification per pass: an uncommitted coin whose funding
                // the backend has not seen goes straight to the unsent-funding
                // rules (never sent, kept while an input is spent by an unknown
                // tx). Seen funding is recorded as sent before any further work,
                // so the probe inside ensure_contract_on_chain is never reached
                // for an uncommitted coin.
                let state = if swapcoin.committed {
                    Self::ensure_contract_on_chain(chain, &swap_id, &swapcoin)?
                } else if Self::funding_seen(chain, &swapcoin)? {
                    commit_seen(&mut swapcoin)?;
                    Self::ensure_contract_on_chain(chain, &swap_id, &swapcoin)?
                } else if keep_unsent {
                    ContractChainState::NotYet
                } else {
                    Self::unsent_funding_state(chain, &swap_id, &swapcoin)?
                };
                let contract_txid = swapcoin.contract_tx.compute_txid();
                let contract_vout = swapcoin.get_contract_output_vout();
                match state {
                    // An uncommitted coin skipped the CLTV gate above.
                    ContractChainState::OnChain
                        if swapcoin.protocol == ProtocolVersion::Taproot
                            && current_height < timelock =>
                    {
                        return Ok(());
                    }
                    ContractChainState::OnChain => {}
                    ContractChainState::Discarded => {
                        discarded.push(swap_id.clone());
                        return Ok(());
                    }
                    // Already mined, so the shared wait returns at once and records it.
                    ContractChainState::RecoveredByTimelock(recovery_txid) => {
                        refunds.push((swap_id.clone(), contract_txid, recovery_txid));
                        return Ok(());
                    }
                    // Replaces our stuck refund once current rates beat it by the relay
                    // step. Pays the saved recovery address, never one read off the
                    // backend's tx. An unreplaced refund is recorded once mined.
                    ContractChainState::RecoveryPending(pending) => {
                        let Some(address) = swapcoin.recovery_address.as_ref() else {
                            log::debug!(
                                "Not fee-bumping refund {} for swap {}: no stored recovery address",
                                pending.compute_txid(),
                                swap_id
                            );
                            return Ok(());
                        };
                        let Some(contract_output) =
                            swapcoin.contract_tx.output.get(contract_vout as usize)
                        else {
                            return Ok(());
                        };
                        let fee_of = |tx: &Transaction| {
                            tx.output
                                .iter()
                                .try_fold(Amount::ZERO, |sum, output| sum.checked_add(output.value))
                                .and_then(|paid| contract_output.value.checked_sub(paid))
                        };
                        let fee_rates = fee_rates.get_or_insert_with(|| chain.recovery_feerates());
                        let replacement = Self::create_timelock_recovery_tx(
                            &swapcoin,
                            fee_rates,
                            address.clone().assume_checked(),
                        )?;
                        let (Some(pending_fee), Some(fee)) =
                            (fee_of(&pending), fee_of(&replacement))
                        else {
                            return Ok(());
                        };
                        let increment = chain.replacement_increment_rate();
                        if outbids(pending_fee, fee, replacement.vsize() as u64, increment) {
                            match chain.send_raw_transaction(&replacement) {
                                Ok(txid) => {
                                    log::info!(
                                        "Replaced timelock recovery tx {} with {} at a higher fee",
                                        pending.compute_txid(),
                                        txid
                                    );
                                    refunds.push((swap_id.clone(), contract_txid, txid));
                                }
                                Err(e) => log::warn!(
                                    "Failed to replace timelock recovery tx {}: {:?}",
                                    pending.compute_txid(),
                                    e
                                ),
                            }
                        }
                        return Ok(());
                    }
                    ContractChainState::NotYet => return Ok(()),
                }

                // Verify the contract UTXO is confirmed and the timelock is satisfied.
                //
                // Legacy uses BIP68 CSV (relative): the recovery tx sets
                // Sequence::from_height(timelock), requiring `timelock` confirmations.
                //
                // Taproot uses BIP65 CLTV (absolute): the recovery tx sets
                // nLockTime to the absolute height. We just need the UTXO to be
                // confirmed (at least 1 confirmation).
                let required_confirmations =
                    if swapcoin.protocol == crate::protocol::ProtocolVersion::Taproot {
                        1 // CLTV only needs the UTXO to exist; the height check is above
                    } else {
                        timelock // CSV needs this many confirmations
                    };
                match chain.get_tx_out(&contract_txid, contract_vout, Some(false)) {
                    Ok(Some(utxo_info)) if utxo_info.confirmations >= required_confirmations => {
                        log::info!(
                            "Contract tx {} has {} confirmations (need {}), proceeding with recovery",
                            contract_txid,
                            utxo_info.confirmations,
                            required_confirmations
                        );
                    }
                    Ok(Some(utxo_info)) => {
                        log::info!(
                            "Contract tx {} has {} confirmations, need {} — waiting",
                            contract_txid,
                            utxo_info.confirmations,
                            required_confirmations
                        );
                        return Ok(());
                    }
                    Ok(None) => {
                        log::info!(
                            "Contract tx {} not yet confirmed, skipping recovery attempt",
                            contract_txid
                        );
                        return Ok(());
                    }
                    Err(e) => return Err(e),
                }

                // The first maker learns the preimage only from a spend of its own
                // outgoing: the first hops, all at the one locktime we gave it.
                // Once each went back by timelock, our outgoing is left dangling.
                let claimed = swapcoin.swap_id.as_deref().is_some_and(claimed_by_hashlock);
                let proven = swapcoin.swap_id.as_deref().is_some_and(claim_proven);
                if let Some(swap_id) = swapcoin.swap_id.as_deref().filter(|_| claimed) {
                    let hops = lock_debug!(wallet.read())
                        .map_err(|_| WalletError::General("wallet lock poisoned".to_string()))?
                        .store
                        .watchonly_swapcoins
                        .get(swap_id)
                        .cloned()
                        .unwrap_or_default();
                    let timelock = |hop: &WatchOnlySwapCoin| {
                        contract_timelock(
                            hop.protocol,
                            Some(&hop.contract_redeemscript),
                            hop.timelock_script.as_deref(),
                        )
                    };
                    let first_maker_lock = hops.first().and_then(timelock);
                    let mut dangling = first_maker_lock.is_some();
                    for hop in hops.iter().filter(|hop| timelock(hop) == first_maker_lock) {
                        let outpoint = hop.contract_outpoint();
                        dangling = match hop.contract_tx.output.get(outpoint.vout as usize) {
                            Some(output) => chain
                                .confirmed_spending_transaction(&outpoint, &output.script_pubkey)?
                                .is_some_and(|tx| hop.is_timelock_spend(&tx)),
                            None => false,
                        };
                        if !dangling {
                            break;
                        }
                    }
                    if !dangling {
                        log::debug!(
                            "Holding refund of {} for the first maker's hashlock claim",
                            contract_txid
                        );
                        return Ok(());
                    }
                    log::info!(
                        "First maker refunded its outgoing by timelock; outgoing {} of swap {} is dangling past its timelock, refunding it",
                        contract_txid,
                        swap_id
                    );
                }

                // A retry must pay the same destination. Persist it before
                // broadcasting so a failed wait cannot burn another index.
                let recovery_address = {
                    let mut w = lock_debug!(wallet.write())
                        .map_err(|_| WalletError::General("wallet lock poisoned".to_string()))?;
                    let stored = w
                        .store
                        .outgoing_swapcoins
                        .get(&swap_id)
                        .and_then(|coin| coin.recovery_address.clone());
                    let (address, created) = recovery_address_or_else(stored, || {
                        Ok(w.get_next_internal_addresses(1, AddressType::P2TR)?[0]
                            .clone()
                            .into_unchecked())
                    })?;
                    // Checked before any write: a refund that cannot go out must
                    // not give up the claim below.
                    let checked =
                        address
                            .clone()
                            .require_network(w.store.network)
                            .map_err(|e| {
                                WalletError::General(format!(
                                    "invalid recovery address network: {e}"
                                ))
                            })?;
                    if created {
                        w.store
                            .outgoing_swapcoins
                            .get_mut(&swap_id)
                            .ok_or_else(|| {
                                WalletError::General(format!(
                                    "outgoing swapcoin {} disappeared during recovery",
                                    swap_id
                                ))
                            })?
                            .recovery_address = Some(address.clone());
                    }
                    // This refund settles an unclaimed swap: a hashlock sweep of
                    // its incoming after it would take both sides. Give up that
                    // claim before it goes out. A maker never refunds a known preimage.
                    // A sweep we already built proves a claim too.
                    let unclaimed = swapcoin.swap_id.as_ref().filter(|id| {
                        !proven
                            && !w.store.incoming_swapcoins.values().any(|coin| {
                                coin.swap_id.as_ref() == Some(*id) && coin.spending_tx.is_some()
                            })
                    });
                    let mut changed = created;
                    if let Some(id) = unclaimed {
                        for coin in w.store.incoming_swapcoins.values_mut() {
                            if coin.swap_id.as_ref() == Some(id) {
                                changed |= coin.hash_preimage.take().is_some();
                            }
                        }
                    }
                    if changed {
                        w.save_to_disk()?;
                    }
                    checked
                };

                // Read once, at the first ready coin: no refund in this pass waits
                // on another, so every one is built within seconds.
                let fee_rates = fee_rates.get_or_insert_with(|| chain.recovery_feerates());
                match Self::create_timelock_recovery_tx(&swapcoin, fee_rates, recovery_address) {
                    Ok(recovery_tx) => match chain.send_raw_transaction(&recovery_tx) {
                        Ok(txid) => refunds.push((swap_id.clone(), contract_txid, txid)),
                        Err(e) => {
                            log::warn!("Failed to broadcast recovery tx for {}: {:?}", swap_id, e);
                        }
                    },
                    Err(e) => {
                        log::warn!("Failed to create recovery tx for {}: {:?}", swap_id, e);
                    }
                }
                Ok(())
            })() {
                log::warn!("Timelock recovery for {} failed: {:?}", swap_id, e);
            }
        }

        Ok((refunds, discarded))
    }

    /// Waits once for every broadcast sweep and refund, then drops each coin
    /// whose spend was mined. The next pass records any spend mined later.
    /// Returns the (incoming, outgoing) outcomes.
    fn finish_recoveries(
        wallet: &std::sync::RwLock<Wallet>,
        chain: &AnyBlockchain,
        shutdown: &std::sync::atomic::AtomicBool,
        sweeps: Vec<SentSpend>,
        refunds: Vec<SentSpend>,
        discarded: Vec<String>,
        report_role: Option<SwapRole>,
    ) -> Result<(RecoveryOutcome, RecoveryOutcome), WalletError> {
        let txids: Vec<Txid> = sweeps
            .iter()
            .chain(&refunds)
            .map(|(_, _, txid)| *txid)
            .collect();
        let confirmed =
            wait_for_tx_confirmation(chain, &txids, 1, TX_BROADCAST_TIMEOUT, Some(shutdown), None);
        // A failed batch wait says nothing about each tx, so ask for each one
        // before taking the guard. A sibling that did confirm is still recorded.
        let mined = |(_, _, txid): &SentSpend| {
            confirmed.is_ok() || matches!(chain.tx_block_height(txid), Ok(Some(_)))
        };
        let sweeps: Vec<_> = sweeps.into_iter().filter(mined).collect();
        let refunds: Vec<_> = refunds.into_iter().filter(mined).collect();

        let mut w = lock_debug!(wallet.write())
            .map_err(|_| WalletError::General("wallet lock poisoned".to_string()))?;

        let previous_incoming = w.store.incoming_swapcoins.clone();
        let previous_outgoing = w.store.outgoing_swapcoins.clone();
        let previous_reports = w.store.reports.clone();
        let mut reports: HashMap<(String, bool), Vec<String>> = HashMap::new();
        let mut incoming = RecoveryOutcome::default();
        for (key, contract_txid, txid) in sweeps {
            log::info!("Sweep transaction {} confirmed", txid);
            if let Some(coin) = w.remove_incoming_swapcoin(&key) {
                if let Some(id) = coin.swap_id {
                    for outgoing in w.store.outgoing_swapcoins.values_mut() {
                        if outgoing.swap_id.as_ref() == Some(&id) {
                            outgoing.incoming_claimed = true;
                        }
                    }
                    if coin.other_privkey.is_none() {
                        reports
                            .entry((id, true))
                            .or_default()
                            .push(txid.to_string());
                    }
                }
                incoming.resolved.push((contract_txid, txid));
            }
        }
        let mut outgoing = RecoveryOutcome::default();
        for (key, contract_txid, txid) in refunds {
            log::info!("Timelock recovery tx {} confirmed", txid);
            if let Some(coin) = w.remove_outgoing_swapcoin(&key) {
                reports
                    .entry((coin.swap_id.unwrap_or(key), false))
                    .or_default()
                    .push(txid.to_string());
                outgoing.resolved.push((contract_txid, txid));
            }
        }
        for id in &discarded {
            if let Some(sc) = w.store.outgoing_swapcoins.remove(id) {
                outgoing.discarded.push(sc.contract_tx.compute_txid());
            }
        }
        if !incoming.is_empty() || !outgoing.is_empty() {
            let saved = (|| -> Result<(), WalletError> {
                if let Some(role) = report_role {
                    for ((swap_id, hashlock), recovery_txids) in reports {
                        RecoveryReport {
                            swap_id,
                            role,
                            node: if role == SwapRole::Maker {
                                w.wallet_file_path
                                    .parent()
                                    .and_then(Path::parent)
                                    .and_then(Path::file_name)
                                    .and_then(|n| n.to_str())
                                    .map(str::to_owned)
                            } else {
                                None
                            },
                            recovery_type: if hashlock { "hashlock" } else { "timelock" }.into(),
                            recovery_txids,
                            network: w.store.network.to_string(),
                            timestamp: now_secs(),
                        }
                        .store_in_wallet(&mut w)?;
                    }
                }
                w.save_to_disk()
            })();
            if let Err(e) = saved {
                w.store.incoming_swapcoins = previous_incoming;
                w.store.outgoing_swapcoins = previous_outgoing;
                w.store.reports = previous_reports;
                return Err(e);
            }
            #[cfg(debug_assertions)]
            log::debug!(
                "[RECOVERY_STATE] Wallet: {} | Swept: {} | Refunded: {} | Discarded: {} | IncomingRemaining: {} | OutgoingRemaining: {}",
                w.store.file_name,
                incoming.resolved.len(),
                outgoing.resolved.len(),
                outgoing.discarded.len(),
                w.store.incoming_swapcoins.len(),
                w.store.outgoing_swapcoins.len()
            );
        }

        // Callers drop the outcome on `Err`, so a partial success must return
        // `Ok`. Unresolved coins stay in the wallet for the next pass.
        match confirmed {
            Err(e) if incoming.is_empty() && outgoing.is_empty() => Err(e),
            _ => Ok((incoming, outgoing)),
        }
    }

    /// One recovery pass over both sides. Every ready sweep and timelock refund
    /// is broadcast before a single wait, so a slow sweep cannot hold back a
    /// refund while its race is open. Returns the (incoming, outgoing) outcomes.
    ///
    /// A swap settles one way: a swap whose incoming coin we claim, now or in an
    /// earlier pass, gets no refund unless it provably dangles.
    ///
    /// Both callbacks are ignored and kept so callers still compile; the saved
    /// `committed` and `incoming_claimed` flags now decide.
    pub fn recover_swapcoins(
        wallet: &std::sync::RwLock<Wallet>,
        chain: &AnyBlockchain,
        shutdown: &std::sync::atomic::AtomicBool,
        contract_txids: &HashSet<Txid>,
        swap_ids: &HashSet<String>,
        _funding_shared_with_peer: &dyn Fn(Option<&str>) -> bool,
        _incoming_claimed: &dyn Fn(&str) -> bool,
    ) -> Result<(RecoveryOutcome, RecoveryOutcome), WalletError> {
        // Both steps want a synced wallet; the pass syncs it once.
        let mut synced = false;
        // A failed sweep step must still let the refunds go out, but with no
        // word on which coins are claimable, each refund must prove it dangles.
        let (sweeps, claiming, sweep_failed) = match Self::broadcast_incoming_sweeps(
            wallet,
            chain,
            shutdown,
            Some(contract_txids),
            &mut synced,
        ) {
            Ok((sweeps, claiming)) => (sweeps, claiming, false),
            Err(e) => {
                log::warn!("Incoming sweep failed: {:?}", e);
                (Vec::new(), HashSet::new(), true)
            }
        };
        let claimed: HashSet<String> = lock_debug!(wallet.read())
            .map_err(|_| WalletError::General("wallet lock poisoned".into()))?
            .store
            .outgoing_swapcoins
            .values()
            .filter(|coin| coin.incoming_claimed)
            .filter_map(|coin| coin.swap_id.clone())
            .collect();
        let (refunds, discarded) = Self::broadcast_timelock_recoveries(
            wallet,
            chain,
            shutdown,
            Some(swap_ids),
            &|swap_id| sweep_failed || claiming.contains(swap_id) || claimed.contains(swap_id),
            // A failed sweep step holds every refund, but proves no claim.
            &|swap_id| claiming.contains(swap_id) || claimed.contains(swap_id),
            &mut synced,
            false,
        )?;
        Self::finish_recoveries(
            wallet,
            chain,
            shutdown,
            sweeps,
            refunds,
            discarded,
            Some(SwapRole::Taker),
        )
    }

    /// Create a recovery transaction for a timelocked outgoing swapcoin.
    fn create_timelock_recovery_tx(
        swapcoin: &super::swapcoin::OutgoingSwapCoin,
        fee_rates: &[f64],
        recovery_address: Address,
    ) -> Result<bitcoin::Transaction, WalletError> {
        use bitcoin::{locktime::absolute::LockTime, transaction::Version, Sequence, TxIn, TxOut};

        let timelock = swapcoin.get_timelock().ok_or_else(|| {
            WalletError::General("Could not extract timelock from swapcoin".to_string())
        })?;
        let contract_txid = swapcoin.contract_tx.compute_txid();
        let contract_vout = swapcoin.get_contract_output_vout();

        let contract_output = swapcoin
            .contract_tx
            .output
            .get(contract_vout as usize)
            .ok_or_else(|| WalletError::General("No output in contract tx".to_string()))?;

        let vsize = contract_and_timelock_vsize(swapcoin.protocol, SpendKind::Timelock);

        let script_pubkey = recovery_address.script_pubkey();
        let fee = capped_fee(fee_rates, vsize, contract_output.value, &script_pubkey)
            .ok_or_else(|| WalletError::General("No feerate leaves a relayable output".into()))?;

        // Legacy (CSV): nSequence encodes relative locktime, nLockTime = 0.
        // Taproot (CLTV): nLockTime = absolute height. Both nSequence forms
        // signal RBF, so an underpriced recovery can be replaced.
        let (lock_time, sequence) =
            if swapcoin.protocol == crate::protocol::ProtocolVersion::Taproot {
                (
                    LockTime::from_height(timelock).unwrap_or(LockTime::ZERO),
                    Sequence::ENABLE_RBF_NO_LOCKTIME,
                )
            } else {
                (LockTime::ZERO, Sequence::from_height(timelock as u16))
            };

        let recovery_tx = bitcoin::Transaction {
            version: Version::TWO,
            lock_time,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: contract_txid,
                    vout: contract_vout,
                },
                script_sig: bitcoin::ScriptBuf::new(),
                sequence,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![TxOut {
                value: contract_output.value - fee,
                script_pubkey,
            }],
        };

        swapcoin.sign_timelock_recovery(recovery_tx)
    }

    /// Calculates the total balances of different categories in the wallet.
    /// Includes regular, swap, contract, fidelity, and spendable (regular + swap) utxos.
    /// Optionally takes in a list of UTXOs to reduce rpc call. If None is provided, the full list is fetched from core rpc.
    pub fn get_balances(&self) -> Result<Balances, WalletError> {
        let regular = self
            .list_descriptor_utxo_spend_info()
            .iter()
            .fold(Amount::ZERO, |sum, (utxo, _)| sum + utxo.amount);
        // Contract balance: outgoing swapcoins whose contract TX is still unspent on-chain.
        // These are OUR funds locked in a contract, recoverable via timelock.
        // This is already covered by list_live_timelock_contract_spend_info() which
        // checks outgoing_swapcoins in check_and_derive_live_contract_spend_info().
        let contract = self
            .list_live_timelock_contract_spend_info()
            .iter()
            .fold(Amount::ZERO, |sum, (utxo, _)| sum + utxo.amount);

        let swap = self
            .list_swept_incoming_swap_utxos()
            .iter()
            .fold(Amount::ZERO, |sum, (utxo, _)| sum + utxo.amount);
        let fidelity = self
            .list_fidelity_spend_info()
            .iter()
            .fold(Amount::ZERO, |sum, (utxo, _)| sum + utxo.amount);
        let spendable = regular + swap;

        Ok(Balances {
            regular,
            swap,
            contract,
            fidelity,
            spendable,
        })
    }

    /// Ensures a funding prevout is bound to the expected cached contract.
    ///
    /// Proof-of-funding verification must fail closed when the binding is absent:
    /// the maker only caches it after approving the sender contract transaction.
    pub(crate) fn ensure_prevout_matches_cached_contract(
        &self,
        prevout: &OutPoint,
        contract_scriptpubkey: &Script,
    ) -> Result<(), WalletError> {
        match self.store.prevout_to_contract_map.get(prevout) {
            Some(cached_contract) if cached_contract == contract_scriptpubkey => Ok(()),
            Some(_) => Err(WalletError::General(
                "Provided contract does not match the cached sender contract".to_string(),
            )),
            None => Err(WalletError::General(format!(
                "No cached sender contract for funding prevout {prevout}"
            ))),
        }
    }

    /// Stores an entry into [`WalletStore`]'s prevout-to-contract map.
    /// Refuses to rebind a prevout that already has a different contract — that
    /// refusal stops a taker re-binding a prevout the maker already signed for.
    pub(crate) fn cache_prevout_to_contract(
        &mut self,
        bindings: &[(OutPoint, ScriptBuf)],
    ) -> Result<(), WalletError> {
        for (prevout, contract) in bindings {
            if self
                .store
                .prevout_to_contract_map
                .get(prevout)
                .is_some_and(|cached_contract| cached_contract != contract)
            {
                return Err(WalletError::General(format!(
                    "Refusing to rebind funding prevout {prevout} to a different contract"
                )));
            }
        }

        self.store
            .prevout_to_contract_map
            .extend(bindings.iter().cloned());
        self.save_to_disk()
    }

    //pub(crate) fn get_recovery_phrase_from_file()

    /// Account-level derivation path: `m / purpose' / coin_type' / account'`.
    ///
    /// `purpose` 84' (P2WPKH) or 86' (P2TR); `coin_type` 0' mainnet, 1' test networks
    /// (BIP-44 registered types); `account` always 0'. Callers append `/change/address_index`.
    fn get_derivation_path(address_type: AddressType, network: Network) -> DerivationPath {
        let purpose = match address_type {
            AddressType::P2WPKH => 84,
            AddressType::P2TR => 86,
        };
        let coin_type = match network {
            Network::Bitcoin => 0,
            _ => 1,
        };
        DerivationPath::from(vec![
            ChildNumber::Hardened { index: purpose },
            ChildNumber::Hardened { index: coin_type },
            ChildNumber::Hardened { index: 0 },
        ])
    }

    /// Wallet descriptors are derivable. Currently only supports two KeychainKind. Internal and External.
    fn get_wallet_descriptors(
        &self,
        address_type: AddressType,
    ) -> Result<HashMap<KeychainKind, String>, WalletError> {
        let secp = Secp256k1::new();
        let wallet_xpub =
            self.with_account_key(address_type, |account| Ok(Xpub::from_priv(&secp, account)))?;

        // Get descriptors for external and internal keychain. Other chains are not supported yet.
        [KeychainKind::External, KeychainKind::Internal]
            .iter()
            .map(|keychain| {
                let descriptor_without_checksum = match address_type {
                    AddressType::P2WPKH => {
                        format!("wpkh({}/{}/*)", wallet_xpub, keychain.index_num())
                    }
                    AddressType::P2TR => {
                        format!("tr({}/{}/*)", wallet_xpub, keychain.index_num())
                    }
                };
                let decriptor = format!(
                    "{}#{}",
                    descriptor_without_checksum,
                    compute_checksum(&descriptor_without_checksum)?
                );
                Ok((*keychain, decriptor))
            })
            .collect()
    }

    /// Returns the wallet descriptors whose imported range stops short of the
    /// rolling gap-limit window ([`Wallet::max_watch_index`]).
    pub(super) fn get_unimported_wallet_desc(
        &self,
        address_type: AddressType,
    ) -> Result<Vec<String>, WalletError> {
        let mut unimported = Vec::new();
        for (keychain, descriptor) in self.get_wallet_descriptors(address_type)? {
            // Core may have grown the range past ours, and a re-import must
            // cover it, so only import when the window has outgrown it.
            let last_index = self.max_watch_index(keychain)?;
            if !self
                .blockchain
                .imported_range_covers(&descriptor, last_index)?
            {
                unimported.push(descriptor);
            }
        }

        Ok(unimported)
    }

    /// Gets the external index from the wallet.
    pub fn get_external_index(&self) -> &u32 {
        &self.store.external_index
    }

    /// Core wallet label is the master Xpub(crate) fingerint.
    pub(crate) fn get_core_wallet_label(&self) -> String {
        let secp = Secp256k1::new();
        let m_xpub = self
            .with_master_key(|master_key| Ok(Xpub::from_priv(&secp, master_key)))
            .expect("in-memory master key unsealing failed");
        m_xpub.fingerprint().to_string()
    }

    /// Locks the fidelity and live_contract utxos which are not considered for spending from the wallet.
    pub fn lock_unspendable_utxos(&mut self) -> Result<(), WalletError> {
        self.locked_utxos.clear();

        let all_unspents = self.blockchain.list_unspent(Some(0), Some(9999999))?;
        let mut utxos_to_lock = Vec::new();
        for u in all_unspents {
            if self
                .check_and_derive_descriptor_utxo_or_swap_coin(&u)?
                .is_none()
            {
                utxos_to_lock.push(OutPoint {
                    txid: u.txid,
                    vout: u.vout,
                });
            }
        }
        self.lock_utxos(&utxos_to_lock);
        Ok(())
    }

    /// Add `outpoints` to the wallet-side lock set so [`Wallet::coin_select`]
    /// skips them. See [`Wallet::locked_utxos`].
    pub(crate) fn lock_utxos(&mut self, outpoints: &[OutPoint]) {
        self.locked_utxos.extend(outpoints.iter().copied());
    }

    /// Outpoints currently held in the wallet-side lock set (see
    /// [`Wallet::locked_utxos`]).
    pub(crate) fn list_lock_unspent(&self) -> Vec<OutPoint> {
        self.locked_utxos.iter().copied().collect()
    }

    /// Reserve `outpoints` for the swap `swap_key`; they stay out of coin
    /// selection until released. The reservation is persisted, so a restart
    /// still honours it.
    pub(crate) fn reserve_swap_locks(&mut self, swap_key: &str, outpoints: &[OutPoint]) {
        let entry = self
            .store
            .swap_locks
            .entry(swap_key.to_string())
            .or_default();
        if entry.outpoints.is_empty() {
            entry.reserved_at = now_secs();
        }
        entry.outpoints.extend(outpoints.iter().copied());
    }

    /// Reserve `inputs` for `swap_key` only if planning could pick each one: a
    /// wallet coin neither locked nor held by a swap. Otherwise reserve nothing.
    pub(crate) fn claim_swap_inputs(&mut self, swap_key: &str, inputs: &[OutPoint]) -> bool {
        let plannable: HashSet<OutPoint> = self
            .plannable_pools()
            .concat()
            .into_iter()
            .map(|(outpoint, _)| outpoint)
            .collect();
        if !inputs.iter().all(|outpoint| plannable.contains(outpoint)) {
            return false;
        }
        self.reserve_swap_locks(swap_key, inputs);
        true
    }

    /// [`Self::claim_swap_inputs`], except that inputs `swap_key` already holds
    /// pass as they are: rebuilding a swap's funding must not lose to its own
    /// claim.
    pub(crate) fn claim_or_hold_swap_inputs(
        &mut self,
        swap_key: &str,
        inputs: &[OutPoint],
    ) -> bool {
        let held = self
            .store
            .swap_locks
            .get(swap_key)
            .is_some_and(|locks| inputs.iter().all(|input| locks.outpoints.contains(input)));
        held || self.claim_swap_inputs(swap_key, inputs)
    }

    /// `Some(inputs)` frees the inputs of a funding transaction the backend
    /// accepted, and drops them from the cache so no claim reads them as free
    /// before the next sync; `None` drops the whole swap's reservation. Never
    /// release after an ambiguous broadcast failure: the tx may still land.
    pub(crate) fn release_swap_locks(
        &mut self,
        swap_key: &str,
        inputs: Option<&[OutPoint]>,
    ) -> bool {
        let Some(inputs) = inputs else {
            return self.store.swap_locks.remove(swap_key).is_some();
        };
        for input in inputs {
            self.store.utxo_cache.remove(input);
        }
        let Some(locks) = self.store.swap_locks.get_mut(swap_key) else {
            return false;
        };
        // Not `any`: it short-circuits, leaving the rest of the batch reserved.
        let mut freed = false;
        for input in inputs {
            freed |= locks.outpoints.remove(input);
        }
        if locks.outpoints.is_empty() {
            self.store.swap_locks.remove(swap_key);
        }
        freed
    }

    /// True while a swap's reservation holds `outpoint`. Coins are reserved only
    /// at funding, so a reservation lasts until its swap ends or fails.
    pub(crate) fn is_swap_reserved(&self, outpoint: &OutPoint) -> bool {
        self.store
            .swap_locks
            .values()
            .any(|locks| locks.outpoints.contains(outpoint))
    }

    /// Holds `outpoint` under `key` unless a swap already holds it or it is
    /// locked, so no swap can claim it until [`Self::release_swap_locks`]
    /// drops `key`. For replacing the transaction that created `outpoint`.
    #[cfg(feature = "lightning")]
    pub(crate) fn hold_for_replacement(&mut self, key: &str, outpoint: OutPoint) -> bool {
        // A swap's funding sent from this output frees its reservation, but
        // the swap still commits to that exact transaction and recovery sends
        // it again, and an unconfirmed fidelity bond is sent again as signed
        // too, so their parent must stay even once the node drops it.
        let committed = self
            .store
            .outgoing_swapcoins
            .values()
            .filter_map(Self::own_funding)
            .chain(
                self.store
                    .fidelity_bond
                    .iter()
                    .filter_map(|bond| bond.tx.as_ref()),
            )
            .any(|tx| {
                tx.input
                    .iter()
                    .any(|input| input.previous_output == outpoint)
            });
        if self.locked_utxos.contains(&outpoint) || self.is_swap_reserved(&outpoint) || committed {
            return false;
        }
        self.reserve_swap_locks(key, &[outpoint]);
        true
    }

    /// Takes `outpoint`, the output of a spend a replacement took the place
    /// of, out of the wallet while listings still show it unconfirmed.
    #[cfg(feature = "lightning")]
    pub(crate) fn retire_output(&mut self, outpoint: OutPoint) {
        self.store.utxo_cache.remove(&outpoint);
        self.retired_outputs.insert(outpoint);
        self.store.retired_outputs.insert(outpoint);
    }

    /// Test-only: drop `swap_key`'s reservation and persist it, as the end
    /// of another swap would.
    #[cfg(feature = "integration-test")]
    pub fn release_swap_locks_for_test(&mut self, swap_key: &str) -> Result<(), WalletError> {
        self.release_swap_locks(swap_key, None);
        self.save_to_disk()
    }

    /// Test-only: reserve `outpoints` for `swap_key` and persist it, as
    /// another swap's claim would be.
    #[cfg(feature = "integration-test")]
    pub fn reserve_swap_locks_for_test(
        &mut self,
        swap_key: &str,
        outpoints: &[OutPoint],
    ) -> Result<(), WalletError> {
        self.reserve_swap_locks(swap_key, outpoints);
        self.save_to_disk()
    }

    /// Outpoints currently held out of coin selection by a reservation.
    #[cfg(feature = "integration-test")]
    pub(crate) fn reserved_inputs(&self) -> usize {
        self.store
            .swap_locks
            .values()
            .map(|l| l.outpoints.len())
            .sum()
    }

    /// Checks if a UTXO belongs to fidelity bonds, and then returns corresponding UTXOSpendInfo
    fn check_if_fidelity(&self, utxo: &ListUnspentResultEntry) -> Option<UTXOSpendInfo> {
        self.store.fidelity_bond.iter().find_map(|bond| {
            if bond.script_pub_key() == utxo.script_pub_key && bond.amount == utxo.amount {
                Some(UTXOSpendInfo::FidelityBondCoin {
                    index: bond.bond_index,
                    input_value: bond.amount,
                })
            } else {
                None
            }
        })
    }

    /// Check if a UTXO is a swept incoming swap coin based on ScriptPubkey
    fn check_if_swept_incoming_swapcoin(
        &self,
        utxo: &ListUnspentResultEntry,
    ) -> Option<UTXOSpendInfo> {
        if !self
            .store
            .swept_incoming_swapcoins
            .contains(&utxo.script_pub_key)
        {
            return None;
        }
        // Bitcoin Core path: HD origin lives in the descriptor string.
        if let Some(descriptor) = &utxo.descriptor {
            if let Some((_, addr_type, index)) = get_hd_path_from_descriptor(descriptor) {
                let address_type = if descriptor.starts_with("tr(") {
                    AddressType::P2TR
                } else {
                    AddressType::P2WPKH
                };
                return Some(UTXOSpendInfo::SweptCoin {
                    input_value: utxo.amount,
                    path: format!("m/{addr_type}/{index}"),
                    address_type,
                });
            }
        }
        // Electrum Path: HD Origin is stored internally for each script pubkey.
        if let Some(hd) = self.blockchain.hd_origin_for_script(&utxo.script_pub_key) {
            let address_type = if hd.is_taproot {
                AddressType::P2TR
            } else {
                AddressType::P2WPKH
            };
            return Some(UTXOSpendInfo::SweptCoin {
                input_value: utxo.amount,
                path: format!("m/{}/{}", hd.keychain_idx, hd.index),
                address_type,
            });
        }
        None
    }

    /// Checks if a UTXO belongs to live contracts, and then returns corresponding UTXOSpendInfo
    /// ### Note
    /// This is a costly search and should be used with care.
    fn check_and_derive_live_contract_spend_info(
        &self,
        utxo: &ListUnspentResultEntry,
    ) -> Option<UTXOSpendInfo> {
        // Check outgoing swapcoins for timelock contracts
        for outgoing in self.store.outgoing_swapcoins.values() {
            let contract_txid = outgoing.contract_tx.compute_txid();
            let vout = outgoing.get_contract_output_vout();
            if utxo.txid == contract_txid && utxo.vout == vout {
                return Some(UTXOSpendInfo::TimelockContract {
                    swapcoin_multisig_redeemscript: outgoing
                        .contract_redeemscript
                        .clone()
                        .unwrap_or_default(),
                    input_value: utxo.amount,
                });
            }
        }

        // Check incoming swapcoins for hashlock contracts
        for incoming in self.store.incoming_swapcoins.values() {
            let contract_txid = incoming.contract_tx.compute_txid();
            let vout = incoming.get_contract_output_vout();
            if utxo.txid == contract_txid && utxo.vout == vout && incoming.is_preimage_known() {
                return Some(UTXOSpendInfo::HashlockContract {
                    swapcoin_multisig_redeemscript: incoming
                        .contract_redeemscript
                        .clone()
                        .unwrap_or_default(),
                    input_value: utxo.amount,
                });
            }
        }

        None
    }

    /// Checks if a UTXO belongs to descriptor or swap coin, and then returns corresponding UTXOSpendInfo
    /// ### Note
    /// This is a costly search and should be used with care.
    fn check_and_derive_descriptor_utxo_or_swap_coin(
        &self,
        utxo: &ListUnspentResultEntry,
    ) -> Result<Option<UTXOSpendInfo>, WalletError> {
        // First check if it's a swept incoming swap coin (V1)
        if let Some(swept_info) = self.check_if_swept_incoming_swapcoin(utxo) {
            return Ok(Some(swept_info));
        }

        // Electrum surfaces HD origin out-of-band rather than via the descriptor
        // string (which is empty for Electrum UTXOs).
        if let Some(hd) = self.blockchain.hd_origin_for_script(&utxo.script_pub_key) {
            let address_type = if hd.is_taproot {
                AddressType::P2TR
            } else {
                AddressType::P2WPKH
            };
            let secp = crate::utill::global_secp();
            let account_fingerprint = self.with_account_key(address_type, |account| {
                Ok(account.fingerprint(secp).to_string())
            })?;
            if hd.fingerprint == account_fingerprint {
                return Ok(Some(UTXOSpendInfo::SeedCoin {
                    path: format!("m/{}/{}", hd.keychain_idx, hd.index),
                    input_value: utxo.amount,
                    address_type,
                }));
            }
        }

        // Bitcoin Core populates `witness_script` via importdescriptors; Electrum
        // doesn't. Fall back to deriving the redeem script from our swap-coin
        // records and matching by scriptPubKey.
        if utxo.witness_script.is_none() {
            let spk = utxo.script_pub_key.as_script();
            let legacy = crate::protocol::ProtocolVersion::Legacy;
            let match_rs = |my: Option<PublicKey>, other: Option<PublicKey>| -> Option<ScriptBuf> {
                let rs = create_multisig_redeemscript(&my?, &other?);
                (ScriptBuf::new_p2wsh(&rs.wscript_hash()).as_script() == spk).then_some(rs)
            };
            for sc in self.store.incoming_swapcoins.values() {
                if sc.protocol == legacy && sc.other_privkey.is_some() {
                    if let Some(rs) = match_rs(sc.my_pubkey, sc.other_pubkey) {
                        return Ok(Some(UTXOSpendInfo::IncomingSwapCoin {
                            multisig_redeemscript: rs,
                        }));
                    }
                }
            }
            for sc in self.store.outgoing_swapcoins.values() {
                if sc.protocol == legacy && sc.hash_preimage.is_some() {
                    if let Some(rs) = match_rs(sc.my_pubkey, sc.other_pubkey) {
                        return Ok(Some(UTXOSpendInfo::OutgoingSwapCoin {
                            multisig_redeemscript: rs,
                        }));
                    }
                }
            }
        }

        // Existing logic for other UTXO types
        if let Some(descriptor) = &utxo.descriptor {
            // Descriptor logic here
            if let Some(ret) = get_hd_path_from_descriptor(descriptor) {
                //utxo is in a hd wallet
                let (fingerprint, addr_type, index) = ret;

                let address_type = if descriptor.starts_with("tr(") {
                    AddressType::P2TR
                } else {
                    AddressType::P2WPKH
                };

                let secp = Secp256k1::new();
                let account_fingerprint = self.with_account_key(address_type, |account| {
                    Ok(account.fingerprint(&secp).to_string())
                })?;
                if fingerprint == account_fingerprint {
                    return Ok(Some(UTXOSpendInfo::SeedCoin {
                        path: format!("m/{addr_type}/{index}"),
                        input_value: utxo.amount,
                        address_type,
                    }));
                }
            } else {
                //utxo might be one of our swapcoins
                let default_script = ScriptBuf::default();
                let witness_script = utxo.witness_script.as_ref().unwrap_or(&default_script);

                if self
                    .find_incoming_swapcoin_by_multisig(witness_script)
                    .is_some_and(|sc| sc.other_privkey.is_some())
                {
                    return Ok(Some(UTXOSpendInfo::IncomingSwapCoin {
                        multisig_redeemscript: utxo
                            .witness_script
                            .as_ref()
                            .expect("witness script expected")
                            .clone(),
                    }));
                }

                if self
                    .find_outgoing_swapcoin_by_multisig(witness_script)
                    .is_some_and(|sc| sc.hash_preimage.is_some())
                {
                    return Ok(Some(UTXOSpendInfo::OutgoingSwapCoin {
                        multisig_redeemscript: utxo
                            .witness_script
                            .as_ref()
                            .expect("witness script expected")
                            .clone(),
                    }));
                }
            }
        }
        Ok(None)
    }

    /// Returns a list of all UTXOs tracked by the wallet. Including fidelity, live_contracts and swap coins.
    pub fn list_all_utxo(&self) -> Vec<ListUnspentResultEntry> {
        self.list_all_utxo_spend_info()
            .iter()
            .map(|(utxo, _)| utxo.clone())
            .collect()
    }

    /// Returns a list all utxos with their spend info tracked by the wallet.
    /// Optionally takes in an Utxo list to reduce RPC calls. If None is given, the
    /// full list of utxo is fetched from core rpc.
    pub fn list_all_utxo_spend_info(&self) -> Vec<(ListUnspentResultEntry, UTXOSpendInfo)> {
        let processed_utxos = self
            .store
            .utxo_cache
            .values()
            .map(|(utxo, spend_info)| (utxo.clone(), spend_info.clone()))
            .collect();
        processed_utxos
    }

    /// Lists live contract UTXOs along with their Spend info.
    pub fn list_live_contract_spend_info(&self) -> Vec<(ListUnspentResultEntry, UTXOSpendInfo)> {
        let all_valid_utxo = self.list_all_utxo_spend_info();
        let filtered_utxos: Vec<_> = all_valid_utxo
            .iter()
            .filter(|x| {
                matches!(x.1, UTXOSpendInfo::HashlockContract { .. })
                    || matches!(x.1, UTXOSpendInfo::TimelockContract { .. })
            })
            .cloned()
            .collect();
        filtered_utxos
    }

    /// Lists live timelock contract UTXOs along with their Spend info.
    pub fn list_live_timelock_contract_spend_info(
        &self,
    ) -> Vec<(ListUnspentResultEntry, UTXOSpendInfo)> {
        let all_valid_utxo = self.list_all_utxo_spend_info();
        let filtered_utxos: Vec<_> = all_valid_utxo
            .iter()
            .filter(|x| matches!(x.1, UTXOSpendInfo::TimelockContract { .. }))
            .cloned()
            .collect();
        filtered_utxos
    }
    /// Lists all live hashlock contract UTXOs along with their Spend info.
    pub fn list_live_hashlock_contract_spend_info(
        &self,
    ) -> Vec<(ListUnspentResultEntry, UTXOSpendInfo)> {
        let all_valid_utxo = self.list_all_utxo_spend_info();
        let filtered_utxos: Vec<_> = all_valid_utxo
            .iter()
            .filter(|x| matches!(x.1, UTXOSpendInfo::HashlockContract { .. }))
            .cloned()
            .collect();
        filtered_utxos
    }

    /// Lists fidelity UTXOs along with their Spend info.
    pub fn list_fidelity_spend_info(&self) -> Vec<(ListUnspentResultEntry, UTXOSpendInfo)> {
        let all_valid_utxo = self.list_all_utxo_spend_info();
        let filtered_utxos: Vec<_> = all_valid_utxo
            .iter()
            .filter(|x| matches!(x.1, UTXOSpendInfo::FidelityBondCoin { .. }))
            .cloned()
            .collect();
        filtered_utxos
    }

    /// Lists descriptor UTXOs along with their Spend info.
    pub fn list_descriptor_utxo_spend_info(&self) -> Vec<(ListUnspentResultEntry, UTXOSpendInfo)> {
        let all_valid_utxo = self.list_all_utxo_spend_info();
        let filtered_utxos: Vec<_> = all_valid_utxo
            .iter()
            .filter(|x| matches!(x.1, UTXOSpendInfo::SeedCoin { .. }))
            .cloned()
            .collect();
        filtered_utxos
    }

    /// Lists swap coin UTXOs along with their Spend info.
    pub fn list_swap_coin_utxo_spend_info(&self) -> Vec<(ListUnspentResultEntry, UTXOSpendInfo)> {
        let all_valid_utxo = self.list_all_utxo_spend_info();
        let filtered_utxos: Vec<_> = all_valid_utxo
            .iter()
            .filter(|x| {
                matches!(
                    x.1,
                    UTXOSpendInfo::IncomingSwapCoin { .. } | UTXOSpendInfo::OutgoingSwapCoin { .. }
                )
            })
            .cloned()
            .collect();
        filtered_utxos
    }

    /// Lists all incoming swapcoin UTXOs along with their Spend info.
    pub fn list_incoming_swap_coin_utxo_spend_info(
        &self,
    ) -> Vec<(ListUnspentResultEntry, UTXOSpendInfo)> {
        let all_valid_utxo = self.list_all_utxo_spend_info();
        let filtered_utxos: Vec<_> = all_valid_utxo
            .iter()
            .filter(|x| matches!(x.1, UTXOSpendInfo::IncomingSwapCoin { .. }))
            .cloned()
            .collect();
        filtered_utxos
    }
    /// Lists all swept incoming swapcoin UTXOs along with their Spend info.
    pub fn list_swept_incoming_swap_utxos(&self) -> Vec<(ListUnspentResultEntry, UTXOSpendInfo)> {
        let all_valid_utxo = self.list_all_utxo_spend_info();
        let filtered_utxos: Vec<_> = all_valid_utxo
            .iter()
            .filter(|(_, spend_info)| matches!(spend_info, UTXOSpendInfo::SweptCoin { .. }))
            .cloned()
            .collect();
        filtered_utxos
    }

    /// Finds unfinished swapcoins.
    /// Incoming swapcoins remain unfinished until they are swept and removed.
    /// Outgoing swapcoins remain unfinished until their cleanup is saved.
    pub(crate) fn find_unfinished_swapcoins(
        &self,
    ) -> (
        Vec<super::swapcoin::IncomingSwapCoin>,
        Vec<super::swapcoin::OutgoingSwapCoin>,
    ) {
        let unfinished_incomings: Vec<_> =
            self.store.incoming_swapcoins.values().cloned().collect();
        let unfinished_outgoings: Vec<_> =
            self.store.outgoing_swapcoins.values().cloned().collect();
        if !unfinished_incomings.is_empty() || !unfinished_outgoings.is_empty() {
            log::info!(
                "Unfinished swaps - Incoming: {}, Outgoing: {}",
                unfinished_incomings.len(),
                unfinished_outgoings.len()
            );
        }
        (unfinished_incomings, unfinished_outgoings)
    }

    /// Finds the next unused index in the HD keychain.
    ///
    /// It will only return an unused address; i.e., an address that doesn't have a transaction associated with it.
    pub(super) fn find_hd_next_index(&self, keychain: KeychainKind) -> Result<u32, WalletError> {
        let mut max_index: i32 = -1;

        let mut utxos = self.list_descriptor_utxo_spend_info();
        let mut swap_coin_utxo = self.list_swap_coin_utxo_spend_info();
        utxos.append(&mut swap_coin_utxo);

        let target = keychain.index_num();
        for (utxo, _) in utxos {
            // The HD path comes from the UTXO's descriptor string on Bitcoin Core;
            // Electrum attaches no descriptor, so fall back to the backend's
            // script -> HdOrigin map populated by `watch_wallet_scripts`.
            let (kc_idx, index) = if let Some(d) = &utxo.descriptor {
                match get_hd_path_from_descriptor(d) {
                    Some((_, kc, i)) => (kc, i),
                    None => continue,
                }
            } else if let Some(hd) = self.blockchain.hd_origin_for_script(&utxo.script_pub_key) {
                (hd.keychain_idx, hd.index as i32)
            } else {
                continue;
            };
            if kc_idx == target {
                max_index = std::cmp::max(max_index, index);
            }
        }
        let mut next = (max_index + 1) as u32;

        // A seed carries no hand-out counters, and an emptied address leaves no
        // UTXO to find, so the loop above stops at the first spent-out run. Script
        // history still remembers those addresses, so probe forward on it.
        if let Some(restore) = &self.store.pending_restore {
            let secp = crate::utill::global_secp();
            let mut accounts = Vec::with_capacity(2);
            for address_type in [AddressType::P2WPKH, AddressType::P2TR] {
                // Public derivation suffices for history probing, so only the
                // account xpub leaves the key closure — no secret material is
                // held for the duration of the scan.
                accounts.push((
                    address_type,
                    self.with_account_key(address_type, |account| {
                        Ok(Xpub::from_priv(secp, account))
                    })?,
                ));
            }

            let mut probe = next;
            let mut empty_run = 0;
            // The window cap is only checked after this returns, so stop probing
            // at it too - otherwise a server claiming history everywhere loops on.
            while empty_run < restore.address_gap && probe <= MAX_WATCH_WINDOW {
                let mut has_history = false;
                for (address_type, account) in &accounts {
                    let script = derive_child_script(account, *address_type, keychain, probe)?;
                    if self
                        .blockchain
                        .script_has_history(&script, self.store.network)?
                    {
                        has_history = true;
                        break;
                    }
                }
                if has_history {
                    next = probe + 1;
                    empty_run = 0;
                } else {
                    empty_run += 1;
                }
                probe += 1;
            }
            // Cut off by the cap, not by a full empty run: funds past it would be missed.
            if empty_run < restore.address_gap {
                return Err(WalletError::WatchWindowCap {
                    window: next.saturating_add(restore.address_gap) - 1,
                    cap: MAX_WATCH_WINDOW,
                });
            }
        }
        Ok(next)
    }

    /// Highest HD index (inclusive) to watch/import on a keychain. The returned
    /// index leaves [`ADDRESS_IMPORT_COUNT`] unused addresses beyond the last
    /// used one: `used` below is the *next* never-used index, so the window ends
    /// at `used + gap - 1`.
    pub(crate) fn max_watch_index(&self, keychain: KeychainKind) -> Result<u32, WalletError> {
        let handed_out = match keychain {
            KeychainKind::External => self.store.external_index,
            KeychainKind::Internal => self.store.internal_index,
        };
        // Take the max because each side misses addresses the other knows:
        // the UTXO scan can't see addresses that are handed out but not yet
        // funded, and the store counters can't see on-chain funds past them.
        let used = self.find_hd_next_index(keychain)?.max(handed_out);
        let gap = self
            .store
            .pending_restore
            .as_ref()
            .map_or(ADDRESS_IMPORT_COUNT, |restore| restore.address_gap);
        used.checked_add(gap - 1)
            .ok_or(WalletError::WatchWindowCap {
                window: u32::MAX,
                cap: MAX_WATCH_WINDOW,
            })
    }

    /// Gets the next external address from the HD keychain. Saves the wallet to disk
    pub fn get_next_external_address(
        &mut self,
        address_type: AddressType,
    ) -> Result<Address, WalletError> {
        let descriptors = self.get_wallet_descriptors(address_type)?;
        let receive_branch_descriptor = descriptors
            .get(&KeychainKind::External)
            .expect("external keychain expected");
        let receive_address = self.blockchain.derive_addresses(
            receive_branch_descriptor,
            Some([self.store.external_index, self.store.external_index]),
        )?[0]
            .clone();
        self.store.external_index += 1;
        self.save_to_disk()?;
        Ok(receive_address.assume_checked())
    }

    /// Gets the next internal addresses from the HD keychain. Index saved to disk
    pub fn get_next_internal_addresses(
        &mut self,
        count: u32,
        address_type: AddressType,
    ) -> Result<Vec<Address>, WalletError> {
        // Return early. If count = 0 the calculation below will overflow.
        if count == 0 {
            return Ok(Vec::new());
        }
        let start = self.store.internal_index;
        let descriptors = self.get_wallet_descriptors(address_type)?;
        let change_branch_descriptor = descriptors
            .get(&KeychainKind::Internal)
            .expect("Internal Keychain expected");
        let addresses = self
            .blockchain
            .derive_addresses(change_branch_descriptor, Some([start, start + count - 1]))?;

        // Deliberate: the counter advances at hand-out time (multi-tx funding
        // needs a batch up front), so aborted attempts leave unused index gaps.
        // The rolling watch window follows the counter, so funds stay visible;
        self.store.internal_index += count;
        self.save_to_disk()?;

        Ok(addresses
            .into_iter()
            .map(|addrs| addrs.assume_checked())
            .collect())
    }

    /// Refreshes the offer maximum size cache based on the current wallet's unspent transaction outputs (UTXOs).
    pub(crate) fn refresh_offer_maxsize_cache(&mut self) -> Result<(), WalletError> {
        let Balances { swap, regular, .. } = self.get_balances()?;
        self.store.offer_maxsize = max(swap, regular).to_sat();
        Ok(())
    }

    //expose a deterministically-derived 64-byte Ed25519-V3 Tor key
    // built from the wallet's master_key
    #[cfg(not(feature = "integration-test"))]
    pub(crate) fn derive_tor_key(&self) -> [u8; 64] {
        // Hash the 32-byte secp256k1 private key bytes RFC 8032 per 5.1.5,
        // then clamp into a valid Ed25519 expanded key.
        let mut tor_key = self
            .with_master_key(|mk| {
                Ok(*sha512::Hash::hash(&mk.private_key.secret_bytes()).as_byte_array())
            })
            .expect("in-memory master key unsealing failed");
        tor_key[0] &= 248;
        tor_key[31] &= 127;
        tor_key[31] |= 64;
        tor_key
    }

    /// The Nostr identity a clearnet maker's bonds commit to, derived from the
    /// master key at `m/175'/3'`, so a restored wallet keeps it.
    pub(crate) fn nostr_identity_keys(&self) -> Result<nostr::Keys, WalletError> {
        let secp = Secp256k1::new();
        self.with_master_key(|mk| {
            let mut child = mk.derive_priv(
                &secp,
                &[
                    ChildNumber::from_hardened_idx(175)?,
                    ChildNumber::from_hardened_idx(3)?,
                ],
            )?;
            let secret = nostr::SecretKey::from_slice(&child.private_key.secret_bytes());
            child.private_key.non_secure_erase();
            let secret =
                secret.map_err(|e| WalletError::General(format!("nostr identity: {e}")))?;
            Ok(nostr::Keys::new(secret))
        })
    }

    /// Gets a tweakable key pair from the master key of the wallet.
    pub(crate) fn get_tweakable_keypair(
        &self,
    ) -> Result<(SecretKey, PublicKey, ChainCode), WalletError> {
        let secp = Secp256k1::new();
        self.with_master_key(|mk| {
            let mut child = mk.derive_priv(&secp, &[ChildNumber::from_hardened_idx(175)?])?;
            let public_key = PublicKey {
                compressed: true,
                inner: child.private_key.public_key(&secp),
            };
            // The returned SecretKey is caller-owned by design; erase the
            // intermediate extended key it was copied out of.
            let result = (child.private_key, public_key, child.chain_code);
            child.private_key.non_secure_erase();
            Ok(result)
        })
    }

    /// Refreshes the UTXO cache by adding only new UTXOs while preserving existing ones.
    pub(crate) fn update_utxo_cache(
        &mut self,
        utxos: Vec<ListUnspentResultEntry>,
    ) -> Result<(), WalletError> {
        let mut new_entries = Vec::new();
        let existing_outpoints: std::collections::HashSet<OutPoint> = utxos
            .iter()
            .map(|utxo| OutPoint {
                txid: utxo.txid,
                vout: utxo.vout,
            })
            .collect();

        // A retired output stays out while a listing shows it unconfirmed, as
        // one read before the replacement does. Listed as confirmed, the
        // replaced spend was mined after all and the output is live; gone from
        // the listing, nothing is left to keep out. Either way it is forgotten.
        let unconfirmed: std::collections::HashSet<OutPoint> = utxos
            .iter()
            .filter(|utxo| utxo.confirmations == 0)
            .map(|utxo| OutPoint {
                txid: utxo.txid,
                vout: utxo.vout,
            })
            .collect();
        self.retired_outputs
            .retain(|outpoint| unconfirmed.contains(outpoint));
        self.store.retired_outputs.clone_from(&self.retired_outputs);

        // Identify UTXOs to be removed (present in store but missing in utxos parameter passed)
        let mut to_remove = Vec::new();
        for existing_outpoint in self.store.utxo_cache.keys().cloned().collect::<Vec<_>>() {
            if !existing_outpoints.contains(&existing_outpoint)
                || self.retired_outputs.contains(&existing_outpoint)
            {
                to_remove.push(existing_outpoint);
            }
        }

        // Remove UTXOs that no longer exist in the received utxos list
        for outpoint in &to_remove {
            self.store.utxo_cache.remove(outpoint);
        }

        // Refresh backend metadata for cached UTXOs without rebuilding their
        // derived spend info. Confirmations and other list-unspent fields can
        // change while the outpoint remains the same.
        for utxo in utxos {
            let outpoint = OutPoint {
                txid: utxo.txid,
                vout: utxo.vout,
            };
            if self.retired_outputs.contains(&outpoint) {
                continue;
            }

            if let Some((cached_utxo, _)) = self.store.utxo_cache.get_mut(&outpoint) {
                let mut utxo = utxo;
                utxo.amount = cached_utxo.amount;
                utxo.script_pub_key = cached_utxo.script_pub_key.clone();
                *cached_utxo = utxo;
                continue;
            }

            // Process UTXOs to pair each with it's spend info using the wallet's private methods.
            let spend_info = match self
                .check_if_fidelity(&utxo)
                .or_else(|| self.check_and_derive_live_contract_spend_info(&utxo))
            {
                Some(info) => Some(info),
                None => self.check_and_derive_descriptor_utxo_or_swap_coin(&utxo)?,
            };

            // If we found valid spend info, store it in the cache
            if let Some(info) = spend_info {
                new_entries.push((outpoint, (utxo, info)));
            }
        }

        // Insert only new entries into the cache
        #[cfg(debug_assertions)]
        if !new_entries.is_empty() || !to_remove.is_empty() {
            log::debug!(
                "[UTXO_STATE] Source: wallet::api::update_utxo_cache | Wallet: {} | Added: {} | Removed: {} | CachedUtxos: {} -> {} | IncomingSwapcoins: {} | OutgoingSwapcoins: {}",
                self.store.file_name,
                new_entries.len(),
                to_remove.len(),
                self.store.utxo_cache.len() + to_remove.len(),
                self.store.utxo_cache.len() + new_entries.len(),
                self.store.incoming_swapcoins.len(),
                self.store.outgoing_swapcoins.len()
            );
        }
        for (outpoint, entry) in new_entries {
            self.store.utxo_cache.insert(outpoint, entry);
        }
        Ok(())
    }

    /// Signs a transaction corresponding to the provided UTXO spend information.
    pub(crate) fn sign_transaction(
        &self,
        tx: &mut Transaction,
        inputs_info: impl Iterator<Item = UTXOSpendInfo>,
    ) -> Result<(), WalletError> {
        let secp = Secp256k1::new();
        let tx_clone = tx.clone();

        let inputs_info: Vec<UTXOSpendInfo> = inputs_info.collect();

        // Build all prevouts for taproot sighash computation (BIP-341 requires all prevouts)
        let prevouts: Vec<TxOut> = inputs_info
            .iter()
            .map(|info| -> Result<TxOut, WalletError> {
                Ok(match info {
                    UTXOSpendInfo::SeedCoin {
                        path,
                        input_value,
                        address_type,
                    }
                    | UTXOSpendInfo::SweptCoin {
                        path,
                        input_value,
                        address_type,
                        ..
                    } => {
                        // Prevouts only need the script_pubkey: derive it
                        // from the account xpub so no secret material is
                        // involved in this pass at all.
                        let account_xpub = self.with_account_key(*address_type, |account| {
                            Ok(Xpub::from_priv(&secp, account))
                        })?;
                        let child_pubkey = account_xpub
                            .derive_pub(&secp, &DerivationPath::from_str(path)?)?
                            .public_key;

                        let script_pubkey = match address_type {
                            AddressType::P2WPKH => {
                                let pubkey = PublicKey {
                                    compressed: true,
                                    inner: child_pubkey,
                                };
                                ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash()?)
                            }
                            AddressType::P2TR => {
                                let x_only_pubkey = XOnlyPublicKey::from(child_pubkey);
                                ScriptBuf::new_p2tr(&secp, x_only_pubkey, None)
                            }
                        };
                        TxOut {
                            script_pubkey,
                            value: *input_value,
                        }
                    }
                    UTXOSpendInfo::FidelityBondCoin { index, input_value } => {
                        let redeemscript = self.get_fidelity_reedemscript(*index)?;
                        TxOut {
                            script_pubkey: redeemscript.to_p2wsh(),
                            value: *input_value,
                        }
                    }
                    _ => TxOut {
                        script_pubkey: ScriptBuf::new(),
                        value: Amount::ZERO,
                    },
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        if tx.input.len() != inputs_info.len() {
            return Err(WalletError::General(format!(
                "Mismatched signer/input counts: tx has {} inputs but signer metadata has {} entries",
                tx.input.len(),
                inputs_info.len()
            )));
        }

        for (ix, (input, input_info)) in tx.input.iter_mut().zip(inputs_info).enumerate() {
            match input_info {
                UTXOSpendInfo::OutgoingSwapCoin { .. } => {
                    return Err(WalletError::General(
                        "Can't sign for outgoing swapcoins".to_string(),
                    ))
                }
                UTXOSpendInfo::IncomingSwapCoin {
                    multisig_redeemscript,
                } => {
                    let sc = self
                        .find_incoming_swapcoin_by_multisig(&multisig_redeemscript)
                        .ok_or_else(|| {
                            WalletError::General(
                                "incoming swapcoin not found in wallet store".to_string(),
                            )
                        })?;
                    let spend_tx = sc.sign_spend_transaction(
                        sc.funding_amount,
                        &tx.output[0].script_pubkey,
                        1.0,
                    )?;
                    input.witness = spend_tx.input[0].witness.clone();
                }
                UTXOSpendInfo::SeedCoin {
                    path,
                    input_value,
                    address_type,
                }
                | UTXOSpendInfo::SweptCoin {
                    path,
                    input_value,
                    address_type,
                    ..
                } => {
                    // Wiped on drop, so an early `?` below cannot skip it.
                    let child = self.with_account_key(address_type, |account| {
                        Ok(SecretXpriv(
                            account.derive_priv(&secp, &DerivationPath::from_str(&path)?)?,
                        ))
                    })?;
                    let privkey = &child.0.private_key;

                    match address_type {
                        AddressType::P2WPKH => {
                            // P2WPKH signing (existing logic)
                            let pubkey = PublicKey {
                                compressed: true,
                                inner: privkey.public_key(&secp),
                            };
                            let scriptcode = ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash()?);
                            let sighash = SighashCache::new(&tx_clone).p2wpkh_signature_hash(
                                ix,
                                &scriptcode,
                                input_value,
                                EcdsaSighashType::All,
                            )?;
                            //use low-R value signatures for privacy
                            //https://en.bitcoin.it/wiki/Privacy#Wallet_fingerprinting
                            let signature = secp.sign_ecdsa_low_r(
                                &secp256k1::Message::from_digest_slice(&sighash[..])?,
                                privkey,
                            );
                            let mut sig_serialised = signature.serialize_der().to_vec();
                            sig_serialised.push(EcdsaSighashType::All as u8);
                            input.witness.push(sig_serialised);
                            input.witness.push(pubkey.to_bytes());
                        }
                        AddressType::P2TR => {
                            // Calculate taproot key-spend sighash using all prevouts
                            let sighash = SighashCache::new(&tx_clone)
                                .taproot_key_spend_signature_hash(
                                    ix,
                                    &Prevouts::All(&prevouts),
                                    TapSighashType::Default,
                                )?;

                            // Nothing between building and erasing the key pairs can fail.
                            let mut keypair = Keypair::from_secret_key(&secp, privkey);
                            let mut tweaked = keypair.tap_tweak(&secp, None).to_keypair();
                            let msg = secp256k1::Message::from(sighash);
                            let signature = secp.sign_schnorr(&msg, &tweaked);

                            input.witness.push(signature.as_ref());
                            keypair.non_secure_erase();
                            tweaked.non_secure_erase();
                        }
                    }
                }
                UTXOSpendInfo::TimelockContract {
                    swapcoin_multisig_redeemscript,
                    ..
                } => {
                    let sc = self
                        .find_outgoing_swapcoin_by_multisig(&swapcoin_multisig_redeemscript)
                        .ok_or_else(|| {
                            WalletError::General(
                                "outgoing swapcoin not found in wallet store".to_string(),
                            )
                        })?;
                    let signed_tx = sc.sign_timelock_recovery(tx_clone.clone())?;
                    input.witness = signed_tx.input[0].witness.clone();
                }
                UTXOSpendInfo::HashlockContract {
                    swapcoin_multisig_redeemscript,
                    ..
                } => {
                    let sc = self
                        .find_incoming_swapcoin_by_multisig(&swapcoin_multisig_redeemscript)
                        .ok_or_else(|| {
                            WalletError::General(
                                "incoming swapcoin not found in wallet store".to_string(),
                            )
                        })?;
                    let spend_tx = sc.sign_spend_transaction(
                        sc.funding_amount,
                        &tx.output[0].script_pubkey,
                        1.0,
                    )?;
                    input.witness = spend_tx.input[0].witness.clone();
                }
                UTXOSpendInfo::FidelityBondCoin { index, input_value } => {
                    let redeemscript = self.get_fidelity_reedemscript(index)?;
                    let sighash = SighashCache::new(&tx_clone).p2wsh_signature_hash(
                        ix,
                        &redeemscript,
                        input_value,
                        EcdsaSighashType::All,
                    )?;
                    let msg = secp256k1::Message::from_digest_slice(&sighash[..])?;
                    let sig = self.with_fidelity_keypair(index, |keypair| {
                        Ok(secp.sign_ecdsa_low_r(&msg, &keypair.secret_key()))
                    })?;

                    let mut sig_serialised = sig.serialize_der().to_vec();
                    sig_serialised.push(EcdsaSighashType::All as u8);
                    input.witness.push(sig_serialised);
                    input.witness.push(redeemscript.as_bytes());
                }
            }
        }
        Ok(())
    }

    /// Performs coin selection to choose UTXOs that sum to a target amount.
    ///
    /// Uses the rust-coinselect library to implement Bitcoin Core's coin selection algorithm.
    /// The algorithm tries to minimize the number of inputs while accounting for:
    /// - Transaction fees and weight
    /// - Long-term UTXO pool management
    /// - Change output costs
    /// - Privacy considerations
    ///
    /// Always prefers to spend reused addresses first to preserve privacy.
    /// Selects more UTXOs if total reused addresses amount isn't adequate.
    ///
    /// Seperates regular and swap UTXOs, and always chooses regular UTXOs first.
    /// Mixing regular and swap UTXOs is not allowed.
    ///
    /// # Arguments
    /// * `amount` - The target amount to select coins for
    /// * `feerate` - Fee rate in sats/vbyte
    ///
    /// # Returns
    /// * `Ok(Vec<(ListUnspentResultEntry, UTXOSpendInfo)>)` - Selected UTXOs and their spend info
    /// * `Err(WalletError)` - If coin selection fails or there are insufficient funds
    ///
    /// # Note
    /// Only considers spendable UTXOs (regular coins and swap coins), filtering out:
    /// - Fidelity bond UTXOs
    /// - Locked UTXOs
    /// - Unconfirmed UTXOs
    pub fn coin_select(
        &self,
        amount: Amount,
        feerate: f64,
        output_address_type: AddressType,
        manually_selected_outpoints: Option<Vec<OutPoint>>,
        excluded_outpoints: Option<Vec<OutPoint>>,
    ) -> Result<Vec<(ListUnspentResultEntry, UTXOSpendInfo)>, WalletError> {
        // `target + fee` below is plain u64 arithmetic, so an amount near the
        // top of the range wraps in release and panics in debug, leaving the
        // wallet lock poisoned for every later call.
        if amount > Amount::MAX_MONEY {
            return Err(WalletError::General(
                "Amount is above the 21M BTC cap".to_string(),
            ));
        }

        const LONG_TERM_FEERATE: f32 = 10.0;
        // (version 4 + input varint 1 + output varint 1 + locktime 4) * 4 + marker 1 + flag 1 = 42 WU
        const BASE_TXN_ONLY_WEIGHT: u64 = 42;
        // Non-witness data (multiplied by 4):
        // - Previous txid (32 bytes) * 4     = 128 WU
        // - Prev vout (4 bytes) * 4          = 16 WU
        // - Script length (1 byte) * 4       = 4 WU
        // - Empty scriptsig (0 bytes) * 4    = 0 WU
        // - nSequence (4 bytes) * 4          = 16 WU
        // Subtotal non-witness:              = 164 WU
        const INPUT_BASE_WEIGHT: u64 = (32 + 4 + 4 + 1) * 4;
        let output_script_pubkey_size: u64 = match output_address_type {
            // OP_0 (1 byte) + OP_PUSH_20 (1 byte) + 20-byte pubkey hash = 22
            AddressType::P2WPKH => 22,
            // OP_1 (1 byte) +  OP_PUSH_32 (1 byte) + 32-byte x-only pubkey = 34
            AddressType::P2TR => 34,
        };
        let target_output_weight = (Amount::SIZE as u64 + 1 + output_script_pubkey_size) * 4;
        // Change always goes to a P2TR address for now.
        // TODO : Have a combined policy for change to choose it's type depending on the wallet state.
        let change_output_weight = (Amount::SIZE as u64 + 1 + 34u64) * 4;

        // 1. Drop locked, swap-reserved, and explicitly excluded UTXOs.
        let locked_utxos = self.list_lock_unspent();
        let excluded: std::collections::HashSet<OutPoint> =
            excluded_outpoints.unwrap_or_default().into_iter().collect();
        let filter_locked = |utxos: Vec<(ListUnspentResultEntry, UTXOSpendInfo)>| {
            utxos
                .into_iter()
                .filter(|(utxo, _)| {
                    let outpoint = OutPoint::new(utxo.txid, utxo.vout);
                    !locked_utxos.contains(&outpoint)
                        && !excluded.contains(&outpoint)
                        && !self.is_swap_reserved(&outpoint)
                })
                .collect::<Vec<_>>()
        };

        // 2. Segregate spendable UTXOs into two pools: regular and swap.
        let available_regular_utxos = filter_locked(self.list_descriptor_utxo_spend_info());
        let available_swap_utxos = filter_locked(self.list_swept_incoming_swap_utxos());

        // Assert that no non-spendable UTXOs are included after filtering
        debug_assert!(
        available_regular_utxos.iter().chain(available_swap_utxos.iter()).all(|(_, spend_info)| !matches!(
            spend_info,
            UTXOSpendInfo::FidelityBondCoin { .. }
                | UTXOSpendInfo::OutgoingSwapCoin { .. }
                | UTXOSpendInfo::TimelockContract { .. }
                | UTXOSpendInfo::HashlockContract { .. }
        )),
        "Fidelity, Outgoing Swapcoins, Hashlock and Timelock coins are not included in coin selection"
    );

        let target = amount.to_sat();
        let target_feerate_wu = feerate as f32 / 4.0;

        let input_weight = |utxo_data: &(ListUnspentResultEntry, UTXOSpendInfo)| -> u64 {
            let (_, spend_info) = utxo_data;
            INPUT_BASE_WEIGHT + spend_info.estimate_witness_size() as u64
        };

        // 3. Validate manual selection: all outpoints must exist and stay within one pool.
        //    `Wallet::select_replacement_coins` is the one caller that adds coins from the
        //    other pool afterwards, so a replacement bond can still conflict a refused one.
        let manually_selected_outpoints =
            manually_selected_outpoints.filter(|outpoints| !outpoints.is_empty());

        let (manual_utxo_type, manual_outpoints) = if let Some(ref manual_outpoints) =
            manually_selected_outpoints
        {
            let requested_outpoints: HashSet<_> = manual_outpoints.iter().copied().collect();

            let matched_manual_regular_utxos = available_regular_utxos
                .iter()
                .filter(|(utxo, _)| {
                    requested_outpoints.contains(&OutPoint::new(utxo.txid, utxo.vout))
                })
                .collect::<Vec<_>>();
            let matched_manual_swap_utxos = available_swap_utxos
                .iter()
                .filter(|(utxo, _)| {
                    requested_outpoints.contains(&OutPoint::new(utxo.txid, utxo.vout))
                })
                .collect::<Vec<_>>();

            let matched_manual_count =
                matched_manual_regular_utxos.len() + matched_manual_swap_utxos.len();
            if matched_manual_count != requested_outpoints.len() {
                return Err(WalletError::General(
                    "Some manually selected UTXOs are unavailable, locked, or excluded".to_string(),
                ));
            }

            if !matched_manual_regular_utxos.is_empty() && !matched_manual_swap_utxos.is_empty() {
                return Err(WalletError::General(
                    "Cannot mix regular and swap UTXOs in manual selection".to_string(),
                ));
            }

            let utxo_type = if !matched_manual_regular_utxos.is_empty() {
                "regular"
            } else {
                "swap"
            };

            (Some(utxo_type), requested_outpoints)
        } else {
            (None, HashSet::new())
        };

        let change_weight = Weight::from_wu(change_output_weight);
        let cost_of_change = {
            let creation_cost = calculate_fee(change_weight.to_vbytes_ceil(), feerate as f32);
            let future_spending_cost =
                calculate_fee((INPUT_BASE_WEIGHT + 66).div_ceil(4), LONG_TERM_FEERATE);
            creation_cost + future_spending_cost
        };

        let tx_weight_with_selected_inputs =
            |selected_weight: u64| BASE_TXN_ONLY_WEIGHT + selected_weight + target_output_weight;
        let required_total = |selected_weight: u64| {
            target
                + calculate_fee(
                    tx_weight_with_selected_inputs(selected_weight),
                    target_feerate_wu,
                )
        };
        // 4. Try each pool in order: manual pins one pool, else regular first then swap.
        let utxo_types_to_try = if manual_utxo_type == Some("regular") {
            vec![("regular", &available_regular_utxos)]
        } else if manual_utxo_type == Some("swap") {
            vec![("swap", &available_swap_utxos)]
        } else {
            vec![
                ("regular", &available_regular_utxos),
                ("swap", &available_swap_utxos),
            ]
        };

        let mut insufficient_funds = None;
        let mut other_selection_error = None;
        for (utxo_type, unspents) in utxo_types_to_try {
            // 5. Force-include manually selected UTXOs; the rest are free candidates.
            let (forced_utxos, candidate_utxos): (Vec<&_>, Vec<&_>) =
                unspents.iter().partition(|(utxo, _)| {
                    let outpoint = OutPoint::new(utxo.txid, utxo.vout);
                    manual_outpoints.contains(&outpoint)
                });

            let unspents = candidate_utxos.into_iter().cloned().collect::<Vec<_>>();

            // 6. Group candidates by address so reused addresses are spent together.
            let mut address_groups: HashMap<String, Vec<(ListUnspentResultEntry, UTXOSpendInfo)>> =
                HashMap::new();
            for (utxo, spend_info) in unspents {
                let address_str = utxo
                    .address
                    .as_ref()
                    .map(|addr| addr.clone().assume_checked().to_string())
                    .unwrap_or_else(|| format!("script_{}", utxo.script_pub_key));
                address_groups
                    .entry(address_str)
                    .or_default()
                    .push((utxo.clone(), spend_info.clone()));
            }

            // 6. Split reused addresses (>1 UTXO) from singletons, both sorted ascending by value.
            let (mut grouped_addresses, mut single_addresses): (Vec<_>, Vec<_>) = address_groups
                .into_values()
                .partition(|group| group.len() > 1);

            grouped_addresses
                .sort_by_key(|group| group.iter().map(|(u, _)| u.amount.to_sat()).sum::<u64>());

            single_addresses
                .sort_by_key(|group| group.iter().map(|(u, _)| u.amount.to_sat()).sum::<u64>());

            let (selected_utxos, selected_total, selected_weight) = {
                let mut result_utxos = forced_utxos.into_iter().cloned().collect::<Vec<_>>();
                let mut result_total = result_utxos
                    .iter()
                    .map(|(utxo, _)| utxo.amount.to_sat())
                    .sum::<u64>();
                let mut result_weight = result_utxos.iter().map(&input_weight).sum::<u64>();

                let required_for_selected = required_total(result_weight);
                if result_total >= required_for_selected {
                    log::info!(
                        "Manual selection: Selected {} {} UTXOs (total: {} sats, target+fee: {} sats)",
                        result_utxos.len(),
                        utxo_type,
                        result_total,
                        required_for_selected
                    );
                    return Ok(result_utxos);
                }

                for group in grouped_addresses {
                    let group_total: u64 = group.iter().map(|(u, _)| u.amount.to_sat()).sum();
                    let group_weight: u64 = group.iter().map(&input_weight).sum();

                    result_total += group_total;
                    result_weight += group_weight;
                    result_utxos.extend(group);

                    let required_for_selected = required_total(result_weight);
                    if result_total >= required_for_selected {
                        log::info!(
                    "Address grouping: Selected {} {} UTXOs (total: {} sats, target+fee: {} sats)",
                    result_utxos.len(),
                    utxo_type,
                    result_total,
                    required_for_selected
                );
                        #[cfg(debug_assertions)]
                        log::debug!(
                            "[COIN_SELECTION] Source: wallet::api::coin_select | Wallet: {} | Type: {} | Inputs: {} | Selected: {} | TargetWithFee: {} | Strategy: grouped",
                            self.store.file_name,
                            utxo_type,
                            result_utxos.len(),
                            result_total,
                            required_for_selected
                        );
                        return Ok(result_utxos);
                    }
                }
                (result_utxos, result_total, result_weight)
            };

            // 7. Run rust-coinselect over the remaining single-address UTXOs.
            let single_output_groups = single_addresses
                .iter()
                .map(|single_address_utxos| {
                    let total_value: u64 = single_address_utxos
                        .iter()
                        .map(|(utxo, _)| utxo.amount.to_sat())
                        .sum();
                    let total_weight: u64 = single_address_utxos.iter().map(&input_weight).sum();

                    OutputGroup {
                        value: total_value,
                        weight: total_weight,
                        input_count: single_address_utxos.len(),
                        creation_sequence: None,
                    }
                })
                .collect::<Vec<_>>();

            let base_weight = tx_weight_with_selected_inputs(selected_weight);

            let remaining_target = target.saturating_sub(selected_total).max(1);

            let coin_selection_option = CoinSelectionOpt {
                target_value: remaining_target,
                target_feerate: target_feerate_wu, //sats per wu
                long_term_feerate: Some(LONG_TERM_FEERATE),
                min_absolute_fee: 0,
                base_weight,
                change_weight: change_weight.to_wu(),
                change_cost: cost_of_change,
                min_change_value: 330, // P2TR dust threshold (since P2WPKH's 294)
                excess_strategy: ExcessStrategy::ToChange,
            };

            match select_coin(&single_output_groups, &coin_selection_option) {
                Ok(results) => {
                    let (_, result) = results.into_iter().next().unwrap();
                    let _fee = result.fee;
                    let additional_utxos: Vec<_> = result
                        .selected_inputs
                        .iter()
                        .flat_map(|&group_index| single_addresses[group_index].clone())
                        .collect();

                    let mut final_selection = selected_utxos;
                    final_selection.extend(additional_utxos);

                    log::info!("Selected {} {utxo_type} UTXOs", final_selection.len());
                    #[cfg(debug_assertions)]
                    log::debug!(
                        "[COIN_SELECTION] Source: wallet::api::coin_select | Wallet: {} | Type: {} | Inputs: {} | Selected: {} | TargetWithFee: {} | Strategy: coinselect",
                        self.store.file_name,
                        utxo_type,
                        final_selection.len(),
                        final_selection
                            .iter()
                            .map(|(utxo, _)| utxo.amount.to_sat())
                            .sum::<u64>(),
                        required_total(
                            selected_weight
                                + result
                                    .selected_inputs
                                    .iter()
                                    .map(|&group_index| single_output_groups[group_index].weight)
                                    .sum::<u64>(),
                        )
                    );
                    return Ok(final_selection);
                }
                Err(e) => {
                    if let SelectionError::InsufficientFunds {
                        available,
                        required,
                    } = e
                    {
                        // coinselect sees (target - selected_total) as its target and
                        // base_weight already includes manual+grouped input weights.
                        // Add selected_total back to restore both to wallet-level figures.
                        let available = available + selected_total;
                        let required = required + selected_total;
                        // Each pool (regular, swap) may report insufficient funds. Keep the
                        // one with the smallest deficit (required - available) so the final
                        // error reflects the pool closest to covering the target, rather than
                        // whichever pool happened to be tried last.
                        let deficit = required.saturating_sub(available);
                        let is_better = insufficient_funds
                            .map(|(prev_avail, prev_req): (u64, u64)| {
                                deficit < prev_req.saturating_sub(prev_avail)
                            })
                            .unwrap_or(true);
                        if is_better {
                            insufficient_funds = Some((available, required));
                        }
                        log::warn!(
                            "Coin selection with {utxo_type} UTXOs failed: insufficient funds (available={available}, required={required})"
                        );
                    } else {
                        log::warn!("Coin selection with {utxo_type} UTXOs failed: {e:?}");
                        other_selection_error = Some(e);
                    }
                }
            }
        }
        // 8. All pools exhausted: report the pool that came closest to covering the target.
        if let Some((available, required)) = insufficient_funds {
            Err(WalletError::InsufficientFund {
                available,
                required,
            })
        } else if let Some(e) = other_selection_error {
            Err(WalletError::Selection(e))
        } else {
            Err(WalletError::General(
                "coin selection failed without returning an error".to_string(),
            ))
        }
    }

    /// Creates a 2-of-2 P2WSH address with `other_pubkey`, watches it on the
    /// backend, and returns it with our new private key.
    /// Errors if `other_pubkey` is not compressed.
    pub(crate) fn create_and_import_swap_address(
        &mut self,
        other_pubkey: &PublicKey,
    ) -> Result<(Address, SecretKey), WalletError> {
        // Standard SegWit v0 spend policy needs compressed keys. Core's `wsh()` parser
        // enforces that, but Electrum has no such check.
        if !other_pubkey.compressed {
            return Err(WalletError::General(
                "Swap multisig key must be compressed".to_string(),
            ));
        }

        let (my_pubkey, my_privkey) = generate_keypair();

        // create_multisig_reedemscript already follows BIP67 lexicographic ordering.
        // So this reedemscript is equavalent to `sortedmulti` descriptor.
        // This is revalidated again for Core backend only.
        let redeem_script = create_multisig_redeemscript(&my_pubkey, other_pubkey);
        let network = self.store.network;
        let address = Address::p2wsh(&redeem_script, network);

        let descriptor_without_checksum = format!("wsh(sortedmulti(2,{my_pubkey},{other_pubkey}))");
        let descriptor = format!(
            "{descriptor_without_checksum}#{}",
            compute_checksum(&descriptor_without_checksum)?
        );

        // Check for equvalence from Core backend
        // Electrum cannot do this.
        if !self.blockchain.is_electrum() {
            let derived = self
                .blockchain
                .derive_addresses(&descriptor, None)?
                .first()
                .map(|a| a.clone().assume_checked())
                .ok_or_else(|| {
                    WalletError::General(format!(
                        "deriveaddresses returned no address for {descriptor}"
                    ))
                })?;
            if derived != address {
                return Err(WalletError::General(format!(
                    "descriptor {descriptor} derives {derived}, expected {address}"
                )));
            }
        }
        // Import into Core
        self.import_descriptors(std::slice::from_ref(&descriptor), None, None)?;
        // Import into Electrum
        self.blockchain.watch_script(&address.script_pubkey(), None);

        Ok((address, my_privkey))
    }

    pub(crate) fn descriptors_to_import(&self) -> Result<Vec<String>, WalletError> {
        let mut descriptors_to_import = Vec::new();

        // Import both P2WPKH and P2TR descriptors to support both address types
        descriptors_to_import.extend(self.get_unimported_wallet_desc(AddressType::P2WPKH)?);
        descriptors_to_import.extend(self.get_unimported_wallet_desc(AddressType::P2TR)?);

        // Import swapcoin descriptors (Legacy only — multisig + contract redeemscripts)
        // `wsh()` accepts only compressed keys, and Taproot coins have no multisig.
        for sc in self.store.incoming_swapcoins.values() {
            if let (Some(my_pubkey), Some(other_pubkey)) = (sc.my_pubkey, sc.other_pubkey) {
                if sc.protocol == ProtocolVersion::Legacy
                    && my_pubkey.compressed
                    && other_pubkey.compressed
                {
                    let descriptor_without_checksum =
                        format!("wsh(sortedmulti(2,{},{}))", other_pubkey, my_pubkey);
                    descriptors_to_import.push(format!(
                        "{}#{}",
                        descriptor_without_checksum,
                        compute_checksum(&descriptor_without_checksum)?
                    ));
                }
            }
            if let Some(ref redeemscript) = sc.contract_redeemscript {
                let contract_spk = redeemscript_to_scriptpubkey(redeemscript)?;
                let descriptor_without_checksum = format!("raw({contract_spk:x})");
                descriptors_to_import.push(format!(
                    "{}#{}",
                    descriptor_without_checksum,
                    compute_checksum(&descriptor_without_checksum)?
                ));
            }
        }

        for sc in self.store.outgoing_swapcoins.values() {
            if let (Some(my_pubkey), Some(other_pubkey)) = (sc.my_pubkey, sc.other_pubkey) {
                if sc.protocol == ProtocolVersion::Legacy
                    && my_pubkey.compressed
                    && other_pubkey.compressed
                {
                    let descriptor_without_checksum =
                        format!("wsh(sortedmulti(2,{},{}))", other_pubkey, my_pubkey);
                    descriptors_to_import.push(format!(
                        "{}#{}",
                        descriptor_without_checksum,
                        compute_checksum(&descriptor_without_checksum)?
                    ));
                }
            }
            if let Some(ref redeemscript) = sc.contract_redeemscript {
                let contract_spk = redeemscript_to_scriptpubkey(redeemscript)?;
                let descriptor_without_checksum = format!("raw({contract_spk:x})");
                descriptors_to_import.push(format!(
                    "{}#{}",
                    descriptor_without_checksum,
                    compute_checksum(&descriptor_without_checksum)?
                ));
            }
        }

        descriptors_to_import.extend(
            self.store
                .fidelity_bond
                .iter()
                .map(|bond| {
                    let descriptor_without_checksum = format!("raw({:x})", bond.script_pub_key());
                    Ok(format!(
                        "{}#{}",
                        descriptor_without_checksum,
                        compute_checksum(&descriptor_without_checksum)?
                    ))
                })
                .collect::<Result<Vec<String>, WalletError>>()?,
        );
        Ok(descriptors_to_import)
    }

    /// Uses internal RPC client to broadcast a transaction
    pub fn send_tx(&self, tx: &Transaction) -> Result<Txid, WalletError> {
        self.blockchain.send_raw_transaction(tx)
    }
    /// Sweeps all completed incoming swap coins.
    /// Sweep incoming swapcoins whose claim is ready (cooperative key or hashlock preimage).
    ///
    /// The taker always claims what it can. A claimed incoming coin settles its
    /// swap: `recover_swapcoins` then refunds its outgoing only if it dangles.
    ///
    /// The caller supplies the backend connection: the confirmation wait runs
    /// on it with no wallet guard held, so a slow tx cannot wedge the wallet.
    /// `contract_txids` scopes normal settlement to one swap; `None` is reserved
    /// for startup and background recovery across the whole wallet.
    pub fn sweep_incoming_swapcoins(
        wallet: &std::sync::RwLock<Wallet>,
        chain: &AnyBlockchain,
        shutdown: &std::sync::atomic::AtomicBool,
        contract_txids: Option<&HashSet<Txid>>,
    ) -> Result<RecoveryOutcome, WalletError> {
        let (sweeps, _) =
            Self::broadcast_incoming_sweeps(wallet, chain, shutdown, contract_txids, &mut false)?;
        Ok(Self::finish_recoveries(
            wallet,
            chain,
            shutdown,
            sweeps,
            Vec::new(),
            Vec::new(),
            None,
        )?
        .0)
    }

    /// Recovery sweeps record their report with the coin removal.
    pub(crate) fn sweep_incoming_swapcoins_for_role(
        wallet: &std::sync::RwLock<Wallet>,
        chain: &AnyBlockchain,
        shutdown: &std::sync::atomic::AtomicBool,
        contract_txids: Option<&HashSet<Txid>>,
        role: SwapRole,
    ) -> Result<RecoveryOutcome, WalletError> {
        let (sweeps, _) =
            Self::broadcast_incoming_sweeps(wallet, chain, shutdown, contract_txids, &mut false)?;
        Ok(Self::finish_recoveries(
            wallet,
            chain,
            shutdown,
            sweeps,
            Vec::new(),
            Vec::new(),
            Some(role),
        )?
        .0)
    }

    /// Broadcasts every ready incoming sweep without waiting on any of them, and
    /// returns the sweeps sent. A contract still in the mempool waits for a later pass.
    /// Also returns the swaps being claimed: those whose incoming contract is on
    /// chain, whether or not their sweep went out in this pass.
    /// A PaySwap coin pays the receiver an exact amount, so its fee is whatever
    /// the input leaves over; every other coin sweeps at its negotiated feerate.
    /// `synced` works as in [`Self::broadcast_timelock_recoveries`].
    fn broadcast_incoming_sweeps(
        wallet: &std::sync::RwLock<Wallet>,
        chain: &AnyBlockchain,
        shutdown: &std::sync::atomic::AtomicBool,
        contract_txids: Option<&HashSet<Txid>>,
        synced: &mut bool,
    ) -> Result<(Vec<SentSpend>, HashSet<String>), WalletError> {
        let mut sweeps = Vec::new();
        let mut claiming = HashSet::new();

        // Snapshot everything the sweep needs, then drop the guard before any backend call.
        let completed_swapcoins = {
            let mut w = lock_debug!(wallet.write())
                .map_err(|_| WalletError::General("wallet lock poisoned".to_string()))?;

            let completed_swapcoins: Vec<_> = w
                .store
                .incoming_swapcoins
                .iter()
                .filter(|(_, swapcoin)| {
                    (swapcoin.other_privkey.is_some() || swapcoin.hash_preimage.is_some())
                        && contract_txids.is_none_or(|txids| {
                            txids.contains(&swapcoin.contract_tx.compute_txid())
                        })
                })
                .map(|(swap_id, swapcoin)| (swap_id.clone(), swapcoin.clone()))
                .collect();

            if completed_swapcoins.is_empty() {
                log::info!("No completed incoming swap coins to sweep");
                return Ok((sweeps, claiming));
            }

            if !*synced {
                w.sync_and_save(shutdown)?;
                *synced = true;
            }

            completed_swapcoins
        };

        log::info!(
            "Sweeping {} completed incoming swap coins",
            completed_swapcoins.len()
        );
        for (swap_id, swapcoin) in completed_swapcoins.into_iter() {
            // One failing coin must not hold back the other coins' sweeps.
            if let Err(e) = (|| -> Result<(), WalletError> {
                let contract_txid = swapcoin.contract_tx.compute_txid();
                if let Some(spend_tx) = &swapcoin.spending_tx {
                    // A sweep we built before may already be out. If the backend
                    // does not know it, the contract output checks below decide.
                    let txid = spend_tx.compute_txid();
                    match chain.is_tx_unknown(&txid) {
                        // Our hashlock sweep put the preimage out. Only the sender's
                        // confirmed timelock refund proves that claim is over.
                        Ok(true) if swapcoin.other_privkey.is_none() => {
                            let outpoint =
                                OutPoint::new(contract_txid, swapcoin.get_contract_output_vout());
                            let refunded =
                                match swapcoin.contract_tx.output.get(outpoint.vout as usize) {
                                    Some(output) => chain
                                        .confirmed_spending_transaction(
                                            &outpoint,
                                            &output.script_pubkey,
                                        )
                                        .inspect_err(|_| claiming.extend(swapcoin.swap_id.clone()))?
                                        .is_some_and(|tx| swapcoin.is_timelock_spend(&tx)),
                                    None => false,
                                };
                            if !refunded {
                                claiming.extend(swapcoin.swap_id.clone());
                            }
                        }
                        Ok(true) => {}
                        Ok(false) => {
                            claiming.extend(swapcoin.swap_id.clone());
                            sweeps.push((swap_id.clone(), contract_txid, txid));
                            return Ok(());
                        }
                        Err(e) => {
                            claiming.extend(swapcoin.swap_id.clone());
                            return Err(e);
                        }
                    }
                }
                // Determine which UTXO to spend based on protocol and spending path.
                let (utxo_txid, utxo_vout, input_value) = match swapcoin.protocol {
                    crate::protocol::ProtocolVersion::Legacy => {
                        if swapcoin.other_privkey.is_some() {
                            // Legacy cooperative: spend from funding output
                            let funding_outpoint = match swapcoin.contract_tx.input.first() {
                                Some(input) => input.previous_output,
                                None => {
                                    log::warn!(
                                        "Contract tx has no input for swap {} - skipping sweep",
                                        swap_id
                                    );
                                    return Ok(());
                                }
                            };
                            (
                                funding_outpoint.txid,
                                funding_outpoint.vout,
                                swapcoin.funding_amount,
                            )
                        } else {
                            // Legacy hashlock: spend from contract output
                            let contract_txid = swapcoin.contract_tx.compute_txid();
                            let contract_output = match swapcoin.contract_tx.output.first() {
                                Some(output) => output,
                                None => {
                                    log::warn!(
                                        "No output found in contract tx for swap {} - skipping sweep",
                                        swap_id
                                    );
                                    return Ok(());
                                }
                            };
                            (contract_txid, 0, contract_output.value)
                        }
                    }
                    crate::protocol::ProtocolVersion::Taproot => {
                        // Taproot: contract_tx IS the funding tx, spend from its P2TR output.
                        // Find the correct output index by matching the funding amount.
                        let contract_txid = swapcoin.contract_tx.compute_txid();
                        let vout = swapcoin
                            .contract_tx
                            .output
                            .iter()
                            .position(|o| o.value == swapcoin.funding_amount)
                            .unwrap_or(0) as u32;
                        (contract_txid, vout, swapcoin.funding_amount)
                    }
                };

                // Verify the UTXO actually exists on chain before attempting to spend.
                // First check confirmed UTXOs, then fall back to mempool.
                // A failed lookup says nothing about the contract, so the coin
                // holds its swap's refund until a later pass can tell.
                let utxo_confirmed = match chain.get_tx_out(&utxo_txid, utxo_vout, Some(false)) {
                    Ok(utxo) => utxo.is_some(),
                    Err(e) => {
                        claiming.extend(swapcoin.swap_id.clone());
                        return Err(e);
                    }
                };

                if !utxo_confirmed {
                    // UTXO not yet confirmed. Check if it's at least in the mempool.
                    let in_mempool = match chain.get_tx_out(&utxo_txid, utxo_vout, None) {
                        Ok(utxo) => utxo.is_some(),
                        Err(e) => {
                            claiming.extend(swapcoin.swap_id.clone());
                            return Err(e);
                        }
                    };

                    if in_mempool {
                        // Waiting here would hold back every other sweep and refund
                        // in the pass. A later pass sweeps it once it confirms.
                        claiming.extend(swapcoin.swap_id.clone());
                        log::info!(
                            "Incoming contract tx {}:{} is in mempool for {} — sweeping on a later pass",
                            utxo_txid,
                            utxo_vout,
                            swap_id
                        );
                        return Ok(());
                    } else if swapcoin.other_privkey.is_none()
                        && swapcoin.others_contract_sig.is_some()
                    {
                        log::info!(
                            "Contract output not on-chain for {} — broadcasting signed contract tx",
                            swap_id
                        );
                        match swapcoin.create_signed_contract_tx() {
                            Ok(signed_contract_tx) => {
                                match chain.send_raw_transaction(&signed_contract_tx) {
                                    Ok(txid) => {
                                        log::info!(
                                            "Broadcast incoming contract tx {} for {}",
                                            txid,
                                            swap_id
                                        );
                                        // Our contract is out, so we will sweep it: hold the refund.
                                        claiming.extend(swapcoin.swap_id.clone());
                                    }
                                    // An error does not prove a rejection: the
                                    // re-check below tells whether it landed.
                                    Err(e) => {
                                        log::warn!(
                                            "Failed to broadcast incoming contract tx for {}: {:?}",
                                            swap_id,
                                            e
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                log::warn!(
                                    "Failed to create signed incoming contract tx for {}: {:?}",
                                    swap_id,
                                    e
                                );
                                return Ok(());
                            }
                        }

                        // Re-check UTXO availability (including mempool) after broadcast
                        let utxo_available =
                            match chain.get_tx_out(&utxo_txid, utxo_vout, Some(true)) {
                                Ok(utxo) => utxo.is_some(),
                                Err(e) => {
                                    claiming.extend(swapcoin.swap_id.clone());
                                    return Err(e);
                                }
                            };
                        if !utxo_available {
                            log::info!(
                                "Contract output still not available for {} after broadcast — will retry later",
                                swap_id
                            );
                            return Ok(());
                        }
                    } else {
                        log::info!(
                            "Skipping sweep for {} - UTXO not available on chain",
                            swap_id
                        );
                        return Ok(());
                    }
                }

                // The contract is on chain, so this coin is ours to claim even if
                // its sweep fails to go out below.
                claiming.extend(swapcoin.swap_id.clone());

                // A PaySwap coin settles to the receiver's own script — nothing is
                // allocated or tracked in this wallet. Otherwise, allocate the
                // internal address only for a coin actually being swept; a coin
                // skipped every pass would otherwise burn an index each time and
                // grow the watch window forever. Take the guard just for this, so
                // nothing below waits with it held.
                let (internal_address, spend_result) = match (
                    &swapcoin.spending_tx,
                    &swapcoin.payment_target,
                ) {
                    (Some(tx), _) => (None, Ok(tx.clone())),
                    (None, Some(target)) => {
                        log::info!(
                            "Settling incoming swap coin {} (utxo: {}:{}) to payment receiver, exact output {}",
                            swap_id,
                            utxo_txid,
                            utxo_vout,
                            target.amount
                        );
                        let spend = swapcoin.sign_spend_transaction_with_output_value(
                            input_value,
                            target.amount,
                            &target.script_pubkey,
                        );
                        (None, spend)
                    }
                    (None, None) => {
                        let address = {
                            let mut w = lock_debug!(wallet.write()).map_err(|_| {
                                WalletError::General("wallet lock poisoned".to_string())
                            })?;
                            let addr =
                                w.get_next_internal_addresses(1, AddressType::P2TR)?[0].clone();
                            // Mark the sweep target before broadcast, not after confirmation: a
                            // sync inside the confirmation window must not see it as a seed coin.
                            w.store
                                .swept_incoming_swapcoins
                                .insert(addr.script_pubkey());
                            addr
                        };
                        log::info!(
                            "Sweeping incoming swap coin {} (utxo: {}:{}) to internal address {}",
                            swap_id,
                            utxo_txid,
                            utxo_vout,
                            address
                        );
                        let spend = swapcoin.sign_spend_transaction(
                            input_value,
                            &address.script_pubkey(),
                            // A stored rate below the relay floor can never relay;
                            // recover at the floor instead of retrying it forever.
                            (swapcoin.negotiated_feerate as f64).max(MIN_RELAY_FEE_RATE),
                        );
                        (Some(address), spend)
                    }
                };

                // Sweep never happened; unmark the address.
                let unmark_on_failure = |addr: &Option<Address>| -> Result<(), WalletError> {
                    if let Some(addr) = addr {
                        lock_debug!(wallet.write())
                            .map_err(|_| WalletError::General("wallet lock poisoned".to_string()))?
                            .store
                            .swept_incoming_swapcoins
                            .remove(&addr.script_pubkey());
                    }
                    Ok(())
                };

                match spend_result {
                    Ok(spend_tx) => {
                        {
                            let mut w = lock_debug!(wallet.write()).map_err(|_| {
                                WalletError::General("wallet lock poisoned".to_string())
                            })?;
                            let stored =
                                w.find_incoming_swapcoin_mut(&swap_id).ok_or_else(|| {
                                    WalletError::General(format!(
                                        "incoming swapcoin {swap_id} disappeared during sweep"
                                    ))
                                })?;
                            stored.spending_tx = Some(spend_tx.clone());
                            w.save_to_disk()?;
                        }
                        match chain.send_raw_transaction(&spend_tx) {
                            Ok(txid) => sweeps.push((swap_id.clone(), contract_txid, txid)),
                            Err(e) => {
                                log::warn!(
                                    "Failed to broadcast sweep tx for swapcoin {}: {:?}",
                                    swap_id,
                                    e
                                );
                            }
                        }
                    }
                    Err(e) => {
                        log::warn!(
                            "Failed to create spend tx for swapcoin {}: {:?}",
                            swap_id,
                            e
                        );
                        unmark_on_failure(&internal_address)?;
                    }
                }
                Ok(())
            })() {
                log::warn!("Incoming sweep for {} failed: {:?}", swap_id, e);
            }
        }

        // The sweeps are already out: a failed save must not hide them from the wait.
        match lock_debug!(wallet.write()) {
            Ok(w) => {
                if let Err(e) = w.save_to_disk() {
                    log::warn!("Failed to persist incoming sweep state: {:?}", e);
                }
            }
            Err(_) => log::warn!("Failed to persist incoming sweep state: wallet lock poisoned"),
        }
        Ok((sweeps, claiming))
    }

    /// Runs the crate's shared bounded wait on this wallet's own backend connection.
    /// Note the connection is shared, so the caller must not hold a wallet guard.
    pub fn wait_for_tx_confirmation(
        &self,
        txids: &[Txid],
        required_confirms: u32,
        shutdown: Option<&std::sync::atomic::AtomicBool>,
        abort_check: Option<&dyn Fn() -> bool>,
    ) -> Result<u32, WalletError> {
        wait_for_tx_confirmation(
            &self.blockchain,
            txids,
            required_confirms,
            TX_BROADCAST_TIMEOUT,
            shutdown,
            abort_check,
        )
    }

    /// Resolve the previous-output scripts for every input in a transaction.
    ///
    /// Parent transactions are cached for the duration of this call so inputs
    /// spending multiple outputs from one parent require only one backend
    /// lookup.
    pub fn resolve_input_scripts(
        &self,
        tx: &Transaction,
    ) -> Result<Vec<(OutPoint, ScriptBuf)>, WalletError> {
        let mut parent_transactions = HashMap::new();
        let mut resolved = Vec::with_capacity(tx.input.len());

        for input in &tx.input {
            let outpoint = input.previous_output;
            let parent = if let Some(parent) = parent_transactions.get(&outpoint.txid) {
                parent
            } else {
                let parent = self.blockchain.get_raw_transaction(&outpoint.txid, None)?;
                parent_transactions.insert(outpoint.txid, parent);
                parent_transactions
                    .get(&outpoint.txid)
                    .expect("inserted parent transaction")
            };

            let output = parent.output.get(outpoint.vout as usize).ok_or_else(|| {
                WalletError::General(format!(
                    "Input {outpoint} references missing output {}",
                    outpoint.vout
                ))
            })?;

            resolved.push((outpoint, output.script_pubkey.clone()));
        }

        Ok(resolved)
    }
}

/// Wait for the given txs to reach `required_confirms`, returning the highest block
/// height any of them was mined at. Returns 0 if `required_confirms` is 0 or `txids`
/// is empty.
///
/// Bounded three ways: a tx that never reaches our mempool fails after
/// `arrival_timeout`; a seen tx that vanishes gets one window of the same
/// length to reappear (it never re-arms, so a flapping tx still trips it); and the
/// whole wait fails after [`TX_CONFIRMATION_TIMEOUT`]. A `shutdown` flag or an
/// `abort_check` closure interrupts the wait between polls.
///
/// `arrival_timeout` is [`TX_BROADCAST_TIMEOUT`] for a tx already broadcast, which
/// only covers relay lag. Waiting on a maker to broadcast at all needs longer.
pub(crate) fn wait_for_tx_confirmation(
    blockchain: &AnyBlockchain,
    txids: &[Txid],
    required_confirms: u32,
    arrival_timeout: Duration,
    shutdown: Option<&std::sync::atomic::AtomicBool>,
    abort_check: Option<&dyn Fn() -> bool>,
) -> Result<u32, WalletError> {
    if required_confirms == 0 || txids.is_empty() {
        return Ok(0);
    }

    log::info!(
        "Waiting for {} confirmation(s) on {} transaction(s)...",
        required_confirms,
        txids.len()
    );

    const SYNC_INTERVAL_SECS: u64 = 10;
    /// Longest gap between reads of seen txs while the tip stands still, so an
    /// eviction from the mempool is still noticed.
    const MEMPOOL_RECHECK: Duration = Duration::from_secs(60);

    let started = Instant::now();
    let mut unseen: HashSet<Txid> = txids.iter().copied().collect();
    let mut vanished_at: HashMap<Txid, Instant> = HashMap::new();
    let mut last_tip = None;
    let mut last_read: Option<Instant> = None;

    loop {
        if shutdown.is_some_and(|s| s.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err(WalletError::Interrupted("Shutdown requested"));
        }
        if abort_check.is_some_and(|f| f()) {
            return Err(WalletError::Interrupted("Abort requested"));
        }
        if started.elapsed() > TX_CONFIRMATION_TIMEOUT {
            log::error!(
                "Tx(s) did not confirm within {}s",
                TX_CONFIRMATION_TIMEOUT.as_secs()
            );
            return Err(WalletError::TxConfirmationTimeout(
                "Tx did not confirm before the confirmation deadline".to_string(),
            ));
        }

        // Confirmations only move with a block, so a seen tx is read again on a
        // new tip, or after `MEMPOOL_RECHECK` to catch an eviction. The tip is
        // one request; reading each tx costs several on Electrum.
        let tip = blockchain.get_block_count().ok();
        let due = !unseen.is_empty()
            || !vanished_at.is_empty()
            || tip.is_none()
            || tip != last_tip
            || last_read.is_none_or(|at| at.elapsed() >= MEMPOOL_RECHECK);
        if !due {
            pause_between_polls(SYNC_INTERVAL_SECS, shutdown, abort_check)?;
            continue;
        }
        last_tip = tip;
        last_read = Some(Instant::now());

        let mut all_confirmed = true;
        let mut max_confirm_height: u32 = 0;

        for txid in txids {
            match blockchain.get_raw_transaction_info(txid, None) {
                Ok(tx_info) => {
                    let confirms: u32 = tx_info.confirmations.unwrap_or(0);
                    // First sighting gets a line: the eviction window anchors
                    // to it, and tests time a replacement off it.
                    if unseen.remove(txid) && confirms < required_confirms {
                        log::info!(
                            "Tx {txid} seen in mempool, waiting for {required_confirms} confirmation(s)"
                        );
                    }
                    if confirms < required_confirms {
                        log::debug!(
                            "Tx {} has {} confirmations (need {})",
                            txid,
                            confirms,
                            required_confirms
                        );
                        all_confirmed = false;
                    } else {
                        // QA: Ask the backend for the mined height directly;
                        // tip-height arithmetic can race with a newly mined block.
                        let confirm_height = blockchain.tx_block_height(txid)?.ok_or_else(|| {
                            WalletError::General(format!(
                                "Confirmed transaction {txid} has no block height"
                            ))
                        })? as u32;
                        max_confirm_height = max_confirm_height.max(confirm_height);
                    }
                }
                Err(e) => {
                    log::debug!("Error getting tx info for {}: {:?}", txid, e);
                    // A seen tx that vanishes (mempool eviction) gets one window to
                    // reappear. Re-sighting never clears the window, so a tx
                    // flapping in and out of the mempool still trips the bound.
                    if !unseen.contains(txid)
                        && vanished_at
                            .entry(*txid)
                            .or_insert_with(Instant::now)
                            .elapsed()
                            > arrival_timeout
                    {
                        return Err(WalletError::TxConfirmationTimeout(
                            "Tx vanished from our mempool and did not reappear".to_string(),
                        ));
                    }
                    all_confirmed = false;
                }
            }
        }

        if !unseen.is_empty() && started.elapsed() > arrival_timeout {
            log::error!(
                "{} tx(s) never reached our mempool within {}s",
                unseen.len(),
                arrival_timeout.as_secs()
            );

            // Never seeing a tx is not the same as the backend telling us it has
            // none. Only a definite answer for every missing tx names a withheld
            // broadcast; an error means we could not ask.
            let mut missing: Vec<Txid> = unseen.iter().copied().collect();
            missing.sort();
            let mut confirmed_absent = true;
            for txid in &missing {
                match blockchain.is_tx_unknown(txid) {
                    Ok(true) => {}
                    Ok(false) => {
                        log::warn!("Tx {txid} is known to the backend after all");
                        confirmed_absent = false;
                        break;
                    }
                    Err(e) => {
                        log::warn!("Cannot confirm {txid} is absent: {e:?}");
                        confirmed_absent = false;
                        break;
                    }
                }
            }

            if confirmed_absent {
                return Err(WalletError::TxNeverBroadcast(missing));
            }
            return Err(WalletError::TxConfirmationTimeout(
                "Tx did not reach our mempool before the broadcast timeout".to_string(),
            ));
        }

        if all_confirmed {
            log::info!(
                "All transactions confirmed (latest at height {})",
                max_confirm_height
            );
            return Ok(max_confirm_height);
        }

        log::info!("Next sync in {} secs", SYNC_INTERVAL_SECS);
        pause_between_polls(SYNC_INTERVAL_SECS, shutdown, abort_check)?;
    }
}

/// Sleep `secs` in 1-second increments so shutdown and abort are seen.
fn pause_between_polls(
    secs: u64,
    shutdown: Option<&std::sync::atomic::AtomicBool>,
    abort_check: Option<&dyn Fn() -> bool>,
) -> Result<(), WalletError> {
    for _ in 0..secs {
        if shutdown.is_some_and(|s| s.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err(WalletError::Interrupted("Shutdown requested"));
        }
        if abort_check.is_some_and(|f| f()) {
            return Err(WalletError::Interrupted("Abort requested"));
        }
        thread::sleep(Duration::from_secs(1));
    }
    Ok(())
}

/// True when `tx` is the transaction `utxo` names (txid recomputed, not
/// trusted) and really pays the reported script and value at `utxo.vout`.
fn utxo_matches_tx(tx: &Transaction, utxo: &ListUnspentResultEntry) -> bool {
    tx.compute_txid() == utxo.txid
        && tx
            .output
            .get(utxo.vout as usize)
            .is_some_and(|out| out.script_pubkey == utxo.script_pub_key && out.value == utxo.amount)
}

/// scriptPubKey at `(keychain, index)` under an already-derived account key.
/// Taking the account keeps the expensive hardened derivation out of index
/// loops, and using the account *xpub* means watch/probe paths never hold
/// any secret material.
fn derive_child_script(
    account: &Xpub,
    address_type: AddressType,
    keychain: KeychainKind,
    index: u32,
) -> Result<ScriptBuf, WalletError> {
    let secp = crate::utill::global_secp();
    let child = account.derive_pub(
        secp,
        &DerivationPath::from(vec![
            ChildNumber::from_normal_idx(keychain.index_num())?,
            ChildNumber::from_normal_idx(index)?,
        ]),
    )?;
    Ok(match address_type {
        AddressType::P2WPKH => {
            let pk = PublicKey {
                compressed: true,
                inner: child.public_key,
            };
            ScriptBuf::new_p2wpkh(
                &pk.wpubkey_hash()
                    .expect("compressed key always has wpubkey hash"),
            )
        }
        AddressType::P2TR => {
            let xonly = XOnlyPublicKey::from(child.public_key);
            ScriptBuf::new_p2tr(secp, xonly, None)
        }
    })
}

/// Wallet synchronization APIs.
impl Wallet {
    /// Register every wallet-owned scriptPubKey with the backend: HD-derived
    /// receive/change addresses (up to the rolling gap-limit window, see
    /// [`Wallet::max_watch_index`]), fidelity bonds, and persisted swapcoin SPKs.
    /// No-op on Bitcoin Core (server-side wallet tracks these); on Electrum this
    /// populates the local watch set so `list_unspent` returns the right UTXOs.
    pub(crate) fn watch_wallet_scripts(&self) -> Result<(), WalletError> {
        let secp = crate::utill::global_secp();

        // Add the descriptor utxos to the watch list.
        for address_type in [AddressType::P2WPKH, AddressType::P2TR] {
            // Watching only needs public derivation: take the account xpub
            // out of the key closure and hold no secret material for the
            // duration of the watch loop. Every (keychain, index) below it is
            // then a cheap public child derive.
            let account =
                self.with_account_key(address_type, |account| Ok(Xpub::from_priv(secp, account)))?;
            let fingerprint = account.fingerprint().to_string();
            let is_taproot = matches!(address_type, AddressType::P2TR);
            for keychain in [KeychainKind::External, KeychainKind::Internal] {
                for index in 0..=self.max_watch_index(keychain)? {
                    let script = derive_child_script(&account, address_type, keychain, index)?;
                    self.blockchain.watch_script(
                        &script,
                        Some(HdOrigin {
                            fingerprint: fingerprint.clone(),
                            keychain_idx: keychain.index_num(),
                            index,
                            is_taproot,
                        }),
                    );
                }
            }
        }

        // Watch fidelity bonds
        for bond in self.store.fidelity_bond.iter() {
            self.blockchain.watch_script(&bond.script_pub_key(), None);
        }

        // Add the incoming and outgoing swapcoins into watch list.
        // Any malformed script will error here.
        for (my_pubkey, other_pubkey, contract_redeemscript, contract_output_spk) in self
            .store
            .incoming_swapcoins
            .values()
            .map(|sc| {
                (
                    sc.my_pubkey,
                    sc.other_pubkey,
                    sc.contract_redeemscript(),
                    sc.contract_tx
                        .output
                        .get(sc.get_contract_output_vout() as usize)
                        .map(|out| &out.script_pubkey),
                )
            })
            .chain(self.store.outgoing_swapcoins.values().map(|sc| {
                (
                    sc.my_pubkey,
                    sc.other_pubkey,
                    sc.contract_redeemscript(),
                    sc.contract_tx
                        .output
                        .get(sc.get_contract_output_vout() as usize)
                        .map(|out| &out.script_pubkey),
                )
            }))
        {
            if let (Some(mine), Some(other)) = (my_pubkey, other_pubkey) {
                let multisig_redeem = create_multisig_redeemscript(&mine, &other);
                let multisig_spk = ScriptBuf::new_p2wsh(&multisig_redeem.wscript_hash());
                self.blockchain.watch_script(&multisig_spk, None);
            }
            if let Some(redeem) = contract_redeemscript {
                let contract_spk = redeemscript_to_scriptpubkey(redeem)?;
                self.blockchain.watch_script(&contract_spk, None);
            }
            // Taproot swapcoins carry no redeemscript or multisig keys; the
            // contract output's own script is the only watchable handle.
            // For legacy this duplicates the redeemscript-derived script.
            if let Some(spk) = contract_output_spk {
                self.blockchain.watch_script(spk, None);
            }
        }

        Ok(())
    }

    /// Sync the wallet, then persist to disk. The shutdown flag stops scans,
    /// backend retries, and the outer retry loop.
    pub fn sync_and_save(
        &mut self,
        shutdown: &std::sync::atomic::AtomicBool,
    ) -> Result<(), WalletError> {
        self.sync_and_save_with(shutdown, Self::sync_no_fail)
    }

    /// [`Self::sync_and_save`] with a single sync attempt, for callers that
    /// can go on without a fresh sync. A failed attempt returns without the
    /// final save. On Core, the pending-rescan marker may already be on disk,
    /// so that a later sync resumes the rescan. The attempt still waits for its
    /// own backend calls, which on Core can include a descriptor rescan.
    #[cfg(feature = "lightning-core")]
    pub(crate) fn sync_and_save_once(
        &mut self,
        shutdown: &std::sync::atomic::AtomicBool,
    ) -> Result<(), WalletError> {
        self.sync_and_save_with(shutdown, Self::sync)
    }

    fn sync_and_save_with(
        &mut self,
        shutdown: &std::sync::atomic::AtomicBool,
        sync: fn(&mut Self, &std::sync::atomic::AtomicBool) -> Result<(), WalletError>,
    ) -> Result<(), WalletError> {
        log::info!("Sync Started for {:?}", self.store.file_name);
        sync(self, shutdown)?;
        // A seed carries no bond records. Rebuild them, then rescan from the
        // birthday so Core finds their coins.
        if self.store.pending_restore.is_some() && self.recover_fidelity_bonds()? {
            self.store.last_synced_height = None;
            sync(self, shutdown)?;
        }
        self.store.pending_restore = None;
        let pending_core_rescan = if self.blockchain.is_electrum() {
            None
        } else {
            self.store.pending_core_rescan.take()
        };
        if let Err(error) = self.save_to_disk() {
            if pending_core_rescan.is_some() {
                self.store.pending_core_rescan = pending_core_rescan;
            }
            return Err(error);
        }
        log::info!("Synced & Saved {:?}", self.store.file_name);
        Ok(())
    }

    /// Get all utxos tracked by the backend.
    ///
    /// Returns the full unspent set; coin locking is applied wallet-side at
    /// selection time (see [`Wallet::coin_select`]), not by filtering here.
    fn get_all_utxo_from_blockchain(&self) -> Result<Vec<ListUnspentResultEntry>, WalletError> {
        let all_utxos = self.blockchain.list_unspent(Some(0), Some(9999999))?;
        Ok(all_utxos)
    }

    /// Verify new outputs before updating the wallet cache and exclude immature
    /// coinbase outputs from the Electrum results.
    fn corroborate_utxos(
        &mut self,
        mut utxos: Vec<ListUnspentResultEntry>,
        shutdown: &std::sync::atomic::AtomicBool,
    ) -> Result<Vec<ListUnspentResultEntry>, WalletError> {
        let is_electrum = self.blockchain.is_electrum();
        let mut seen = HashMap::new();
        let mut immature_coinbase = HashSet::new();
        for utxo in &utxos {
            Self::check_shutdown(shutdown)?;
            let outpoint = OutPoint::new(utxo.txid, utxo.vout);
            let is_cached = self.store.utxo_cache.contains_key(&outpoint);
            // Core's wallet lists coinbase outputs from 101 confirmations.
            // Electrum reorgs can make cached outputs immature, but the
            // transaction's classification is fixed by its txid.
            let check_maturity = is_electrum && utxo.confirmations <= COINBASE_MATURITY;
            let known = self.electrum_coinbase.get(&outpoint).copied();
            let coinbase = if !is_cached || (check_maturity && known.is_none()) {
                let tx = self.blockchain.get_raw_transaction(&utxo.txid, None)?;
                if !is_cached && !utxo_matches_tx(&tx, utxo) {
                    return Err(WalletError::General(format!(
                        "Backend reported UTXO {outpoint} that its transaction does not pay"
                    )));
                }
                Some(tx.is_coinbase())
            } else {
                known
            };
            if let Some(coinbase) = coinbase.filter(|_| is_electrum) {
                seen.insert(outpoint, coinbase);
                if check_maturity && coinbase {
                    immature_coinbase.insert(outpoint);
                }
            }
        }
        self.electrum_coinbase = seen;
        if !immature_coinbase.is_empty() {
            utxos.retain(|utxo| !immature_coinbase.contains(&OutPoint::new(utxo.txid, utxo.vout)));
        }
        Ok(utxos)
    }

    fn check_watch_window(window: (u32, u32)) -> Result<(), WalletError> {
        match window.0.max(window.1) {
            window if window > MAX_WATCH_WINDOW => Err(WalletError::WatchWindowCap {
                window,
                cap: MAX_WATCH_WINDOW,
            }),
            _ => Ok(()),
        }
    }

    /// Rolling gap limit, shared by both sync paths: a wider watch window can
    /// reveal UTXOs at higher indices, which widens the window again (e.g.
    /// after a seed restore) — repeat `pass` until the window stops moving.
    fn sync_with_rolling_gap_limit(
        &mut self,
        shutdown: &std::sync::atomic::AtomicBool,
        mut pass: impl FnMut(&mut Self) -> Result<(), WalletError>,
    ) -> Result<(), WalletError> {
        let mut prev_window = (
            self.max_watch_index(KeychainKind::External)?,
            self.max_watch_index(KeychainKind::Internal)?,
        );
        // A resumed restore never passed `restore_prepared`'s check; a plain wallet
        // keeps syncing as it did before the cap existed.
        if self.store.pending_restore.is_some() {
            Self::check_watch_window(prev_window)?;
        }
        for _ in 0..MAX_SYNC_PASSES {
            Self::check_shutdown(shutdown)?;
            pass(self)?;
            Self::check_shutdown(shutdown)?;
            let utxos = self.corroborate_utxos(self.get_all_utxo_from_blockchain()?, shutdown)?;
            Self::check_shutdown(shutdown)?;
            self.update_utxo_cache(utxos)?;
            let window = (
                self.max_watch_index(KeychainKind::External)?,
                self.max_watch_index(KeychainKind::Internal)?,
            );
            if window == prev_window {
                return Ok(());
            }
            Self::check_watch_window(window)?;
            prev_window = window;
        }
        Err(WalletError::General(format!(
            "Wallet sync did not settle within {MAX_SYNC_PASSES} passes"
        )))
    }

    /// A new Core wallet has no history for an existing OpenSwap wallet.
    /// Record the scan before Core can persist the imported descriptors.
    fn mark_core_rescan_if_needed(&mut self, descriptors: &[String]) -> Result<(), WalletError> {
        if self.store.pending_core_rescan.is_some()
            || self.store.pending_restore.is_some()
            || self.store.last_synced_height.is_none()
        {
            return Ok(());
        }

        for descriptor in descriptors.iter().filter(|desc| desc.contains("/*")) {
            // Coverage from index zero distinguishes a wider range from a
            // descriptor that Core has never watched from the start.
            if !self.blockchain.imported_range_covers(descriptor, 0)? {
                self.store.pending_core_rescan = Some(self.store.wallet_birthday.unwrap_or(0));
                if let Err(error) = self.save_to_disk() {
                    self.store.pending_core_rescan = None;
                    return Err(error);
                }
                break;
            }
        }
        Ok(())
    }

    /// Bitcoin Core's importdescriptors + scan vs Electrum's scripthash-history walk.
    pub(crate) fn sync(
        &mut self,
        shutdown: &std::sync::atomic::AtomicBool,
    ) -> Result<(), WalletError> {
        Self::check_shutdown(shutdown)?;
        if self.blockchain.is_electrum() {
            return self.sync_no_rescan(shutdown);
        }
        // Create or load the watch-only Bitcoin Core wallet.
        self.blockchain
            .prepare_backend_wallet(&self.store.file_name)?;

        let mut descriptors_to_import = self.descriptors_to_import()?;
        self.mark_core_rescan_if_needed(&descriptors_to_import)?;

        if descriptors_to_import.is_empty()
            && self.store.pending_restore.is_none()
            && self.store.pending_core_rescan.is_none()
        {
            // Nothing new to import, but the chain may have moved: refresh state.
            Self::check_shutdown(shutdown)?;
            self.update_utxo_cache(self.get_all_utxo_from_blockchain()?)?;
            return self.post_sync_updates(shutdown);
        }

        let mut last_synced_height = self.store.pending_core_rescan.unwrap_or_else(|| {
            self.store
                .last_synced_height
                .unwrap_or(0)
                .max(self.store.wallet_birthday.unwrap_or(0))
        });
        let node_synced = self.blockchain.get_block_count()?;

        // If the chain is shorter than the wallet's last synced height (e.g. node
        // restarted with a fresh chain or a reorg), reset to rescan from the start.
        if last_synced_height > node_synced {
            log::warn!(
                "Wallet last_synced_height ({}) exceeds chain height ({}), resetting to 0",
                last_synced_height,
                node_synced
            );
            last_synced_height = 0;
            self.store.last_synced_height = Some(0);
        }

        log::info!("Re-scanning Blockchain from:{last_synced_height} to:{node_synced}");
        // A restore or rebuild interrupted after import may have descriptors
        // on disk without a complete scan of their history.
        if descriptors_to_import.is_empty()
            && (self.store.pending_restore.is_some() || self.store.pending_core_rescan.is_some())
        {
            Self::check_shutdown(shutdown)?;
            self.blockchain.rescan_wallet_from(last_synced_height)?;
            descriptors_to_import = self.descriptors_to_import()?;
        }

        let Header { time, .. } = self.blockchain.header_at_height(last_synced_height)?;

        // The import timestamp stays anchored to the pre-sync height so a
        // widened range is scanned over the same blocks on later passes.
        let mut first_import = Some(descriptors_to_import);
        self.sync_with_rolling_gap_limit(shutdown, |w| {
            Self::check_shutdown(shutdown)?;
            // Later passes use the UTXOs from the previous pass to pick the range.
            let descriptors_to_import = match first_import.take() {
                Some(descriptors) => descriptors,
                None => w.descriptors_to_import()?,
            };
            if !descriptors_to_import.is_empty() {
                w.import_descriptors(&descriptors_to_import, Some(time), None)?;
            }

            // Returns when the scanning is completed.
            loop {
                Self::check_shutdown(shutdown)?;
                match w.blockchain.wallet_scanning_status()? {
                    Some(ScanningDetails::Scanning { duration, .. }) => {
                        // Todo: Show scan progress
                        log::info!("Scanning for {}s", duration);
                        Self::wait_for_shutdown(shutdown, HEART_BEAT_INTERVAL)?;
                        continue;
                    }
                    Some(ScanningDetails::NotScanning(_)) => {
                        log::info!("Scanning completed");
                        break;
                    }
                    None => {
                        log::info!("No scan is in progress or Scanning completed");
                        break;
                    }
                }
            }
            Ok(())
        })?;
        self.post_sync_updates(shutdown)
    }

    /// Electrum-style sync: register every wallet-owned script client-side, then
    /// list UTXOs via per-scripthash queries.
    fn sync_no_rescan(
        &mut self,
        shutdown: &std::sync::atomic::AtomicBool,
    ) -> Result<(), WalletError> {
        self.sync_with_rolling_gap_limit(shutdown, |w| {
            Self::check_shutdown(shutdown)?;
            w.watch_wallet_scripts()
        })?;
        self.post_sync_updates(shutdown)
    }

    /// Advance the keychain indices and recompute the offer-max cache after
    /// either backend has refreshed the UTXO cache.
    fn post_sync_updates(
        &mut self,
        shutdown: &std::sync::atomic::AtomicBool,
    ) -> Result<(), WalletError> {
        Self::check_shutdown(shutdown)?;
        if self.blockchain.is_electrum() {
            // Electrum doesn't extend Core's watched range. Keep Core's scan
            // start for the next import. None means an unfinished restore, so
            // a wallet first synced on Electrum starts Core at its birthday.
            self.store
                .last_synced_height
                .get_or_insert(self.store.wallet_birthday.unwrap_or(0));
        } else {
            self.store.last_synced_height = Some(self.blockchain.get_block_count()?);
        }
        // Monotonic: on-chain discovery may advance the indices but never
        // rewind them below addresses already handed out (they may be funded
        // later). Internal only lags after a seed restore; advancing it there
        // avoids reusing old change addresses.
        let max_external_index = self.find_hd_next_index(KeychainKind::External)?;
        self.store.external_index = max_external_index.max(self.store.external_index);
        Self::check_shutdown(shutdown)?;
        let max_internal_index = self.find_hd_next_index(KeychainKind::Internal)?;
        self.store.internal_index = max_internal_index.max(self.store.internal_index);
        self.refresh_offer_maxsize_cache()
    }

    /// Retry sync until it succeeds; handles transient backend errors.
    /// The shutdown flag breaks the loop so teardown can join the caller's
    /// thread instead of retrying against a dead backend forever.
    fn sync_no_fail(
        &mut self,
        shutdown: &std::sync::atomic::AtomicBool,
    ) -> Result<(), WalletError> {
        loop {
            Self::check_shutdown(shutdown)?;
            match self.sync(shutdown) {
                Ok(()) => return Ok(()),
                Err(e) if Self::sync_error_is_final(&e) => return Err(e),
                Err(e) => log::error!("Blockchain sync failed. Retrying. | {e:?}"),
            }
            Self::wait_for_shutdown(shutdown, HEART_BEAT_INTERVAL)?;
        }
    }

    /// Errors a retry cannot fix: shutdown, a watch window past the cap
    /// (fixed by the wallet's counters and gap), or a too-old Bitcoin Core.
    fn sync_error_is_final(e: &WalletError) -> bool {
        matches!(
            e,
            WalletError::Interrupted(_)
                | WalletError::WatchWindowCap { .. }
                | WalletError::CoreTooOld
        )
    }

    /// Returns a typed interruption so shutdown never enters the outer retry path.
    fn check_shutdown(shutdown: &std::sync::atomic::AtomicBool) -> Result<(), WalletError> {
        if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
            Err(WalletError::Interrupted("Shutdown requested"))
        } else {
            Ok(())
        }
    }

    /// Splits retry waits so cancellation is observed within one second.
    fn wait_for_shutdown(
        shutdown: &std::sync::atomic::AtomicBool,
        duration: Duration,
    ) -> Result<(), WalletError> {
        let mut remaining = duration;
        while !remaining.is_zero() {
            Self::check_shutdown(shutdown)?;
            let slice = remaining.min(Duration::from_secs(1));
            thread::sleep(slice);
            remaining -= slice;
        }
        Self::check_shutdown(shutdown)
    }

    /// Build descriptor import requests and hand them to the backend. Does not
    /// check whether the descriptors were already imported. Scans blocks from a
    /// given timestamp. No-op on Electrum (which pre-registers scripts instead).
    pub(crate) fn import_descriptors(
        &self,
        descriptors_to_import: &[String],
        time: Option<u32>,
        address_label: Option<String>,
    ) -> Result<(), WalletError> {
        let address_label = address_label.unwrap_or(self.get_core_wallet_label());

        // Offset by +2h because importdescriptors applies a default -2h to the timestamp.
        let time_stamp = time.map(|t| json!(t + 7200)).unwrap_or(json!("now"));

        // Ranged (HD) descriptors are imported up to the rolling gap-limit
        // window; a single range covering both keychains keeps the import flat.
        let max_index = self
            .max_watch_index(KeychainKind::External)?
            .max(self.max_watch_index(KeychainKind::Internal)?);

        let import_requests: Vec<Value> = descriptors_to_import
            .iter()
            .map(|desc| {
                if desc.contains("/*") {
                    json!({
                        "timestamp": time_stamp,
                        "desc": desc,
                        "range": max_index
                    })
                } else {
                    json!({
                        "timestamp": time_stamp,
                        "desc": desc,
                        "label": address_label
                    })
                }
            })
            .collect();
        self.blockchain.import_descriptors(&import_requests)
    }
}

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;

#[cfg(test)]
pub(crate) use tests::test_support;
