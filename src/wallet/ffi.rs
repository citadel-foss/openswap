//! FFI-compatible types for the Taker module.
//!
//! This module provides Foreign Function Interface (FFI) compatible data structures
//! for exposing swap functionality and reporting to other languages.

use crate::{
    security::{is_encrypted_cbor, load_sensitive_struct, KeyMaterial, SerdeJson},
    utill::{get_taker_dir, is_unusable_fee_rate, parse_checked_address, MIN_RELAY_FEE_RATE},
    wallet::{
        infer_address_type, spend::pick_sweep_pool, AddressType, Destination, RestoreOptions,
        Wallet, WalletBackup, WalletError,
    },
};
use bitcoin::{Amount, OutPoint, Txid};
use bitcoind::bitcoincore_rpc::json::ListTransactionResult;

use super::blockchain::{AnyBlockchain, BackendConfig, Blockchain};
use std::{
    fs,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub use super::report::{
    MakerFeeInfo, MakerReport, RecoveryReport, ReportUtxo, SwapRole, SwapStatus, TakerReport,
};

/// Restores a wallet from a JSON backup file for GUI/FFI applications.
///
/// Only encrypted backups are accepted; `password` decrypts the backup and
/// becomes the passphrase of the restored (always encrypted) wallet. An empty
/// `wallet_file_name` keeps the backup's name. `options` carries the birthday,
/// address gap and bond hints; see [`RestoreOptions`].
pub fn restore_wallet_from_backup_gui_app(
    data_dir: Option<PathBuf>,
    wallet_file_name: Option<String>,
    backend: BackendConfig,
    backup_file_path: PathBuf,
    password: Option<String>,
    options: RestoreOptions,
) -> Result<(), WalletError> {
    let Some(password) = password.map(Zeroizing::new).filter(|p| !p.is_empty()) else {
        return Err(WalletError::General(
            "a passphrase is required; cleartext wallet files are not supported".to_string(),
        ));
    };
    // Probe first, so the decrypted backup is not held through a failing backend.
    Wallet::require_backend(&AnyBlockchain::from_config(&backend)?)?;
    // The loader wipes its copy; `password` still keys the restored wallet.
    let backup = match load_sensitive_struct::<WalletBackup, SerdeJson>(
        &backup_file_path,
        Some(String::clone(&password)),
    ) {
        Ok((backup, Some(_))) => backup,
        Ok((_, None)) => {
            unreachable!("a supplied passphrase either decrypts or errors")
        }
        Err(err) => {
            return Err(WalletError::General(format!(
                "wallet backup load failed: {err}"
            )))
        }
    };
    // A nameless path resolves to the backup's filename inside `Wallet::restore_prepared`.
    let wallets_dir = data_dir
        .map(Ok)
        .unwrap_or_else(get_taker_dir)?
        .join("wallets");
    // Missing, `wallets` would read as the wallet file's own name.
    fs::create_dir_all(&wallets_dir)?;
    let restored_wallet_path = match wallet_file_name {
        Some(name) => wallets_dir.join(name),
        None => wallets_dir,
    };

    Wallet::restore_owned_with(backup, &restored_wallet_path, &backend, password, options)?;
    Ok(())
}

/// Restores a wallet from a seed phrase for GUI/FFI applications.
///
/// `password` becomes the passphrase of the restored (always encrypted)
/// wallet. `options` carries the birthday, address gap and bond hints; see
/// [`RestoreOptions`]. Open swaps are not recoverable from a phrase.
pub fn restore_wallet_from_mnemonic_gui_app(
    data_dir: Option<PathBuf>,
    wallet_file_name: String,
    backend: BackendConfig,
    phrase: String,
    password: Option<String>,
    options: RestoreOptions,
) -> Result<(), WalletError> {
    let phrase = Zeroizing::new(phrase);
    let Some(password) = password.map(Zeroizing::new).filter(|p| !p.is_empty()) else {
        return Err(WalletError::General(
            "a passphrase is required; cleartext wallet files are not supported".to_string(),
        ));
    };
    let wallet_path = data_dir
        .map(Ok)
        .unwrap_or_else(get_taker_dir)?
        .join("wallets")
        .join(wallet_file_name);

    Wallet::restore_from_mnemonic(phrase, &wallet_path, &backend, options, password)?;
    Ok(())
}

/// Like [`restore_wallet_from_backup_gui_app`] with default options, but
/// only logs the outcome. Kept for existing callers.
pub fn restore_wallet_gui_app(
    data_dir: Option<PathBuf>,
    wallet_file_name: Option<String>,
    backend: BackendConfig,
    backup_file_path: PathBuf,
    password: Option<String>,
) {
    match restore_wallet_from_backup_gui_app(
        data_dir,
        wallet_file_name,
        backend,
        backup_file_path,
        password,
        RestoreOptions::default(),
    ) {
        Ok(()) => println!("Wallet restore succeeded!"),
        Err(e) => log::error!("Wallet restore failed: {e:?}"),
    }
}

/// The rate a send will actually pay. Below the relay floor the tx would not
/// propagate, so an unusable rate is refused rather than repaired; an unset one
/// falls back to the floor. Free of `Wallet` so a unit test can pin both.
fn checked_fee_rate(fee_rate: Option<f64>) -> Result<f64, WalletError> {
    match fee_rate {
        Some(rate) if is_unusable_fee_rate(rate) => Err(WalletError::General(format!(
            "fee rate must be finite and at least the {MIN_RELAY_FEE_RATE} sats/vB relay floor"
        ))),
        Some(rate) => Ok(rate),
        None => Ok(MIN_RELAY_FEE_RATE),
    }
}

impl Wallet {
    /// Creates a wallet backup for GUI/FFI applications.
    ///
    /// This is a ffi-only wrapper around [`Wallet::backup`] that derives the
    /// encryption material from the provided password. Backups contain the
    /// master key and seed phrase and are always encrypted; a missing or
    /// empty password is an error.
    ///
    /// # Parameters
    ///
    /// - `destination_path`: Destination file path for the backup (`.json`)
    /// - `password`: Required password used to encrypt the backup
    /// - `wallet_password`: The current wallet password, asked for on every
    ///   backup. A missing or wrong one fails with [`WalletError::WrongPassword`].
    ///
    /// # Example
    ///
    /// ```ignore
    /// wallet.backup_wallet_gui_app(
    ///     "/path/to/backup".to_string(),
    ///     Some("backup_password".to_string()),
    ///     Some("wallet_password".to_string()),
    /// )?;
    pub fn backup_wallet_gui_app(
        &self,
        destination_path: String,
        password: Option<String>,
        wallet_password: Option<String>,
    ) -> Result<(), WalletError> {
        let wallet_password = Zeroizing::new(wallet_password.unwrap_or_default());
        let Some(mut password) = password.map(Zeroizing::new).filter(|p| !p.is_empty()) else {
            return Err(WalletError::General(
                "a passphrase is required for wallet backups; \
                 cleartext backups are not supported"
                    .to_string(),
            ));
        };
        let km = KeyMaterial::new_from_password(Some(std::mem::take(&mut *password)))
            .expect("a non-empty passphrase always yields key material");
        let backup_path = Path::new(&destination_path);
        self.backup(backup_path, wallet_password, km)?;

        Ok(())
    }

    /// The seed phrase for GUI/FFI applications to show the user. Wraps
    /// [`Wallet::get_wallet_mnemonic`]: ask for the current wallet password
    /// every time. The returned words are wiped on drop; copies the GUI
    /// makes are not, so dispose of them once the user has written them down.
    pub fn get_wallet_mnemonic_gui_app(
        &self,
        password: Option<String>,
    ) -> Result<Zeroizing<String>, WalletError> {
        let password = Zeroizing::new(password.unwrap_or_default());
        Ok(self.get_wallet_mnemonic(password)?.words())
    }

    /// Stores the user's original phrase in a wallet that has none. Wraps
    /// [`Wallet::attach_wallet_mnemonic`].
    pub fn attach_wallet_mnemonic_gui_app(
        &mut self,
        password: Option<String>,
        phrase: String,
    ) -> Result<(), WalletError> {
        let phrase = Zeroizing::new(phrase);
        let password = Zeroizing::new(password.unwrap_or_default());
        self.attach_wallet_mnemonic(password, phrase)
    }

    /// Records that the user wrote the seed phrase down, after the GUI has
    /// shown it and checked a few re-typed words. Wraps
    /// [`Wallet::confirm_seed_backup`].
    pub fn confirm_seed_backup_gui_app(
        &mut self,
        password: Option<String>,
    ) -> Result<(), WalletError> {
        let password = Zeroizing::new(password.unwrap_or_default());
        self.confirm_seed_backup(password)
    }

    /// Checks whether wallet is encrypted or not.
    pub fn is_wallet_encrypted(wallet_path: &Path) -> Result<bool, WalletError> {
        if !wallet_path.exists() {
            return Ok(false); // No wallet = not encrypted
        }

        let content = std::fs::read(wallet_path).map_err(WalletError::IO)?;
        Ok(is_encrypted_cbor(&content))
    }

    /// Returns a list of recent Incoming Transactions (bydefault last 10)
    pub fn get_transactions(
        &self,
        count: Option<usize>,
        skip: Option<usize>,
    ) -> Result<Vec<ListTransactionResult>, WalletError> {
        self.blockchain
            .list_transactions(None, count, skip, Some(true))
    }

    /// Sends specified Amount of Satoshis to an External Address
    pub fn send_to_address(
        &mut self,
        amount: u64,
        address: String,
        fee_rate: Option<f64>,
        manually_selected_outpoints: Option<Vec<OutPoint>>,
    ) -> Result<Txid, WalletError> {
        let amount = Amount::from_sat(amount);

        let addr = parse_checked_address(&address, self.store.network).map_err(|e| {
            log::debug!(
                "Address validation failed for network {:?}: {:?}",
                self.store.network,
                e
            );
            WalletError::General("Invalid address for the current wallet network".to_string())
        })?;

        let fee_rate = checked_fee_rate(fee_rate)?;

        self.sync_before_spend()?;
        let coins_to_spend = self.coin_select(
            amount,
            fee_rate,
            infer_address_type(&addr.script_pubkey()),
            manually_selected_outpoints,
            None,
        )?;

        let outputs = vec![(addr, amount)];
        let destination = Destination::Multi {
            outputs,
            op_return_data: None,
            change_address_type: AddressType::P2TR,
        };

        let tx = self.spend_from_wallet(fee_rate, destination, &coins_to_spend)?;

        let txid = self.send_tx(&tx)?;
        self.sync_and_save(&crate::utill::NO_SHUTDOWN)?;

        Ok(txid)
    }

    /// Sweeps one pool of coins to an address, with the fee taken from the total.
    ///
    /// A payable subset of regular coins takes priority over swap coins. Locked
    /// coins and coins reserved by a swap stay put. [`Sweep::left_behind`]
    /// counts swap coins eligible for a later sweep once no payable regular
    /// coins remain. Use a fresh address for the swap coins to avoid linking
    /// the pools. The first sweep after opening a wallet refreshes its coins
    /// unless it has synced.
    pub fn sweep_to_address(
        &mut self,
        address: String,
        fee_rate: Option<f64>,
    ) -> Result<Sweep, WalletError> {
        let addr = parse_checked_address(&address, self.store.network).map_err(|e| {
            log::debug!(
                "Address validation failed for network {:?}: {:?}",
                self.store.network,
                e
            );
            WalletError::General("Invalid address for the current wallet network".to_string())
        })?;

        let fee_rate = checked_fee_rate(fee_rate)?;

        self.sync_before_spend()?;
        let (regular, swap) = self.spendable_pools(&Default::default());
        let script = addr.script_pubkey();
        let pick = pick_sweep_pool(
            regular,
            swap,
            fee_rate,
            script.len(),
            script.minimal_non_dust(),
        )?;

        let tx = self.spend_from_wallet(fee_rate, Destination::Sweep(addr.clone()), &pick.coins)?;
        let own_output = self.sweep_output_path(&script).unwrap_or_else(|e| {
            log::warn!("Could not check sweep destination ownership: {e:?}");
            None
        });
        let amount = tx.output[0].value;
        let inputs = tx.input.len();

        // Persist provenance before the transaction can land. A lost reply or
        // a crash after broadcast must not turn this output into a seed coin.
        let txid = tx.compute_txid();
        let output = bitcoin::OutPoint::new(txid, 0);
        let new_swap_tag = own_output.is_some()
            && pick.from_swap_pool
            && self.store.swap_sweep_outputs.insert(output);
        if new_swap_tag {
            if let Err(error) = self.save_to_disk() {
                self.store.swap_sweep_outputs.remove(&output);
                return Err(error);
            }
        }

        // A mismatched reply is also ambiguous. Keep the inputs until the
        // next refresh and give the caller enough information to reconcile.
        let failure = match self.send_tx(&tx) {
            Ok(sent) if sent == txid => None,
            Ok(sent) => Some(format!("backend returned a different txid {sent}")),
            Err(error) => Some(error.to_string()),
        };
        if let Some(reason) = failure {
            self.sweep_needs_sync = true;
            let pool = if pick.from_swap_pool {
                "swap"
            } else {
                "regular"
            };
            return Err(WalletError::General(format!(
                "Unconfirmed {pool} sweep {txid} ({reason}). Check this transaction before retrying."
            )));
        }

        // Update the cache locally so backend calls cannot delay reporting an
        // accepted broadcast. The next sync refreshes confirmation metadata.
        for input in &tx.input {
            self.store.utxo_cache.remove(&input.previous_output);
        }
        if let Some(path) = own_output {
            self.cache_sweep_output(txid, addr, amount, path);
        }
        if let Err(e) = self.save_to_disk() {
            log::error!("Wallet save failed after broadcasting {txid}: {e:?}");
        }

        Ok(Sweep {
            txid,
            amount,
            inputs,
            left_behind: pick.left_behind,
            uneconomic: pick.uneconomic,
            weight_limited: pick.weight_limited,
        })
    }
}

/// What [`Wallet::sweep_to_address`] sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sweep {
    /// The broadcast transaction.
    pub txid: Txid,
    /// What the address receives: the coins' total less the fee.
    pub amount: Amount,
    /// How many coins were spent.
    pub inputs: usize,
    /// Swap coins eligible for a later sweep once no payable regular coins remain.
    pub left_behind: usize,
    /// Coins left in the wallet because they cost more to spend than they hold
    /// at this feerate, or because including them would leave a dust output.
    pub uneconomic: usize,
    /// Economic coins that could not fit within the standard transaction weight limit.
    pub weight_limited: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::api::test_support::{test_wallet, test_wallet_with_key};
    use bitcoin::{
        secp256k1::{Keypair, Secp256k1, SecretKey},
        Address, Network,
    };
    use bitcoind::tempfile::tempdir;

    /// A Regtest address the wallet accepts, so the fee rate is what decides
    /// the outcome rather than address parsing.
    fn destination() -> String {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[7u8; 32]).unwrap());
        Address::p2tr(&secp, keypair.x_only_public_key().0, None, Network::Regtest).to_string()
    }

    fn send(fee_rate: Option<f64>) -> Result<Txid, WalletError> {
        let dir = tempdir().unwrap();
        let mut wallet = test_wallet(&dir.path().join("wallet.cbor"));
        wallet.send_to_address(10_000, destination(), fee_rate, None)
    }

    #[test]
    fn unusable_fee_rates_are_refused() {
        for rate in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, 0.999] {
            let err = send(Some(rate)).unwrap_err();
            assert!(
                format!("{err:?}").contains("relay floor"),
                "rate {} must be refused by the relay floor, got {:?}",
                rate,
                err
            );
        }
    }

    #[test]
    fn the_floor_and_the_default_clear_the_rate_check() {
        // The wallet holds no coins, so each of these fails at coin selection.
        // The point is that none of them is turned away by the rate check.
        for rate in [Some(MIN_RELAY_FEE_RATE), Some(5.0), None] {
            let err = send(rate).unwrap_err();
            assert!(
                !format!("{err:?}").contains("relay floor"),
                "rate {:?} must clear the rate check, got {:?}",
                rate,
                err
            );
        }
    }

    fn sweep(address: String, fee_rate: Option<f64>) -> Result<Sweep, WalletError> {
        let dir = tempdir().unwrap();
        let mut wallet = test_wallet(&dir.path().join("wallet.cbor"));
        wallet.sweep_to_address(address, fee_rate)
    }

    #[test]
    fn a_sweep_of_an_empty_wallet_is_refused() {
        let err = sweep(destination(), None).unwrap_err();
        assert!(
            format!("{:?}", err).contains("No spendable coins"),
            "an empty wallet has nothing to sweep: {:?}",
            err
        );
    }

    #[test]
    fn a_sweep_refuses_a_bad_address_and_unusable_fee_rates() {
        let err = sweep("not-an-address".to_string(), None).unwrap_err();
        assert!(
            format!("{:?}", err).contains("Invalid address"),
            "{:?}",
            err
        );

        for rate in [f64::NAN, f64::INFINITY, 0.0, 0.999] {
            let err = sweep(destination(), Some(rate)).unwrap_err();
            assert!(
                format!("{:?}", err).contains("relay floor"),
                "rate {} must be refused: {:?}",
                rate,
                err
            );
        }
    }

    /// Every GUI seed call needs the wallet password; a missing one is wrong.
    #[test]
    fn gui_seed_calls_need_the_password_every_time() {
        const PHRASE: &str = "abandon abandon abandon abandon abandon abandon \
                              abandon abandon abandon abandon abandon about";
        let dir = tempdir().unwrap();
        let key = Wallet::master_key_from_mnemonic(
            &bip39::Mnemonic::parse(PHRASE).unwrap(),
            Network::Regtest,
        )
        .unwrap();
        let mut wallet = test_wallet_with_key(&dir.path().join("wallet"), key);
        let password = || Some("test-password".to_string());

        assert!(matches!(
            wallet.get_wallet_mnemonic_gui_app(password()),
            Err(WalletError::MnemonicUnavailable)
        ));
        assert!(matches!(
            wallet.attach_wallet_mnemonic_gui_app(None, PHRASE.to_string()),
            Err(WalletError::WrongPassword)
        ));
        wallet
            .attach_wallet_mnemonic_gui_app(password(), PHRASE.to_string())
            .unwrap();
        for wrong in [None, Some("wrong-password".to_string())] {
            assert!(matches!(
                wallet.get_wallet_mnemonic_gui_app(wrong.clone()),
                Err(WalletError::WrongPassword)
            ));
            assert!(matches!(
                wallet.confirm_seed_backup_gui_app(wrong),
                Err(WalletError::WrongPassword)
            ));
        }
        let words = wallet.get_wallet_mnemonic_gui_app(password()).unwrap();
        assert_eq!(words.as_str(), PHRASE);
        assert!(!wallet.seed_backed_up());
        wallet.confirm_seed_backup_gui_app(password()).unwrap();
        assert!(wallet.seed_backed_up());
    }

    #[test]
    fn an_unset_rate_pays_exactly_the_relay_floor() {
        // Accepting `None` is not enough: a caller that omits the rate must
        // pay the floor, not whatever a future default happens to be.
        assert_eq!(checked_fee_rate(None).unwrap(), MIN_RELAY_FEE_RATE);
        assert_eq!(checked_fee_rate(Some(7.5)).unwrap(), 7.5);
        assert!(checked_fee_rate(Some(f64::NAN)).is_err());
    }
}
