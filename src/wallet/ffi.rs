//! FFI-compatible types for the Taker module.
//!
//! This module provides Foreign Function Interface (FFI) compatible data structures
//! for exposing swap functionality and reporting to other languages.

use crate::{
    security::{is_encrypted_cbor, load_sensitive_struct, KeyMaterial, SerdeJson},
    utill::{
        get_taker_dir, is_unusable_fee_rate, parse_checked_address, MIN_RELAY_FEE_RATE, NO_SHUTDOWN,
    },
    wallet::{
        infer_address_type, AddressType, Destination, RestoreOptions, Wallet, WalletBackup,
        WalletError,
    },
};
use bitcoin::{Amount, OutPoint, Transaction, Txid};
use bitcoind::bitcoincore_rpc::json::ListTransactionResult;

use super::blockchain::{AnyBlockchain, BackendConfig, Blockchain};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::RwLock,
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
    ///
    /// A pending Core scan is waited out first. The caller's exclusive access
    /// lasts that long, so use [`Self::send_to_address_shared`] on a live wallet.
    pub fn send_to_address(
        &mut self,
        amount: u64,
        address: String,
        fee_rate: Option<f64>,
        manually_selected_outpoints: Option<Vec<OutPoint>>,
    ) -> Result<Txid, WalletError> {
        let mut payment = self.build_payment(
            amount,
            &address,
            fee_rate,
            manually_selected_outpoints.clone(),
        );
        if matches!(payment, Err(WalletError::CoreScanPending)) {
            self.sync_and_save(&NO_SHUTDOWN)?;
            payment = self.build_payment(amount, &address, fee_rate, manually_selected_outpoints);
        }
        let txid = self.send_tx(&payment?)?;
        self.sync_and_save(&NO_SHUTDOWN)?;

        Ok(txid)
    }

    /// [`Self::send_to_address`] for a live wallet: its write lock is free
    /// while Core scans.
    pub fn send_to_address_shared(
        wallet: &RwLock<Self>,
        amount: u64,
        address: String,
        fee_rate: Option<f64>,
        manually_selected_outpoints: Option<Vec<OutPoint>>,
    ) -> Result<Txid, WalletError> {
        let txid = Self::allocate_after_scan(wallet, &NO_SHUTDOWN, |wallet| {
            let tx = wallet.build_payment(
                amount,
                &address,
                fee_rate,
                manually_selected_outpoints.clone(),
            )?;
            // Under the guard that selected the coins, so nothing else spends
            // them first. No broadcast result is retried: it runs once.
            let sent = wallet.send_tx(&tx);
            if sent.is_ok() {
                // Spent, though the cache lists them until the next sync.
                for input in &tx.input {
                    wallet.store.utxo_cache.remove(&input.previous_output);
                }
            }
            Ok(sent)
        })??;
        Self::sync_and_save_shared(wallet, &NO_SHUTDOWN)?;

        Ok(txid)
    }

    /// Builds and signs a payment. Fails with [`WalletError::CoreScanPending`]
    /// while a Core scan could still change which coins can pay it.
    fn build_payment(
        &mut self,
        amount: u64,
        address: &str,
        fee_rate: Option<f64>,
        manually_selected_outpoints: Option<Vec<OutPoint>>,
    ) -> Result<Transaction, WalletError> {
        let amount = Amount::from_sat(amount);

        let addr = parse_checked_address(address, self.store.network).map_err(|e| {
            log::debug!(
                "Address validation failed for network {:?}: {:?}",
                self.store.network,
                e
            );
            WalletError::General("Invalid address for the current wallet network".to_string())
        })?;

        let fee_rate = checked_fee_rate(fee_rate)?;

        // Before selecting: the scan may hold the only eligible coin.
        self.check_core_scan_before_allocation()?;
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

        self.spend_from_wallet(fee_rate, destination, &coins_to_spend)
    }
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

    #[test]
    fn send_to_address_waits_out_a_pending_core_scan() {
        send_waits_out_a_pending_core_scan(false);
    }

    #[test]
    fn shared_send_to_address_frees_the_wallet_during_a_pending_core_scan() {
        send_waits_out_a_pending_core_scan(true);
    }

    /// A payment with change waits out a pending Core scan. No cached coin can
    /// pay, so it must also select again from what the scan found.
    fn send_waits_out_a_pending_core_scan(shared: bool) {
        use crate::wallet::{core_seed_utxo, pend_core_import_with_rpc};
        use bitcoin::{
            consensus::encode::{deserialize_hex, serialize_hex},
            Transaction,
        };
        use serde_json::json;
        use std::sync::{Arc, Mutex, OnceLock, RwLock};

        let dir = tempdir().unwrap();
        let mut wallet = test_wallet(&dir.path().join("wallet"));
        let (_, mut small) = core_seed_utxo(&wallet, 0);
        small["amount"] = json!(0.0001);
        wallet
            .update_utxo_cache(vec![serde_json::from_value(small).unwrap()])
            .unwrap();
        let (found, listed) = core_seed_utxo(&wallet, 1);
        let found_input = OutPoint::new(found.compute_txid(), 0);

        let live = Arc::new(OnceLock::<Arc<RwLock<Wallet>>>::new());
        let free_while_scanning = Arc::new(Mutex::new(Vec::new()));
        let sent = Arc::new(Mutex::new(Vec::<Transaction>::new()));
        let (scanned, free, broadcasts) = (live.clone(), free_while_scanning.clone(), sent.clone());
        pend_core_import_with_rpc(&mut wallet, move |method, params| match method {
            "importdescriptors" => {
                let is_free = scanned.get().map(|wallet| wallet.try_write().is_ok());
                free.lock().unwrap().extend(is_free);
                None
            }
            "listunspent" if broadcasts.lock().unwrap().is_empty() => Some(json!([listed])),
            "getrawtransaction" => Some(json!(serialize_hex(&found))),
            "sendrawtransaction" => {
                let tx: Transaction = deserialize_hex(params[0].as_str().unwrap()).unwrap();
                let txid = tx.compute_txid();
                broadcasts.lock().unwrap().push(tx);
                Some(json!(txid))
            }
            _ => None,
        });
        let wallet = Arc::new(RwLock::new(wallet));
        live.set(wallet.clone()).unwrap();

        let txid = if shared {
            Wallet::send_to_address_shared(&wallet, 50_000, destination(), None, None)
        } else {
            let mut wallet = wallet.write().unwrap();
            wallet.send_to_address(50_000, destination(), None, None)
        }
        .unwrap();

        let sent = sent.lock().unwrap();
        let [tx] = &sent[..] else {
            panic!("expected one payment, got {:?}", sent);
        };
        assert_eq!(tx.compute_txid(), txid);
        assert_eq!(tx.input[0].previous_output, found_input);
        assert_eq!(tx.output.len(), 2, "the payment must have change");
        assert_eq!(tx.output[0].value, Amount::from_sat(50_000));
        let free = free_while_scanning.lock().unwrap();
        assert!(!free.is_empty(), "the pending import must be replayed");
        assert!(
            free.iter().all(|&is_free| is_free == shared),
            "wallet free while scanning: {:?}",
            free
        );
    }

    /// Nothing else may select a shared payment's coins, neither before its
    /// broadcast nor before the sync that follows it.
    #[test]
    fn shared_send_to_address_keeps_its_coins_from_other_payments() {
        use crate::wallet::{core_seed_utxo, pend_core_import_with_rpc};
        use bitcoin::consensus::encode::deserialize_hex;
        use serde_json::json;
        use std::{
            sync::{mpsc, Arc, OnceLock},
            thread,
            time::Duration,
        };

        let dir = tempdir().unwrap();
        let mut wallet = test_wallet(&dir.path().join("wallet"));
        let (_, only_coin) = core_seed_utxo(&wallet, 0);
        wallet
            .update_utxo_cache(vec![serde_json::from_value(only_coin).unwrap()])
            .unwrap();

        let live = Arc::new(OnceLock::<Arc<RwLock<Wallet>>>::new());
        let broadcasting = live.clone();
        let (reached, broadcast) = mpsc::channel();
        pend_core_import_with_rpc(&mut wallet, move |method, params| match method {
            "sendrawtransaction" => {
                let tx: Transaction = deserialize_hex(params[0].as_str().unwrap()).unwrap();
                let wallet_free = broadcasting.get().unwrap().try_read().is_ok();
                reached.send(wallet_free).unwrap();
                Some(json!(tx.compute_txid()))
            }
            _ => None,
        });
        wallet.store.pending_core_import = None;
        let sync_lock = wallet.sync_lock.clone();
        let wallet = Arc::new(RwLock::new(wallet));
        live.set(wallet.clone()).unwrap();

        // Keep the payment's own sync from dropping the spent coin.
        let no_sync = sync_lock.lock().unwrap();
        let payment = thread::spawn({
            let wallet = wallet.clone();
            move || Wallet::send_to_address_shared(&wallet, 50_000, destination(), None, None)
        });
        let wallet_free = broadcast.recv_timeout(Duration::from_secs(30)).unwrap();
        let second = wallet
            .write()
            .unwrap()
            .build_payment(50_000, &destination(), None, None);
        drop(no_sync);
        payment.join().unwrap().unwrap();

        assert!(!wallet_free, "the wallet was free during the broadcast");
        assert!(
            matches!(second, Err(WalletError::InsufficientFund { .. })),
            "{:?}",
            second
        );
    }

    /// An unreadable reply stands for any failed broadcast: the payment may
    /// still land, so it is not sent again and its coin is not written off.
    #[test]
    fn shared_send_to_address_keeps_its_coins_after_a_failed_broadcast() {
        use crate::wallet::{core_seed_utxo, pend_core_import_with_rpc};
        use serde_json::json;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        let dir = tempdir().unwrap();
        let mut wallet = test_wallet(&dir.path().join("wallet"));
        let (funding, only_coin) = core_seed_utxo(&wallet, 0);
        let coin = OutPoint::new(funding.compute_txid(), 0);
        wallet
            .update_utxo_cache(vec![serde_json::from_value(only_coin).unwrap()])
            .unwrap();
        let broadcasts = Arc::new(AtomicUsize::new(0));
        let count = broadcasts.clone();
        pend_core_import_with_rpc(&mut wallet, move |method, _| {
            (method == "sendrawtransaction").then(|| {
                count.fetch_add(1, Ordering::SeqCst);
                json!("not a txid")
            })
        });
        wallet.store.pending_core_import = None;
        let wallet = RwLock::new(wallet);

        let sent = Wallet::send_to_address_shared(&wallet, 50_000, destination(), None, None);

        assert!(matches!(sent, Err(WalletError::Rpc(_))), "{:?}", sent);
        assert_eq!(broadcasts.load(Ordering::SeqCst), 1);
        let wallet = wallet.read().unwrap();
        assert!(wallet.store.utxo_cache.contains_key(&coin));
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
