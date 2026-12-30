//! Bitcoin Core watch-only wallet synchronization.

use std::{fs, str::FromStr};

use bitcoin::{Address, Amount, OutPoint};
use bitcoind::bitcoincore_rpc::{Client, RpcApi};
use openswap::{
    security::{encrypt_struct_v2, load_sensitive_struct, SerdeCbor},
    taker::{Taker, TakerInitConfig},
    utill::{MIN_RELAY_FEE_RATE, NO_SHUTDOWN},
    wallet::{AddressType, AnyBlockchain, BackendConfig, Destination, Wallet},
};
use serde::Deserialize;
use serde_cbor::Value as CborValue;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::test_framework::*;

const PASSWORD: &str = "regtest-password";

fn open_taker(node: &Node, name: &str, backend: BackendConfig) -> Taker {
    Taker::init(TakerInitConfig {
        data_dir: Some(node.temp_dir().to_path_buf()),
        wallet_name: name.to_string(),
        password: Some(PASSWORD.to_string()),
        backend,
        check_tor: false,
        nostr_relays: Vec::new(),
        ..Default::default()
    })
    .unwrap()
}

#[world_test(backend = ElectrumBackend, keypool = 1)]
fn core_finds_deposits_after_electrum(node: &mut Node) {
    let name = "switch-wallet";
    let core = node.backend_config::<BitcoindBackend>(name);
    let taker = open_taker(node, name, core.clone());
    taker
        .get_wallet()
        .write()
        .unwrap()
        .sync_and_save(&NO_SHUTDOWN)
        .unwrap();
    drop(taker);

    // With keypool=1 Core watches the initial 20 addresses. Leave that
    // wallet in place and receive on the first address outside its range.
    let taker = open_taker(node, name, node.backend_config::<ElectrumBackend>(name));
    let mut wallet = taker.get_wallet().write().unwrap();
    for _ in 0..20 {
        wallet.get_next_external_address(AddressType::P2TR).unwrap();
    }
    let address = wallet.get_next_external_address(AddressType::P2TR).unwrap();
    let amount = Amount::from_sat(1_000_000);
    let txid = send_to_address(node.bitcoind(), &address, amount);
    node.mine(1);
    wallet.sync_and_save(&NO_SHUTDOWN).unwrap();
    assert_eq!(wallet.get_balances().unwrap().regular, amount);

    // Advance Electrum's synced tip beyond Core's import lookback.
    let client = &node.bitcoind().client;
    let time = client
        .get_block_header_info(&client.get_best_block_hash().unwrap())
        .unwrap()
        .time;
    let _: () = client
        .call("setmocktime", &[json!(time + 4 * 3600)])
        .unwrap();
    node.mine(12);
    wallet.sync_and_save(&NO_SHUTDOWN).unwrap();
    assert_eq!(wallet.get_balances().unwrap().regular, amount);
    drop(wallet);
    drop(taker);

    let watch = Client::new(
        &node.bitcoind().rpc_url_with_wallet(name),
        node.rpc_config().auth,
    )
    .unwrap();
    let core_has_deposit = || {
        watch
            .list_unspent(None, None, None, None, None)
            .unwrap()
            .iter()
            .any(|coin| coin.txid == txid)
    };
    assert!(!core_has_deposit());

    let taker = open_taker(node, name, core);
    let mut wallet = taker.get_wallet().write().unwrap();
    wallet.sync_and_save(&NO_SHUTDOWN).unwrap();
    assert!(core_has_deposit());
    assert_eq!(wallet.get_balances().unwrap().regular, amount);
    assert!(wallet.list_all_utxo().iter().any(|coin| coin.txid == txid));
}

#[world_test(backend = BitcoindBackend)]
fn rebuilt_core_wallet_finds_old_deposits(node: &mut Node) {
    check_core_wallet_rebuild(node, false);
}

#[world_test(backend = BitcoindBackend)]
fn interrupted_core_wallet_rebuild_resumes_after_descriptor_import(node: &mut Node) {
    check_core_wallet_rebuild(node, true);
}

fn check_core_wallet_rebuild(node: &mut Node, resume_after_import: bool) {
    let name = "watch-wallet";
    let wallet_path = node.temp_dir().join("wallets").join(name);
    let backend = node.backend_config::<BitcoindBackend>(name);
    let mut wallet = Wallet::init(
        &wallet_path,
        AnyBlockchain::from_config(&backend).unwrap(),
        Zeroizing::new(PASSWORD.to_string()),
    )
    .unwrap();
    let core = Client::new(&node.bitcoind().rpc_url(), node.rpc_config().auth).unwrap();
    let birthday = core.get_block_count().unwrap();
    wallet.sync_and_save(&NO_SHUTDOWN).unwrap();

    let address = wallet.get_next_external_address(AddressType::P2TR).unwrap();
    let spent_address = wallet
        .get_next_external_address(AddressType::P2WPKH)
        .unwrap();
    let amount = Amount::from_sat(1_000_000);
    let funding = send_to_address(node.bitcoind(), &address, amount);
    let spent_funding = send_to_address(node.bitcoind(), &spent_address, amount);
    node.mine(1);
    let deposit_block = core.get_best_block_hash().unwrap();
    let deposit_time = core.get_block_header_info(&deposit_block).unwrap().time;

    wallet.sync_and_save(&NO_SHUTDOWN).unwrap();
    let spent_coin = wallet
        .list_descriptor_utxo_spend_info()
        .into_iter()
        .find(|(coin, _)| coin.txid == spent_funding)
        .unwrap();
    let sink = node
        .bitcoind()
        .client
        .get_new_address(None, None)
        .unwrap()
        .assume_checked();
    let spend = wallet
        .spend_from_wallet(MIN_RELAY_FEE_RATE, Destination::Sweep(sink), &[spent_coin])
        .unwrap();
    wallet.send_tx(&spend).unwrap();
    node.mine(1);

    // Keep the deposit outside Core's two-hour import lookback.
    let _: () = core
        .call("setmocktime", &[json!(deposit_time + 4 * 3600)])
        .unwrap();
    node.mine(12);
    wallet.sync_and_save(&NO_SHUTDOWN).unwrap();
    assert_eq!(wallet.get_balances().unwrap().regular, amount);

    let coins = wallet.list_descriptor_utxo_spend_info();
    assert_eq!(coins.len(), 1);
    let (coin, _) = &coins[0];
    let outpoint = OutPoint::new(coin.txid, coin.vout);
    assert_eq!(outpoint.txid, funding);
    let watch = Client::new(
        &node.bitcoind().rpc_url_with_wallet(name),
        node.rpc_config().auth,
    )
    .unwrap();
    let descriptors: Value = watch.call("listdescriptors", &[]).unwrap();

    // An address at the edge of the current range reveals the next range.
    // Both payments are old enough to require a historical rescan.
    let mut boundary_deposits = Vec::new();
    if !resume_after_import {
        let descriptor = descriptors["descriptors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| {
                entry["desc"]
                    .as_str()
                    .is_some_and(|desc| desc.starts_with("tr(") && desc.contains("/0/*)"))
            })
            .unwrap();
        let end = descriptor["range"][1].as_u64().unwrap();
        for index in [end, end + 20] {
            let addresses: Vec<String> = core
                .call(
                    "deriveaddresses",
                    &[descriptor["desc"].clone(), json!([index, index])],
                )
                .unwrap();
            let address = Address::from_str(&addresses[0]).unwrap().assume_checked();
            boundary_deposits.push(send_to_address(node.bitcoind(), &address, amount));
        }
        node.mine(1);
    }

    core.unload_wallet(Some(name)).unwrap();
    fs::rename(
        node.bitcoind().workdir().join("regtest/wallets").join(name),
        node.temp_dir().join("old-core-wallet"),
    )
    .unwrap();
    assert!(core
        .get_tx_out(&outpoint.txid, outpoint.vout, None)
        .unwrap()
        .is_some());

    drop(wallet);
    let rescan_field = CborValue::Text("pending_core_rescan".to_string());
    if resume_after_import {
        // Recreate the two persisted sides of an interruption. Core has the
        // descriptors but never scanned the old blocks. OpenSwap has its checkpoint.
        core.create_wallet(name, Some(true), Some(true), None, None)
            .unwrap();
        let requests: Vec<_> = descriptors["descriptors"]
            .as_array()
            .unwrap()
            .iter()
            .map(
                |entry| json!({"desc": entry["desc"], "range": entry["range"], "timestamp": "now"}),
            )
            .collect();
        let results: Vec<Value> = watch.call("importdescriptors", &[json!(requests)]).unwrap();
        assert!(results.iter().all(|result| result["success"] == true));
        assert!(watch
            .list_unspent(None, None, None, None, None)
            .unwrap()
            .is_empty());

        #[derive(Deserialize)]
        struct WalletHeader {
            requires: Vec<String>,
        }
        let header: WalletHeader =
            serde_cbor::from_slice(&fs::read(&wallet_path).unwrap()).unwrap();
        let (mut store, key) =
            load_sensitive_struct::<CborValue, SerdeCbor>(&wallet_path, Some(PASSWORD.to_string()))
                .unwrap();
        let CborValue::Map(fields) = &mut store else {
            panic!("expected a wallet map")
        };
        fields.insert(rescan_field.clone(), CborValue::Integer(birthday.into()));
        let encrypted = encrypt_struct_v2(&store, &key.unwrap(), header.requires).unwrap();
        fs::write(&wallet_path, serde_cbor::to_vec(&encrypted).unwrap()).unwrap();
    }

    let taker = open_taker(node, name, backend);
    let mut wallet = taker.get_wallet().write().unwrap();
    if !resume_after_import {
        wallet.sync_and_save(&NO_SHUTDOWN).unwrap();
    }
    assert_eq!(
        wallet.get_balances().unwrap().regular,
        Amount::from_sat(amount.to_sat() * (1 + boundary_deposits.len() as u64))
    );
    let coins = wallet.list_descriptor_utxo_spend_info();
    assert!(coins
        .iter()
        .any(|(coin, _)| OutPoint::new(coin.txid, coin.vout) == outpoint));
    for deposit in boundary_deposits {
        assert!(coins.iter().any(|(coin, _)| coin.txid == deposit));
    }
    assert!(!watch
        .list_unspent(None, None, None, None, None)
        .unwrap()
        .is_empty());
    let (store, _) =
        load_sensitive_struct::<CborValue, SerdeCbor>(&wallet_path, Some(PASSWORD.to_string()))
            .unwrap();
    let CborValue::Map(fields) = store else {
        panic!("expected a wallet map")
    };
    assert!(!fields.contains_key(&rescan_field));
}
