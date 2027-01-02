//! `Wallet::sweep_to_address` results and local wallet state after broadcast.

use bitcoin::Amount;
use bitcoind::bitcoincore_rpc::RpcApi;
use openswap::{taker::Taker, wallet::AddressType};
use std::{fs, os::unix::fs::PermissionsExt};

use crate::test_framework::*;

/// The transaction is on the network once `send_tx` returns, so a save that
/// then fails (here: the wallet file cannot be written) must not turn a sent
/// sweep into an error and hide its txid from the caller. The spent coins
/// still leave the wallet's view, so a retry cannot select them again.
#[world_test(
    makers = 0,
    takers = [Normal],
    setup = [fund_taker_default(3)],
    cases = [
        sweep_survives_a_failed_save_bitcoind(backend = BitcoindBackend),
        sweep_survives_a_failed_save_electrum(backend = ElectrumBackend),
    ],
)]
fn run_sweep_survives_a_failed_save<B: TestBackend>(world: &mut World) {
    // The wallet file lives in `<taker dir>/wallets`. A read-only directory
    // makes the atomic save fail after the broadcast.
    let wallets = world.temp_dir().join("taker1").join("wallets");
    let wallet_file = wallets.join("taker1");
    let before_sweep = fs::read(&wallet_file).unwrap();
    let writable = fs::metadata(&wallets).unwrap().permissions();
    let mut read_only = writable.clone();
    read_only.set_mode(0o555);
    fs::set_permissions(&wallets, read_only).unwrap();
    if fs::File::create(wallets.join("probe")).is_ok() {
        fs::set_permissions(&wallets, writable).unwrap();
        let _ = fs::remove_file(wallets.join("probe"));
        // Root ignores directory modes. Passing here would hide a regression.
        panic!("directory modes are not enforced; run this test as an unprivileged user");
    }

    let destination = world
        .bitcoind()
        .client
        .get_new_address(None, None)
        .unwrap()
        .assume_checked();
    let wallet = world.taker().inner().get_wallet();
    let result = wallet
        .write()
        .unwrap()
        .sweep_to_address(destination.to_string(), Some(2.0));
    fs::set_permissions(&wallets, writable).unwrap();
    assert_eq!(fs::read(&wallet_file).unwrap(), before_sweep);

    let sweep = result.expect("a sent sweep is reported even when the save fails");
    let tx = world
        .bitcoind()
        .client
        .get_raw_transaction(&sweep.txid, None)
        .expect("the reported txid is the broadcast transaction");
    assert_eq!(tx.compute_txid(), sweep.txid);
    assert_eq!(tx.output.len(), 1);
    assert_eq!(tx.output[0].value, sweep.amount);

    // No sync ran, yet the spent coins are already gone from the wallet, and a
    // second sweep finds nothing to send instead of the same inputs again.
    let mut wallet = wallet.write().unwrap();
    assert_eq!(wallet.get_balances().unwrap().spendable, Amount::ZERO);
    let again = wallet
        .sweep_to_address(destination.to_string(), None)
        .unwrap_err();
    assert!(
        format!("{:?}", again).contains("No spendable coins"),
        "{:?}",
        again
    );
    drop(wallet);

    // Dropping the taker saves its updated cache on a clean shutdown. Put
    // back the file left by the failed save to model an interrupted shutdown.
    world.mine(1);
    world.framework().wait_for_electrs_tip();
    world.drop_takers();
    fs::write(&wallet_file, before_sweep).unwrap();
    let reopened = Taker::init(world.framework().taker_init_config::<B>(0)).unwrap();
    let mut wallet = reopened.get_wallet().write().unwrap();
    assert!(wallet.get_balances().unwrap().spendable > Amount::ZERO);
    let again = wallet
        .sweep_to_address(destination.to_string(), Some(2.0))
        .unwrap_err();
    assert!(
        format!("{again:?}").contains("No spendable coins"),
        "{:?}",
        again
    );
    assert_eq!(wallet.get_balances().unwrap().spendable, Amount::ZERO);
}

/// A self-sweep replaces its inputs with the wallet-owned output immediately,
/// even when its address had no previous coins. The next sweep can sign and
/// broadcast a spend of the unconfirmed output without a sync in between.
#[world_test(
    makers = 0,
    takers = [Normal],
    setup = [fund_taker_default(3)],
    cases = [
        own_sweep_output_is_cached_bitcoind(backend = BitcoindBackend),
        own_sweep_output_is_cached_electrum(backend = ElectrumBackend),
    ],
)]
fn run_own_sweep_output_is_cached(world: &mut World) {
    let external = world
        .bitcoind()
        .client
        .get_new_address(None, None)
        .unwrap()
        .assume_checked();
    let wallet = world.taker().inner().get_wallet();
    let mut wallet = wallet.write().unwrap();
    let receive = wallet.get_next_external_address(AddressType::P2TR).unwrap();
    let change = wallet
        .get_next_internal_addresses(1, AddressType::P2WPKH)
        .unwrap()
        .pop()
        .unwrap();

    for (address, is_own) in [(receive, true), (change, true), (external, false)] {
        let sweep = wallet
            .sweep_to_address(address.to_string(), Some(2.0))
            .unwrap();
        let balance = wallet.get_balances().unwrap().spendable;
        if is_own {
            assert_eq!(balance, sweep.amount);
        } else {
            assert_eq!(balance, Amount::ZERO);
        }
    }
}
