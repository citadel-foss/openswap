//! Electrum-only: wallet transaction history (`Wallet::get_transactions`).
//!
//! Bitcoin Core just forwards `listtransactions` to its server-side wallet, so
//! there is nothing of ours to test there. Electrum has no wallet, so the
//! backend rebuilds the same view from the history of the scripts it watches —
//! these are the invariants the GUI history view relies on.

use std::time::Duration;

use bitcoin::{blockdata::constants::COINBASE_MATURITY, Amount};
use bitcoind::bitcoincore_rpc::{
    json::GetTransactionResultDetailCategory as Category, RpcApi as _,
};
use log::info;
use openswap::{
    utill::{MIN_RELAY_FEE_RATE, NO_SHUTDOWN},
    wallet::{AddressType, AnyBlockchain, Blockchain, Destination, Electrum, Wallet},
};
use zeroize::Zeroizing;

use crate::test_framework::*;

const UTXO_VALUE: Amount = Amount::from_sat(5_000_000);
const UTXO_COUNT: u32 = 3;
const SEND_AMOUNT: Amount = Amount::from_sat(1_000_000);

/// Follow the same mining reward in Core and Electrum as it matures.
#[world_test(backend = ElectrumBackend)]
fn mining_reward_history_matches_core(node: &mut Node) {
    let core = &node.bitcoind().client;
    let electrum = Electrum::new(&node.electrum_config()).unwrap();
    node.mine(1);
    let block = core
        .get_block(&core.get_best_block_hash().unwrap())
        .unwrap();
    let reward = &block.txdata[0];
    let txid = reward.compute_txid();
    electrum.watch_script(&reward.output[0].script_pubkey, None);

    let check = |confirmations: u32| {
        let tx = core.get_transaction(&txid, None).unwrap();
        let rows = electrum.list_transactions(None, None, None, None).unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.info.txid, txid);
        assert_eq!(row.info.confirmations, confirmations as i32);
        assert_eq!(row.detail.category, tx.details[0].category);
        assert_eq!(row.detail.amount, tx.details[0].amount);
        let output = electrum.get_tx_out(&txid, 0, None).unwrap().unwrap();
        assert!(output.coinbase);
    };

    check(1);
    node.mine(u64::from(COINBASE_MATURITY - 1));
    check(COINBASE_MATURITY);
    node.mine(1);
    check(COINBASE_MATURITY + 1);
}

#[world_test(
    backend = ElectrumBackend,
    makers = 0,
    takers = [Normal],
    setup = [
        fund_taker(UTXO_COUNT, UTXO_VALUE, AddressType::P2WPKH),
    ],
)]
fn lists_funding_transactions(world: &mut World) {
    let txs = world
        .taker()
        .inner()
        .get_wallet()
        .read()
        .unwrap()
        .get_transactions(None, None)
        .unwrap();
    assert_eq!(
        txs.len(),
        UTXO_COUNT as usize,
        "expected one entry per funding output, got {txs:#?}"
    );
    for tx in &txs {
        assert_eq!(tx.detail.category, Category::Receive, "{tx:#?}");
        assert_eq!(tx.detail.amount, UTXO_VALUE.to_signed().unwrap(), "{tx:#?}");
        assert!(tx.info.confirmations >= 1, "{:#?}", tx);
        assert!(tx.info.blockhash.is_some(), "{:#?}", tx);
        assert!(tx.info.blocktime.is_some(), "{:#?}", tx);
    }

    // Spend to an address outside the wallet: the payment must show up as a
    // send, and the change coming back must not be counted as a receive.
    let external = world
        .bitcoind()
        .client
        .get_new_address(None, None)
        .unwrap()
        .require_network(bitcoin::Network::Regtest)
        .unwrap();
    let spend_txid = world
        .taker()
        .inner()
        .get_wallet()
        .write()
        .unwrap()
        .send_to_address(
            SEND_AMOUNT.to_sat(),
            external.to_string(),
            Some(MIN_RELAY_FEE_RATE),
            None,
        )
        .unwrap();
    world.mine(1);
    world.framework().wait_for_electrs_tip();
    world.taker().sync();

    let txs = world
        .taker()
        .inner()
        .get_wallet()
        .read()
        .unwrap()
        .get_transactions(None, None)
        .unwrap();
    let sends: Vec<_> = txs
        .iter()
        .filter(|t| t.detail.category == Category::Send)
        .collect();
    assert_eq!(
        sends.len(),
        1,
        "expected exactly one send entry, got {txs:#?}"
    );
    let send = sends[0];
    assert_eq!(send.info.txid, spend_txid, "{send:#?}");
    assert_eq!(
        send.detail.amount,
        -SEND_AMOUNT.to_signed().unwrap(),
        "{send:#?}"
    );
    assert_eq!(
        send.detail
            .address
            .as_ref()
            .map(|a| a.clone().assume_checked()),
        Some(external),
        "{send:#?}"
    );
    assert!(
        send.detail.fee.is_some_and(|f| f.to_sat() < 0),
        "send entry should carry a negative fee, got {:#?}",
        send
    );
    let receives = txs
        .iter()
        .filter(|t| t.detail.category == Category::Receive)
        .count();
    assert_eq!(
        receives, UTXO_COUNT as usize,
        "change must not be listed as a receive, got {txs:#?}"
    );

    // Paging: `skip` walks back from the newest entry.
    let newest = world
        .taker()
        .inner()
        .get_wallet()
        .read()
        .unwrap()
        .get_transactions(Some(1), None)
        .unwrap();
    assert_eq!(newest.len(), 1, "{newest:#?}");
    assert_eq!(newest[0].info.txid, spend_txid, "{newest:#?}");
    let skipped = world
        .taker()
        .inner()
        .get_wallet()
        .read()
        .unwrap()
        .get_transactions(Some(1), Some(1))
        .unwrap();
    assert_eq!(skipped.len(), 1, "{skipped:#?}");
    assert_ne!(skipped[0].info.txid, spend_txid, "{skipped:#?}");

    info!("Electrum transaction history test completed successfully!");
}

#[world_test(backend = ElectrumBackend)]
fn lists_self_transfer_without_change(node: &mut Node) {
    let config = node.electrum_config();
    let mut wallet = Wallet::init(
        &node.temp_dir().join("wallet"),
        AnyBlockchain::Electrum(Electrum::new(&config).unwrap()),
        Zeroizing::new("integration-test".to_string()),
    )
    .unwrap();
    let funding_address = wallet
        .get_next_external_address(AddressType::P2WPKH)
        .unwrap();
    send_to_address(node.bitcoind(), &funding_address, UTXO_VALUE);
    node.mine(1);
    wallet.sync_and_save(&NO_SHUTDOWN).unwrap();

    let electrum = Electrum::new(&config).unwrap();
    for mixed in [false, true] {
        let self_payments = [SEND_AMOUNT, SEND_AMOUNT / 2]
            .iter()
            .copied()
            .map(|amount| {
                (
                    wallet.get_next_external_address(AddressType::P2TR).unwrap(),
                    amount,
                )
            })
            .collect::<Vec<_>>();
        let mut payments = Vec::new();
        if mixed {
            let external = node
                .bitcoind()
                .client
                .get_new_address(None, None)
                .unwrap()
                .assume_checked();
            payments.push((external, SEND_AMOUNT / 4));
        }
        payments.extend(self_payments.iter().cloned());
        let coins = wallet.list_descriptor_utxo_spend_info();
        let tx = wallet
            .spend_from_wallet(
                MIN_RELAY_FEE_RATE,
                Destination::Multi {
                    outputs: payments.clone(),
                    op_return_data: None,
                    change_address_type: AddressType::P2TR,
                },
                &coins,
            )
            .unwrap();
        let txid = wallet.send_tx(&tx).unwrap();
        let fee = node
            .bitcoind()
            .client
            .get_mempool_entry(&txid)
            .unwrap()
            .fees
            .base;
        assert_eq!(tx.output.len(), payments.len() + 1, "expected change");
        if mixed {
            assert_eq!(tx.output[0].script_pubkey, payments[0].0.script_pubkey());
        }
        let payment_vouts = payments
            .iter()
            .map(|(address, _)| {
                tx.output
                    .iter()
                    .position(|output| output.script_pubkey == address.script_pubkey())
                    .unwrap() as u32
            })
            .collect::<Vec<_>>();

        let output = wait_for!(Duration::from_secs(10), every Duration::from_millis(200), "electrs to index the self-transfer", {
            let _ = node.electrsd().trigger();
            electrum.get_tx_out(&txid, *payment_vouts.last().unwrap(), None).ok().flatten()
        });
        assert!(!output.coinbase);

        let assert_history = |wallet: &Wallet, confirmations| {
            let rows = wallet.get_transactions(Some(1), None).unwrap();
            assert_eq!(
                rows.len(),
                payments.len() + self_payments.len(),
                "{rows:#?}"
            );
            for row in &rows {
                assert_eq!(row.info.txid, txid);
                assert_eq!(row.info.confirmations, confirmations);
            }
            let fees = rows
                .iter()
                .filter_map(|row| {
                    row.detail
                        .fee
                        .inspect(|_| assert_eq!(row.detail.category, Category::Send))
                })
                .collect::<Vec<_>>();
            assert_eq!(fees, vec![-fee.to_signed().unwrap()]);

            for ((address, amount), vout) in payments.iter().zip(&payment_vouts) {
                let mut payment_rows = rows.iter().filter(|row| row.detail.vout == *vout);
                let sent = payment_rows.next().expect("payment has a send row");
                assert_eq!(sent.detail.address.as_ref(), Some(address.as_unchecked()));
                assert_eq!(sent.detail.category, Category::Send);
                assert_eq!(sent.detail.amount, -amount.to_signed().unwrap());
                if self_payments
                    .iter()
                    .any(|(recipient, _)| recipient == address)
                {
                    let received = payment_rows.next().expect("self-payment has a receive row");
                    assert_eq!(
                        received.detail.address.as_ref(),
                        Some(address.as_unchecked())
                    );
                    assert_eq!(received.detail.category, Category::Receive);
                    assert_eq!(received.detail.amount, amount.to_signed().unwrap());
                }
                assert!(payment_rows.next().is_none());
            }
        };
        assert_history(&wallet, 0);
        node.mine(1);
        wallet.sync_and_save(&NO_SHUTDOWN).unwrap();
        assert_history(&wallet, 1);
    }
}
