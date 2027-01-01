//! Paying, and being paid by, someone on Lightning while holding only
//! on-chain coins.
//!
//! The taker has **no Lightning backend** in either test, which is the whole
//! claim being made: the invoice is written by the payee in one direction
//! and by the maker in the other, and the taker never touches a node. What
//! it does touch is the chain, and that is where both tests look for their
//! proof -- the preimage in the maker's sweep, and the taker's own claim.
//!
//! The counterparty on the Lightning side is the second node of a paired
//! `MockLightningBackend`, so the maker's payment really settles at someone
//! else's node, and the payment the maker holds really comes from one.

use std::{sync::Arc, time::Duration};

use bitcoin::Amount;
use bitcoind::bitcoincore_rpc::RpcApi;
use openswap::{
    lightning::{InvoiceParams, LightningBackend, LnEvent, MockLightningBackend, Preimage},
    taker::{
        error::TakerError,
        lightning_swap::{LnPayParams, LnReceiveParams},
    },
    wallet::AddressType,
};

use crate::test_framework::*;

/// The maker's node and the payee's, with a channel each way: the maker
/// needs outbound liquidity to pay an invoice and inbound to be paid one.
fn payswap_nodes() -> (Arc<MockLightningBackend>, Arc<MockLightningBackend>) {
    let (maker_ln, other) = MockLightningBackend::new_pair();
    open_ready_channel(
        &maker_ln,
        other.node_info().unwrap().node_id,
        Some(500_000_000),
    );
    open_ready_channel(
        &other,
        maker_ln.node_info().unwrap().node_id,
        Some(500_000_000),
    );
    (maker_ln, other)
}

/// The taker pays a stranger's invoice with on-chain coins.
///
/// The invoice is the payee's, so the preimage behind it is the payee's too
/// and the taker can never hold it. The maker can -- but only by paying the
/// invoice, and the only way it can use what it learns is to publish it on
/// the chain, taking the HTLC. That published preimage is the taker's
/// receipt, and the last assertion here is that it is the invoice's.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, payee_ln) = payswap_nodes()],
    maker_behaviors = [Normal],
    // No `taker_lightning`: paying an invoice must work without a node.
    takers = [Normal],
    maker_lightning = [maker_ln.clone()],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_taker_pays_an_invoice_with_onchain_coins(
    world: &mut World,
    payee_ln: Arc<MockLightningBackend>,
) {
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let maker = world.makers()[0].address();

    // The payee asks for 40,000 sats. Nobody but the payee knows the
    // preimage, which is what makes this a payment rather than a swap-in.
    let amount = Amount::from_sat(40_000);
    let invoice = payee_ln
        .create_invoice(InvoiceParams {
            amount_msat: Some(amount.to_sat() * 1000),
            description: "a coffee".to_string(),
            expiry_secs: 3600,
            min_final_cltv_expiry_delta: None,
        })
        .expect("the payee writes its own invoice");

    let taker = world.taker_mut().inner_mut();
    let report = taker
        .lightning_pay_invoice(LnPayParams {
            invoice: invoice.invoice.clone(),
            maker_address: Some(maker.clone()),
            locktime: None,
            min_confirmations: 1,
        })
        .expect("the invoice must be paid");
    log::info!("ln-pay report: {report:?}");

    assert_eq!(report.amount, amount, "the amount is the invoice's");
    assert_eq!(report.maker, maker);
    assert!(report.fee.to_sat() >= 500, "the maker charges for the swap");

    // The receipt: a preimage for this invoice's hash, which only the payee
    // could have released and only a maker that paid could have published.
    let preimage = report.preimage.expect("the maker's sweep must be seen");
    assert_eq!(
        Preimage(preimage).payment_hash(),
        invoice.payment_hash,
        "the preimage must be the one this invoice locks on"
    );
    assert!(report.sweep_txid.is_some(), "the sweep that carried it");

    // The payee was paid. The chain can only show that someone produced a
    // preimage for this hash; only the payee's own node can say the payment
    // arrived, and that is what the taker is buying.
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_secs(1),
        "the payee's node to report the payment",
        matches!(
            payee_ln.poll_event(),
            Ok(Some(LnEvent::PaymentReceived { payment_hash: Some(hash), .. }))
                if hash == invoice.payment_hash
        )
    );

    // And the same thing read off the chain rather than the report: the
    // HTLC the taker funded is gone, taken by the maker.
    wait_until!(
        Duration::from_secs(90),
        every Duration::from_secs(1),
        "the maker's sweep of the funded HTLC to confirm",
        bitcoind
            .client
            .get_tx_out(
                &report.funding_outpoint.txid,
                report.funding_outpoint.vout,
                Some(false),
            )
            .unwrap()
            .is_none()
    );

    // Nothing is left to refund: the record goes once the sweep confirms.
    let history = recover_all_lightning_swaps(taker, Duration::from_secs(120));
    log::info!("recovery after the payment: {history:?}");
    assert!(
        taker.list_lightning_swaps().unwrap().is_empty(),
        "a paid invoice leaves no record behind"
    );

    // The preimage is public now, so paying this invoice again would offer a
    // maker coins it could take without paying anything. The refusal
    // outlives the swap record, which recovery has just dropped.
    let again = taker.lightning_pay_invoice(LnPayParams {
        invoice: invoice.invoice.clone(),
        maker_address: Some(maker),
        locktime: None,
        min_confirmations: 1,
    });
    match again {
        Err(TakerError::General(reason)) => assert!(
            reason.contains("already funded a payment"),
            "unexpected refusal: {}",
            reason
        ),
        other => panic!(
            "paying a settled invoice again must be refused, got {:?}",
            other
        ),
    }
}

/// Someone pays over Lightning; the taker is paid on-chain.
///
/// The taker writes nothing on Lightning here either -- the maker does, on
/// a hash the taker chose. The payer is a stranger to the swap and pays a
/// few seconds late on purpose, so the taker is waiting when the payment
/// lands rather than finding it already there. How long that wait may run
/// before it gives up is settled in the unit tests; what this one shows is
/// that a payment arriving mid-wait is picked up.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, payer_ln) = payswap_nodes()],
    maker_behaviors = [Normal],
    takers = [Normal],
    maker_lightning = [maker_ln.clone()],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_taker_is_paid_onchain_by_a_lightning_payer(
    world: &mut World,
    payer_ln: Arc<MockLightningBackend>,
) {
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let maker = world.makers()[0].address();
    let amount = Amount::from_sat(40_000);

    // The payer waits for the invoice and settles it a moment later, from
    // a thread of its own: the call below blocks from the moment it has an
    // invoice until someone pays it.
    let (invoices, incoming) = std::sync::mpsc::channel::<String>();
    let payer = payer_ln.clone();
    let paying = std::thread::spawn(move || {
        let invoice = incoming
            .recv_timeout(Duration::from_secs(120))
            .expect("the taker must produce an invoice to pay");
        std::thread::sleep(Duration::from_secs(3));
        // A stranger paying an ordinary invoice: no swap, so no route
        // budget of a swap's choosing.
        payer
            .pay_invoice(&invoice, None, None)
            .expect("the payer must be able to pay it");
    });

    let before = world
        .taker()
        .inner()
        .get_wallet()
        .read()
        .unwrap()
        .get_balances()
        .unwrap()
        .spendable;
    let taker = world.taker_mut().inner_mut();
    let report = taker
        .lightning_receive_onchain(
            LnReceiveParams {
                amount,
                maker_address: Some(maker.clone()),
                locktime: Some(60),
                min_confirmations: 1,
                // Bounded, so a payer thread that fails takes the test down
                // with it in minutes rather than leaving it prompting for
                // the hour the command would otherwise allow.
                wait: Some(Duration::from_secs(300)),
            },
            &move |ready| {
                assert_eq!(ready.amount, amount);
                // The window a payer is promised is the one the taker will
                // sit through, not the invoice's own: here the 300s wait,
                // which is shorter than the maker's hour-long invoice.
                assert_eq!(
                    ready.payable_for,
                    Duration::from_secs(300),
                    "the payer must be promised the window the taker honours"
                );
                invoices.send(ready.invoice.clone()).unwrap();
            },
        )
        .expect("the payment must arrive on-chain");
    paying.join().expect("the payer thread");
    log::info!("ln-receive report: {report:?}");

    assert_eq!(report.amount, amount);
    assert_eq!(report.maker, maker);
    let claim_txid = report.claim_txid.expect("the taker claims its payout");
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_secs(1),
        "the taker's claim to confirm",
        bitcoind
            .client
            .get_raw_transaction_info(&claim_txid, None)
            .ok()
            .and_then(|info| info.confirmations)
            .unwrap_or(0)
            >= 1
    );

    // The payer's money reached the taker as coins, which is the point --
    // and in the amount asked for, less what the claim paid in fees. A bare
    // "went up" would pass on a single satoshi.
    let claim_fee_ceiling = Amount::from_sat(2_000);
    wait_until!(
        Duration::from_secs(120),
        every Duration::from_secs(2),
        "the payout to reach the taker's wallet",
        {
            let mut wallet = taker.get_wallet().write().unwrap();
            let _ = wallet.sync_and_save(&Default::default());
            wallet
                .get_balances()
                .map(|balances| balances.spendable >= before + amount - claim_fee_ceiling)
                .unwrap_or(false)
        }
    );
    let after = taker
        .get_wallet()
        .read()
        .unwrap()
        .get_balances()
        .unwrap()
        .spendable;
    assert!(
        after <= before + amount,
        "the payout cannot exceed what the payer was asked for on this side: {} -> {}",
        before,
        after
    );

    // The maker settled the held payment with the preimage the claim
    // published, so the payer has its own receipt: the circle closes on
    // Lightning only because it closed on-chain.
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_secs(1),
        "the payer's payment to settle",
        matches!(
            payer_ln.poll_event(),
            Ok(Some(LnEvent::PaymentSuccessful { preimage: Some(_), .. }))
        )
    );

    let history = recover_all_lightning_swaps(taker, Duration::from_secs(120));
    log::info!("recovery after the payout: {history:?}");
    assert!(
        taker.list_lightning_swaps().unwrap().is_empty(),
        "a received payment leaves no record behind"
    );
}
