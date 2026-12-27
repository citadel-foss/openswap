//! Closing a Lightning channel into a swap of the maker's own.
//!
//! The maker closes the channel, has its node send the proceeds to an address
//! of its own wallet, and swaps exactly that coin. What the channel's peer
//! watched the maker receive is spent into a swap and nothing else.
//!
//! The node is a mock with no chain of its own, so the close credits a
//! balance rather than confirming a transaction, and the node's send is
//! handed to the test's regtest wallet — the mock would otherwise move a
//! number and invent a txid, and the worker is waiting for coins. Everything
//! after that is real: a confirmed output on an address the maker derived,
//! and a swap through a live maker that spends it.

use std::{sync::Arc, time::Duration};

use bitcoin::{Address, Amount, Network};
use bitcoind::bitcoincore_rpc::{json::ScanTxOutRequest, RpcApi};
use openswap::{
    lightning::{ChannelState, LightningBackend, MockLightningBackend, OpenChannelRequest},
    maker::close_channel::{spawn_close_into_swap, CloseIntoSwapRequest},
    protocol::common_messages::ProtocolVersion,
    taker::api::ConnectionType,
    wallet::AddressType,
};

use crate::test_framework::*;

/// What the chain holds at `address`, in confirmed outputs.
fn received(bitcoind: &bitcoind::BitcoinD, address: &Address) -> Amount {
    bitcoind
        .client
        .scan_tx_out_set_blocking(&[ScanTxOutRequest::Single(format!("addr({address})"))])
        .map(|scan| scan.total_amount)
        .unwrap_or(Amount::ZERO)
}

/// The maker closes a channel, takes the proceeds into its own wallet, and
/// swaps that coin through another maker. The assertion that matters is the
/// last one: the output the close paid is spent, and spent by the swap, so
/// the peer's view of that money ends where the swap begins.
#[world_test(
    backend = BitcoindBackend,
    bind = [(maker_ln, peer_ln) = MockLightningBackend::new_pair()],
    maker_behaviors = [Normal, Normal],
    takers = [Normal],
    maker_lightning = [maker_ln.clone()],
    setup = [
        fund_taker(3, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        fund_makers(4, Amount::from_btc(0.05).unwrap(), AddressType::P2WPKH),
        start_makers(120),
    ],
)]
fn lightning_maker_closes_a_channel_into_a_swap(
    world: &mut World,
    maker_ln: Arc<MockLightningBackend>,
    peer_ln: Arc<MockLightningBackend>,
) {
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let closer = world.makers()[0].inner().clone();
    // The route: the other maker, named rather than discovered. The closing
    // maker keeps no offer book to choose from, so its client polls this one
    // for the offer the route is priced from.
    let route = world.makers()[1].address();
    let peer = peer_ln.node_info().unwrap().node_id;

    // A channel to close. The mock takes its capacity out of the node's
    // on-chain balance, so the balance is back at zero before the close.
    let capacity = Amount::from_sat(500_000);
    maker_ln.set_onchain_balance(capacity);
    let channel = maker_ln
        .open_channel(OpenChannelRequest {
            node_pubkey: peer,
            address: "127.0.0.1:19737".to_string(),
            channel_amount: capacity,
            push_to_counterparty_msat: None,
            announce_channel: false,
        })
        .expect("the mock opens from its own balance");
    assert_eq!(
        maker_ln.balances().unwrap().spendable_onchain,
        Amount::ZERO,
        "the channel took the whole balance, so the close is what funds the swap"
    );

    // The node's send, for real: the mock has no chain, and the worker waits
    // for the coin to confirm in the maker's wallet before swapping it.
    let sender = framework.clone();
    maker_ln.set_onchain_sender(Box::new(move |address, amount| {
        sender
            .bitcoind
            .client
            .send_to_address(address, amount, None, None, None, None, None, None)
            .map_err(|e| e.to_string())
    }));

    let swap_amount = Amount::from_sat(300_000);
    let headroom = Amount::from_sat(20_000);
    let started = spawn_close_into_swap(
        &closer,
        CloseIntoSwapRequest {
            channel_id: channel.0.clone(),
            node_id: peer.to_string(),
            swap_amount,
            headroom,
            makers: vec![route],
            connection_type: ConnectionType::Clearnet,
            protocol: ProtocolVersion::Taproot,
        },
    )
    .expect("the request must be accepted");
    assert_eq!(started.swap_amount, swap_amount);

    let address = started
        .address
        .parse::<Address<_>>()
        .unwrap()
        .require_network(Network::Regtest)
        .expect("the maker derives an address on our network");

    wait_until!(
        Duration::from_secs(60),
        every Duration::from_secs(1),
        "the channel to close",
        maker_ln
            .list_channels()
            .unwrap()
            .iter()
            .all(|channel| channel.state == ChannelState::Closed)
    );

    // The close credited the node, and the node sent the swap's worth of it
    // to an address of the maker's own wallet.
    wait_until!(
        Duration::from_secs(300),
        every Duration::from_secs(2),
        "the close proceeds to reach the maker's wallet",
        received(bitcoind, &address) >= swap_amount + headroom
    );
    assert_eq!(
        received(bitcoind, &address),
        swap_amount + headroom,
        "the transfer carries the swap and its headroom, no more"
    );

    // And the swap spends that coin. `manually_selected_outpoints` pins it,
    // so an empty address here is the whole point of the feature: the output
    // the peer could have followed is gone into a swap, rather than left
    // behind while some other coin of the same size was swapped.
    wait_until!(
        Duration::from_secs(600),
        every Duration::from_secs(2),
        "the swap to spend the close proceeds",
        received(bitcoind, &address) == Amount::ZERO
    );

    // Spent is not the same as swapped: a swap that broadcast its funding and
    // then refunded would empty that address too. What only a finished swap
    // leaves is a swept incoming swapcoin, and this maker serves no swap of
    // anyone else's here, so the balance can only be this one's.
    wait_until!(
        Duration::from_secs(600),
        every Duration::from_secs(5),
        "the swap's proceeds to come back as a swapcoin",
        {
            let mut wallet = closer.wallet.write().unwrap();
            let _ = wallet.sync_and_save(&closer.shutdown);
            wallet
                .get_balances()
                .map(|balances| balances.swap > Amount::ZERO)
                .unwrap_or(false)
        }
    );
}
