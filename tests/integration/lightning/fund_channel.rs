//! Funding a Lightning channel with a swap of the maker's own.
//!
//! The maker swaps to an address its node hands out and opens the channel
//! from what lands there, so the channel's funding output is the swap's and
//! not a coin a counterparty once held.
//!
//! The node is a mock with no chain of its own: nothing in it scans for a
//! payment, so the test plays that part, watching the chain for the swap's
//! settlement and crediting the node with what it finds. Everything else is
//! real — the swap runs through a live maker, the payment is a confirmed
//! output on regtest paying the node's own address, and the channel open
//! draws on that balance or fails.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use bitcoin::{Address, Amount, Network};
use bitcoind::bitcoincore_rpc::{json::ScanTxOutRequest, RpcApi};
use openswap::{
    lightning::{LightningBackend, MockLightningBackend},
    maker::fund_channel::{spawn_fund_channel, FundChannelRequest, FUNDING_POLL_INTERVAL},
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

/// The maker swaps the capacity plus its headroom to its node's address, and
/// opens the channel once the node counts it as spendable. The swap runs
/// through another maker, so the funding output is one that maker handed to
/// an address of the node's: nothing the channel is funded from is a coin a
/// counterparty watched the maker hold.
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
fn lightning_maker_funds_a_channel_with_a_swap(
    world: &mut World,
    maker_ln: Arc<MockLightningBackend>,
    peer_ln: Arc<MockLightningBackend>,
) {
    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let funder = world.makers()[0].inner().clone();
    // The route: the other maker, named rather than discovered. The funding
    // maker keeps no offer book to choose from, so its client polls this one
    // for the offer the route is priced from.
    let route = world.makers()[1].address();
    let peer = peer_ln.node_info().unwrap().node_id;
    let capacity = Amount::from_sat(300_000);
    let headroom = Amount::from_sat(50_000);

    // The node already holds the capacity, from whatever it was doing
    // before. A wait that only asked for `capacity` would be satisfied the
    // moment it started and open the channel from these coins, before the
    // swap had paid anything and with nothing left for the funding fee.
    maker_ln.set_onchain_balance(capacity);

    let started = spawn_fund_channel(
        &funder,
        FundChannelRequest {
            node_id: peer.to_string(),
            peer_address: "127.0.0.1:19735".to_string(),
            capacity,
            headroom,
            makers: vec![route],
            push_msat: None,
            announce: false,
            connection_type: ConnectionType::Clearnet,
            protocol: ProtocolVersion::Taproot,
        },
    )
    .expect("the request must be accepted");
    assert_eq!(started.swap_amount, capacity + headroom);

    let funding_address = started
        .funding_address
        .parse::<Address<_>>()
        .unwrap()
        .require_network(Network::Regtest)
        .expect("the node hands out an address on our network");

    // The swap settles to that address for the exact amount: PaySwap pays a
    // third party, and here the third party is the maker's own node.
    wait_until!(
        Duration::from_secs(600),
        every Duration::from_secs(2),
        "the swap to settle at the node's funding address",
        received(bitcoind, &funding_address) >= started.swap_amount
    );
    assert_eq!(
        received(bitcoind, &funding_address),
        started.swap_amount,
        "the settlement is for the exact amount asked for, no more"
    );

    // Give the worker a few poll intervals past the settlement: it reaches
    // the wait as the swap ends, and a wait that asked only for `capacity`
    // would be satisfied by the balance the node started with and open the
    // channel in this window.
    std::thread::sleep(FUNDING_POLL_INTERVAL * 3);
    assert!(
        maker_ln.list_channels().unwrap().is_empty(),
        "the channel opened before the node had seen the swap's payment"
    );

    // What the node's own wallet scan would do next.
    maker_ln.set_onchain_balance(capacity + started.swap_amount);

    wait_until!(
        Duration::from_secs(120),
        every Duration::from_secs(2),
        "the maker to open the channel from what the swap delivered",
        !maker_ln.list_channels().unwrap().is_empty()
    );

    let channels = maker_ln.list_channels().unwrap();
    assert_eq!(channels.len(), 1, "{:?}", channels);
    assert_eq!(channels[0].value, capacity, "{:?}", channels[0]);
    assert_eq!(channels[0].counterparty, peer, "{:?}", channels[0]);
    assert_eq!(
        maker_ln.balances().unwrap().spendable_onchain,
        capacity + headroom,
        "the channel must draw its capacity once and leave the rest behind"
    );

    // The swap ran on the maker's wallet, which is the host's: its swap
    // history is the operator's record of what the *maker* did, and a client's
    // report in it would read as a swap this server took part in. So the
    // report is not saved — but the deniability proof is, because it is the
    // only thing that can later show these coins were swapped rather than
    // spent, and it is unrecoverable once the swapcoin is pruned.
    let reports = funder.wallet.read().unwrap().swap_reports();
    assert!(
        reports.taker.is_empty(),
        "a hosted swap must leave no taker report in the host's wallet: {:?}",
        reports.taker
    );
    assert_eq!(
        reports.deniability_proofs.len(),
        1,
        "the hosted swap's proof must be kept: {:?}",
        reports.deniability_proofs
    );
}

/// `maker-cli stop` must not stop a server in the middle of a swap it is
/// running itself. The drain counts the swaps a maker serves, and this one
/// is served for nobody, so the worker says so for as long as it runs.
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
fn lightning_a_drain_waits_for_a_funding_swap(
    world: &mut World,
    maker_ln: Arc<MockLightningBackend>,
    peer_ln: Arc<MockLightningBackend>,
) {
    use std::sync::atomic::Ordering::Relaxed;

    let framework = world.framework().clone();
    let bitcoind = &framework.bitcoind;
    let funder = world.makers()[0].inner().clone();
    let route = world.makers()[1].address();
    let peer = peer_ln.node_info().unwrap().node_id;
    let capacity = Amount::from_sat(300_000);
    let headroom = Amount::from_sat(50_000);

    let started = spawn_fund_channel(
        &funder,
        FundChannelRequest {
            node_id: peer.to_string(),
            peer_address: "127.0.0.1:19736".to_string(),
            capacity,
            headroom,
            makers: vec![route],
            push_msat: None,
            announce: false,
            connection_type: ConnectionType::Clearnet,
            protocol: ProtocolVersion::Taproot,
        },
    )
    .expect("the request must be accepted");
    let funding_address = started
        .funding_address
        .parse::<Address<_>>()
        .unwrap()
        .require_network(Network::Regtest)
        .unwrap();

    // Stop asked for while the swap is still going. Nothing the maker serves
    // is in progress, so without the worker's own claim on the drain this
    // server would decide it was idle and shut down on its next pass.
    funder.start_drain();
    let holding = Instant::now();
    while holding.elapsed() < FUNDING_POLL_INTERVAL * 2 {
        assert!(
            !funder.shutdown.load(Relaxed),
            "the drain stopped the server while its own swap was running"
        );
        std::thread::sleep(Duration::from_millis(250));
    }

    // Let the funding finish: the node sees the payment, the channel opens.
    wait_until!(
        Duration::from_secs(600),
        every Duration::from_secs(2),
        "the swap to settle at the node's funding address",
        received(bitcoind, &funding_address) >= started.swap_amount
    );
    maker_ln.set_onchain_balance(started.swap_amount);
    wait_until!(
        Duration::from_secs(120),
        every Duration::from_secs(2),
        "the channel to open from what the swap delivered",
        !maker_ln.list_channels().unwrap().is_empty()
    );

    // With the worker done, the drain has nothing left to wait for.
    wait_until!(
        Duration::from_secs(60),
        every Duration::from_secs(1),
        "the drain to finish once the funding swap is done",
        funder.shutdown.load(Relaxed)
    );
    world.shutdown_makers();
}
