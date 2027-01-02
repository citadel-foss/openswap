//! Clearnet swaps: makers and takers without Tor swap over Nostr relays only.
//! A maker's bond commits to its Nostr identity, its `npub`, and never to an
//! address; no address is published anywhere. Takers reach it as that `npub`
//! through the relays, and the swap runs over BIP324 inside them.

use bitcoin::Amount;
use bitcoind::{bitcoincore_rpc::RpcApi, BitcoinD};
use openswap::{
    bip324_stream::PlaintextStream,
    protocol::common_messages::{Hello, ProtocolVersion, TakerToMakerMessage},
    taker::{MakerState, SwapParams, Taker},
    utill::ConnectionType,
};

use crate::test_framework::*;

use std::{
    io::{ErrorKind, Read},
    net::TcpStream,
    time::Duration,
};

/// Every OP_RETURN payload on the chain.
fn op_return_payloads(bitcoind: &BitcoinD) -> Vec<String> {
    let client = &bitcoind.client;
    let tip = client.get_block_count().unwrap();
    let mut payloads = Vec::new();
    for height in 0..=tip {
        let block = client
            .get_block(&client.get_block_hash(height).unwrap())
            .unwrap();
        for output in block.txdata.iter().flat_map(|tx| &tx.output) {
            if output.script_pubkey.is_op_return() {
                payloads
                    .push(String::from_utf8_lossy(output.script_pubkey.as_bytes()).into_owned());
            }
        }
    }
    payloads
}

/// Same route, amount and fees as `legacy_two_maker_swap_completes`, so the
/// balances are its golden ones: the transport cannot change what a swap
/// costs. Two things differ. A maker's bond announces a 63-byte `npub`
/// where a Tor test maker announces the 15-byte `127.0.0.1:port`, so at
/// 1 sat/vB each bond pays 48 sats more and every maker's regular balance is
/// 48 sats lower. And the route follows the makers' addresses in order, so
/// the hop whose golden comes first is the maker whose `npub` sorts first.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, Normal],
    takers = [Normal],
    clearnet,
    setup = [
        fund_taker_default(3),
        fund_makers_default(),
        start_makers(120),
    ],
)]
fn clearnet_makers_are_found_by_npub_and_complete_a_swap(world: &mut World) {
    let payloads = op_return_payloads(world.bitcoind());
    assert!(
        payloads
            .iter()
            .all(|payload| !payload.contains("127.0.0.1")),
        "{:?}",
        payloads
    );
    let addresses: Vec<String> = world.makers().iter().map(MakerHandle::address).collect();
    for address in &addresses {
        assert!(address.starts_with("npub1"), "{}", address);
        assert!(
            payloads.iter().any(|payload| payload.contains(address)),
            "no bond announces {}: {:?}",
            address,
            payloads
        );
    }
    for maker in world.makers() {
        let balances = maker.balances();
        assert_eq!(balances.regular, Amount::from_sat(14_999_757 - 48));
        assert_eq!(balances.fidelity, Amount::from_btc(0.05).unwrap());
    }

    world
        .taker()
        .wait_for_good_makers(2, Duration::from_secs(120));
    for index in 0..2 {
        assert_eq!(world.maker_standing(index), MakerState::Good);
    }

    let before = world.balances();
    let swap_params = SwapParams::new(ProtocolVersion::Legacy, Amount::from_sat(500_000), 2)
        .with_tx_count(3)
        .with_required_confirms(1);
    world.mine(1);
    let report = world
        .taker_mut()
        .swap(swap_params)
        .expect("a clearnet swap completes");

    world.taker().sync();
    world.mine(1);
    world.sync_makers();

    let (first, second) = if addresses[0] < addresses[1] {
        (0, 1)
    } else {
        (1, 0)
    };
    let by_maker = |hops: [u64; 2]| {
        let mut ordered = [0; 2];
        ordered[first] = hops[0];
        ordered[second] = hops[1];
        ordered
    };
    assert_balances!(world, since before; {
        taker: { regular: 14_500_000, swap: 495_952, contract: 0, fidelity: 0, loss: 4_048 },
        makers: {
            regular: by_maker([14_501_360 - 48, 14_502_893 - 48]),
            swap: by_maker([499_055, 497_485]),
            contract: 0,
            fidelity: BOND,
            gain: by_maker([658, 621]),
        },
    });
    assert_taker_report_exact(&report, Amount::from_sat(500_000), Amount::from_sat(4_048));
}

/// A taker over Tor uses both kinds of maker in one route: the onion stand-in
/// at its address, and the clearnet maker by its `npub` over the relay. The
/// goldens are `legacy_two_maker_swap_completes`'s. The loopback address sorts
/// before the `npub`, so the onion maker takes the first hop, and only the
/// clearnet maker's bond pays the 48 sats its longer `npub` costs.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, Normal],
    takers = [Normal],
    relay_makers = [1],
    setup = [
        fund_taker_default(3),
        fund_makers_default(),
        start_makers(120),
    ],
)]
fn a_tor_taker_swaps_across_an_onion_and_a_clearnet_maker(world: &mut World) {
    let addresses: Vec<String> = world.makers().iter().map(MakerHandle::address).collect();
    assert!(addresses[0].starts_with("127.0.0.1:"), "{}", addresses[0]);
    assert!(addresses[1].starts_with("npub1"), "{}", addresses[1]);
    world
        .taker()
        .wait_for_good_makers(2, Duration::from_secs(120));

    let before = world.balances();
    let swap_params = SwapParams::new(ProtocolVersion::Legacy, Amount::from_sat(500_000), 2)
        .with_tx_count(3)
        .with_required_confirms(1);
    world.mine(1);
    let report = world
        .taker_mut()
        .swap(swap_params)
        .expect("a mixed route completes");

    world.taker().sync();
    world.mine(1);
    world.sync_makers();

    assert_balances!(world, since before; {
        taker: { regular: 14_500_000, swap: 495_952, contract: 0, fidelity: 0, loss: 4_048 },
        makers: {
            regular: [14_501_360, 14_502_893 - 48],
            swap: [499_055, 497_485],
            contract: 0,
            fidelity: BOND,
            gain: [658, 621],
        },
    });
    assert_taker_report_exact(&report, Amount::from_sat(500_000), Amount::from_sat(4_048));
}

/// A clearnet taker has no route to an onion. The same taker that listed both
/// Tor makers lists neither once it restarts over clearnet, though its saved
/// offerbook still holds them.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal, Normal],
    takers = [Normal],
    setup = [fund_makers_default(), start_makers(120)],
)]
fn a_clearnet_taker_lists_no_tor_maker(world: &mut World) {
    world
        .taker()
        .wait_for_good_makers(2, Duration::from_secs(120));
    drop(world.take_taker());

    let mut config = world.framework().taker_init_config::<BitcoindBackend>(0);
    config.connection_type = ConnectionType::Clearnet;
    let taker = Taker::init(config).expect("the taker restarts over clearnet");
    taker.sync_offerbook_and_wait().expect("offerbook sync");

    let listed: Vec<String> = taker
        .fetch_offers()
        .expect("offerbook snapshot")
        .all_makers()
        .iter()
        .map(|maker| maker.address.to_string())
        .collect();
    assert!(listed.is_empty(), "{:?}", listed);
}

/// A clearnet maker serves BIP324 only, at its listener too: a plaintext
/// Hello gets no answer and the connection is closed. A Tor maker still
/// answers one, as `a_taker_from_before_bip324_swaps_with_current_makers`
/// shows.
#[world_test(
    backend = BitcoindBackend,
    maker_behaviors = [Normal],
    takers = [Normal],
    clearnet,
    setup = [
        fund_makers_default(),
        start_makers(120),
    ],
)]
fn a_clearnet_maker_refuses_a_plaintext_peer(world: &mut World) {
    let port = world.makers()[0].inner().config.network_port;
    let socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut reader = socket.try_clone().unwrap();
    let mut peer = PlaintextStream::new(socket).unwrap();
    let hello = TakerToMakerMessage::Hello(Hello {
        features: vec!["taproot".to_string()],
        ..Default::default()
    });
    let _ = peer.send_frame(&serde_cbor::to_vec(&hello).unwrap());
    let mut byte = [0u8; 1];
    let closed = match reader.read(&mut byte) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => matches!(
            e.kind(),
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe
        ),
    };
    assert!(
        closed,
        "the maker kept a plaintext peer instead of closing its connection"
    );
    assert_log!(world; {
        has "Refusing a plaintext peer",
    });
}
