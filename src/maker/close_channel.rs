//! Closing a Lightning channel into a swap of the maker's own.
//!
//! The mirror of [`fund_channel`](super::fund_channel). A channel's close
//! output is a coin the counterparty can recognise: it watched the funding,
//! it signed the close, and it knows the script the balance went to. Spending
//! that coin afterwards ties whatever it pays for back to the channel. So the
//! maker swaps the proceeds before using them, and what it ends up holding is
//! a coin the peer never saw.
//!
//! Three steps, each one waited out before the next:
//!
//! 1. A cooperative close. Force closing is refused here: its output is
//!    timelocked for the channel's CSV, so the swap would be waiting days,
//!    and an operator who wants that can force close with `ln-close-channel`
//!    and swap later.
//! 2. The close output lands in the node's on-chain wallet, and the node
//!    sends the swap's worth of it to an address of the maker's wallet. The
//!    node has no address of the maker's to close to — the close output is
//!    its own — so this second transaction is what moves the funds across,
//!    and it is the reason the swap can pay a plain route with no payment
//!    address: the coin is already the maker's by the time the swap starts.
//! 3. A swap of that coin, which settles back into the same wallet.
//!
//! What the route's makers see is an ordinary swap. What the channel peer
//! sees is a close, a transfer, and then nothing more about the money.
//!
//! Where a worker that dies leaves the funds depends on how far it got. After
//! the transfer they are an ordinary coin in the maker's wallet, which the
//! taker client can swap. Between the close and the transfer they are in the
//! node's on-chain wallet, and no command sends from there to an address:
//! until one exists, only `ln-open-channel` spends them.
//!
//! The swap runs on the maker's own wallet through
//! the maker's own swap client, exactly as the funding swap does, and under
//! the same drain guard: a `maker-cli stop` arriving mid-job waits for it.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use bitcoin::{Address, Amount, OutPoint, Txid};

use crate::{
    lightning::{swap::htlc_funding_feerate, ChannelId, ChannelState},
    lock_debug,
    maker::{
        api::MakerServer,
        error::MakerError,
        fund_channel::{await_spendable, run_hosted_swap, FUNDING_POLL_INTERVAL},
    },
    protocol::common_messages::ProtocolVersion,
    taker::{api::ConnectionType, SwapParams},
    utill::{fee_at_rate_sats, funding_tx_vsize},
    wallet::AddressType,
};

/// A maker error whose message is built at runtime.
///
/// [`MakerError::General`] holds a `&'static str`, so the message is leaked.
/// These are one-off operator commands, not a per-swap path.
fn general(message: String) -> MakerError {
    MakerError::General(message.leak())
}

/// How long the worker waits for the node's send to confirm in the maker's
/// wallet before giving up on swapping it in this pass.
///
/// The funds are the maker's own by then — the wait is for confirmations, not
/// for anyone's cooperation — so a worker that gives up leaves a spendable
/// coin behind and the operator can swap it with the taker client.
const WALLET_CONFIRM_WAIT: Duration = Duration::from_secs(3600);

/// How often the bridge thread checks whether the maker is stopping.
const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// What an operator can do about proceeds left in the node's on-chain
/// wallet. There is no command that sends from the node to an address, so the
/// only thing that spends a close this worker did not get to is a channel
/// open. Said plainly rather than left to be discovered from `ln-node`
/// showing a balance nothing will move.
const TRANSFER_REMEDY: &str = "and only ln-open-channel spends them until a send command exists";

/// Inputs the transfer's fee is budgeted over. The close output is one coin,
/// so one more covers a node that has to reach for a second.
const TRANSFER_FEE_INPUTS: usize = 2;

/// What the node must hold beyond the transfer so it can pay the transfer's
/// own fee.
///
/// The close credits the node, and the send that carries the proceeds to the
/// maker pays an on-chain fee out of that same balance. `headroom` is spent
/// in the maker's wallet on the swap's funding, so it covers nothing here.
/// Priced as the maker prices its own HTLC funding, over a vsize model that
/// upper-bounds the real shape, so the figure admission refuses on is the one
/// the send will really want.
fn transfer_fee_budget(maker: &Arc<MakerServer>) -> Result<Amount, MakerError> {
    let feerate = {
        let wallet = lock_debug!(maker.wallet.read())
            .map_err(|_| MakerError::General("Failed to lock wallet"))?;
        htlc_funding_feerate(&wallet.blockchain)
    };
    fee_at_rate_sats(funding_tx_vsize(TRANSFER_FEE_INPUTS), feerate)
        .map(Amount::from_sat)
        .ok_or(MakerError::General(
            "no usable feerate to budget the transfer's fee at",
        ))
}

/// Which channel to close, and how much of what comes back to swap.
#[derive(Debug, Clone)]
pub struct CloseIntoSwapRequest {
    /// The channel to close, by the node's own id for it.
    pub channel_id: String,
    /// Node id of the channel's counterparty.
    pub node_id: String,
    /// Satoshis the swap carries.
    pub swap_amount: Amount,
    /// Satoshis transferred on top of the swap amount, to pay for the swap's
    /// own funding transaction. The swap spends one coin — the transfer — so
    /// its fee comes out of that coin and nothing else; what the fee leaves
    /// over returns to the wallet as change.
    pub headroom: Amount,
    /// Makers to swap through, in route order. Named rather than discovered:
    /// the maker keeps no offer book of its own to choose from.
    pub makers: Vec<String>,
    /// How the swap client reaches the makers.
    pub connection_type: ConnectionType,
    /// Swap protocol to use for the route.
    pub protocol: ProtocolVersion,
}

/// What the operator is told when the close starts.
#[derive(Debug, Clone)]
pub struct CloseIntoSwapStarted {
    /// The maker wallet address the node sends the proceeds to. Also the
    /// handle for finishing by hand: a worker that dies after the transfer
    /// confirms leaves an ordinary coin on this address.
    pub address: String,
    /// What the swap is asked to carry.
    pub swap_amount: Amount,
}

/// Closes the channel on a worker and answers with where its proceeds land.
///
/// Everything that can be judged without waiting is judged here, so an
/// unnamed route, an unknown channel or an amount the channel cannot cover
/// reaches the operator in the reply rather than only in the log. The close
/// itself is the worker's: it is answered by the peer, and the two waits
/// after it are minutes to hours.
pub fn spawn_close_into_swap(
    maker: &Arc<MakerServer>,
    request: CloseIntoSwapRequest,
) -> Result<CloseIntoSwapStarted, MakerError> {
    if request.makers.is_empty() {
        return Err(MakerError::General(
            "name the makers to swap through: the maker discovers none of its own",
        ));
    }
    if request.swap_amount == Amount::ZERO {
        return Err(MakerError::General("name the amount to swap"));
    }
    // `Amount::add` panics on overflow in release builds too, and this runs
    // on the one thread that answers `ping` and `stop`.
    let transferred =
        request
            .swap_amount
            .checked_add(request.headroom)
            .ok_or(MakerError::General(
                "the swap and its headroom are more bitcoin than there is",
            ))?;
    let counterparty = request
        .node_id
        .parse()
        .map_err(|_| MakerError::General("node id"))?;
    let ln = maker
        .lightning
        .clone()
        .ok_or(MakerError::General("no Lightning backend configured"))?;

    // The channel is read before the close so the reply can say what it
    // holds: a close that cannot cover the swap is refused here rather than
    // leaving the worker to wait for a credit that never comes.
    let channel_id = ChannelId(request.channel_id.clone());
    let channels = ln.list_channels().map_err(|e| general(format!("{e:?}")))?;
    let channel = channels
        .iter()
        .find(|channel| {
            channel.user_channel_id == channel_id && channel.counterparty == counterparty
        })
        .ok_or_else(|| {
            general(format!(
                "no channel {} with {}",
                request.channel_id, request.node_id
            ))
        })?;
    if channel.state == ChannelState::Closed {
        return Err(general(format!(
            "channel {} is already closed",
            request.channel_id
        )));
    }
    // What the close returns, before it pays its own fee out of it. The fee
    // is the peer's and the node's to negotiate and is not known here, so a
    // request for everything the channel holds can still come up short: the
    // reply names what the channel holds so the operator can leave room.
    let returning = Amount::from_sat(channel.outbound_capacity_msat / 1000);
    // The node pays the transfer's fee out of what the close credits it, so a
    // request that asks for everything the channel holds passes every other
    // check and then strands the proceeds at the node — after the close, when
    // nothing can be undone and no command sends from there to an address.
    let transfer_fee = transfer_fee_budget(maker)?;
    let needed = transferred
        .checked_add(transfer_fee)
        .ok_or(MakerError::General(
            "the transfer and its fee are more bitcoin than there is",
        ))?;
    if returning < needed {
        return Err(general(format!(
            "channel {} holds {} on this side, less than the {} this asks the close to \
             return plus the {} the node needs to pay the transfer's own fee; the close \
             pays a fee of its own on top of that, so leave room for both",
            request.channel_id, returning, transferred, transfer_fee
        )));
    }

    // The maker's own address, not the node's: this is where the proceeds
    // stop being the node's and become a coin the swap can spend.
    let address = lock_debug!(maker.wallet.write())
        .map_err(|_| MakerError::General("Failed to lock wallet"))?
        .get_next_external_address(AddressType::P2TR)
        .map_err(MakerError::Wallet)?;
    // What the node holds before the close, so the worker can tell the close
    // output from whatever the node already had.
    let node_before = ln
        .balances()
        .map_err(|e| general(format!("{e:?}")))?
        .spendable_onchain;

    // The client holds a shutdown flag of its own, so that dropping it closes
    // its connections and not the maker's. Nothing propagates into it, so a
    // bridge thread carries the maker's stop across, and retires with the
    // worker either way.
    let client_shutdown = Arc::new(AtomicBool::new(false));
    let bridge_shutdown = client_shutdown.clone();
    let finished = Arc::new(AtomicBool::new(false));
    let bridge_finished = finished.clone();
    let bridge_maker = maker.clone();
    std::thread::spawn(move || {
        while !bridge_finished.load(Ordering::Relaxed) {
            if bridge_maker.shutdown.load(Ordering::Relaxed) {
                log::info!("close-channel: the maker is stopping, so is the swap");
                bridge_shutdown.store(true, Ordering::Relaxed);
                return;
            }
            std::thread::sleep(SHUTDOWN_POLL_INTERVAL);
        }
    });

    let worker_maker = maker.clone();
    let worker_address = address.clone();
    let swap_amount = request.swap_amount;
    // A drain asks what work is left by counting the swaps the maker serves,
    // and this one is served for nobody: without saying so, a `maker-cli
    // stop` arriving after the close would see an idle server and stop it
    // with the proceeds halfway through a swap.
    //
    // Taken before the thread exists, and before this call answers the
    // operator: a drain landing between the reply and the worker's first
    // instruction would otherwise count no work and stop a server that had
    // just promised to do some.
    let drain_work = maker.begin_owned_drain_work();
    std::thread::spawn(move || {
        let outcome = close_into_swap(
            &worker_maker,
            &request,
            counterparty,
            &worker_address,
            node_before,
            client_shutdown,
            drain_work.namer(),
        );
        finished.store(true, Ordering::Relaxed);
        match outcome {
            Ok(swap_id) => log::info!(
                "close-channel: channel {} closed and swap {} settled into the wallet",
                request.channel_id,
                swap_id
            ),
            Err(e) => log::error!("close-channel: {:?}", e),
        }
    });

    Ok(CloseIntoSwapStarted {
        address: address.to_string(),
        swap_amount,
    })
}

/// The worker's body: close, transfer, swap.
#[allow(clippy::too_many_arguments)]
fn close_into_swap(
    maker: &Arc<MakerServer>,
    request: &CloseIntoSwapRequest,
    counterparty: bitcoin::secp256k1::PublicKey,
    address: &Address,
    node_before: Amount,
    client_shutdown: Arc<AtomicBool>,
    announce_swap_id: crate::taker::api::SwapIdHook,
) -> Result<String, MakerError> {
    let ln = maker
        .lightning
        .clone()
        .ok_or(MakerError::General("no Lightning backend configured"))?;
    let channel_id = ChannelId(request.channel_id.clone());
    log::info!(
        "close-channel: closing {} with {} and swapping {} of it to {}",
        request.channel_id,
        request.node_id,
        request.swap_amount,
        address
    );
    // Cooperative: a force close locks its output behind the channel's CSV,
    // and the worker would be waiting days for a coin to swap.
    ln.close_channel(&channel_id, &counterparty, false)
        .map_err(|e| general(format!("{e:?}")))?;

    // The close output has to be spendable before the node can send it on,
    // which is the same condition a channel open waits for.
    let transferred =
        request
            .swap_amount
            .checked_add(request.headroom)
            .ok_or(MakerError::General(
                "the swap and its headroom are more bitcoin than there is",
            ))?;
    let awaited = node_before
        .checked_add(transferred)
        .ok_or(MakerError::General(
            "the node's balance and this close are more bitcoin than there is",
        ))?;
    await_spendable(
        maker,
        transferred,
        transferred,
        awaited,
        // No txid to name: closing answers with nothing, and a close
        // transaction the peer may have broadcast is not ours to look up. The
        // reading that follows is checked anyway — the node's send either
        // carries the money or fails for want of it, and the coin it makes is
        // then waited for by txid.
        None,
        "close-channel",
        TRANSFER_REMEDY,
    )?;

    // Attempted whatever the balance reads: the node's own fee is its to
    // choose, so a reading short of the budget can still carry the send. A
    // failure here is named for what it almost always is, because the close
    // has happened and the operator is owed the reason.
    let txid = ln
        .send_onchain(address, Some(transferred), None)
        .map_err(|e| {
            general(format!(
                "close-channel: the node would not send {} to {}: {:?}. The transfer pays \
             its own on-chain fee out of the node's balance, so a close that returned \
             only the transfer leaves nothing to pay it with; the proceeds are in the \
             node's on-chain wallet, {}",
                transferred, address, e, TRANSFER_REMEDY
            ))
        })?;
    log::info!(
        "close-channel: node sent {} to {} in {}",
        transferred,
        address,
        txid
    );

    // Named, not inferred: the wallet is the maker's and moves on its own as
    // it serves swaps, so a balance that rose by the right amount says
    // nothing about where the rise came from. This transaction is the only
    // thing the swap may spend, and waiting for it by txid is also what
    // proves the transfer confirmed rather than merely left the node.
    let proceeds = await_wallet_coin(maker, txid, transferred)?;

    let mut client =
        maker.swap_client(request.connection_type, client_shutdown, announce_swap_id)?;
    let mut params = SwapParams::new(request.protocol, request.swap_amount, request.makers.len());
    params.preferred_makers = Some(request.makers.clone());
    // The point of the whole job: the swap spends the channel's proceeds and
    // not some other coin of the same size. Left to pick by amount, the
    // planner would leave the close output sitting in the wallet, where the
    // peer could still follow it the next time it was spent.
    params.manually_selected_outpoints = Some(vec![proceeds]);
    // One coin funds one transaction, so asking for splits would ask for
    // inputs this swap is not allowed to use.
    params.tx_count = 1;
    // No payment address: this swap pays nobody but the maker, and its last
    // incoming swapcoin is swept into the same wallet the coin came from.
    run_hosted_swap(&mut client, params, "close-channel")
}

/// Waits until `txid` has confirmed in the maker's wallet with at least
/// `amount` on the address the node was told to send to, and answers with
/// that coin.
///
/// The outpoint is read from the wallet rather than assumed, because the swap
/// is pinned to it: the node chooses the output order, and a transfer whose
/// change came first would otherwise put the wrong coin in the swap.
///
/// The wallet is synced each pass, because nothing else is watching for this
/// transaction: the maker's own sync runs on its own schedule, and the swap
/// cannot plan around a coin the wallet has not seen.
fn await_wallet_coin(
    maker: &Arc<MakerServer>,
    txid: Txid,
    amount: Amount,
) -> Result<OutPoint, MakerError> {
    let deadline = Instant::now() + WALLET_CONFIRM_WAIT;
    loop {
        if maker.shutdown.load(Ordering::Relaxed) {
            return Err(MakerError::General(
                "the maker stopped before the transfer confirmed",
            ));
        }
        {
            let mut wallet = lock_debug!(maker.wallet.write())
                .map_err(|_| MakerError::General("Failed to lock wallet"))?;
            if let Err(e) = wallet.sync_and_save(&maker.shutdown) {
                // A sync that fails is not the transfer failing: the next
                // pass asks again, and the deadline is what gives up.
                log::warn!(
                    "close-channel: wallet sync while waiting for {}: {:?}",
                    txid,
                    e
                );
            }
            let confirmed = wallet
                .list_descriptor_utxo_spend_info()
                .iter()
                .find(|(utxo, _)| {
                    utxo.txid == txid && utxo.confirmations > 0 && utxo.amount >= amount
                })
                .map(|(utxo, _)| OutPoint::new(utxo.txid, utxo.vout));
            if let Some(proceeds) = confirmed {
                log::info!(
                    "close-channel: {} confirmed in the wallet as {}",
                    txid,
                    proceeds
                );
                return Ok(proceeds);
            }
        }
        if Instant::now() >= deadline {
            return Err(general(format!(
                "{} did not confirm in the wallet within {:?}; it is an ordinary coin once it \
                 does, and `taker` swaps it",
                txid, WALLET_CONFIRM_WAIT
            )));
        }
        std::thread::sleep(FUNDING_POLL_INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maker::api::tests::compat_test_maker;

    fn request(channel_id: &str, node_id: &str) -> CloseIntoSwapRequest {
        CloseIntoSwapRequest {
            channel_id: channel_id.to_string(),
            node_id: node_id.to_string(),
            swap_amount: Amount::from_sat(300_000),
            headroom: Amount::from_sat(10_000),
            makers: vec!["maker.onion:6102".to_string()],
            connection_type: ConnectionType::Clearnet,
            protocol: ProtocolVersion::Taproot,
        }
    }

    /// Everything the operator can be told without waiting is in the reply:
    /// the worker is minutes long, and a request it could never serve must
    /// not be answered with an address and then silence.
    #[test]
    fn a_close_that_cannot_be_served_is_refused_before_the_worker() {
        let dir = tempfile::tempdir().unwrap();
        let node_id = "02".repeat(33);
        let maker = compat_test_maker(dir.path(), Vec::new());

        let no_makers = spawn_close_into_swap(
            &maker,
            CloseIntoSwapRequest {
                makers: Vec::new(),
                ..request("channel-1", &node_id)
            },
        )
        .unwrap_err();
        assert!(
            format!("{:?}", no_makers).contains("makers"),
            "{:?}",
            no_makers
        );

        let nothing = spawn_close_into_swap(
            &maker,
            CloseIntoSwapRequest {
                swap_amount: Amount::ZERO,
                ..request("channel-1", &node_id)
            },
        )
        .unwrap_err();
        assert!(
            format!("{:?}", nothing).contains("amount to swap"),
            "{:?}",
            nothing
        );

        // Checked before the node is asked for anything, so an amount that
        // cannot be transferred is refused rather than added up.
        let overflow = spawn_close_into_swap(
            &maker,
            CloseIntoSwapRequest {
                swap_amount: Amount::from_sat(u64::MAX),
                headroom: Amount::from_sat(10_000),
                ..request("channel-1", &node_id)
            },
        )
        .unwrap_err();
        assert!(
            format!("{:?}", overflow).contains("more bitcoin than there is"),
            "{:?}",
            overflow
        );

        let bad_id = spawn_close_into_swap(&maker, request("channel-1", "not-a-node")).unwrap_err();
        assert!(format!("{:?}", bad_id).contains("node id"), "{:?}", bad_id);

        // This maker has no node, which the reply must say rather than
        // leaving the operator to wonder where the close went.
        let no_node = spawn_close_into_swap(&maker, request("channel-1", &node_id)).unwrap_err();
        assert!(
            format!("{:?}", no_node).contains("no Lightning backend"),
            "{:?}",
            no_node
        );
    }

    /// A channel that returns the transfer and not a satoshi more is refused.
    ///
    /// The node pays the transfer's fee out of what the close credits it, so
    /// admitting this closes the channel and then strands the proceeds: the
    /// wait sees a credit below what the send needs, or the send itself is
    /// refused for the fee. Either way the channel is gone and no command
    /// sends from the node to an address.
    #[cfg(feature = "integration-test")]
    #[test]
    fn a_close_leaving_nothing_for_the_transfers_fee_is_refused() {
        use crate::{
            lightning::{LightningBackend, MockLightningBackend, OpenChannelRequest},
            maker::api::tests::compat_test_maker_with_node,
        };

        let dir = tempfile::tempdir().unwrap();
        let (node, peer) = MockLightningBackend::new_pair();
        let maker = compat_test_maker_with_node(dir.path(), node.clone());
        let peer_id = peer.node_info().unwrap().node_id;

        // Exactly the swap and its headroom: everything the request asks the
        // close to return, with nothing left to carry it across.
        let capacity = Amount::from_sat(310_000);
        node.set_onchain_balance(capacity);
        let channel = node
            .open_channel(OpenChannelRequest {
                node_pubkey: peer_id,
                address: "127.0.0.1:19735".to_string(),
                channel_amount: capacity,
                push_to_counterparty_msat: None,
                announce_channel: false,
            })
            .unwrap();

        let refused =
            spawn_close_into_swap(&maker, request(&channel.0, &peer_id.to_string())).unwrap_err();
        let message = format!("{:?}", refused);
        assert!(message.contains("transfer's own fee"), "{}", message);
        // Refused before anything irreversible: the channel is still open.
        assert!(
            node.list_channels()
                .unwrap()
                .iter()
                .all(|c| c.state != ChannelState::Closed),
            "the close must not have been attempted"
        );
    }

    /// The channel is read before the close, so a channel the node does not
    /// have, or one too small for what was asked, is refused in the reply
    /// instead of leaving the worker waiting for a credit that never comes.
    ///
    /// Attaching a node to a test server is itself behind `integration-test`.
    #[cfg(feature = "integration-test")]
    #[test]
    fn a_channel_that_cannot_cover_the_swap_is_refused() {
        use crate::{
            lightning::{LightningBackend, MockLightningBackend, OpenChannelRequest},
            maker::api::tests::compat_test_maker_with_node,
        };

        let dir = tempfile::tempdir().unwrap();
        let (node, peer) = MockLightningBackend::new_pair();
        let maker = compat_test_maker_with_node(dir.path(), node.clone());
        let peer_id = peer.node_info().unwrap().node_id;

        let unknown =
            spawn_close_into_swap(&maker, request("no-such-channel", &peer_id.to_string()))
                .unwrap_err();
        assert!(
            format!("{:?}", unknown).contains("no channel"),
            "{:?}",
            unknown
        );

        let capacity = Amount::from_sat(250_000);
        node.set_onchain_balance(capacity);
        let channel = node
            .open_channel(OpenChannelRequest {
                node_pubkey: peer_id,
                address: "127.0.0.1:19735".to_string(),
                channel_amount: capacity,
                push_to_counterparty_msat: None,
                announce_channel: false,
            })
            .unwrap();

        // 300,000 asked for out of a 250,000 channel: the close cannot return
        // it, and the worker would wait out its whole deadline finding out.
        let too_small =
            spawn_close_into_swap(&maker, request(&channel.0, &peer_id.to_string())).unwrap_err();
        assert!(
            format!("{:?}", too_small).contains("less than"),
            "{:?}",
            too_small
        );
    }
}
