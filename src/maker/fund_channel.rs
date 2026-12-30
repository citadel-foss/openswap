//! Funding a Lightning channel with a swap of the maker's own.
//!
//! A maker's coins are its swap counterparties' coins too: each one knows the
//! output it handed over. Opening a channel straight from them ties the
//! channel to that swap for whoever was on the other side of it. So the maker
//! swaps first, and has the swap pay the node directly.
//!
//! PaySwap does that in one step. A swap with a payment address settles its
//! final incoming swapcoin to that address for an exact amount, so the address
//! the node hands out is where the route ends: no sweep to the maker's wallet,
//! no second transaction, and the output the channel is funded from is the
//! swap's own. What the last maker in the route sees is a payment to an
//! address, which it can tie to the channel once that channel opens; what it
//! cannot see is a coin it once held.
//!
//! The swap runs on the maker's wallet through `Taker::from_parts`, not on a
//! wallet of its own, since the coins have to be the maker's. Everything the
//! swap client needs besides that wallet it gets fresh: its own watcher, its
//! own offer service, its own backend connections and its own shutdown flag,
//! because dropping it trips that flag and shuts those down, and the maker's
//! must outlive the swap.
//!
//! The makers are named, not discovered, but naming them is not the same as
//! knowing what they charge: the route is priced from each one's offer, which
//! the client polls for and verifies the fidelity proof of. That is the offer
//! service's work, so the client runs one even though it selects no maker
//! from the book it fills.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use bitcoin::Amount;

use crate::{
    lightning::{ChannelId, OpenChannelRequest},
    maker::{api::MakerServer, error::MakerError},
    protocol::common_messages::ProtocolVersion,
    taker::{
        api::{ConnectionType, TakerParts},
        error::TakerError,
        offers::OfferBookHandle,
        SwapParams, Taker, TakerInitConfig,
    },
    wallet::blockchain::{BackendConnector, Blockchain},
};

/// A maker error whose message is built at runtime.
///
/// [`MakerError::General`] holds a `&'static str`, so the message is leaked,
/// as the contract checks in `legacy_verification` already do. These are
/// one-off operator commands, not a per-swap path.
fn general(message: String) -> MakerError {
    MakerError::General(message.leak())
}

/// Where the swap client keeps the little state of its own it has: the offer
/// book its polls fill, and the taker config it derives.
///
/// Beside the maker's own directory, not inside it, because
/// [`blocklist_path`](crate::blocklist::blocklist_path) resolves the
/// blocklist in the *parent* of a role's data directory — that is how the
/// list is shared between roles. A client one level deeper would look for it
/// in the maker's directory instead, find nothing, and screen funding
/// against an empty list while faithfully carrying `check_blocklist: true`.
const SWAP_CLIENT_DIR: &str = "swap-client";

/// How long to wait for the swap's payment to become spendable at the node
/// before giving up on opening the channel in this pass.
///
/// The funds are the maker's own either way: they are in its node's on-chain
/// wallet, and `ln-open-channel` opens the channel by hand afterwards. This
/// bound is what stops the worker from waiting on a confirmation forever.
const FUNDING_CONFIRM_WAIT: Duration = Duration::from_secs(1800);

/// How often to ask the node whether the payment has become spendable.
///
/// Public so a test can wait out a few of these and show the open did not
/// happen in that window.
pub const FUNDING_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// How often the bridge thread checks whether the maker is stopping.
const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Lightning backend calls a swap-starting command makes before it replies.
///
/// Funding asks for an address and then for the node's balance; closing asks
/// for the channel list and then for the balance. Each call is allowed a
/// backend timeout of its own, and `maker-cli` sizes the reply budget for
/// these commands from this count: a third call added to either preflight
/// without raising the budget would have the CLI give up on a request the
/// daemon went on to accept. `the_reply_costs_the_backend_calls_the_budget_allows_for`
/// holds each command to it.
pub const PREFLIGHT_BACKEND_CALLS: u64 = 2;

/// What to swap for, and the channel to open with it.
#[derive(Debug, Clone)]
pub struct FundChannelRequest {
    /// Node id of the peer to open the channel with.
    pub node_id: String,
    /// The peer's network address, `host:port`.
    pub peer_address: String,
    /// The channel's capacity.
    pub capacity: Amount,
    /// Swapped on top of the capacity, to pay for the funding transaction and
    /// the node's anchor reserve. Whatever is left over stays in the node's
    /// on-chain wallet.
    pub headroom: Amount,
    /// Makers to swap through, in route order. Named rather than discovered:
    /// the maker keeps no offer book of its own to choose from.
    pub makers: Vec<String>,
    /// Millisatoshis to push to the peer at open time.
    pub push_msat: Option<u64>,
    /// Whether to announce the channel.
    pub announce: bool,
    /// How the swap client reaches the makers.
    pub connection_type: ConnectionType,
    /// Swap protocol to use for the route.
    pub protocol: ProtocolVersion,
}

impl MakerServer {
    /// The swap client's configuration, derived from the maker's own.
    ///
    /// The password is left out: the wallet is already open and handed over,
    /// so nothing here opens one. The LDK settings are left out too — the
    /// swap funds a channel, it does not route over one.
    pub(crate) fn swap_client_config(&self, connection_type: ConnectionType) -> TakerInitConfig {
        TakerInitConfig {
            data_dir: Some(
                self.config
                    .data_dir
                    .parent()
                    .unwrap_or(&self.config.data_dir)
                    .join(SWAP_CLIENT_DIR),
            ),
            backend: self.config.backend.clone(),
            wallet_name: self.config.wallet_name.clone(),
            control_port: Some(self.config.control_port),
            tor_auth_password: Some(self.config.tor_auth_password.clone()),
            socks_port: self.config.socks_port,
            check_blocklist: Some(self.config.check_blocklist),
            password: None,
            connection_type,
            // Nothing here opens a Tor circuit at construction; the swap's own
            // connections fail loudly if the proxy is not there.
            check_tor: false,
            nostr_relays: self.config.nostr_relays.clone(),
            ldk_server_url: None,
            ldk_api_key_path: None,
            ldk_tls_cert_path: None,
        }
    }

    /// A swap client over the maker's wallet, stopped by `shutdown`.
    ///
    /// Dropping the client trips that flag, which closes the backend
    /// connections built from it and stops the offer service; the maker's own
    /// flag is never handed over, so its connections survive the swap. The
    /// caller owns the flag because this connects to the backend as it
    /// builds, which on a stalled server takes longer than an operator will
    /// wait: whoever can cancel it must be watching first.
    pub(crate) fn swap_client(
        &self,
        connection_type: ConnectionType,
        shutdown: Arc<AtomicBool>,
        announce_swap_id: crate::taker::api::SwapIdHook,
    ) -> Result<Taker, MakerError> {
        let config = self.swap_client_config(connection_type);
        let data_dir = config
            .data_dir
            .clone()
            .ok_or_else(|| MakerError::General("swap client without a data directory"))?;
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| general(format!("swap client directory: {e}")))?;
        // Its own watcher: the maker's is shut down when its owner drops, and
        // the swap client's drop must not reach it.
        let (watch_service, registry, initial_sync) =
            Taker::init_watch_service(&config, &self.config.backend, shutdown.clone())
                .map_err(|e| general(format!("{e:?}")))?;
        let offerbook =
            OfferBookHandle::load_or_create(&data_dir).map_err(|e| general(format!("{e:?}")))?;
        let backend = BackendConnector::new(self.config.backend.clone(), shutdown.clone());
        // A named route still needs the offer it is priced from: the makers
        // are not discovered, so nothing has filled the book, and the route
        // solver polls each of them for a fidelity-proved offer. That poll is
        // this service's, so the client gets one of its own.
        let offer_sync_handle = Taker::init_offer_sync(
            &offerbook,
            registry,
            config.socks_port,
            Arc::new(backend.connect().map_err(|e| general(format!("{e:?}")))?),
            initial_sync,
            shutdown.clone(),
        )
        .map_err(|e| general(format!("{e:?}")))?;
        let client = Taker::from_parts(
            config,
            // The maker's `require_features` are what it demands of takers,
            // which says nothing about what this swap must pin.
            Vec::new(),
            TakerParts {
                wallet: self.wallet.clone(),
                // Confirmed against the wallet when the server started.
                network: self.config.network,
                // The maker's wallet: its own swaps are in there, live, and
                // this client's recovery must leave them to it.
                shared_wallet: true,
                backend,
                shutdown: shutdown.clone(),
                watch_service,
                offerbook,
                offer_sync_handle,
                #[cfg(feature = "lightning")]
                lightning: None,
                announce_swap_id: Some(announce_swap_id),
            },
        );
        Ok(client)
    }
}

/// What the operator is told when the swap starts: where its payment will
/// land, and how much is on its way there.
#[derive(Debug, Clone)]
pub struct FundChannelStarted {
    /// The node's on-chain address the swap pays.
    pub funding_address: String,
    /// Capacity plus headroom: what the route is asked to deliver.
    pub swap_amount: Amount,
}

/// Starts the swap on a worker and answers with where its payment will land.
///
/// What can be judged without opening a connection is judged here, so an
/// unnamed route, an unparseable node id, an amount that does not add up or
/// a maker with no node reaches the operator in the reply rather than only
/// in the log. Everything that waits on something else is the worker's: the
/// maker answers `ping` and `stop` on one RPC thread, and the swap client
/// connects to the backend as it is built, which a stalled server can hold
/// past the reply deadline the CLI gives this command.
///
/// The address in the reply is also the handle for finishing the job by
/// hand: a worker that dies after the swap settles leaves the funds in the
/// node's on-chain wallet, where `ln-node` shows them and `ln-open-channel`
/// spends them.
pub fn spawn_fund_channel(
    maker: &Arc<MakerServer>,
    request: FundChannelRequest,
) -> Result<FundChannelStarted, MakerError> {
    if request.makers.is_empty() {
        return Err(MakerError::General(
            "name the makers to swap through: the maker discovers none of its own",
        ));
    }
    let node_pubkey = request
        .node_id
        .parse()
        .map_err(|_| MakerError::General("node id"))?;
    // `Amount::add` panics on overflow in release builds too, and this runs
    // on the one thread that answers `ping` and `stop`.
    let swap_amount = request
        .capacity
        .checked_add(request.headroom)
        .ok_or(MakerError::General(
            "the capacity and its headroom are more bitcoin than there is",
        ))?;
    // A push the capacity cannot cover is refused by the node at open time,
    // which is after the swap has already paid it: the funds then sit in the
    // node's on-chain wallet for `ln-open-channel` to spend by hand. Only the
    // inputs checked here are saved from that — the node has its own reasons
    // to refuse an open, and those still arrive after the swap.
    if let Some(push_msat) = request.push_msat {
        // A capacity whose millisatoshis overflow is larger than any push.
        if request
            .capacity
            .to_sat()
            .checked_mul(1000)
            .is_some_and(|capacity_msat| push_msat > capacity_msat)
        {
            return Err(MakerError::General(
                "the push is more than the channel's whole capacity",
            ));
        }
    }
    let ln = maker
        .lightning
        .clone()
        .ok_or(MakerError::General("no Lightning backend configured"))?;
    let funding_address = ln
        .new_onchain_address()
        .map_err(|e| general(format!("{e:?}")))?;
    // What the node holds before the swap pays it. The wait for the payment
    // is a wait for this to rise by the whole amount: a node that already
    // held the capacity would otherwise satisfy a bare `>= capacity` check
    // straight away, and the open would then draw on a balance with nothing
    // left for its own fee.
    let spendable_before = ln
        .balances()
        .map_err(|e| general(format!("{e:?}")))?
        .spendable_onchain;
    let awaited = spendable_before
        .checked_add(swap_amount)
        .ok_or(MakerError::General(
            "the node's balance and this swap are more bitcoin than there is",
        ))?;

    // The client holds a shutdown flag of its own, so that dropping it closes
    // its connections and not the maker's. Nothing propagates into it, and the
    // swap it is running does not return to check: this hands `maker-cli stop`
    // a way in, and retires once the worker is done either way. It is watching
    // before the client is built, because building one connects.
    let client_shutdown = Arc::new(AtomicBool::new(false));
    let bridge_shutdown = client_shutdown.clone();
    let finished = Arc::new(AtomicBool::new(false));
    let bridge_finished = finished.clone();
    let bridge_maker = maker.clone();
    std::thread::spawn(move || {
        while !bridge_finished.load(Ordering::Relaxed) {
            if bridge_maker.shutdown.load(Ordering::Relaxed) {
                log::info!("fund-channel: the maker is stopping, so is the swap");
                bridge_shutdown.store(true, Ordering::Relaxed);
                return;
            }
            std::thread::sleep(SHUTDOWN_POLL_INTERVAL);
        }
    });

    let worker_maker = maker.clone();
    let worker_address = funding_address.clone();
    // A drain asks what work is left by counting the swaps the maker serves,
    // and this one is served for nobody: without saying so, a `maker-cli
    // stop` arriving after the funding is broadcast would see an idle server
    // and stop it mid-swap.
    //
    // Taken before the thread exists, and before this call answers the
    // operator: a drain landing between the reply and the worker's first
    // instruction would otherwise count no work and stop a server that had
    // just promised to do some.
    let drain_work = maker.begin_owned_drain_work();
    std::thread::spawn(move || {
        let outcome = worker_maker
            // The guard's hook names the swap as soon as it has an id, which
            // is inside `prepare_swap`, before negotiation sends it out.
            .swap_client(request.connection_type, client_shutdown, drain_work.namer())
            .and_then(|client| {
                fund_channel_with_swap(
                    &worker_maker,
                    client,
                    node_pubkey,
                    &worker_address,
                    &request,
                    swap_amount,
                    awaited,
                )
            });
        finished.store(true, Ordering::Relaxed);
        match outcome {
            Ok(channel) => log::info!(
                "fund-channel: channel {} opening with {}",
                channel,
                request.node_id
            ),
            Err(e) => log::error!(
                "fund-channel: {:?}; anything the swap delivered is in the node's \
                 on-chain wallet, and ln-open-channel can still spend it",
                e
            ),
        }
    });

    Ok(FundChannelStarted {
        funding_address: funding_address.to_string(),
        swap_amount,
    })
}

/// Swaps to `funding_address` and opens the channel with what arrives.
///
/// The worker's body: minutes long from end to end, and longer than that
/// when a failed swap leaves a refund to wait out.
fn fund_channel_with_swap(
    maker: &Arc<MakerServer>,
    mut client: Taker,
    node_pubkey: bitcoin::secp256k1::PublicKey,
    funding_address: &bitcoin::Address,
    request: &FundChannelRequest,
    swap_amount: Amount,
    awaited: Amount,
) -> Result<ChannelId, MakerError> {
    log::info!(
        "fund-channel: swapping {} to {} for a {} channel with {}",
        swap_amount,
        funding_address,
        request.capacity,
        request.node_id
    );
    let mut params = SwapParams::new(request.protocol, swap_amount, request.makers.len());
    params.preferred_makers = Some(request.makers.clone());
    params.payment_address = Some(funding_address.as_unchecked().clone());
    let swap_id = run_hosted_swap(&mut client, params, "fund-channel")?;
    log::info!("fund-channel: the swap settled to {}", funding_address);
    // Which transaction paid, read before the client goes and takes its view
    // of the wallet's swapcoins with it. This is what the wait identifies the
    // payment by; without it the wait is left inferring one from a balance.
    let payment = settlement_txid(
        client.get_wallet(),
        &swap_id,
        funding_address.script_pubkey().as_script(),
    );
    if payment.is_none() {
        log::warn!(
            "fund-channel: swap {} settled but its payment transaction is not in the wallet; \
             the wait falls back to reading the node's balance",
            swap_id
        );
    }
    // Its connections close with it, and the channel open is the node's work.
    drop(client);

    let ln = maker
        .lightning
        .clone()
        .ok_or(MakerError::General("no Lightning backend configured"))?;
    await_spendable(
        maker,
        request.capacity,
        swap_amount,
        awaited,
        payment,
        "fund-channel",
        "and ln-open-channel can spend them",
    )?;
    ln.open_channel(OpenChannelRequest {
        node_pubkey,
        address: request.peer_address.clone(),
        channel_amount: request.capacity,
        push_to_counterparty_msat: request.push_msat,
        announce_channel: request.announce,
    })
    .map_err(|e| general(format!("{e:?}")))
}

/// Runs one swap on a hosted client, start to finish, and answers with its id.
///
/// `label` names the operator command in the log, since the swap is one step
/// of a longer job and the lines around it are that job's.
///
/// A swap that fails after its funding is broadcast hands itself to recovery,
/// which leaves a loop running on this client — and dropping the client stops
/// that loop. Nothing else would take the contracts over: the maker's own idle
/// recovery reads the swaps it is serving, and this one is not among them. So
/// the worker waits the recovery out, which for a refund means waiting out its
/// timelock.
pub(crate) fn run_hosted_swap(
    client: &mut Taker,
    params: SwapParams,
    label: &str,
) -> Result<String, MakerError> {
    let summary = client
        .prepare_swap(params)
        .map_err(|e| general(format!("{e:?}")))?;
    log::info!(
        "{}: swap {} prepared, sending {}",
        label,
        summary.swap_id,
        summary.send_amount
    );
    if let Err(e) = client.start_swap(&summary.swap_id) {
        log::error!(
            "{}: swap {} failed: {:?}; waiting out its recovery",
            label,
            summary.swap_id,
            e
        );
        // That handover can fail before the loop exists — a wallet that will
        // not save, a poisoned lock — and then nothing is resolving the
        // contracts at all. The worker is the last thing that can, so it
        // asks again rather than return on the first refusal. It names the
        // swap: this wallet is the maker's, so the swaps beside this one are
        // the maker's live ones, and a recovery loop pointed at one of those
        // would force it on-chain. A swap that failed before it funded is
        // gone from the wallet by now and so has nothing to recover, which is
        // the right answer for it.
        if !client.recovery_in_progress() {
            match client.recover_swap(&summary.swap_id) {
                Ok(()) => log::info!("{}: swap {}: recovery restarted", label, summary.swap_id),
                Err(TakerError::NothingToRecover) => log::info!(
                    "{}: swap {} funded nothing, so leaves nothing to recover",
                    label,
                    summary.swap_id
                ),
                Err(again) => log::error!(
                    "{}: swap {}: recovery would not start, {:?}; `taker recover` on this wallet \
                     is what finishes its contracts",
                    label,
                    summary.swap_id,
                    again
                ),
            }
        }
        client.wait_for_recovery();
        return Err(general(format!(
            "swap {} failed: {:?}; its recovery {}",
            summary.swap_id,
            e,
            if swap_resolved(client.get_wallet(), &summary.swap_id) {
                "resolved every contract"
            } else {
                "left contracts unresolved, and `taker recover` on this wallet is what \
                 finishes them"
            }
        )));
    }
    Ok(summary.swap_id)
}

/// The transaction that pays this swap's payment address, if the wallet still
/// holds the swapcoin it settles.
///
/// A PaySwap's last incoming swapcoin is spent straight to the receiver, and
/// the taker builds and signs that spend itself, so its txid is in the wallet
/// rather than only on the wire. Read while the swap is fresh: the coin is
/// pruned once its settlement is buried.
fn settlement_txid(
    wallet: &std::sync::RwLock<crate::wallet::Wallet>,
    swap_id: &str,
    paying: &bitcoin::Script,
) -> Option<bitcoin::Txid> {
    let wallet = wallet
        .read()
        .inspect_err(|e| log::error!("fund-channel: wallet lock poisoned reading settlement: {e}"))
        .ok()?;
    wallet.settlement_txid_paying(swap_id, paying)
}

/// Whether `swap_id` has no unresolved contracts left in the wallet.
///
/// Asking the wallet whether *anything* is unresolved would answer for the
/// maker's own swaps as well, which share it and are none of this swap's
/// business: a maker serving one would make every funding swap report
/// contracts it never had.
fn swap_resolved(wallet: &std::sync::RwLock<crate::wallet::Wallet>, swap_id: &str) -> bool {
    match wallet.read() {
        Ok(wallet) => !wallet.onchain_swap_ids().contains(swap_id),
        Err(e) => {
            log::error!("fund-channel: wallet lock poisoned reading recovery state: {e}");
            false
        }
    }
}

/// Waits until the node holds `capacity` as spendable, credited by this job.
///
/// Written for the funding swap's payment; the close-into-swap worker waits
/// the same way for the close output, whose credit arrives the same way and
/// has to clear the same anchor reserve before it can be sent on.
///
/// Two things have to hold, and neither on its own is enough. The node must
/// count at least `capacity` as spendable — its own definition settles that:
/// `spendable_onchain` is confirmed funds less the anchor-channel reserve,
/// which is exactly what a channel open draws on, so polling it needs no
/// guess at a confirmation count. And this job's own payment must have
/// arrived, or a node that already held the capacity would satisfy the first
/// condition the moment the swap ended, before it had seen the payment, and
/// open the channel with nothing set aside for its own fee.
///
/// The credit shows in the balance: reaching `awaited` — what the node held
/// before plus everything the payment brings — or rising by `swap_amount`
/// above the lowest balance seen while waiting, which is what covers a node
/// spending in the meantime. Only the node's own books answer whether the
/// node has the money, so there is nothing else to read for that.
///
/// `payment` is this job's payment transaction, and it is what the balance is
/// allowed to be read as that payment's credit: a deposit from anywhere else
/// can raise a balance by the right amount, so before this transaction is on
/// the chain, whatever raised the balance was not it. The node has no API for
/// "have you credited this transaction", which is the one thing that would
/// settle the rest: a payment the node credited before the wait began, from a
/// node that has also spent elsewhere, leaves nothing in the balance to see
/// and waits out the deadline. The funds are the maker's throughout, and
/// `ln-open-channel` finishes the job by hand.
///
/// The open that follows is attempted once. A failed open is not retried
/// here, because a reply that never arrived is not the same as an open that
/// did not happen: the funds are in the node's wallet either way, and
/// `ln-open-channel` finishes the job under an operator's eye rather than
/// risking a second channel.
pub(crate) fn await_spendable(
    maker: &Arc<MakerServer>,
    capacity: Amount,
    swap_amount: Amount,
    awaited: Amount,
    payment: Option<bitcoin::Txid>,
    job: &str,
    remedy: &str,
) -> Result<(), MakerError> {
    let ln = maker
        .lightning
        .as_ref()
        .ok_or(MakerError::General("no Lightning backend configured"))?;
    // One connection for the whole wait: the payment is asked after only
    // while it is unconfirmed, but that can be every pass.
    let chain = match payment {
        Some(_) => Some(maker.backend.connect().map_err(MakerError::Wallet)?),
        None => None,
    };
    let deadline = Instant::now() + FUNDING_CONFIRM_WAIT;
    let mut floor: Option<Amount> = None;
    let mut last = None;
    let mut arrived = false;
    while Instant::now() < deadline && !maker.shutdown.load(Ordering::Relaxed) {
        let spendable = match ln.balances() {
            Ok(balances) => balances.spendable_onchain,
            // A failed read is not an answer of zero: reading it that way
            // would lower `floor` and fake a rise. The node may be briefly
            // down, and the wait is deadline-bound, so ask again.
            Err(e) => {
                log::warn!("{}: reading the node's balance: {:?}", job, e);
                std::thread::sleep(FUNDING_POLL_INTERVAL);
                continue;
            }
        };
        let floor = {
            let seen = floor.get_or_insert(spendable);
            *seen = (*seen).min(spendable);
            *seen
        };
        // What the node's own books say it has been credited. Read either
        // way, because this is the only thing that answers whether the *node*
        // has the money, rather than whether the money exists.
        let risen = spendable.checked_sub(floor).unwrap_or(Amount::ZERO);
        let shows = spendable >= awaited || risen >= swap_amount;
        let credited = match (&chain, payment) {
            // Named: the balance may only be read as this payment's credit
            // once this payment is on the chain. A deposit from anywhere else
            // can raise a balance by the right amount, and before this
            // transaction confirms it is not what raised it.
            (Some(chain), Some(txid)) => {
                if !arrived {
                    match chain.tx_block_height(&txid) {
                        Ok(height) => arrived = height.is_some(),
                        // A failed query says nothing either way, so it is not
                        // an answer of "no": the next pass asks again.
                        Err(e) => log::warn!("{}: asking about {}: {:?}", job, txid, e),
                    }
                }
                arrived && shows
            }
            // Unnamed: the balance is all there is to read.
            _ => shows,
        };
        if spendable >= capacity && credited {
            return Ok(());
        }
        if last != Some(spendable) {
            log::info!(
                "{}: node holds {} spendable, needs {} and this job's {}",
                job,
                spendable,
                capacity,
                swap_amount
            );
            last = Some(spendable);
        }
        std::thread::sleep(FUNDING_POLL_INTERVAL);
    }
    Err(general(format!(
        "{}: the credit did not become spendable at the node in time; the funds are in its \
         on-chain wallet, {}",
        job, remedy
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maker::api::tests::compat_test_maker;

    /// `maker-cli` waits for these commands by the call count above, so the
    /// count has to be what the preflight really costs. Counted against a
    /// request refused after both calls and before any worker starts: a third
    /// call added here shows up as a count the budget does not cover.
    #[cfg(feature = "integration-test")]
    #[test]
    fn the_reply_costs_the_backend_calls_the_budget_allows_for() {
        use crate::{
            lightning::MockLightningBackend,
            maker::{
                api::tests::compat_test_maker_with_node,
                close_channel::{spawn_close_into_swap, CloseIntoSwapRequest},
            },
        };

        let dir = tempfile::tempdir().unwrap();
        let (node, peer) = MockLightningBackend::new_pair();
        let maker = compat_test_maker_with_node(dir.path(), node.clone());
        let peer_id = crate::lightning::LightningBackend::node_info(&*peer)
            .unwrap()
            .node_id;
        // The peer's own `node_info` is not this maker's node answering.
        let before = node.calls();

        // A balance this large makes `awaited` overflow, which is checked
        // after both preflight calls: the request is refused with no worker
        // behind it, so the count is the reply's alone.
        node.set_onchain_balance(Amount::from_sat(u64::MAX - 1_000));
        let refused = spawn_fund_channel(
            &maker,
            FundChannelRequest {
                node_id: peer_id.to_string(),
                peer_address: "127.0.0.1:9735".to_string(),
                capacity: Amount::from_sat(2_000),
                headroom: Amount::from_sat(10),
                makers: vec!["maker.onion:6102".to_string()],
                push_msat: None,
                announce: false,
                connection_type: ConnectionType::Clearnet,
                protocol: ProtocolVersion::Taproot,
            },
        )
        .unwrap_err();
        assert!(
            format!("{:?}", refused).contains("more bitcoin than there is"),
            "{:?}",
            refused
        );
        assert_eq!(
            node.calls() - before,
            PREFLIGHT_BACKEND_CALLS as usize,
            "ln-fund-channel answers after {} backend calls; the CLI budget allows for {}",
            node.calls() - before,
            PREFLIGHT_BACKEND_CALLS
        );

        // Closing pays the same price: the channel list, then the balance.
        let before = node.calls();
        let refused = spawn_close_into_swap(
            &maker,
            CloseIntoSwapRequest {
                channel_id: "no-such-channel".to_string(),
                node_id: peer_id.to_string(),
                swap_amount: Amount::from_sat(300_000),
                headroom: Amount::from_sat(10_000),
                makers: vec!["maker.onion:6102".to_string()],
                connection_type: ConnectionType::Clearnet,
                protocol: ProtocolVersion::Taproot,
            },
        )
        .unwrap_err();
        assert!(
            format!("{:?}", refused).contains("no channel"),
            "{:?}",
            refused
        );
        // One call here, not two: an unknown channel is refused before the
        // balance is asked for, which is under the budget, not over it.
        assert!(
            node.calls() - before <= PREFLIGHT_BACKEND_CALLS as usize,
            "ln-close-into-swap answers after {} backend calls; the CLI budget allows for {}",
            node.calls() - before,
            PREFLIGHT_BACKEND_CALLS
        );
    }

    /// The wait identifies the swap's payment by the transaction that made
    /// it, so that lookup must answer with the settlement of *this* swap that
    /// pays *this* script, and nothing else.
    #[test]
    fn the_payment_is_found_by_the_script_it_pays() {
        use bitcoin::{
            absolute::LockTime, secp256k1::SecretKey, transaction::Version, Amount, OutPoint,
            PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
        };

        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        let paying = ScriptBuf::from_hex("0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        let elsewhere =
            ScriptBuf::from_hex("0014bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
        let key = SecretKey::from_slice(&[1; 32]).unwrap();
        let other = PublicKey {
            compressed: true,
            inner: bitcoin::secp256k1::PublicKey::from_secret_key(
                &bitcoin::secp256k1::Secp256k1::new(),
                &key,
            ),
        };
        // Each coin needs a contract of its own: the wallet keys them by its
        // txid, so two coins sharing one would be the same entry.
        let contract = |nonce: u32| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence(nonce),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: paying.clone(),
            }],
        };
        let settlement = |script: &ScriptBuf| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: Vec::new(),
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: script.clone(),
            }],
        };
        let coin = |swap: &str, nonce: u32, settles_to: &ScriptBuf| {
            let mut coin = crate::wallet::swapcoin::IncomingSwapCoin::new_legacy(
                key,
                other,
                contract(nonce),
                paying.clone(),
                key,
                Amount::from_sat(100_000),
                3,
            );
            coin.swap_id = Some(swap.to_string());
            coin.spending_tx = Some(settlement(settles_to));
            coin
        };

        let ours = coin("ours", 1, &paying);
        let wanted = ours.spending_tx.as_ref().unwrap().compute_txid();
        {
            let mut wallet = maker.wallet.write().unwrap();
            wallet.add_incoming_swapcoin(&ours);
            // Another swap of the maker's, settling to the same script, and a
            // coin of ours that pays somewhere else: neither is the answer.
            wallet.add_incoming_swapcoin(&coin("theirs", 2, &paying));
            wallet.add_incoming_swapcoin(&coin("ours", 3, &elsewhere));
        }

        let wallet = maker.wallet.read().unwrap();
        assert_eq!(
            wallet.settlement_txid_paying("ours", paying.as_script()),
            Some(wanted)
        );
        // A script this swap never paid has no settlement here, and the wait
        // is left reading the balance rather than told the wrong txid.
        assert_eq!(
            wallet.settlement_txid_paying("ours", ScriptBuf::new().as_script()),
            None
        );
        assert_eq!(
            wallet.settlement_txid_paying("absent", paying.as_script()),
            None
        );
    }

    /// The swap runs on the maker's own wallet and backend, so its config is
    /// the maker's. What it must not carry is the wallet password — nothing
    /// here opens a wallet — or the LDK settings, which belong to the node
    /// the swap pays, not to the swap.
    #[test]
    fn the_swap_clients_config_is_the_makers_own() {
        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        let config = maker.swap_client_config(ConnectionType::Tor);

        let data_dir = config.data_dir.clone().unwrap();
        assert_eq!(
            data_dir,
            maker
                .config
                .data_dir
                .parent()
                .unwrap()
                .join(SWAP_CLIENT_DIR)
        );
        // The point of that placement: screening reads the maker's list.
        assert_eq!(
            crate::blocklist::blocklist_path(&data_dir),
            crate::blocklist::blocklist_path(&maker.config.data_dir),
            "the swap client must screen funding against the maker's own blocklist"
        );
        assert_eq!(config.wallet_name, maker.config.wallet_name);
        assert_eq!(config.socks_port, maker.config.socks_port);
        assert_eq!(config.control_port, Some(maker.config.control_port));
        assert_eq!(
            config.tor_auth_password,
            Some(maker.config.tor_auth_password.clone())
        );
        assert_eq!(config.nostr_relays, maker.config.nostr_relays);
        assert_eq!(config.check_blocklist, Some(maker.config.check_blocklist));
        assert_eq!(config.connection_type, ConnectionType::Tor);
        assert!(config.password.is_none(), "the wallet is already open");
        assert!(
            config.ldk_server_url.is_none(),
            "the swap routes no payment"
        );
        assert!(config.ldk_api_key_path.is_none());
        assert!(config.ldk_tls_cert_path.is_none());
    }

    /// The wait needs the swap's credit *and* a balance that covers the
    /// channel, and it must not insist the node return to what it held
    /// before: an `ln-open-channel` run alongside the swap spends from the
    /// same wallet, and requiring the earlier level back would leave this
    /// waiting out its whole bound over a channel it could already fund.
    #[cfg(feature = "integration-test")]
    #[test]
    fn the_wait_takes_a_credit_from_a_lowered_balance() {
        use crate::lightning::MockLightningBackend;

        let dir = tempfile::tempdir().unwrap();
        let node = Arc::new(MockLightningBackend::new());
        // As if the node held 1,000,000 before the swap and something spent
        // 300,000 of it while the swap ran.
        node.set_onchain_balance(Amount::from_sat(700_000));
        let maker = crate::maker::api::tests::compat_test_maker_with_node(
            dir.path(),
            node.clone() as Arc<dyn crate::lightning::LightningBackend>,
        );

        let crediting = node.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(1));
            // The swap's 350,000 lands.
            crediting.set_onchain_balance(Amount::from_sat(1_050_000));
        });

        let started = Instant::now();
        await_spendable(
            &maker,
            Amount::from_sat(300_000),
            Amount::from_sat(350_000),
            // What it held before, plus the swap: never reached again here.
            Amount::from_sat(1_350_000),
            // No txid: this is the fallback reading, which a node whose
            // payment transaction never reached the wallet is left with.
            None,
            "fund-channel",
            "and ln-open-channel can spend them",
        )
        .expect("a credited balance that covers the channel is enough");
        assert!(
            started.elapsed() >= FUNDING_POLL_INTERVAL,
            "it returned on the balance already there, without the credit"
        );
    }

    /// A failed balance read is not an answer, so the wait keeps asking.
    ///
    /// Both workers reach this wait after the step that cannot be undone: the
    /// channel's close, or the swap that paid for its capacity. A sidecar
    /// that times out once, or restarts, must not be what decides that a
    /// closed channel's proceeds stay at the node for an operator to move by
    /// hand. A read that fails is also not a reading of zero, which would
    /// lower the floor the credit is measured from.
    #[cfg(feature = "integration-test")]
    #[test]
    fn the_wait_keeps_asking_after_a_failed_balance_read() {
        use crate::lightning::MockLightningBackend;

        let dir = tempfile::tempdir().unwrap();
        let node = Arc::new(MockLightningBackend::new());
        // Already credited: only the reading of it fails, and only once.
        node.set_onchain_balance(Amount::from_sat(500_000));
        node.fail_next_balance_reads(1);
        let maker = crate::maker::api::tests::compat_test_maker_with_node(
            dir.path(),
            node.clone() as Arc<dyn crate::lightning::LightningBackend>,
        );

        let started = Instant::now();
        await_spendable(
            &maker,
            Amount::from_sat(300_000),
            Amount::from_sat(350_000),
            Amount::from_sat(500_000),
            None,
            "fund-channel",
            "and ln-open-channel can spend them",
        )
        .expect("one failed read must not end a wait with a deadline left");
        assert!(
            started.elapsed() >= FUNDING_POLL_INTERVAL,
            "it answered without ever retrying the failed read"
        );
    }

    /// A request that cannot be served is refused in the reply, not on the
    /// worker where only the log would show it. The maker selects from no
    /// offer book, so a route it was given no makers for has nowhere to go.
    #[test]
    fn a_request_that_cannot_be_served_is_refused_before_the_worker() {
        let dir = tempfile::tempdir().unwrap();
        let maker = compat_test_maker(dir.path(), Vec::new());
        let request = FundChannelRequest {
            node_id: "02".repeat(33),
            peer_address: "127.0.0.1:9735".to_string(),
            capacity: Amount::from_sat(100_000),
            headroom: Amount::from_sat(10_000),
            makers: Vec::new(),
            push_msat: None,
            announce: false,
            connection_type: ConnectionType::Clearnet,
            protocol: ProtocolVersion::Taproot,
        };

        let no_makers = spawn_fund_channel(&maker, request.clone()).unwrap_err();
        assert!(
            format!("{:?}", no_makers).contains("makers"),
            "{:?}",
            no_makers
        );

        let bad_id = spawn_fund_channel(
            &maker,
            FundChannelRequest {
                node_id: "not-a-node".to_string(),
                makers: vec!["maker.onion:6102".to_string()],
                ..request.clone()
            },
        )
        .unwrap_err();
        assert!(format!("{:?}", bad_id).contains("node id"), "{:?}", bad_id);

        // Checked before the node is asked for anything, so an amount that
        // cannot be swapped for is refused rather than added up.
        let overflow = spawn_fund_channel(
            &maker,
            FundChannelRequest {
                capacity: Amount::from_sat(u64::MAX),
                headroom: Amount::from_sat(10_000),
                makers: vec!["maker.onion:6102".to_string()],
                ..request.clone()
            },
        )
        .unwrap_err();
        assert!(
            format!("{:?}", overflow).contains("more bitcoin than there is"),
            "{:?}",
            overflow
        );

        // The node refuses an oversized push at open time, which is after the
        // swap has paid it.
        let pushy = spawn_fund_channel(
            &maker,
            FundChannelRequest {
                push_msat: Some(100_000_001),
                makers: vec!["maker.onion:6102".to_string()],
                ..request.clone()
            },
        )
        .unwrap_err();
        assert!(
            format!("{:?}", pushy).contains("push is more than"),
            "{:?}",
            pushy
        );
        // The whole capacity, to the millisatoshi, is not oversized: this
        // check must not refuse a push the node would take.
        let exact = spawn_fund_channel(
            &maker,
            FundChannelRequest {
                push_msat: Some(100_000_000),
                makers: vec!["maker.onion:6102".to_string()],
                ..request.clone()
            },
        )
        .unwrap_err();
        assert!(
            format!("{:?}", exact).contains("no Lightning backend"),
            "{:?}",
            exact
        );

        // This maker has no node, which the reply must say rather than
        // leaving the operator to wonder where the swap went.
        let no_node = spawn_fund_channel(
            &maker,
            FundChannelRequest {
                makers: vec!["maker.onion:6102".to_string()],
                ..request
            },
        )
        .unwrap_err();
        assert!(
            format!("{:?}", no_node).contains("Lightning backend"),
            "{:?}",
            no_node
        );
    }
}
