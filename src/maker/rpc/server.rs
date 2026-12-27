use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    thread::sleep,
    time::{Duration, Instant},
};

use bitcoin::{
    secp256k1::rand::{rngs::OsRng, RngCore},
    Amount,
};

use serde::Deserialize;
use serde_cbor::{value::from_value, Value};

use super::messages::RpcMsgReq;
#[cfg(not(feature = "integration-test"))]
use crate::utill::TorError;
use crate::{
    blocklist::AddressBlocklist,
    lock_debug,
    maker::{
        api::{MakerServerConfig, ShutdownSignal},
        error::MakerError,
        rpc::messages::RpcMsgResp,
    },
    utill::{
        is_unusable_fee_rate, parse_checked_address, read_message, send_message,
        HEART_BEAT_INTERVAL, UTXO,
    },
    wallet::{infer_address_type, AddressType, Destination, Wallet},
};
use std::{path::Path, sync::RwLock};

const RPC_COOKIE_FILE: &str = "rpc_cookie";

/// How long a client may stay silent, or a reply may stay unsent.
const RPC_IO_TIMEOUT: Duration = Duration::from_secs(20);

/// Waits for the client's first byte in one-second slices, so an idle client
/// cannot hold off shutdown. `Ok(false)`: shutdown came first.
///
/// Call it after parking the stream in [`MakerRpc::rpc_client`]: shutdown sets
/// the flag before it closes the parked stream, so a stream parked too late to
/// be closed fails the first check here.
fn wait_for_request(stream: &TcpStream, shutdown: &AtomicBool) -> std::io::Result<bool> {
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    let deadline = Instant::now() + RPC_IO_TIMEOUT;
    loop {
        if shutdown.load(Relaxed) {
            return Ok(false);
        }
        match stream.peek(&mut [0; 1]) {
            // Data or EOF: `read_message` takes it from here.
            Ok(_) => break,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if Instant::now() >= deadline {
                    return Err(e);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    stream.set_read_timeout(Some(RPC_IO_TIMEOUT))?;
    Ok(true)
}

/// Parks `stream` where shutdown can close it; `None` clears the slot.
fn park_client<M: MakerRpc>(maker: &M, stream: Option<TcpStream>) {
    if let Some(Ok(mut slot)) = maker.rpc_client().map(|slot| lock_debug!(slot.lock())) {
        *slot = stream;
    }
}

/// Answers one client. Returns false if shutdown came before its request.
fn serve_client<M: MakerRpc>(maker: &Arc<M>, stream: &mut TcpStream, rpc_cookie: &str) -> bool {
    let handled = match wait_for_request(stream, maker.shutdown()) {
        Ok(true) => handle_request(maker, stream, rpc_cookie),
        Ok(false) => return false,
        Err(e) => Err(e.into()),
    };
    // Do not cause hard error if a rpc request fails
    if let Err(e) = handled {
        log::error!("Error processing RPC Request: {e:?}");
        // Send the error back to client.
        if let Err(e) = send_message(stream, &RpcMsgResp::ServerError(format!("{e:?}"))) {
            log::error!("Error sending RPC response {e:?}");
        };
    }
    true
}

fn write_rpc_cookie(data_dir: &Path) -> Result<String, MakerError> {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let token: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();

    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options.open(data_dir.join(RPC_COOKIE_FILE))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(token.as_bytes())?;
    file.sync_all()?;
    Ok(token)
}

fn cookie_matches(provided: &str, expected: &str) -> bool {
    provided.len() == expected.len()
        && provided
            .bytes()
            .zip(expected.bytes())
            .fold(0_u8, |diff, (a, b)| diff | (a ^ b))
            == 0
}

pub trait MakerRpc {
    fn wallet(&self) -> &RwLock<Wallet>;
    fn data_dir(&self) -> &Path;
    fn config(&self) -> &MakerServerConfig;
    fn shutdown(&self) -> &ShutdownSignal;
    /// Starts a drain: refuse new swaps and stop the server once the swaps in
    /// progress are done. The serve loop checks it, and so does this call
    /// before setup completes. Returns at once.
    fn start_drain(&self);
    /// Whether spends are refused: the maker is setting up its fidelity bond
    /// at startup, and a spend would race it for the same coins.
    fn refuses_spends(&self) -> bool {
        false
    }
    /// Whether a drain is running: `maker-cli stop` was asked for, and the
    /// server stops at the drain's deadline whether its work is done or not.
    ///
    /// Asked by `ln-fund-channel`, the one request that starts work of its
    /// own, so it is gated with it.
    #[cfg(feature = "lightning")]
    fn is_draining(&self) -> bool {
        false
    }
    /// Where the client being served is parked, so shutdown can close it
    /// under a blocked read.
    fn rpc_client(&self) -> Option<&Mutex<Option<TcpStream>>> {
        None
    }
    #[cfg(feature = "integration-test")]
    fn take_reserved_rpc_listener(&self) -> Option<TcpListener> {
        None
    }
    #[cfg(not(feature = "integration-test"))]
    fn get_tor_hostname(&self) -> Result<String, TorError>;

    /// The maker's Lightning backend, when one is configured.
    ///
    /// Defaulted to `None` so a maker that serves RPC without Lightning —
    /// including the guard double below — needs no implementation: the
    /// handlers answer with an error rather than branching on the build.
    #[cfg(feature = "lightning")]
    fn lightning(&self) -> Option<Arc<dyn crate::lightning::LightningBackend>> {
        None
    }

    /// The Lightning swaps this maker is serving, newest state as held. An
    /// error when the inventory cannot be read: an empty list would tell the
    /// operator nothing is in flight.
    #[cfg(feature = "lightning")]
    fn ln_swap_summaries(&self) -> Result<Vec<super::LnSwapSummary>, MakerError> {
        Ok(Vec::new())
    }

    /// Runs one Lightning recovery pass now and reports how many swaps it
    /// examined.
    ///
    /// Takes the `Arc` rather than `&self` because the recovery pass hands
    /// the maker to handlers that keep it alive across a step.
    #[cfg(feature = "lightning")]
    fn ln_recover(_maker: &Arc<Self>) -> usize
    where
        Self: Sized,
    {
        0
    }

    /// Starts a swap that funds a channel and reports where its payment will
    /// land. Defaulted to an error: a maker with no node has nothing to fund.
    ///
    /// Takes the `Arc` because the swap outlives the call: it runs on a
    /// worker that keeps the maker alive.
    #[cfg(feature = "lightning")]
    fn ln_fund_channel(
        _maker: &Arc<Self>,
        _request: crate::maker::fund_channel::FundChannelRequest,
    ) -> Result<crate::maker::fund_channel::FundChannelStarted, MakerError>
    where
        Self: Sized,
    {
        Err(MakerError::General("this maker has no Lightning node"))
    }

    /// Closes a channel and swaps what it returns, on a worker of its own.
    #[cfg(feature = "lightning")]
    fn ln_close_into_swap(
        _maker: &Arc<Self>,
        _request: crate::maker::close_channel::CloseIntoSwapRequest,
    ) -> Result<crate::maker::close_channel::CloseIntoSwapStarted, MakerError>
    where
        Self: Sized,
    {
        Err(MakerError::General("this maker has no Lightning node"))
    }
}

/// [`super::messages::AuthenticatedRpcRequest`] with the request left undecoded, so the token is
/// checked first and a request this build doesn't know isn't called "unauthorized".
#[derive(Deserialize)]
struct RawRpcRequest {
    token: String,
    request: Value,
}

/// Checks the cookie, runs one RPC request against the maker and sends the reply.
fn handle_request<M: MakerRpc>(
    maker: &Arc<M>,
    socket: &mut TcpStream,
    rpc_cookie: &str,
) -> Result<(), MakerError> {
    let msg_bytes = read_message(socket)?;
    let envelope = match serde_cbor::from_slice::<RawRpcRequest>(&msg_bytes) {
        Ok(envelope) if cookie_matches(&envelope.token, rpc_cookie) => envelope,
        _ => {
            log::warn!(
                "Rejected unauthenticated RPC request from {}",
                socket
                    .peer_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| "<unknown>".into())
            );
            send_message(socket, &RpcMsgResp::ServerError("unauthorized".to_string()))?;
            return Ok(());
        }
    };
    let rpc_request = match from_value::<RpcMsgReq>(envelope.request) {
        Ok(request) => request,
        Err(e) => {
            log::warn!("Rejected unknown RPC request: {e}");
            send_message(
                socket,
                &RpcMsgResp::ServerError(format!("unknown request: {e}")),
            )?;
            return Ok(());
        }
    };
    log::info!("RPC request received: {rpc_request:?}");

    let mut drain_after_reply = false;
    let resp = match rpc_request {
        RpcMsgReq::Ping => RpcMsgResp::Pong,
        RpcMsgReq::ContractUtxo => {
            let utxos = lock_debug!(maker.wallet().read())?
                .list_live_timelock_contract_spend_info()
                .into_iter()
                .map(|(utxo, spend_info)| UTXO::from_utxo_data((utxo.clone(), spend_info.clone())))
                .collect();
            RpcMsgResp::ContractUtxoResp { utxos }
        }
        RpcMsgReq::FidelityUtxo => {
            let utxos = lock_debug!(maker.wallet().read())?
                .list_fidelity_spend_info()
                .into_iter()
                .map(|(utxo, spend_info)| UTXO::from_utxo_data((utxo.clone(), spend_info.clone())))
                .collect();
            RpcMsgResp::FidelityUtxoResp { utxos }
        }
        RpcMsgReq::Utxo => {
            let utxos = lock_debug!(maker.wallet().read())?
                .list_all_utxo_spend_info()
                .into_iter()
                .map(|(utxo, spend_info)| UTXO::from_utxo_data((utxo.clone(), spend_info.clone())))
                .collect();
            RpcMsgResp::UtxoResp { utxos }
        }
        RpcMsgReq::SwapUtxo => {
            let utxos = lock_debug!(maker.wallet().read())?
                .list_incoming_swap_coin_utxo_spend_info()
                .into_iter()
                .map(|(utxo, spend_info)| UTXO::from_utxo_data((utxo.clone(), spend_info.clone())))
                .collect();
            RpcMsgResp::SwapUtxoResp { utxos }
        }
        RpcMsgReq::Balances => {
            let balances = lock_debug!(maker.wallet().read())?.get_balances()?;
            RpcMsgResp::TotalBalanceResp(balances)
        }
        RpcMsgReq::NewAddress => {
            let new_address = lock_debug!(maker.wallet().write())?
                .get_next_external_address(AddressType::P2TR)?;
            RpcMsgResp::NewAddressResp(new_address.to_string())
        }
        RpcMsgReq::SendToAddress {
            address,
            amount,
            feerate,
        } => {
            let amount = Amount::from_sat(amount);
            // During setup a spend would race the bond for the same coins.
            // Below the relay floor the tx would not propagate; an invalid
            // rate is the caller's error, not something to repair.
            if maker.refuses_spends() {
                RpcMsgResp::ServerError(
                    "makerd is still setting up its fidelity bond; send-to-address works once that is done"
                        .to_string(),
                )
            } else if is_unusable_fee_rate(feerate) {
                RpcMsgResp::ServerError(
                    "SendToAddress feerate must be finite and at least the 1 sats/vB relay floor"
                        .to_string(),
                )
            } else {
                let destination_address = parse_checked_address(&address, maker.config().network)
                    .map_err(MakerError::from)?;

                let address_type = infer_address_type(&destination_address.script_pubkey());
                let outputs = vec![(destination_address, amount)];
                let destination = Destination::Multi {
                    outputs,
                    op_return_data: None,
                    change_address_type: AddressType::P2TR,
                };

                // Selected and claimed under one lock, so the Lightning
                // watchdog either holds an output first and selection skips
                // it, or finds it claimed and does not replace the spend that
                // created it. The claim lasts until the send is out.
                static SENDS: AtomicU64 = AtomicU64::new(0);
                let key = format!("rpc-send:{}", SENDS.fetch_add(1, Relaxed));
                let (coins_to_send, inputs) = {
                    let mut wallet = lock_debug!(maker.wallet().write())?;
                    let coins = wallet.coin_select(amount, feerate, address_type, None, None)?;
                    let inputs: Vec<bitcoin::OutPoint> = coins
                        .iter()
                        .map(|(utxo, _)| bitcoin::OutPoint::new(utxo.txid, utxo.vout))
                        .collect();
                    wallet.reserve_swap_locks(&key, &inputs);
                    (coins, inputs)
                };
                let sent = (|| -> Result<bitcoin::Txid, MakerError> {
                    let tx = lock_debug!(maker.wallet().write())?.spend_from_wallet(
                        feerate,
                        destination,
                        &coins_to_send,
                    )?;
                    Ok(lock_debug!(maker.wallet().read())?.send_tx(&tx)?)
                })();
                // A sent transaction's inputs leave the cache with the claim;
                // otherwise they are only freed, as before the claim.
                lock_debug!(maker.wallet().write())?
                    .release_swap_locks(&key, sent.as_ref().ok().map(|_| inputs.as_slice()));
                let txid = sent?;

                log::info!("Sync at:----handle_request----");
                lock_debug!(maker.wallet().write())?.sync_and_save(maker.shutdown())?;

                RpcMsgResp::SendToAddressResp(txid.to_string())
            }
        }
        RpcMsgReq::GetDataDir => RpcMsgResp::GetDataDirResp(maker.data_dir().to_path_buf()),
        RpcMsgReq::GetTorAddress => {
            #[cfg(feature = "integration-test")]
            {
                RpcMsgResp::GetTorAddressResp("Maker is not running on TOR".to_string())
            }
            #[cfg(not(feature = "integration-test"))]
            {
                let hostname = maker.get_tor_hostname()?;
                RpcMsgResp::GetTorAddressResp(hostname)
            }
        }
        RpcMsgReq::Stop => {
            maker.shutdown().store(true, Relaxed);
            RpcMsgResp::Shutdown
        }
        // Only latches and checks the drain: the serve loop does the waiting, so this
        // sequential RPC server stays free for a following `stop --now`. The
        // latch comes after the reply is written, so an idle maker cannot shut
        // the socket before the caller has its answer.
        RpcMsgReq::StopAfterSwaps => {
            drain_after_reply = true;
            RpcMsgResp::Shutdown
        }

        RpcMsgReq::ListFidelity => {
            let list = lock_debug!(maker.wallet().read())?.display_fidelity_bonds()?;
            RpcMsgResp::ListBonds(list)
        }
        RpcMsgReq::SyncWallet => {
            log::info!("Initializing wallet sync");
            let mut wallet = lock_debug!(maker.wallet().write())?;
            if let Err(e) = wallet.sync_and_save(maker.shutdown()) {
                RpcMsgResp::ServerError(e.to_string())
            } else {
                log::info!("Completed wallet sync");
                RpcMsgResp::Pong
            }
        }
        RpcMsgReq::VerifyDeniability { swap_id } => {
            match lock_debug!(maker.wallet().read())?.verify_deniability(&swap_id) {
                Ok(valid) => RpcMsgResp::VerifyDeniabilityResp(valid),
                Err(e) => RpcMsgResp::ServerError(e.to_string()),
            }
        }
        RpcMsgReq::ListSwaps { swap_id, limit } => {
            match lock_debug!(maker.wallet().read())?
                .swap_list_json(swap_id.as_deref(), limit.map(|n| n as usize))
            {
                Ok(json) => RpcMsgResp::SwapList(json),
                Err(e) => RpcMsgResp::ServerError(e.to_string()),
            }
        }
        RpcMsgReq::ListSwapsInRange {
            since,
            until,
            limit,
        } => {
            match lock_debug!(maker.wallet().read())?.swap_list_json_in_range(
                since,
                until,
                limit.map(|n| n as usize),
            ) {
                Ok(json) => RpcMsgResp::SwapList(json),
                Err(e) => RpcMsgResp::ServerError(e.to_string()),
            }
        }
        RpcMsgReq::BlocklistAdd { entries } => {
            match AddressBlocklist::load(maker.data_dir(), maker.config().network)
                .and_then(|mut blocklist| blocklist.add(entries))
            {
                Ok(outcome) => RpcMsgResp::BlocklistAddResp(outcome),
                Err(error) => RpcMsgResp::ServerError(error.to_string()),
            }
        }
        RpcMsgReq::BlocklistRemove { addresses } => {
            match AddressBlocklist::load(maker.data_dir(), maker.config().network)
                .and_then(|mut blocklist| blocklist.remove(addresses))
            {
                Ok(removed) => RpcMsgResp::BlocklistRemoveResp(removed),
                Err(error) => RpcMsgResp::ServerError(error.to_string()),
            }
        }

        RpcMsgReq::LnNode => ln_node(maker),
        RpcMsgReq::LnChannels => ln_channels(maker),
        RpcMsgReq::LnSwaps => ln_swaps(maker),
        RpcMsgReq::LnOpenChannel {
            node_id,
            address,
            amount,
            push_msat,
            announce,
        } => ln_open_channel(maker, node_id, address, amount, push_msat, announce),
        RpcMsgReq::LnCloseChannel {
            user_channel_id,
            counterparty,
            force,
        } => ln_close_channel(maker, user_channel_id, counterparty, force),
        RpcMsgReq::LnNewAddress => ln_new_address(maker),
        RpcMsgReq::LnFundChannel {
            node_id,
            peer_address,
            capacity,
            headroom,
            makers,
            push_msat,
            announce,
            protocol,
            tor,
        } => ln_fund_channel(
            maker,
            node_id,
            peer_address,
            capacity,
            headroom,
            makers,
            push_msat,
            announce,
            protocol,
            tor,
        ),
        RpcMsgReq::LnCloseIntoSwap {
            channel_id,
            node_id,
            swap_amount,
            headroom,
            makers,
            protocol,
            tor,
        } => ln_close_into_swap(
            maker,
            channel_id,
            node_id,
            swap_amount,
            headroom,
            makers,
            protocol,
            tor,
        ),
        RpcMsgReq::LnRecover => ln_recover(maker),
    };

    if let Err(e) = send_message(socket, &resp) {
        log::error!("Error sending RPC response {e:?}");
    }
    if drain_after_reply {
        maker.start_drain();
    }

    Ok(())
}

pub(crate) fn start_rpc_server<M: MakerRpc>(maker: Arc<M>) -> Result<(), MakerError> {
    let rpc_port = maker.config().rpc_port;
    // A reserved socket means the framework already holds this port; binding
    // again would fail against our own reservation.
    #[cfg(feature = "integration-test")]
    let reserved = maker.take_reserved_rpc_listener();
    #[cfg(not(feature = "integration-test"))]
    let reserved: Option<TcpListener> = None;
    let listener = match reserved {
        Some(listener) => listener,
        None => TcpListener::bind(("127.0.0.1", rpc_port))?,
    };
    let rpc_cookie = write_rpc_cookie(maker.data_dir())?;
    let rpc_socket = format!("127.0.0.1:{rpc_port}");
    let listener = Arc::new(listener);
    log::info!(
        "[{}] RPC socket binding successful at {}",
        rpc_port,
        rpc_socket
    );

    listener.set_nonblocking(true)?;

    while !maker.shutdown().load(Relaxed) {
        match listener.accept() {
            Ok((mut stream, addr)) => {
                log::info!("Got RPC request from: {addr}");
                stream.set_write_timeout(Some(RPC_IO_TIMEOUT))?;
                park_client(&*maker, Some(stream.try_clone()?));
                let served = serve_client(&maker, &mut stream, &rpc_cookie);
                park_client(&*maker, None);
                if !served {
                    break;
                }
            }

            Err(e) => {
                if e.kind() == ErrorKind::WouldBlock {
                    // do nothing
                } else {
                    log::error!("Error accepting RPC connection: {e:?}");
                }
            }
        }

        sleep(HEART_BEAT_INTERVAL);
    }

    if let Err(e) = fs::remove_file(maker.data_dir().join(RPC_COOKIE_FILE)) {
        if e.kind() != ErrorKind::NotFound {
            log::warn!("Failed to remove RPC cookie during shutdown: {e}");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{maker::rpc::messages::AuthenticatedRpcRequest, utill::MIN_RELAY_FEE_RATE};
    use serde::Serialize;
    use std::collections::BTreeMap;

    /// A maker double for the fee-rate guard tests; the guard fires before
    /// any wallet access, so `wallet()` is never reached.
    struct GuardDouble {
        config: MakerServerConfig,
        data_dir: std::path::PathBuf,
        shutdown: ShutdownSignal,
        /// Set when a drain was asked for, so a test can tell the request
        /// reached `start_drain` and not `shutdown`.
        draining: AtomicBool,
        /// What `refuses_spends` answers: a maker still setting up its bond.
        setting_up: bool,
    }

    impl MakerRpc for GuardDouble {
        fn wallet(&self) -> &RwLock<Wallet> {
            unreachable!("the fee-rate guard fires before any wallet access")
        }
        fn data_dir(&self) -> &Path {
            &self.data_dir
        }
        fn config(&self) -> &MakerServerConfig {
            &self.config
        }
        fn shutdown(&self) -> &ShutdownSignal {
            &self.shutdown
        }
        fn start_drain(&self) {
            self.draining.store(true, Relaxed);
        }
        fn refuses_spends(&self) -> bool {
            self.setting_up
        }
        #[cfg(feature = "lightning")]
        fn is_draining(&self) -> bool {
            self.draining.load(Relaxed)
        }
        #[cfg(not(feature = "integration-test"))]
        fn get_tor_hostname(&self) -> Result<String, TorError> {
            unreachable!("no request in these tests asks for the hostname")
        }
    }

    /// Sends `envelope(cookie)` to a fresh handler and returns its reply.
    fn rpc_round_trip<T: Serialize>(
        envelope: impl FnOnce(&str) -> T,
    ) -> Result<RpcMsgResp, MakerError> {
        rpc_round_trip_with_double(envelope).0
    }

    /// Funding a channel spends the maker's coins, so it waits for the bond
    /// that is competing for them, exactly as `SendToAddress` does.
    #[cfg(feature = "lightning")]
    #[test]
    fn ln_fund_channel_waits_for_the_fidelity_bond_at_startup() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let double = |setting_up| {
            Arc::new(GuardDouble {
                config: MakerServerConfig::default(),
                data_dir: dir.path().to_path_buf(),
                shutdown: ShutdownSignal::new(),
                draining: AtomicBool::new(false),
                setting_up,
            })
        };
        let call = |maker: Arc<GuardDouble>| {
            ln_fund_channel(
                &maker,
                "02".repeat(33),
                "127.0.0.1:9735".to_string(),
                100_000,
                10_000,
                vec!["maker.onion:6102".to_string()],
                None,
                false,
                crate::protocol::common_messages::ProtocolVersion::Taproot,
                false,
            )
        };

        match call(double(true)) {
            RpcMsgResp::ServerError(e) => assert!(e.contains("fidelity bond"), "{}", e),
            other => panic!("a spend during setup must be refused: {:?}", other),
        }
        // Past the gate the request is served, and this double has no node,
        // which is a different refusal entirely.
        match call(double(false)) {
            RpcMsgResp::ServerError(e) => assert!(e.contains("no Lightning node"), "{}", e),
            other => panic!("{:?}", other),
        }
    }

    /// A drain ends the server at its deadline with whatever is still
    /// running, and nothing picks a channel open back up after the restart.
    #[cfg(feature = "lightning")]
    #[test]
    fn ln_fund_channel_is_refused_while_the_server_drains() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let double = |draining| {
            Arc::new(GuardDouble {
                config: MakerServerConfig::default(),
                data_dir: dir.path().to_path_buf(),
                shutdown: ShutdownSignal::new(),
                draining: AtomicBool::new(draining),
                setting_up: false,
            })
        };
        let call = |maker: Arc<GuardDouble>| {
            ln_fund_channel(
                &maker,
                "02".repeat(33),
                "127.0.0.1:9735".to_string(),
                100_000,
                10_000,
                vec!["maker.onion:6102".to_string()],
                None,
                false,
                crate::protocol::common_messages::ProtocolVersion::Taproot,
                false,
            )
        };

        match call(double(true)) {
            RpcMsgResp::ServerError(e) => assert!(e.contains("takes no new swaps"), "{}", e),
            other => panic!("a swap started mid-drain must be refused: {:?}", other),
        }
        // Not draining, the request is served: this double has no node, which
        // is a refusal from further in.
        match call(double(false)) {
            RpcMsgResp::ServerError(e) => assert!(e.contains("no Lightning node"), "{}", e),
            other => panic!("{:?}", other),
        }
    }

    /// [`rpc_round_trip`], also returning the double so a test can check it.
    fn rpc_round_trip_with_double<T: Serialize>(
        envelope: impl FnOnce(&str) -> T,
    ) -> (Result<RpcMsgResp, MakerError>, Arc<GuardDouble>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();

        let dir = bitcoind::tempfile::tempdir().unwrap();
        let cookie = write_rpc_cookie(dir.path()).unwrap();
        let double = Arc::new(GuardDouble {
            config: MakerServerConfig::default(),
            data_dir: dir.path().to_path_buf(),
            shutdown: ShutdownSignal::new(),
            draining: AtomicBool::new(false),
            setting_up: false,
        });

        send_message(&mut client, &envelope(&cookie)).unwrap();
        let reply = handle_request(&double, &mut server, &cookie)
            .map(|()| serde_cbor::from_slice(&read_message(&mut client).unwrap()).unwrap());
        (reply, double)
    }

    fn rpc_send_to_address(address: &str, feerate: f64) -> Result<RpcMsgResp, MakerError> {
        rpc_round_trip(|cookie| AuthenticatedRpcRequest {
            token: cookie.to_string(),
            request: RpcMsgReq::SendToAddress {
                address: address.to_string(),
                amount: 50_000,
                feerate,
            },
        })
    }

    #[test]
    fn rpc_checks_the_token_before_the_request() {
        let envelope = |token: &str| {
            Value::Map(BTreeMap::from([
                (Value::Text("token".into()), Value::Text(token.into())),
                (
                    Value::Text("request".into()),
                    Value::Text("FutureRequest".into()),
                ),
            ]))
        };
        let reply = rpc_round_trip(envelope).unwrap();
        assert!(
            matches!(&reply, RpcMsgResp::ServerError(e) if e.contains("unknown request")),
            "{:?}",
            reply
        );
        let reply = rpc_round_trip(|_| envelope("wrong")).unwrap();
        assert!(
            matches!(&reply, RpcMsgResp::ServerError(e) if e == "unauthorized"),
            "{:?}",
            reply
        );
    }

    #[test]
    fn compat_rpc_old_requests_and_future_envelope_fields_keep_working() {
        // Unit request names and envelope keys from the v0.2.3 writer.
        for request in ["Ping", "GetDataDir"] {
            let reply = rpc_round_trip(|cookie| {
                Value::Map(BTreeMap::from([
                    (Value::Text("token".into()), Value::Text(cookie.into())),
                    (Value::Text("request".into()), Value::Text(request.into())),
                    (
                        Value::Text("future_field".into()),
                        Value::Bytes(vec![1, 2, 3]),
                    ),
                ]))
            })
            .unwrap();
            assert!(if request == "Ping" {
                matches!(reply, RpcMsgResp::Pong)
            } else {
                matches!(reply, RpcMsgResp::GetDataDirResp(_))
            });
        }
    }

    #[test]
    fn compat_rpc_unknown_bodies_authenticate_before_request_decode() {
        for request in [
            Value::Text("FutureRequest".into()),
            Value::Map(BTreeMap::from([(
                Value::Text("FutureRequest".into()),
                Value::Map(BTreeMap::new()),
            )])),
            Value::Map(BTreeMap::from([(
                Value::Text("SendToAddress".into()),
                Value::Bool(true),
            )])),
        ] {
            for valid_token in [false, true] {
                let reply = rpc_round_trip(|cookie| {
                    Value::Map(BTreeMap::from([
                        (
                            Value::Text("token".into()),
                            Value::Text(if valid_token { cookie } else { "wrong" }.into()),
                        ),
                        (Value::Text("request".into()), request.clone()),
                    ]))
                })
                .unwrap();
                assert!(
                    matches!(reply, RpcMsgResp::ServerError(reason) if if valid_token { reason.starts_with("unknown request:") } else { reason == "unauthorized" })
                );
            }
        }
    }

    #[test]
    fn send_to_address_rejects_unusable_rates_over_rpc() {
        for rate in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.5] {
            let RpcMsgResp::ServerError(e) = rpc_send_to_address("bcrt1qinvalid", rate).unwrap()
            else {
                panic!("rate {} must be refused with a server error", rate);
            };
            assert!(
                e.contains("relay floor"),
                "rate {} must trip the floor guard: {}",
                rate,
                e
            );
        }
    }

    #[test]
    fn send_to_address_clears_the_relay_floor_over_rpc() {
        // The invalid address fails AFTER the rate check, so the propagated
        // error proves the floor rate cleared the guard instead of tripping it.
        let e = rpc_send_to_address("bcrt1qinvalid", MIN_RELAY_FEE_RATE).unwrap_err();
        assert!(
            !format!("{e:?}").contains("relay floor"),
            "the floor rate must clear the rate check: {:?}",
            e
        );
    }

    /// A maker whose wallet, each time the handler asks for it, tries to
    /// hold `output` for a Lightning replacement as the watchdog would,
    /// noting whether it could, and lets go of a hold it got.
    #[cfg(feature = "lightning")]
    struct ReplacingWatchdogDouble {
        wallet: RwLock<Wallet>,
        output: bitcoin::OutPoint,
        held: Mutex<Vec<bool>>,
        config: MakerServerConfig,
        data_dir: std::path::PathBuf,
        shutdown: ShutdownSignal,
    }

    #[cfg(feature = "lightning")]
    impl MakerRpc for ReplacingWatchdogDouble {
        fn wallet(&self) -> &RwLock<Wallet> {
            let mut wallet = self.wallet.write().unwrap();
            let held = wallet.hold_for_replacement("ln-replace:watchdog", self.output);
            wallet.release_swap_locks("ln-replace:watchdog", None);
            self.held.lock().unwrap().push(held);
            &self.wallet
        }
        fn data_dir(&self) -> &Path {
            &self.data_dir
        }
        fn config(&self) -> &MakerServerConfig {
            &self.config
        }
        fn shutdown(&self) -> &ShutdownSignal {
            &self.shutdown
        }
        fn start_drain(&self) {}
        #[cfg(not(feature = "integration-test"))]
        fn get_tor_hostname(&self) -> Result<String, TorError> {
            unreachable!("send-to-address never asks for the hostname")
        }
    }

    /// From coin selection until the send is out, the coins a send-to-address
    /// spends are claimed, so the watchdog cannot hold one to replace the
    /// spend that created it. Here the node refuses the send, which frees
    /// them.
    #[cfg(feature = "lightning")]
    #[test]
    fn send_to_address_claims_its_coins_until_the_send_is_out() {
        use crate::wallet::{AnyBlockchain, CoreRPC, CoreRpcConfig};
        use bitcoin::hashes::Hash;
        use bitcoind::bitcoincore_rpc::json::ListUnspentResultEntry;
        use serde_json::json;

        let dir = bitcoind::tempfile::tempdir().unwrap();
        let mut wallet = crate::wallet::test_wallet(&dir.path().join("wallet"));
        let destination = bitcoin::Address::from_script(
            &bitcoin::ScriptBuf::from_bytes([&[0x00, 0x14][..], &[0x08; 20]].concat()),
            bitcoin::Network::Regtest,
        )
        .unwrap();
        let change = destination.to_string();
        let (url, calls) =
            crate::watch_tower::watcher::tests::mock_core_rpc(move |method, _| match method {
                "getblockcount" => Ok(json!(100)),
                "deriveaddresses" => Ok(json!([change])),
                _ => Err(json!({ "code": -26, "message": "the node refused the send" })),
            });
        wallet.blockchain = AnyBlockchain::CoreRPC(
            CoreRPC::new(&CoreRpcConfig {
                url,
                ..Default::default()
            })
            .unwrap(),
        );
        let output = bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array([5; 32]), 0);
        // A coin of the wallet's first receive key, as a node lists it.
        let fingerprint = wallet
            .with_account_key(AddressType::P2WPKH, |account| {
                Ok(account
                    .fingerprint(&bitcoin::secp256k1::Secp256k1::new())
                    .to_string())
            })
            .unwrap();
        wallet
            .update_utxo_cache(vec![ListUnspentResultEntry {
                txid: output.txid,
                vout: output.vout,
                address: None,
                label: None,
                redeem_script: None,
                witness_script: None,
                script_pub_key: bitcoin::ScriptBuf::from_bytes(
                    [&[0x00, 0x14][..], &[0x07; 20]].concat(),
                ),
                amount: Amount::from_sat(100_000),
                confirmations: 1,
                spendable: true,
                solvable: true,
                descriptor: Some(format!("wpkh([{fingerprint}/0/0])")),
                safe: true,
            }])
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let cookie = write_rpc_cookie(dir.path()).unwrap();
        let maker = Arc::new(ReplacingWatchdogDouble {
            wallet: RwLock::new(wallet),
            output,
            held: Mutex::new(Vec::new()),
            config: MakerServerConfig::default(),
            data_dir: dir.path().to_path_buf(),
            shutdown: ShutdownSignal::new(),
        });
        send_message(
            &mut client,
            &AuthenticatedRpcRequest {
                token: cookie.clone(),
                request: RpcMsgReq::SendToAddress {
                    address: destination.to_string(),
                    amount: 50_000,
                    feerate: MIN_RELAY_FEE_RATE,
                },
            },
        )
        .unwrap();
        let sent = handle_request(&maker, &mut server, &cookie);
        assert!(sent.is_err(), "the node refused the send: {:?}", sent);
        assert_eq!(
            *calls.lock().unwrap(),
            ["getblockcount", "deriveaddresses", "sendrawtransaction"]
        );
        assert_eq!(*maker.held.lock().unwrap(), [true, false, false, false]);
        let wallet = maker.wallet.read().unwrap();
        assert!(wallet.store.swap_locks.is_empty());
        assert!(wallet
            .list_all_utxo()
            .iter()
            .any(|utxo| bitcoin::OutPoint::new(utxo.txid, utxo.vout) == output));
    }

    /// A maker with no Lightning backend answers the Lightning commands with
    /// a reason, not a decode failure or a panic.
    ///
    /// The commands stay in the RPC enum in every build, so this is the path
    /// an operator hits on a maker that has Lightning compiled in but no
    /// sidecar configured — by far the likeliest way to meet them.
    #[test]
    fn lightning_commands_explain_themselves_without_a_backend() {
        for request in [
            RpcMsgReq::LnNode,
            RpcMsgReq::LnChannels,
            RpcMsgReq::LnNewAddress,
            RpcMsgReq::LnOpenChannel {
                node_id: "02".repeat(33),
                address: "127.0.0.1:9735".to_string(),
                amount: 100_000,
                push_msat: None,
                announce: false,
            },
            RpcMsgReq::LnCloseChannel {
                user_channel_id: "1".to_string(),
                counterparty: "02".repeat(33),
                force: false,
            },
        ] {
            let label = format!("{request:?}");
            let reply = rpc_round_trip(move |cookie| AuthenticatedRpcRequest {
                token: cookie.to_string(),
                request,
            })
            .unwrap_or_else(|e| panic!("{} must answer, got {:?}", label, e));
            match reply {
                RpcMsgResp::ServerError(reason) => assert!(
                    reason.to_lowercase().contains("lightning"),
                    "{label} should name Lightning as the reason, got: {}",
                    reason
                ),
                other => panic!("{} expected a ServerError, got {:?}", label, other),
            }
        }

        // Two exceptions, both reading the maker's own records rather than
        // its node: they answer with "nothing on record" instead of an
        // error, because that is the true answer and an operator checking on
        // a stuck swap should not have to guess which of the two it got.
        let reply = rpc_round_trip(|cookie| AuthenticatedRpcRequest {
            token: cookie.to_string(),
            request: RpcMsgReq::LnSwaps,
        })
        .expect("ln-swaps must answer");
        match reply {
            RpcMsgResp::LnSwapsResp(swaps) => assert!(swaps.is_empty()),
            RpcMsgResp::ServerError(reason) => {
                assert!(reason.to_lowercase().contains("lightning"), "{}", reason)
            }
            other => panic!("expected a swap list, got {:?}", other),
        }

        let reply = rpc_round_trip(|cookie| AuthenticatedRpcRequest {
            token: cookie.to_string(),
            request: RpcMsgReq::LnRecover,
        })
        .expect("ln-recover must answer");
        match reply {
            RpcMsgResp::LnRecoverResp(examined) => assert_eq!(examined, 0),
            RpcMsgResp::ServerError(reason) => {
                assert!(reason.to_lowercase().contains("lightning"), "{}", reason)
            }
            other => panic!("expected a recovery count, got {:?}", other),
        }
    }

    /// `StopAfterSwaps` only starts a drain and answers at once; `Stop` still
    /// shuts the server down on the spot.
    #[test]
    fn stop_after_swaps_starts_a_drain_and_stop_does_not() {
        let request = |request| {
            move |cookie: &str| AuthenticatedRpcRequest {
                token: cookie.to_string(),
                request,
            }
        };
        let (reply, double) = rpc_round_trip_with_double(request(RpcMsgReq::StopAfterSwaps));
        assert!(matches!(reply.unwrap(), RpcMsgResp::Shutdown));
        assert!(double.draining.load(Relaxed));
        assert!(!double.shutdown.load(Relaxed), "the serve loop stops it");

        let (reply, double) = rpc_round_trip_with_double(request(RpcMsgReq::Stop));
        assert!(matches!(reply.unwrap(), RpcMsgResp::Shutdown));
        assert!(double.shutdown.load(Relaxed));
        assert!(!double.draining.load(Relaxed));
    }

    #[test]
    fn rpc_cookie_is_random_and_authenticated() {
        let dir = bitcoind::tempfile::tempdir().unwrap();

        let first = write_rpc_cookie(dir.path()).unwrap();
        let second = write_rpc_cookie(dir.path()).unwrap();
        assert_eq!(second.len(), 64);
        assert_ne!(first, second);
        assert!(cookie_matches(&second, &second));
        assert!(!cookie_matches(&first, &second));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join(RPC_COOKIE_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// A maker whose swap inventory cannot be read, as after a handler
    /// panicked holding its lock.
    #[cfg(feature = "lightning")]
    struct UnreadableSwapsDouble {
        config: MakerServerConfig,
        shutdown: ShutdownSignal,
    }

    #[cfg(feature = "lightning")]
    impl MakerRpc for UnreadableSwapsDouble {
        fn wallet(&self) -> &RwLock<Wallet> {
            unreachable!("ln-swaps reads the swap map, not the wallet")
        }
        fn data_dir(&self) -> &Path {
            unreachable!("ln-swaps needs no data directory")
        }
        fn config(&self) -> &MakerServerConfig {
            &self.config
        }
        fn shutdown(&self) -> &ShutdownSignal {
            &self.shutdown
        }
        fn start_drain(&self) {}
        #[cfg(not(feature = "integration-test"))]
        fn get_tor_hostname(&self) -> Result<String, TorError> {
            unreachable!("ln-swaps never asks for the hostname")
        }
        fn ln_swap_summaries(&self) -> Result<Vec<crate::maker::rpc::LnSwapSummary>, MakerError> {
            Err(MakerError::MutexPossion)
        }
    }

    /// An unreadable inventory is an error, never an empty list: "no swaps"
    /// is the one answer an operator checking on a stuck swap must not get
    /// by mistake.
    #[test]
    #[cfg(feature = "lightning")]
    fn ln_swaps_reports_an_unreadable_inventory_as_an_error() {
        let maker = Arc::new(UnreadableSwapsDouble {
            config: MakerServerConfig::default(),
            shutdown: ShutdownSignal::default(),
        });
        match super::lightning_rpc::ln_swaps(&maker) {
            RpcMsgResp::ServerError(reason) => {
                assert!(reason.contains("unavailable"), "{}", reason)
            }
            other => panic!("expected a ServerError, got {:?}", other),
        }
    }
}

/// The Lightning RPC handlers.
///
/// Each exists twice: once for a build with the `lightning` feature, and once
/// without, where it answers with an error naming the reason. The commands
/// stay in the RPC enum either way, so `maker-cli` is the same binary against
/// either build and a caller gets a message instead of a decode failure.
#[cfg(feature = "lightning")]
mod lightning_rpc {
    use std::sync::Arc;

    use bitcoin::{secp256k1::PublicKey, Amount};

    use super::{MakerRpc, RpcMsgResp};
    use crate::{
        lightning::{ChannelId, LightningBackend, OpenChannelRequest},
        maker::{
            fund_channel::FundChannelRequest,
            rpc::{LnChannelSummary, LnNodeStatus},
        },
        protocol::common_messages::ProtocolVersion,
        taker::api::ConnectionType,
    };

    /// The backend, or the reply explaining why there is none.
    fn backend<M: MakerRpc>(maker: &Arc<M>) -> Result<Arc<dyn LightningBackend>, RpcMsgResp> {
        maker.lightning().ok_or_else(|| {
            RpcMsgResp::ServerError(
                "Lightning is not configured; set ldk_server_url, ldk_api_key_path and \
                 ldk_tls_cert_path in the maker config"
                    .to_string(),
            )
        })
    }

    pub(super) fn ln_node<M: MakerRpc>(maker: &Arc<M>) -> RpcMsgResp {
        let ln = match backend(maker) {
            Ok(ln) => ln,
            Err(resp) => return resp,
        };
        // Both calls or neither: a status that reported an identity with no
        // balances would read as a node with no money.
        match (ln.node_info(), ln.balances()) {
            (Ok(info), Ok(balances)) => RpcMsgResp::LnNodeResp(LnNodeStatus {
                node_id: info.node_id.to_string(),
                block_height: info.block_height,
                onchain_total_sat: balances.total_onchain.to_sat(),
                onchain_spendable_sat: balances.spendable_onchain.to_sat(),
                anchor_reserve_sat: balances.anchor_reserve.to_sat(),
                lightning_total_sat: balances.total_lightning.to_sat(),
            }),
            (Err(e), _) | (_, Err(e)) => RpcMsgResp::ServerError(format!("{e:?}")),
        }
    }

    pub(super) fn ln_channels<M: MakerRpc>(maker: &Arc<M>) -> RpcMsgResp {
        let ln = match backend(maker) {
            Ok(ln) => ln,
            Err(resp) => return resp,
        };
        match ln.list_channels() {
            Ok(channels) => RpcMsgResp::LnChannelsResp(
                channels
                    .into_iter()
                    .map(|c| LnChannelSummary {
                        user_channel_id: c.user_channel_id.to_string(),
                        channel_id: c.channel_id,
                        counterparty: c.counterparty.to_string(),
                        capacity_sat: c.value.to_sat(),
                        outbound_msat: c.outbound_capacity_msat,
                        inbound_msat: c.inbound_capacity_msat,
                        confirmations: c.confirmations,
                        state: format!("{:?}", c.state),
                        is_usable: c.is_usable,
                        is_outbound: c.is_outbound,
                    })
                    .collect(),
            ),
            Err(e) => RpcMsgResp::ServerError(format!("{e:?}")),
        }
    }

    pub(super) fn ln_swaps<M: MakerRpc>(maker: &Arc<M>) -> RpcMsgResp {
        // Read from the maker's own records rather than the node: a swap the
        // maker is serving exists whether or not its node is reachable.
        match maker.ln_swap_summaries() {
            Ok(swaps) => RpcMsgResp::LnSwapsResp(swaps),
            Err(e) => RpcMsgResp::ServerError(format!("Lightning swap list unavailable: {e:?}")),
        }
    }

    pub(super) fn ln_open_channel<M: MakerRpc>(
        maker: &Arc<M>,
        node_id: String,
        address: String,
        amount: u64,
        push_msat: Option<u64>,
        announce: bool,
    ) -> RpcMsgResp {
        let ln = match backend(maker) {
            Ok(ln) => ln,
            Err(resp) => return resp,
        };
        let node_pubkey = match node_id.parse::<PublicKey>() {
            Ok(key) => key,
            Err(e) => return RpcMsgResp::ServerError(format!("node id: {e}")),
        };
        match ln.open_channel(OpenChannelRequest {
            node_pubkey,
            address,
            channel_amount: Amount::from_sat(amount),
            push_to_counterparty_msat: push_msat,
            announce_channel: announce,
        }) {
            Ok(id) => RpcMsgResp::LnOpenChannelResp(id.to_string()),
            Err(e) => RpcMsgResp::ServerError(format!("{e:?}")),
        }
    }

    pub(super) fn ln_close_channel<M: MakerRpc>(
        maker: &Arc<M>,
        user_channel_id: String,
        counterparty: String,
        force: bool,
    ) -> RpcMsgResp {
        let ln = match backend(maker) {
            Ok(ln) => ln,
            Err(resp) => return resp,
        };
        let peer = match counterparty.parse::<PublicKey>() {
            Ok(key) => key,
            Err(e) => return RpcMsgResp::ServerError(format!("counterparty: {e}")),
        };
        match ln.close_channel(&ChannelId(user_channel_id), &peer, force) {
            Ok(()) => RpcMsgResp::LnCloseChannelResp,
            Err(e) => RpcMsgResp::ServerError(format!("{e:?}")),
        }
    }

    pub(super) fn ln_new_address<M: MakerRpc>(maker: &Arc<M>) -> RpcMsgResp {
        let ln = match backend(maker) {
            Ok(ln) => ln,
            Err(resp) => return resp,
        };
        match ln.new_onchain_address() {
            Ok(address) => RpcMsgResp::LnNewAddressResp(address.to_string()),
            Err(e) => RpcMsgResp::ServerError(format!("{e:?}")),
        }
    }

    /// Answers as soon as the swap is on its way; see
    /// [`spawn_fund_channel`](crate::maker::fund_channel::spawn_fund_channel)
    /// for what runs after the reply and what a failure leaves behind.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn ln_fund_channel<M: MakerRpc>(
        maker: &Arc<M>,
        node_id: String,
        peer_address: String,
        capacity: u64,
        headroom: u64,
        makers: Vec<String>,
        push_msat: Option<u64>,
        announce: bool,
        protocol: ProtocolVersion,
        tor: bool,
    ) -> RpcMsgResp {
        // The swap spends the maker's coins, so it races the fidelity bond
        // for them exactly as `SendToAddress` would: the bond can take the
        // inputs the swap planned on, and the swap can take the ones the bond
        // is waiting for, leaving startup asking for another deposit.
        if maker.refuses_spends() {
            return RpcMsgResp::ServerError(
                "makerd is still setting up its fidelity bond; ln-fund-channel works once that \
                 is done"
                    .to_string(),
            );
        }
        // A drain stops the server at its deadline with whatever is still
        // running, and nothing resumes a channel open after the restart: the
        // swapped funds wait in the node's on-chain wallet for
        // `ln-open-channel`. Inbound swaps are refused from the moment the
        // drain starts, and so is this one.
        if maker.is_draining() {
            return RpcMsgResp::ServerError(
                "makerd is stopping and takes no new swaps; ln-fund-channel needs a server that \
                 is staying up"
                    .to_string(),
            );
        }
        let request = FundChannelRequest {
            node_id,
            peer_address,
            capacity: Amount::from_sat(capacity),
            headroom: Amount::from_sat(headroom),
            makers,
            push_msat,
            announce,
            connection_type: if tor {
                ConnectionType::Tor
            } else {
                ConnectionType::Clearnet
            },
            protocol,
        };
        match M::ln_fund_channel(maker, request) {
            Ok(started) => RpcMsgResp::LnFundChannelResp {
                funding_address: started.funding_address,
                swap_amount: started.swap_amount.to_sat(),
            },
            Err(e) => RpcMsgResp::ServerError(format!("{e:?}")),
        }
    }

    /// Closes a channel and swaps what it returns.
    ///
    /// Gated like `ln-fund-channel`: the swap spends the maker's coins, so it
    /// races the fidelity bond at startup, and a drain would stop the server
    /// with the proceeds halfway through a swap.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn ln_close_into_swap<M: MakerRpc>(
        maker: &Arc<M>,
        channel_id: String,
        node_id: String,
        swap_amount: u64,
        headroom: u64,
        makers: Vec<String>,
        protocol: crate::protocol::common_messages::ProtocolVersion,
        tor: bool,
    ) -> RpcMsgResp {
        if maker.refuses_spends() {
            return RpcMsgResp::ServerError(
                "makerd is still setting up its fidelity bond; ln-close-into-swap works once \
                 that is done"
                    .to_string(),
            );
        }
        if maker.is_draining() {
            return RpcMsgResp::ServerError(
                "makerd is stopping and takes no new swaps; ln-close-into-swap needs a server \
                 that is staying up"
                    .to_string(),
            );
        }
        let request = crate::maker::close_channel::CloseIntoSwapRequest {
            channel_id,
            node_id,
            swap_amount: Amount::from_sat(swap_amount),
            headroom: Amount::from_sat(headroom),
            makers,
            connection_type: if tor {
                ConnectionType::Tor
            } else {
                ConnectionType::Clearnet
            },
            protocol,
        };
        match M::ln_close_into_swap(maker, request) {
            Ok(started) => RpcMsgResp::LnCloseIntoSwapResp {
                address: started.address,
                swap_amount: started.swap_amount.to_sat(),
            },
            Err(e) => RpcMsgResp::ServerError(format!("{e:?}")),
        }
    }

    pub(super) fn ln_recover<M: MakerRpc>(maker: &Arc<M>) -> RpcMsgResp {
        // Deliberately not gated on a reachable backend: the pass itself
        // bails when there is none, and an operator running this wants to
        // know how many swaps are on record either way.
        RpcMsgResp::LnRecoverResp(M::ln_recover(maker))
    }
}

#[cfg(not(feature = "lightning"))]
mod lightning_rpc {
    use std::sync::Arc;

    use super::{MakerRpc, RpcMsgResp};

    /// The same answer for every Lightning command in a build without the
    /// feature: the command is known, the capability is not compiled in.
    fn unsupported() -> RpcMsgResp {
        RpcMsgResp::ServerError("this maker was built without the `lightning` feature".to_string())
    }

    pub(super) fn ln_node<M: MakerRpc>(_maker: &Arc<M>) -> RpcMsgResp {
        unsupported()
    }
    pub(super) fn ln_channels<M: MakerRpc>(_maker: &Arc<M>) -> RpcMsgResp {
        unsupported()
    }
    pub(super) fn ln_swaps<M: MakerRpc>(_maker: &Arc<M>) -> RpcMsgResp {
        unsupported()
    }
    pub(super) fn ln_open_channel<M: MakerRpc>(
        _maker: &Arc<M>,
        _node_id: String,
        _address: String,
        _amount: u64,
        _push_msat: Option<u64>,
        _announce: bool,
    ) -> RpcMsgResp {
        unsupported()
    }
    pub(super) fn ln_close_channel<M: MakerRpc>(
        _maker: &Arc<M>,
        _user_channel_id: String,
        _counterparty: String,
        _force: bool,
    ) -> RpcMsgResp {
        unsupported()
    }
    pub(super) fn ln_new_address<M: MakerRpc>(_maker: &Arc<M>) -> RpcMsgResp {
        unsupported()
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn ln_fund_channel<M: MakerRpc>(
        _maker: &Arc<M>,
        _node_id: String,
        _peer_address: String,
        _capacity: u64,
        _headroom: u64,
        _makers: Vec<String>,
        _push_msat: Option<u64>,
        _announce: bool,
        _protocol: crate::protocol::common_messages::ProtocolVersion,
        _tor: bool,
    ) -> RpcMsgResp {
        unsupported()
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn ln_close_into_swap<M: MakerRpc>(
        _maker: &Arc<M>,
        _channel_id: String,
        _node_id: String,
        _swap_amount: u64,
        _headroom: u64,
        _makers: Vec<String>,
        _protocol: crate::protocol::common_messages::ProtocolVersion,
        _tor: bool,
    ) -> RpcMsgResp {
        unsupported()
    }
    pub(super) fn ln_recover<M: MakerRpc>(_maker: &Arc<M>) -> RpcMsgResp {
        unsupported()
    }
}

use lightning_rpc::{
    ln_channels, ln_close_channel, ln_close_into_swap, ln_fund_channel, ln_new_address, ln_node,
    ln_open_channel, ln_recover, ln_swaps,
};
