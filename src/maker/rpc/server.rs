use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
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
            let new_address =
                Wallet::allocate_after_scan(maker.wallet(), maker.shutdown(), |wallet| {
                    wallet.get_next_external_address(AddressType::P2TR)
                })?;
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

                let txid =
                    Wallet::allocate_after_scan(maker.wallet(), maker.shutdown(), |wallet| {
                        // Before selecting: the scan may hold the only eligible coin.
                        wallet.check_core_scan_before_allocation()?;
                        let coins_to_send =
                            wallet.coin_select(amount, feerate, address_type, None, None)?;
                        let tx = wallet.spend_from_wallet(
                            feerate,
                            destination.clone(),
                            &coins_to_send,
                        )?;
                        // Under the guard that selected the coins, so no swap claims
                        // them first. No broadcast result is retried: it runs once.
                        let sent = wallet.send_tx(&tx);
                        if sent.is_ok() {
                            // Spent, though the cache lists them until the next sync.
                            for input in &tx.input {
                                wallet.store.utxo_cache.remove(&input.previous_output);
                            }
                        }
                        Ok(sent)
                    })??;

                log::info!("Sync at:----handle_request----");
                Wallet::sync_and_save_shared(maker.wallet(), maker.shutdown())?;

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
            if let Err(e) = Wallet::sync_and_save_shared(maker.wallet(), maker.shutdown()) {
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
    fn new_address_waits_for_a_core_scan() {
        rpc_waits_for_a_core_scan(false, false);
    }

    #[test]
    fn send_to_address_reselects_inputs_after_a_core_scan() {
        rpc_waits_for_a_core_scan(true, true);
    }

    /// With no cached coin large enough, selection alone would fail before
    /// the spend reached the scan check.
    #[test]
    fn send_to_address_waits_for_a_scan_before_selecting_without_an_eligible_coin() {
        rpc_waits_for_a_core_scan(true, false);
    }

    fn rpc_waits_for_a_core_scan(send_payment: bool, stale_cache: bool) {
        use crate::{
            maker::api::tests::compat_test_maker,
            wallet::{core_seed_utxo, pend_core_import_with_rpc},
        };
        use bitcoin::{
            consensus::encode::{deserialize_hex, serialize_hex},
            Address, Network, OutPoint, Transaction,
        };
        use serde_json::json;
        use std::{sync::mpsc, thread};

        let dir = bitcoind::tempfile::tempdir().unwrap();
        let mut maker = compat_test_maker(dir.path(), Vec::new());
        Arc::get_mut(&mut maker).unwrap().config.network = Network::Regtest;
        let (entered, scanning) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let broadcasts = Arc::new(Mutex::new(Vec::<Transaction>::new()));
        let (request, fresh_input) = {
            let mut wallet = maker.wallet.write().unwrap();
            let (old, stale) = core_seed_utxo(&wallet, 0);
            let (fresh, refreshed) = core_seed_utxo(&wallet, 1);
            let fresh_input = OutPoint::new(fresh.compute_txid(), 0);
            if send_payment {
                let mut cached = stale;
                if !stale_cache {
                    // Too small to pay, so selection alone finds no coin.
                    cached["amount"] = json!(0.0001);
                }
                wallet
                    .update_utxo_cache(vec![serde_json::from_value(cached).unwrap()])
                    .unwrap();
            }
            let address =
                Address::from_script(&old.output[0].script_pubkey, Network::Regtest).unwrap();
            let paused = Mutex::new(Some(paused));
            let sent = broadcasts.clone();
            pend_core_import_with_rpc(&mut wallet, move |method, params| match method {
                "importdescriptors" => {
                    if let Some(paused) = paused.lock().unwrap().take() {
                        entered.send(()).unwrap();
                        paused.recv_timeout(Duration::from_secs(15)).unwrap();
                    }
                    let count = params[0].as_array().unwrap().len();
                    Some(json!(vec![json!({ "success": true }); count]))
                }
                "listunspent" if send_payment && sent.lock().unwrap().is_empty() => {
                    Some(json!([refreshed]))
                }
                "getrawtransaction" => {
                    assert_eq!(params[0], json!(fresh_input.txid));
                    Some(json!(serialize_hex(&fresh)))
                }
                "sendrawtransaction" => {
                    let tx: Transaction = deserialize_hex(params[0].as_str().unwrap()).unwrap();
                    let txid = tx.compute_txid();
                    sent.lock().unwrap().push(tx);
                    Some(json!(txid))
                }
                _ => None,
            });
            let request = if send_payment {
                RpcMsgReq::SendToAddress {
                    address: address.to_string(),
                    amount: 50_000,
                    feerate: 1.0,
                }
            } else {
                RpcMsgReq::NewAddress
            };
            (request, fresh_input)
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let cookie = write_rpc_cookie(dir.path()).unwrap();
        send_message(
            &mut client,
            &AuthenticatedRpcRequest {
                token: cookie.clone(),
                request,
            },
        )
        .unwrap();
        let handler = thread::spawn({
            let maker = maker.clone();
            move || handle_request(&maker, &mut server, &cookie)
        });

        scanning
            .recv_timeout(Duration::from_secs(5))
            .expect("RPC must wait for the scan");
        assert!(
            maker.wallet.try_write().is_ok(),
            "wallet must be available during the scan"
        );
        assert!(broadcasts.lock().unwrap().is_empty());
        resume.send(()).unwrap();
        handler.join().unwrap().unwrap();
        let reply: RpcMsgResp =
            serde_cbor::from_slice(&read_message(&mut client).unwrap()).unwrap();
        let broadcasts = broadcasts.lock().unwrap();
        if send_payment {
            assert_eq!(broadcasts.len(), 1);
            let tx = &broadcasts[0];
            assert_eq!(tx.input[0].previous_output, fresh_input);
            assert_eq!(tx.output[0].value, Amount::from_sat(50_000));
            assert!(
                matches!(reply, RpcMsgResp::SendToAddressResp(txid) if txid == tx.compute_txid().to_string())
            );
        } else {
            assert!(
                matches!(reply, RpcMsgResp::NewAddressResp(address) if parse_checked_address(&address, Network::Regtest).is_ok())
            );
            assert!(broadcasts.is_empty());
        }
    }

    /// A coin that a payment spends must not fund a swap, neither before the
    /// broadcast nor while Core scans in the sync that follows it.
    #[test]
    fn send_to_address_keeps_its_coins_from_swaps() {
        use bitcoin::{consensus::encode::deserialize_hex, Transaction};
        use serde_json::json;
        use std::sync::mpsc;

        let (reached, broadcast) = mpsc::channel();
        let (entered, scanning) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let sent = AtomicBool::new(false);
        let paused = Mutex::new(Some(paused));
        let (maker, coin, payment) = pay_from_only_coin(move |wallet, method, params| {
            if method == "sendrawtransaction" {
                let tx: Transaction = deserialize_hex(params[0].as_str().unwrap()).unwrap();
                let txid = tx.compute_txid();
                reached.send((tx, wallet.try_read().is_ok())).unwrap();
                sent.store(true, Relaxed);
                return Some(json!(txid));
            }
            if !sent.load(Relaxed) {
                return None;
            }
            match method {
                // Core holds no descriptor, so the payment's sync must scan.
                "listdescriptors" if paused.lock().unwrap().is_some() => {
                    Some(json!({ "descriptors": [] }))
                }
                "importdescriptors" => {
                    if let Some(paused) = paused.lock().unwrap().take() {
                        entered.send(()).unwrap();
                        paused.recv_timeout(Duration::from_secs(15)).unwrap();
                    }
                    None
                }
                "listunspent" => Some(json!([])),
                _ => None,
            }
        });

        let timeout = Duration::from_secs(10);
        let (tx, wallet_free) = broadcast.recv_timeout(timeout).unwrap();
        scanning
            .recv_timeout(timeout)
            .expect("the payment's sync must scan");
        let claimed = {
            let mut wallet = maker
                .wallet
                .try_write()
                .expect("wallet must be available during the scan");
            assert!(wallet.core_scan_active);
            wallet.claim_swap_inputs("swap", &[coin])
        };
        resume.send(()).unwrap();
        let reply = payment.join().unwrap().unwrap();

        assert_eq!(tx.input.len(), 1);
        assert_eq!(tx.input[0].previous_output, coin);
        assert!(
            matches!(reply, RpcMsgResp::SendToAddressResp(txid) if txid == tx.compute_txid().to_string())
        );
        let wallet = maker.wallet.read().unwrap();
        assert!(!wallet.core_scan_active);
        assert!(wallet.list_all_utxo().is_empty());
        assert!(
            !wallet_free && !claimed,
            "wallet free during the broadcast: {}, spent coin claimed by a swap: {}",
            wallet_free,
            claimed
        );
    }

    /// An unreadable reply stands for any failed broadcast: the transaction
    /// may still land, so nothing may pay again or write the coin off.
    #[test]
    fn send_to_address_reports_a_failed_broadcast_without_retrying() {
        use serde_json::json;
        use std::sync::atomic::AtomicUsize;

        let broadcasts = Arc::new(AtomicUsize::new(0));
        let count = broadcasts.clone();
        let (maker, coin, payment) = pay_from_only_coin(move |_, method, _| {
            (method == "sendrawtransaction").then(|| {
                count.fetch_add(1, Relaxed);
                json!("not a txid")
            })
        });

        let reply = payment.join().unwrap();
        assert!(matches!(reply, Err(MakerError::Wallet(_))), "{:?}", reply);
        assert_eq!(broadcasts.load(Relaxed), 1);
        let mut wallet = maker.wallet.write().unwrap();
        assert!(wallet.claim_swap_inputs("swap", &[coin]));
    }

    /// Starts an RPC payment from a maker that owns one coin. `rpc` answers
    /// for Core first, and may look at the wallet's lock.
    fn pay_from_only_coin(
        rpc: impl Fn(&RwLock<Wallet>, &str, &serde_json::Value) -> Option<serde_json::Value>
            + Send
            + Sync
            + 'static,
    ) -> (
        Arc<crate::maker::api::MakerServer>,
        bitcoin::OutPoint,
        std::thread::JoinHandle<Result<RpcMsgResp, MakerError>>,
    ) {
        use crate::{
            maker::api::tests::compat_test_maker,
            wallet::{core_seed_utxo, pend_core_import_with_rpc},
        };
        use bitcoin::{Address, Network, OutPoint};
        use serde_json::json;

        let dir = bitcoind::tempfile::tempdir().unwrap();
        let mut maker = compat_test_maker(dir.path(), Vec::new());
        Arc::get_mut(&mut maker).unwrap().config.network = Network::Regtest;
        let funding = {
            let mut wallet = maker.wallet.write().unwrap();
            let (funding, unspent) = core_seed_utxo(&wallet, 0);
            wallet
                .update_utxo_cache(vec![serde_json::from_value(unspent.clone()).unwrap()])
                .unwrap();
            let live = maker.wallet.clone();
            pend_core_import_with_rpc(&mut wallet, move |method, params| {
                rpc(&live, method, params)
                    .or_else(|| (method == "listunspent").then(|| json!([unspent])))
            });
            funding
        };
        let address =
            Address::from_script(&funding.output[0].script_pubkey, Network::Regtest).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let cookie = write_rpc_cookie(dir.path()).unwrap();
        send_message(
            &mut client,
            &AuthenticatedRpcRequest {
                token: cookie.clone(),
                request: RpcMsgReq::SendToAddress {
                    address: address.to_string(),
                    amount: 50_000,
                    feerate: 1.0,
                },
            },
        )
        .unwrap();
        let payment = std::thread::spawn({
            let maker = maker.clone();
            move || {
                let _dir = dir;
                handle_request(&maker, &mut server, &cookie)?;
                Ok(serde_cbor::from_slice(&read_message(&mut client).unwrap()).unwrap())
            }
        });
        (maker, OutPoint::new(funding.compute_txid(), 0), payment)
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
        maker::rpc::{LnChannelSummary, LnNodeStatus},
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
    pub(super) fn ln_recover<M: MakerRpc>(_maker: &Arc<M>) -> RpcMsgResp {
        unsupported()
    }
}

use lightning_rpc::{
    ln_channels, ln_close_channel, ln_new_address, ln_node, ln_open_channel, ln_recover, ln_swaps,
};
