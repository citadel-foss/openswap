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
    bip324_stream::PlaintextStream,
    blocklist::AddressBlocklist,
    lock_debug,
    maker::{
        api::{MakerServerConfig, ShutdownSignal},
        error::MakerError,
        rpc::messages::RpcMsgResp,
    },
    utill::{is_unusable_fee_rate, parse_checked_address, send_message, HEART_BEAT_INTERVAL, UTXO},
    wallet::{infer_address_type, AddressType, Destination, Wallet},
};
use std::{path::Path, sync::RwLock};

const RPC_COOKIE_FILE: &str = "rpc_cookie";

/// How long a client may stay silent, how long its whole request may then take
/// to arrive, and how long a reply may stay unsent.
const RPC_IO_TIMEOUT: Duration = Duration::from_secs(20);

/// Largest request a client may send. The server reads and decodes a request
/// before it can check the cookie in it.
const MAX_RPC_REQUEST_SIZE: usize = 1024 * 1024;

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
            // Data or EOF: `handle_request` takes it from here.
            Ok(_) => return Ok(true),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if Instant::now() >= deadline {
                    return Err(e);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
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
    /// The `npub` takers reach a clearnet maker by; `None` over Tor.
    fn relay_address(&self) -> Option<String> {
        None
    }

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
    let deadline = Instant::now() + RPC_IO_TIMEOUT;
    let mut reader = PlaintextStream::new(socket.try_clone()?)?;
    let msg_bytes = reader.read_frame_capped(Some(deadline), MAX_RPC_REQUEST_SIZE)?;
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
        RpcMsgReq::GetTorAddress => match maker.relay_address() {
            Some(npub) => RpcMsgResp::GetTorAddressResp(format!(
                "Maker runs over its Nostr relays as {npub}; it has no onion address"
            )),
            #[cfg(feature = "integration-test")]
            None => RpcMsgResp::GetTorAddressResp("Maker is not running on TOR".to_string()),
            #[cfg(not(feature = "integration-test"))]
            None => RpcMsgResp::GetTorAddressResp(maker.get_tor_hostname()?),
        },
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
                // On some systems, macOS for one, an accepted socket inherits the
                // listener's mode, and a read would fail between two packets.
                stream.set_nonblocking(false)?;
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
    use crate::{
        error::NetError,
        maker::rpc::messages::AuthenticatedRpcRequest,
        utill::{read_message, MIN_RELAY_FEE_RATE},
    };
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
        let double = guard_double(dir.path(), MakerServerConfig::default().rpc_port);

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

    /// A double with its data in `data_dir` and `rpc_port` configured.
    fn guard_double(data_dir: &Path, rpc_port: u16) -> Arc<GuardDouble> {
        Arc::new(GuardDouble {
            config: MakerServerConfig {
                rpc_port,
                ..MakerServerConfig::default()
            },
            data_dir: data_dir.to_path_buf(),
            shutdown: ShutdownSignal::new(),
            draining: AtomicBool::new(false),
        })
    }

    /// The client's and the server's end of one connection. The client's reads
    /// and both ends' writes give up after 10 s.
    fn rpc_socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        for end in [&client, &server] {
            end.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            end.set_write_timeout(Some(Duration::from_secs(10)))
                .unwrap();
        }
        (client, server)
    }

    /// Hands the handler a valid `Ping` padded to `len` bytes, which the client
    /// sends in three pieces 100 ms apart, and returns the reply.
    fn padded_ping(len: usize) -> Result<RpcMsgResp, MakerError> {
        let encode = |padding: usize| {
            serde_cbor::to_vec(&Value::Map(BTreeMap::from([
                (Value::Text("token".into()), Value::Text("cookie".into())),
                (Value::Text("request".into()), Value::Text("Ping".into())),
                (
                    Value::Text("future_field".into()),
                    Value::Bytes(vec![0; padding]),
                ),
            ])))
            .unwrap()
        };
        // From 64 KiB up, CBOR writes the padding's length in 4 bytes.
        let padding = 64 * 1024;
        let request = encode(padding + len - encode(padding).len());
        assert_eq!(request.len(), len);
        let mut frame = (len as u32).to_be_bytes().to_vec();
        frame.extend(request);

        let (mut client, mut server) = rpc_socket_pair();
        let sender = std::thread::spawn(move || {
            for piece in [&frame[..2], &frame[2..100], &frame[100..]] {
                // A refused request is cut off while it is still being sent.
                if client.write_all(piece).is_err() {
                    break;
                }
                sleep(Duration::from_millis(100));
            }
            read_message(&mut client).ok()
        });
        let result = handle_request(&guard_double(Path::new("."), 0), &mut server, "cookie");
        drop(server);
        let reply = sender.join().unwrap();
        result.map(|()| serde_cbor::from_slice(&reply.unwrap()).unwrap())
    }

    /// An honest request of exactly 1 MiB that arrives in three pieces is
    /// answered.
    #[test]
    fn a_request_in_pieces_at_the_size_limit_is_answered() {
        let reply = padded_ping(1024 * 1024).unwrap();
        assert!(matches!(reply, RpcMsgResp::Pong), "{:?}", reply);
    }

    /// The same request at 1 MiB + 1 byte is refused even with a valid cookie.
    #[test]
    fn a_request_one_byte_over_the_size_limit_is_refused() {
        let result = padded_ping(1024 * 1024 + 1);
        assert!(
            matches!(result, Err(MakerError::Net(NetError::MessageTooLarge))),
            "{:?}",
            result
        );
    }

    /// Lengths of 1 MiB + 1 and `u32::MAX` are refused on their own. The client
    /// sends no body and closes its sending side, so a handler that looked for
    /// one would report the close instead.
    #[test]
    fn an_oversized_length_is_refused_without_waiting_for_the_body() {
        for len in [MAX_RPC_REQUEST_SIZE as u32 + 1, u32::MAX] {
            let (mut client, mut server) = rpc_socket_pair();
            client.write_all(&len.to_be_bytes()).unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();
            let result = handle_request(&guard_double(Path::new("."), 0), &mut server, "cookie");
            assert!(
                matches!(result, Err(MakerError::Net(NetError::MessageTooLarge))),
                "{:?}",
                result
            );
        }
    }

    /// The first client announces 1024 bytes and sends one a second, never
    /// silent for long. It is cut off no sooner than 20 s in, and the second
    /// client's `Stop`, already waiting in its socket, is answered within two
    /// request deadlines (40 s) and ends the server. This runs for about 30 s,
    /// since it waits out the server's real 20 s deadline.
    #[test]
    fn a_trickling_client_is_cut_off_and_the_next_one_is_served() {
        let dir = bitcoind::tempfile::tempdir().unwrap();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let double = guard_double(dir.path(), port);
        let maker = double.clone();
        let server = std::thread::spawn(move || start_rpc_server(maker).unwrap());

        // The server listens before it writes its 64 character cookie.
        let give_up = Instant::now() + Duration::from_secs(10);
        let cookie = loop {
            match fs::read_to_string(dir.path().join(RPC_COOKIE_FILE)) {
                Ok(cookie) if cookie.len() == 64 => break cookie,
                _ => assert!(Instant::now() < give_up, "no RPC cookie after 10 s"),
            }
            sleep(Duration::from_millis(50));
        };

        let started = Instant::now();
        let mut first = TcpStream::connect(("127.0.0.1", port)).unwrap();
        first.write_all(&1024_u32.to_be_bytes()).unwrap();
        std::thread::spawn(move || {
            while first.write_all(&[0]).is_ok() {
                sleep(Duration::from_secs(1));
            }
        });

        let mut second = TcpStream::connect(("127.0.0.1", port)).unwrap();
        second.set_read_timeout(Some(RPC_IO_TIMEOUT * 2)).unwrap();
        let stop = AuthenticatedRpcRequest {
            token: cookie,
            request: RpcMsgReq::Stop,
        };
        send_message(&mut second, &stop).unwrap();
        let reply: RpcMsgResp =
            serde_cbor::from_slice(&read_message(&mut second).unwrap()).unwrap();
        assert!(matches!(reply, RpcMsgResp::Shutdown), "{:?}", reply);
        assert!(started.elapsed() >= RPC_IO_TIMEOUT, "cut off early");
        assert!(double.shutdown.load(Relaxed));
        server.join().unwrap();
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
