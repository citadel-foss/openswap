use std::{fs, net::TcpStream, path::PathBuf, time::Duration};

use clap::Parser;
use openswap::{
    blocklist::BlocklistEntry,
    maker::{AuthenticatedRpcRequest, MakerError, RpcMsgReq, RpcMsgResp},
    protocol::common_messages::ProtocolVersion,
    utill::{get_maker_dir, is_unusable_fee_rate, read_message, send_message, MIN_RELAY_FEE_RATE},
};

/// A simple command line app to operate the makerd server.
///
/// The app works as an RPC client for makerd, useful to access the server, retrieve information, and manage server operations.
///
/// For more detailed usage information, please refer: <https://github.com/citadel-foss/openswap/blob/master/docs/maker-cli.md>
///
/// This is early beta, and there are known and unknown bugs. Please report issues at: <https://github.com/citadel-foss/openswap/issues>
#[derive(Parser, Debug)]
#[command(version = option_env ! ("CARGO_PKG_VERSION").unwrap_or("unknown"),
author = option_env ! ("CARGO_PKG_AUTHORS").unwrap_or(""))]
struct App {
    /// Sets the rpc-port of Makerd
    #[arg(long, short = 'p', default_value = "127.0.0.1:6103")]
    rpc_port: String,
    /// Maker data directory used to read the RPC authentication cookie
    #[arg(long, short = 'd')]
    data_directory: Option<PathBuf>,
    /// The command to execute
    #[command(subcommand)]
    command: Commands,
}

#[derive(Parser, Debug)]
enum Commands {
    /// Sends a ping to makerd. Will return a pong.
    SendPing,
    /// Lists all utxos in the wallet. Including fidelity bonds.
    ListUtxo,
    /// Lists utxos received from incoming swaps.
    ListUtxoSwap,
    /// Lists HTLC contract utxos.
    ListUtxoContract,
    /// Lists fidelity bond utxos.
    ListUtxoFidelity,
    /// Get total wallet balances of different categories.
    /// regular: All single signature regular wallet coins (seed balance).
    /// swap: All 2of2 multisig coins received in swaps.
    /// contract: All live contract transaction balance locked in timelocks. If you see value in this field, you have unfinished or malfinished swaps. makerd recovers them on its own.
    /// fidelity: All coins locked in fidelity bonds.
    /// spendable: Spendable amount in wallet (regular + swap balance).
    GetBalances,
    /// Gets a new bitcoin receiving address
    GetNewAddress,
    /// Send Bitcoin to an external address and return the txid.
    SendToAddress {
        /// Recipient's address.
        #[arg(long, short = 't')]
        address: String,
        /// Amount to send in sats
        #[arg(long, short = 'a')]
        amount: u64,
        /// Feerate in sats/vByte. Defaults to the 1 sats/vByte relay floor;
        /// below-floor or non-finite values are rejected.
        #[arg(long, short = 'f')]
        feerate: Option<f64>,
    },
    /// Show the server tor address
    ShowTorAddress,
    /// Show the data directory path
    ShowDataDir,
    /// Stop makerd after the swaps in progress finish, within an hour at most.
    /// New swaps are refused meanwhile. Returns before makerd has exited
    Stop {
        /// Stop at once. Swaps in progress then fail and settle on-chain
        #[arg(long)]
        now: bool,
    },
    /// Show all the fidelity bonds, current and previous, with an (index, {bond_proof, is_spent}) tuple.
    ShowFidelity,
    /// Sync the Maker wallet with the current blockchain state.
    SyncWallet,
    /// List the swaps this maker has done, with the fees earned.
    /// With --swap-id, show the full report of that swap.
    ListSwaps {
        /// Show only this swap, in full.
        #[arg(long, short = 's')]
        swap_id: Option<String>,
        /// Most rows to list, newest first. The default is 100, the most 10000.
        /// Use 0 for totals only. The totals cover the full requested range.
        #[arg(long, short = 'n')]
        limit: Option<u32>,
        /// Include reports at or after this Unix timestamp in seconds.
        #[arg(long, conflicts_with = "swap_id")]
        since: Option<u64>,
        /// Include reports before this Unix timestamp in seconds.
        #[arg(long, conflicts_with = "swap_id")]
        until: Option<u64>,
    },
    /// Verify the deniability proof for a specific swap.
    VerifyDeniability {
        /// The swap ID to verify.
        #[arg(long, short = 's')]
        swap_id: String,
    },
    /// Add or update an address in the funding-source blocklist.
    BlocklistAdd {
        /// Bitcoin address to block.
        address: String,
        /// Optional note explaining why the address is blocked.
        #[arg(long, short = 'l')]
        label: Option<String>,
    },
    /// Remove an address from the funding-source blocklist.
    BlocklistRemove {
        /// Bitcoin address to remove.
        address: String,
    },
    /// Show the Lightning node this maker uses: identity, sync height and
    /// balances. The node keeps its own on-chain wallet, separate from the
    /// maker's.
    LnNode,
    /// List the Lightning node's channels. Outbound capacity bounds what
    /// this maker can serve as swap-in, inbound capacity what it can serve
    /// as swap-out, so this is where an offer serving only one direction is
    /// explained.
    LnChannels,
    /// List the Lightning swaps this maker is currently serving.
    LnSwaps,
    /// Open a channel from the Lightning node to a peer, funded from the
    /// node's own on-chain wallet.
    LnOpenChannel {
        /// The peer's node id.
        node_id: String,
        /// The peer's network address as `host:port`.
        address: String,
        /// Channel capacity in satoshis.
        #[arg(long, short = 'a')]
        amount: u64,
        /// Millisatoshis to push to the peer, giving it inbound capacity at
        /// open time.
        #[arg(long, short = 'p')]
        push_msat: Option<u64>,
        /// Announce the channel to the network.
        #[arg(long)]
        announce: bool,
    },
    /// Swap the maker's own coins to the Lightning node, then open a channel
    /// with what the swap delivers.
    ///
    /// A maker's coins are known to whoever it swapped them with, so opening
    /// a channel straight from them ties the channel to that swap. This
    /// swaps first and has the swap pay the node directly, so the output the
    /// channel is funded from is the swap's own.
    ///
    /// The command answers as soon as the swap is on its way; the channel
    /// opens minutes later, once the payment confirms at the node. Watch the
    /// maker's log, or `ln-node`, for the balance arriving.
    LnFundChannel {
        /// The peer's node id.
        node_id: String,
        /// The peer's network address as `host:port`.
        peer_address: String,
        /// Channel capacity in satoshis.
        #[arg(long, short = 'a')]
        capacity: u64,
        /// Satoshis to swap on top of the capacity, for the funding
        /// transaction and the node's anchor reserve. What is left over stays
        /// in the node's on-chain wallet.
        #[arg(long, default_value_t = 10_000)]
        headroom: u64,
        /// A maker to swap through, repeated once per hop, in route order.
        /// The maker discovers none of its own.
        #[arg(long = "maker", required = true)]
        makers: Vec<String>,
        /// Millisatoshis to push to the peer at open time.
        #[arg(long, short = 'p')]
        push_msat: Option<u64>,
        /// Announce the channel to the network.
        #[arg(long)]
        announce: bool,
        /// Swap over the Legacy protocol rather than Taproot.
        #[arg(long)]
        legacy: bool,
        /// Reach the makers over Tor.
        #[arg(long)]
        tor: bool,
    },
    /// Close a Lightning channel and swap what it returns.
    ///
    /// A channel's close output is a coin its peer can recognise, so
    /// spending it ties whatever it pays for back to the channel. This closes
    /// the channel cooperatively, has the node send the proceeds to the
    /// maker's own wallet, and swaps them there.
    ///
    /// The command answers as soon as the close is requested; the swap starts
    /// once the close and the transfer confirm, which is tens of minutes.
    /// Watch the maker's log for the swap.
    LnCloseIntoSwap {
        /// Stable channel identifier, as `ln-channels` reports it.
        channel_id: String,
        /// The channel's counterparty node id.
        node_id: String,
        /// Satoshis the swap carries.
        #[arg(long, short = 'a')]
        swap_amount: u64,
        /// Satoshis moved along with the swap amount, to pay for the swap's
        /// own funding transaction. Together they are below what the channel
        /// holds: the close pays a fee out of it too.
        #[arg(long, default_value_t = 10_000)]
        headroom: u64,
        /// A maker to swap through, repeated once per hop, in route order.
        /// The maker discovers none of its own.
        #[arg(long = "maker", required = true)]
        makers: Vec<String>,
        /// Swap over the Legacy protocol rather than Taproot.
        #[arg(long)]
        legacy: bool,
        /// Reach the makers over Tor.
        #[arg(long)]
        tor: bool,
    },
    /// Close one of the Lightning node's channels.
    LnCloseChannel {
        /// Stable channel identifier, as `ln-channels` reports it.
        user_channel_id: String,
        /// The channel's counterparty node id.
        counterparty: String,
        /// Force-close rather than cooperate. This locks the funds up for the
        /// channel's timelock, so prefer a cooperative close.
        #[arg(long)]
        force: bool,
    },
    /// Get a fresh on-chain address of the Lightning node, to fund the node's
    /// own wallet.
    LnNewAddress,
    /// Run a Lightning recovery pass now, over every swap on record.
    ///
    /// The background watchdog leaves a swap alone for five minutes after it
    /// was last touched, assuming its connection handler is still working on
    /// it. Use this when a swap is visibly stuck and you would otherwise
    /// restart the server to nudge it. Each step is idempotent, so running it
    /// twice does no harm.
    LnRecover,
}

/// Reads the RPC cookie, connects to makerd and runs the chosen command.
fn main() -> Result<(), MakerError> {
    let cli = App::parse();
    let data_dir = match cli.data_directory {
        Some(dir) => dir,
        None => get_maker_dir()?,
    };
    let rpc_cookie = fs::read_to_string(data_dir.join("rpc_cookie"))?
        .trim()
        .to_owned();

    let stream = TcpStream::connect(cli.rpc_port)?;

    match cli.command {
        Commands::SendPing => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::Ping)?;
        }
        Commands::ListUtxoContract => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::ContractUtxo)?;
        }
        Commands::ListUtxoFidelity => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::FidelityUtxo)?;
        }
        Commands::GetBalances => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::Balances)?;
        }
        Commands::ListUtxo => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::Utxo)?;
        }
        Commands::ListUtxoSwap => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::SwapUtxo)?;
        }
        Commands::GetNewAddress => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::NewAddress)?;
        }
        Commands::SendToAddress {
            address,
            amount,
            feerate,
        } => {
            let feerate = match feerate {
                // Below the relay floor the tx would not propagate.
                Some(rate) if is_unusable_fee_rate(rate) => {
                    return Err(MakerError::General(
                        "feerate must be finite and at least the 1 sats/vB relay floor",
                    ));
                }
                Some(rate) => rate,
                None => MIN_RELAY_FEE_RATE,
            };
            send_rpc_req(
                stream,
                &rpc_cookie,
                RpcMsgReq::SendToAddress {
                    address,
                    amount,
                    feerate,
                },
            )?;
        }
        Commands::ShowTorAddress => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::GetTorAddress)?;
        }
        Commands::ShowDataDir => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::GetDataDir)?;
        }
        Commands::Stop { now } => {
            send_rpc_req(stream, &rpc_cookie, stop_request(now))?;
            if !now {
                println!(
                    "makerd takes no new swaps and exits once the swaps in progress finish, \
                     within an hour at most.\n\
                     This command returns before makerd has exited: wait for the process to end.\n\
                     Run `maker-cli stop --now` to stop at once. Swaps in progress then settle on-chain."
                );
            }
        }
        Commands::ShowFidelity => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::ListFidelity)?;
        }
        Commands::SyncWallet => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::SyncWallet)?;
        }
        Commands::ListSwaps {
            swap_id,
            limit,
            since,
            until,
        } => {
            let request = if since.is_some() || until.is_some() {
                RpcMsgReq::ListSwapsInRange {
                    since,
                    until,
                    limit,
                }
            } else {
                RpcMsgReq::ListSwaps { swap_id, limit }
            };
            send_rpc_req(stream, &rpc_cookie, request)?;
        }
        Commands::VerifyDeniability { swap_id } => {
            send_rpc_req(
                stream,
                &rpc_cookie,
                RpcMsgReq::VerifyDeniability { swap_id },
            )?;
        }
        Commands::BlocklistAdd { address, label } => {
            send_rpc_req(
                stream,
                &rpc_cookie,
                RpcMsgReq::BlocklistAdd {
                    entries: vec![BlocklistEntry::new(address, label)],
                },
            )?;
        }
        Commands::BlocklistRemove { address } => {
            send_rpc_req(
                stream,
                &rpc_cookie,
                RpcMsgReq::BlocklistRemove {
                    addresses: vec![address],
                },
            )?;
        }
        Commands::LnNode => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::LnNode)?;
        }
        Commands::LnChannels => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::LnChannels)?;
        }
        Commands::LnSwaps => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::LnSwaps)?;
        }
        Commands::LnOpenChannel {
            node_id,
            address,
            amount,
            push_msat,
            announce,
        } => {
            send_rpc_req(
                stream,
                &rpc_cookie,
                RpcMsgReq::LnOpenChannel {
                    node_id,
                    address,
                    amount,
                    push_msat,
                    announce,
                },
            )?;
        }
        Commands::LnFundChannel {
            node_id,
            peer_address,
            capacity,
            headroom,
            makers,
            push_msat,
            announce,
            legacy,
            tor,
        } => {
            send_rpc_req(
                stream,
                &rpc_cookie,
                RpcMsgReq::LnFundChannel {
                    node_id,
                    peer_address,
                    capacity,
                    headroom,
                    makers,
                    push_msat,
                    announce,
                    protocol: if legacy {
                        ProtocolVersion::Legacy
                    } else {
                        ProtocolVersion::Taproot
                    },
                    tor,
                },
            )?;
        }
        Commands::LnCloseIntoSwap {
            channel_id,
            node_id,
            swap_amount,
            headroom,
            makers,
            legacy,
            tor,
        } => {
            send_rpc_req(
                stream,
                &rpc_cookie,
                RpcMsgReq::LnCloseIntoSwap {
                    channel_id,
                    node_id,
                    swap_amount,
                    headroom,
                    makers,
                    protocol: if legacy {
                        ProtocolVersion::Legacy
                    } else {
                        ProtocolVersion::Taproot
                    },
                    tor,
                },
            )?;
        }
        Commands::LnCloseChannel {
            user_channel_id,
            counterparty,
            force,
        } => {
            send_rpc_req(
                stream,
                &rpc_cookie,
                RpcMsgReq::LnCloseChannel {
                    user_channel_id,
                    counterparty,
                    force,
                },
            )?;
        }
        Commands::LnNewAddress => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::LnNewAddress)?;
        }
        Commands::LnRecover => {
            send_rpc_req(stream, &rpc_cookie, RpcMsgReq::LnRecover)?;
        }
    }

    Ok(())
}

/// `stop` drains; `stop --now` stops at once.
fn stop_request(now: bool) -> RpcMsgReq {
    if now {
        RpcMsgReq::Stop
    } else {
        RpcMsgReq::StopAfterSwaps
    }
}

/// How long most requests may take to answer.
const RPC_REPLY_TIMEOUT: Duration = Duration::from_secs(20);

/// How long `ln-recover` may take to answer. The pass runs before makerd
/// replies: it may first wait for a background pass to finish, and then
/// makes several Lightning backend calls per swap, each allowed its own
/// timeout. Giving up sooner would report a failure while the pass carried on
/// and broadcast, with its result never reaching the operator.
const LN_RECOVER_REPLY_TIMEOUT: Duration = Duration::from_secs(600);

/// A backend call's own timeout, as `lightning::config::DEFAULT_TIMEOUT_SECS`
/// sets it. Spelled out rather than imported: this binary is built without
/// the Lightning backend module, while `ln-fund-channel` and its request
/// variant exist in every build. The assertion below keeps the two in step
/// wherever the module is there to compare against.
const LDK_CALL_TIMEOUT_SECS: u64 = 30;

#[cfg(feature = "lightning")]
const _: () = assert!(LDK_CALL_TIMEOUT_SECS == openswap::lightning::DEFAULT_TIMEOUT_SECS);

/// How long the commands that start a swap of the maker's own may take to
/// answer: `ln-fund-channel` and `ln-close-into-swap`.
///
/// Each makes two Lightning backend calls before makerd replies, and each
/// call is allowed a backend timeout of its own. Funding asks for an address
/// and then for the node's balance — the swap has to know where to pay, and
/// what the node holds decides when the channel can be opened. Closing asks
/// for the channel list and then for the balance, for the same two reasons in
/// the other direction. The budget covers both calls, plus the ordinary reply
/// allowance.
///
/// Giving up sooner would report a failure for a request the daemon went on
/// to accept, and an operator retrying it would start a second swap: nothing
/// guards against a duplicate request, and for funding that means a second
/// channel.
const LN_SWAP_COMMAND_REPLY_TIMEOUT: Duration = Duration::from_secs(
    PREFLIGHT_BACKEND_CALLS * LDK_CALL_TIMEOUT_SECS + RPC_REPLY_TIMEOUT.as_secs(),
);

/// How many backend calls each of those commands makes before replying.
/// Spelled out for the same reason as the timeout above, and checked against
/// the maker's own figure wherever that module is compiled in.
const PREFLIGHT_BACKEND_CALLS: u64 = 2;

#[cfg(feature = "lightning")]
const _: () =
    assert!(PREFLIGHT_BACKEND_CALLS == openswap::maker::fund_channel::PREFLIGHT_BACKEND_CALLS);

/// How long `request` may take to answer.
fn reply_timeout(request: &RpcMsgReq) -> Duration {
    match request {
        RpcMsgReq::LnRecover => LN_RECOVER_REPLY_TIMEOUT,
        RpcMsgReq::LnFundChannel { .. } | RpcMsgReq::LnCloseIntoSwap { .. } => {
            LN_SWAP_COMMAND_REPLY_TIMEOUT
        }
        _ => RPC_REPLY_TIMEOUT,
    }
}

/// Sends one request and prints the reply. An error reply goes to stderr and
/// fails the command.
fn send_rpc_req(
    mut stream: TcpStream,
    rpc_cookie: &str,
    request: RpcMsgReq,
) -> Result<(), MakerError> {
    stream.set_read_timeout(Some(reply_timeout(&request)))?;
    stream.set_write_timeout(Some(RPC_REPLY_TIMEOUT))?;

    send_message(
        &mut stream,
        &AuthenticatedRpcRequest {
            token: rpc_cookie.to_owned(),
            request,
        },
    )?;

    let response_bytes = read_message(&mut stream)?;
    let response: RpcMsgResp = serde_cbor::from_slice(&response_bytes)?;

    match response {
        RpcMsgResp::Pong => println!("success"),
        // A rejected request must fail the process, or scripts take a failed
        // payment or policy change for a successful one.
        RpcMsgResp::ServerError(e) => {
            eprintln!("{e}");
            return Err(MakerError::General("makerd rejected the request"));
        }
        response => println!("{response}"),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The request `maker-cli` sends for these arguments.
    fn stop_request_for(args: &[&str]) -> RpcMsgReq {
        let app = App::try_parse_from(args).unwrap();
        let Commands::Stop { now } = app.command else {
            panic!("{:?} must parse as stop", args);
        };
        stop_request(now)
    }

    #[test]
    fn stop_drains_unless_now_is_given() {
        assert!(matches!(
            stop_request_for(&["maker-cli", "stop"]),
            RpcMsgReq::StopAfterSwaps
        ));
        assert!(matches!(
            stop_request_for(&["maker-cli", "stop", "--now"]),
            RpcMsgReq::Stop
        ));
    }

    #[test]
    fn list_swaps_rejects_a_date_filter_with_a_swap_id() {
        for flag in ["--since", "--until"] {
            let error =
                App::try_parse_from(["maker-cli", "list-swaps", "--swap-id", "swap-1", flag, "30"])
                    .unwrap_err();
            assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
    }

    /// `ln-recover` answers only after a whole recovery pass, which can far
    /// outlast the 20 seconds a quick request gets; giving up early would
    /// report failure while the pass carries on.
    #[test]
    fn ln_recover_waits_longer_for_its_reply_than_quick_requests() {
        assert_eq!(reply_timeout(&RpcMsgReq::Ping), RPC_REPLY_TIMEOUT);
        assert_eq!(
            reply_timeout(&RpcMsgReq::LnRecover),
            LN_RECOVER_REPLY_TIMEOUT
        );
        assert!(LN_RECOVER_REPLY_TIMEOUT >= Duration::from_secs(300));
    }
}
