use std::fmt::Display;

use crate::{
    blocklist::{AddOutcome, BlocklistEntry},
    utill::UTXO,
};
use bitcoin::Txid;
use serde::{Deserialize, Serialize};
use serde_json::{json, to_string_pretty};
use std::path::PathBuf;

use crate::{protocol::common_messages::ProtocolVersion, wallet::Balances};

/// An RPC request authenticated with the cookie owned by `makerd`.
#[derive(Serialize, Deserialize, Debug)]
pub struct AuthenticatedRpcRequest {
    /// Authentication token read from the maker data directory.
    pub token: String,
    /// Requested operation.
    pub request: RpcMsgReq,
}

/// What `ln-node` reports about the maker's Lightning node.
///
/// A flat summary rather than the backend's own types: this crosses the RPC
/// boundary, so it stays serializable and stable even in a build without the
/// `lightning` feature compiled in.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LnNodeStatus {
    /// The node's public key.
    pub node_id: String,
    /// Height the node's wallets are synced to. Well behind the chain tip
    /// means the node, not the maker, is why a swap is stalling.
    pub block_height: u32,
    /// Total on-chain balance of the node's own wallet, in satoshis. This is
    /// the node's wallet, not the maker's: the two are separate.
    pub onchain_total_sat: u64,
    /// Currently spendable part of that balance, in satoshis.
    pub onchain_spendable_sat: u64,
    /// Part held back as the anchor-channel reserve, in satoshis.
    pub anchor_reserve_sat: u64,
    /// Total claimable balance across all channels, in satoshis.
    pub lightning_total_sat: u64,
}

/// One channel of the maker's Lightning node, as `ln-channels` lists it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LnChannelSummary {
    /// Stable identifier, and what `ln-close-channel` takes.
    pub user_channel_id: String,
    /// Protocol-level channel id.
    pub channel_id: String,
    /// The counterparty's node id.
    pub counterparty: String,
    /// Channel value as it appears in the funding output, in satoshis.
    pub capacity_sat: u64,
    /// Outbound capacity in millisatoshis: what bounds this maker's
    /// swap-ins, since it pays those over Lightning.
    pub outbound_msat: u64,
    /// Inbound capacity in millisatoshis: what bounds its swap-outs, since
    /// it receives those over Lightning.
    pub inbound_msat: u64,
    /// Confirmations on the funding transaction, when known.
    pub confirmations: Option<u32>,
    /// Coarse channel state.
    pub state: String,
    /// Whether the channel is ready and the peer is connected. Only a usable
    /// channel counts towards the advertised offer.
    pub is_usable: bool,
    /// Whether this node opened and funded the channel.
    pub is_outbound: bool,
}

/// One Lightning swap the maker is serving, as `ln-swaps` lists it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LnSwapSummary {
    /// The swap id, which is the Lightning payment hash in hex.
    pub swap_id: String,
    /// `SwapIn` or `SwapOut`, from the maker's side.
    pub direction: String,
    /// How far the swap has progressed.
    pub phase: String,
    /// Swap amount in satoshis: what the taker receives.
    pub amount_sat: u64,
    /// The maker's fee on top, in satoshis.
    pub fee_sat: u64,
    /// On-chain refund locktime in blocks (CSV).
    pub locktime: u16,
    /// The HTLC funding output, once known.
    pub funding_outpoint: Option<String>,
    /// For swap-ins, the block that confirmed the funding and started the
    /// taker's CSV refund window. For swap-outs, the tip at funding broadcast
    /// or the confirmation height if recovered later. Swap-out refund timing
    /// uses the funding output's live confirmations.
    pub funding_height: Option<u32>,
    /// Txid of the maker's refund, once it has built one.
    pub refund_txid: Option<String>,
}

/// Enum representing RPC message requests.
///
/// These messages are used for various operations in the Maker-rpc communication.
/// Each variant corresponds to a specific action or query in the RPC protocol.
#[derive(Serialize, Deserialize, Debug)]
pub enum RpcMsgReq {
    /// Ping request to check connectivity.
    Ping,
    /// Request to fetch all utxos in the wallet.
    Utxo,
    /// Request to fetch only swap utxos in the wallet.
    SwapUtxo,
    /// Request to fetch UTXOs in the contract pool.
    ContractUtxo,
    /// Request to fetch UTXOs in the fidelity pool.
    FidelityUtxo,
    /// Request to retrieve the total wallet balances of different categories.
    Balances,
    /// Request for generating a new wallet address.
    NewAddress,
    /// Request to send funds to a specific address.
    SendToAddress {
        /// The recipient's address.
        address: String,
        /// The amount to send.
        amount: u64,
        /// The transaction fee to include.
        feerate: f64,
    },
    /// Request to retrieve the Tor address of the Maker.
    GetTorAddress,
    /// Request to retrieve the data directory path.
    GetDataDir,
    /// Request to stop the Maker server.
    Stop,
    /// Request to list all active and past fidelity bonds.
    ListFidelity,
    /// Request to sync the internal wallet with blockchain.
    SyncWallet,
    /// Request to verify the deniability proof for a specific swap.
    VerifyDeniability {
        /// The swap ID to verify.
        swap_id: String,
    },
    /// Add or update blocklist entries.
    BlocklistAdd {
        /// Address entries to add or update.
        entries: Vec<BlocklistEntry>,
    },
    /// Remove addresses from the blocklist.
    BlocklistRemove {
        /// Addresses to remove.
        addresses: Vec<String>,
    },
    /// List the swap history, or show the reports of one swap.
    ListSwaps {
        /// Show only this swap, in full.
        swap_id: Option<String>,
        /// Most rows to list, newest first. The default is 100; more than
        /// 10,000 is cut to 10,000.
        limit: Option<u32>,
    },
    /// Refuse new swaps and stop the Maker server once the swaps in progress
    /// are done, or after an hour. Acknowledged at once; [`RpcMsgReq::Stop`]
    /// stops immediately.
    StopAfterSwaps,
    /// Report the maker's Lightning node: identity, sync height and balances.
    LnNode,
    /// List the channels of the maker's Lightning node.
    LnChannels,
    /// List the Lightning swaps the maker is currently serving.
    LnSwaps,
    /// Open a channel from the maker's Lightning node to a peer.
    LnOpenChannel {
        /// The peer's node id.
        node_id: String,
        /// The peer's network address as `host:port`.
        address: String,
        /// Channel capacity in satoshis, funded from the node's own wallet.
        amount: u64,
        /// Millisatoshis to push to the peer, which is how the peer is given
        /// inbound capacity at open time.
        push_msat: Option<u64>,
        /// Whether to announce the channel to the network.
        announce: bool,
    },
    /// Close a channel of the maker's Lightning node.
    LnCloseChannel {
        /// Stable channel identifier, as `ln-channels` reports it.
        user_channel_id: String,
        /// The channel's counterparty node id.
        counterparty: String,
        /// Force-close instead of attempting a cooperative close. Force
        /// closing locks the funds up for the channel's timelock.
        force: bool,
    },
    /// A fresh on-chain address of the maker's Lightning node, for funding
    /// the node's own wallet.
    LnNewAddress,
    /// Swap to the maker's own Lightning node and open a channel with what
    /// the swap delivers.
    LnFundChannel {
        /// The peer's node id.
        node_id: String,
        /// The peer's network address as `host:port`.
        peer_address: String,
        /// Channel capacity in satoshis.
        capacity: u64,
        /// Satoshis swapped on top of the capacity, to cover the funding
        /// transaction and the node's anchor reserve. What is left over stays
        /// in the node's on-chain wallet.
        headroom: u64,
        /// Makers to swap through, in route order. Named rather than
        /// discovered: the maker keeps no offer book.
        makers: Vec<String>,
        /// Millisatoshis to push to the peer at open time.
        push_msat: Option<u64>,
        /// Whether to announce the channel to the network.
        announce: bool,
        /// Swap protocol for the route.
        protocol: ProtocolVersion,
        /// Whether to reach the makers over Tor.
        tor: bool,
    },
    /// Close a channel and swap what it returns, so the proceeds stop being
    /// a coin the channel's peer can follow.
    LnCloseIntoSwap {
        /// The channel to close, by the node's own id for it.
        channel_id: String,
        /// Node id of the channel's counterparty.
        node_id: String,
        /// Satoshis the swap carries.
        swap_amount: u64,
        /// Satoshis transferred on top of that, to pay for the swap's own
        /// funding transaction out of the same coin. The close pays a fee of
        /// its own out of the channel balance, so the two together are below
        /// what the channel holds, not equal to it.
        headroom: u64,
        /// Makers to swap through, in route order. Named rather than
        /// discovered: the maker keeps no offer book.
        makers: Vec<String>,
        /// Swap protocol for the route.
        protocol: ProtocolVersion,
        /// Whether to reach the makers over Tor.
        tor: bool,
    },
    /// Run one Lightning recovery pass now, over every swap on record rather
    /// than only those the background watchdog considers idle.
    LnRecover,
    /// List swap history for a time range.
    ListSwapsInRange {
        /// Inclusive start in Unix seconds.
        since: Option<u64>,
        /// Exclusive end in Unix seconds.
        until: Option<u64>,
        /// Most rows to list, newest first. Totals cover the full range.
        limit: Option<u32>,
    },
}

/// Enum representing RPC message responses.
///
/// These messages are sent in response to RPC requests and carry the results
/// of the corresponding actions or queries.
#[derive(Serialize, Deserialize, Debug)]
pub enum RpcMsgResp {
    /// Response to a Ping request.
    Pong,
    /// Response containing all spendable UTXOs
    UtxoResp {
        /// List of spendable UTXOs in the wallet.
        utxos: Vec<UTXO>,
    },
    /// Response containing UTXOs in the swap pool.
    SwapUtxoResp {
        /// List of UTXOs in the swap pool.
        utxos: Vec<UTXO>,
    },
    /// Response containing UTXOs in the fidelity pool.
    FidelityUtxoResp {
        /// List of UTXOs in the fidelity pool.
        utxos: Vec<UTXO>,
    },
    /// Response containing UTXOs in the contract pool.
    ContractUtxoResp {
        /// List of UTXOs in the contract pool.
        utxos: Vec<UTXO>,
    },
    /// Response containing the total wallet balances of different categories.
    TotalBalanceResp(Balances),
    /// Response containing a newly generated wallet address.
    NewAddressResp(String),
    /// Response to a send-to-address request.
    SendToAddressResp(String),
    /// Response containing the Tor address of the Maker.
    GetTorAddressResp(String),
    /// Response containing the path to the data directory.
    GetDataDirResp(PathBuf),
    /// Response indicating the server has been shut down.
    Shutdown,
    /// Response with the fidelity spending txid.
    FidelitySpend(Txid),
    /// Response with the internal server error.
    ServerError(String),
    /// Response listing all current and past fidelity bonds.
    ListBonds(String),
    /// Response to a verify-deniability request.
    VerifyDeniabilityResp(bool),
    /// Response containing the number of added and updated blocklist entries.
    BlocklistAddResp(AddOutcome),
    /// Response containing the number of removed blocklist entries.
    BlocklistRemoveResp(usize),
    /// Response with the swap history, or the reports of one swap, as JSON.
    SwapList(String),
    /// Response describing the maker's Lightning node.
    LnNodeResp(LnNodeStatus),
    /// Response listing the channels of the maker's Lightning node.
    LnChannelsResp(Vec<LnChannelSummary>),
    /// Response listing the Lightning swaps the maker is serving.
    LnSwapsResp(Vec<LnSwapSummary>),
    /// Response with the stable identifier of the channel just opened.
    LnOpenChannelResp(String),
    /// Response acknowledging a channel close.
    LnCloseChannelResp,
    /// Response with a fresh on-chain address of the Lightning node.
    LnNewAddressResp(String),
    /// Response naming where the channel-funding swap will pay, and what it
    /// is carrying. The swap itself runs on after this reply.
    LnFundChannelResp {
        /// The node's on-chain address the swap settles to.
        funding_address: String,
        /// Capacity plus headroom, in satoshis.
        swap_amount: u64,
    },
    /// Response naming where the closed channel's proceeds land on their way
    /// into the swap. The close and the swap run on after this reply.
    LnCloseIntoSwapResp {
        /// The maker wallet address the node sends the proceeds to.
        address: String,
        /// What the swap is asked to carry, in satoshis.
        swap_amount: u64,
    },
    /// Response with the number of swaps a recovery pass examined.
    LnRecoverResp(usize),
}

/// How `maker-cli` prints each reply.
impl Display for RpcMsgResp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pong => write!(f, "Pong"),
            Self::NewAddressResp(addr) => write!(f, "{addr}"),
            Self::TotalBalanceResp(balances) => {
                write!(
                    f,
                    "{}",
                    to_string_pretty(&json!({
                        "regular": balances.regular.to_sat(),
                        "swap": balances.swap.to_sat(),
                        "contract": balances.contract.to_sat(),
                        "fidelity": balances.fidelity.to_sat(),
                        "spendable": balances.spendable.to_sat(),
                    }))
                    .map_err(|_| std::fmt::Error)?
                )
            }
            Self::UtxoResp { utxos }
            | Self::SwapUtxoResp { utxos }
            | Self::FidelityUtxoResp { utxos }
            | Self::ContractUtxoResp { utxos } => {
                write!(
                    f,
                    "{}",
                    serde_json::to_string_pretty(utxos).map_err(|_| std::fmt::Error)?
                )
            }
            Self::SendToAddressResp(tx_hex) => write!(f, "{tx_hex}"),
            Self::GetTorAddressResp(addr) => write!(f, "{addr}"),
            Self::GetDataDirResp(path) => write!(f, "{}", path.display()),
            Self::Shutdown => write!(f, "Shutdown Initiated"),
            Self::FidelitySpend(txid) => write!(f, "{txid}"),
            Self::ServerError(e) => write!(f, "{e}"),
            Self::ListBonds(v) => write!(f, "{v}"),
            Self::VerifyDeniabilityResp(valid) => {
                if *valid {
                    write!(f, "Proof valid: swap participated in a completed openswap")
                } else {
                    write!(f, "Proof invalid or not found for this swap ID")
                }
            }
            Self::BlocklistAddResp(outcome) => {
                write!(f, "Added: {}, updated: {}", outcome.added, outcome.updated)
            }
            Self::BlocklistRemoveResp(removed) => write!(f, "Removed: {removed}"),
            Self::SwapList(json) => write!(f, "{json}"),
            // JSON for the Lightning reports: they are lists of records a
            // caller is likely to pipe into something, and the other
            // structured responses here already print that way.
            Self::LnNodeResp(status) => write!(
                f,
                "{}",
                to_string_pretty(status).unwrap_or_else(|e| e.to_string())
            ),
            Self::LnChannelsResp(channels) => write!(
                f,
                "{}",
                to_string_pretty(channels).unwrap_or_else(|e| e.to_string())
            ),
            Self::LnSwapsResp(swaps) => write!(
                f,
                "{}",
                to_string_pretty(swaps).unwrap_or_else(|e| e.to_string())
            ),
            Self::LnOpenChannelResp(id) => write!(f, "{id}"),
            Self::LnCloseChannelResp => write!(f, "Channel close requested"),
            Self::LnNewAddressResp(address) => write!(f, "{address}"),
            Self::LnFundChannelResp {
                funding_address,
                swap_amount,
            } => write!(
                f,
                "Swapping {swap_amount} sats to {funding_address}; the channel opens once that \
                 payment confirms at the node"
            ),
            Self::LnCloseIntoSwapResp {
                address,
                swap_amount,
            } => write!(
                f,
                "Closing the channel; {swap_amount} sats of what it returns are swapped from \
                 {address} once the close confirms"
            ),
            Self::LnRecoverResp(examined) => write!(
                f,
                "Recovery pass examined {examined} swap{}",
                if *examined == 1 { "" } else { "s" }
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    /// A guard on this file only: no message here is named for the seed. The
    /// seed is only handed out by local calls that need the wallet password.
    #[test]
    fn no_rpc_variant_carries_the_seed() {
        let source = include_str!("messages.rs");
        let production = source.split("#[cfg(test)]").next().unwrap().to_lowercase();
        for word in ["mnemonic", "seed", "entropy", "sealed", "xpriv"] {
            assert!(!production.contains(word), "RPC messages mention {}", word);
        }
    }
}
