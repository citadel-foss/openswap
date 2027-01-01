#[cfg(feature = "lightning-core")]
use bitcoin::hashes::hex::DisplayHex;
use bitcoin::Amount;
use bitcoind::bitcoincore_rpc::Auth;
use clap::Parser;
use log::LevelFilter;
use openswap::{
    lock_debug,
    protocol::ProtocolVersion,
    taker::{
        error::TakerError, format_state, MakerOfferCandidate, MakerState, SwapParams, Taker,
        TakerConfig, TakerInitConfig,
    },
    utill::{parse_proxy_auth, setup_taker_logger, MAX_TX_COUNT, UTXO},
    wallet::{seed_cli, AddressType, BondHint, CoreRpcConfig, RestoreOptions, Wallet},
};
use serde_json::{json, to_string_pretty};
use std::{
    path::PathBuf,
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

/// A simple command line app to operate as openswap client.
///
/// The app works as a regular Bitcoin wallet with the added capability to perform openswaps.
/// It can talk to either a Bitcoin Core node (over RPC + ZMQ — the default) or an
/// Electrum-protocol server (via `--electrum`). Both paths support the full swap flow
/// and the `restore` subcommand. It runs on the custom signet; mainnet use is experimental.
/// Suggested faucet for getting signet coins: <https://faucet.openswap.live/>
///
/// For more detailed usage information, please refer: <https://github.com/citadel-foss/openswap/blob/master/docs/taker.md>
///
/// This is early beta, and there are known and unknown bugs. Please report issues at: <https://github.com/citadel-foss/openswap/issues>
#[derive(Parser)]
#[clap(version = option_env ! ("CARGO_PKG_VERSION").unwrap_or("unknown"),
author = option_env ! ("CARGO_PKG_AUTHORS").unwrap_or(""))]
struct Cli {
    /// Optional data directory. Default value: "~/.openswap/taker"
    #[clap(long, short = 'd')]
    data_directory: Option<PathBuf>,

    /// Bitcoin Core RPC address:port value. Conflicts with `--electrum`.
    #[clap(
        name = "ADDRESS:PORT",
        long,
        short = 'r',
        default_value = "127.0.0.1:38332"
    )]
    pub rpc: String,

    /// Bitcoin Core ZMQ address:port value. Defaults to the RPC host on port 28332.
    #[clap(name = "ZMQ", long, short = 'z')]
    pub zmq: Option<String>,

    /// Bitcoin Core RPC authentication string. Ex: username:password.
    /// Conflicts with `--electrum`.
    #[clap(name="USER:PASSWORD",short='a',long, value_parser = parse_proxy_auth, default_value = "user:password")]
    pub auth: (String, String),
    #[clap(long, short = 't')]
    pub tor_auth: Option<String>,

    /// Electrum server URL (e.g. `tcp://localhost:50001`). When set, the wallet
    /// is initialised against an Electrum backend instead of Bitcoin Core.
    /// Mutually exclusive with the Bitcoin Core flags (-r/--ADDRESS:PORT, -z/--ZMQ,
    /// -a/--USER:PASSWORD).
    /// Electrum servers do not serve full blocks, so chain-based fidelity-bond
    /// discovery is unavailable — maker discovery relies on nostr relays only.
    #[clap(
        name = "ELECTRUM_URL",
        long = "electrum",
        conflicts_with_all = ["ADDRESS:PORT", "ZMQ", "USER:PASSWORD"]
    )]
    pub electrum_url: Option<String>,

    /// Route the Electrum backend through the Tor SOCKS proxy on `socks_port`.
    /// Works with an onion or a clearnet server; an onion URL needs it.
    /// Peer-to-peer Tor is unaffected either way.
    #[clap(long, requires = "ELECTRUM_URL")]
    pub electrum_tor: bool,

    /// Sets the taker wallet's name. If the wallet file already exists, it will load that wallet. Default: taker-wallet
    #[clap(name = "WALLET", long, short = 'w')]
    pub wallet_name: Option<String>,

    /// Password for the encryption of the wallet. Required when creating a
    /// new wallet (wallet files are always encrypted) and to open an
    /// encrypted one. Visible to other users in /proc while the process
    /// runs; prefer `--password-file`.
    #[clap(name = "PASSWORD", long, short = 'p')]
    pub password: Option<String>,

    /// Read the wallet password from this file (one trailing newline is
    /// dropped). Keeps the password off the command line.
    #[clap(
        name = "PASSWORD_FILE",
        long = "password-file",
        conflicts_with = "PASSWORD"
    )]
    pub password_file: Option<PathBuf>,

    /// Sets the verbosity level of debug.log file
    #[arg(long, short = 'v', value_parser = ["off", "error", "warn", "info", "debug", "trace"], default_value = "info")]
    pub verbosity: String,

    /// List of commands for various wallet operations
    #[clap(subcommand)]
    command: Commands,
}

#[derive(Parser, Debug)]
enum Commands {
    // TODO: Design a better structure to display different utxos and balance groups.
    /// Lists all utxos we know about along with their spend info. This is useful for debugging
    ListUtxo,
    /// Lists all single signature wallet Utxos. These are all non-swap regular wallet utxos.
    ListUtxoRegular,
    /// Lists all utxos received in incoming swaps
    ListUtxoSwap,
    /// Lists all utxos that we need to claim via timelock. If you see entries in this list, do a `taker recover` to claim them.
    ListUtxoContract,
    /// Get total wallet balances of different categories.
    /// regular: All single signature regular wallet coins (seed balance).
    /// swap: All 2of2 multisig coins received in swaps.
    /// contract: All live contract transaction balance locked in timelocks. If you see value in this field, you have unfinished or malfinished swaps. You can claim them back with the recover command.
    /// spendable: Spendable amount in wallet (regular + swap balance).
    GetBalances,
    /// Returns a new address
    GetNewAddress,
    /// Send to an external wallet address.
    SendToAddress {
        /// Recipient's address.
        #[clap(long, short = 't')]
        address: String,
        /// Amount to send in sats
        #[clap(long, short = 'a')]
        amount: u64,
        /// Feerate in sats/vByte. Defaults to 1 sat/vByte; values below the
        /// 1 sat/vByte relay floor are rejected
        #[clap(long, short = 'f')]
        feerate: Option<f64>,
    },
    /// Update the offerbook with current market offers and display them
    FetchOffers,

    /// List makers from the locally cached offerbook without triggering a network sync.
    ListOffers,
    /// Fetch an offer from a single maker address, verify the fidelity proof, and
    /// store the result in the offerbook. Adds the maker if absent.
    PollMaker {
        /// Maker onion address (e.g. `xyz.onion`).
        #[clap(long, short = 'm')]
        address: String,
    },
    /// Remove a maker from the local offerbook by address.
    RemoveMaker {
        /// Maker onion address (e.g. `xyz.onion`).
        #[clap(long, short = 'm')]
        address: String,
    },
    /// Add or update an address in the funding-source blocklist.
    BlocklistAdd {
        /// Bitcoin address to block.
        address: String,
        /// Optional note explaining why the address is blocked.
        #[clap(long, short = 'l')]
        label: Option<String>,
    },
    /// Remove an address from the funding-source blocklist.
    BlocklistRemove {
        /// Bitcoin address to remove.
        address: String,
    },
    /// Initiate the openswap process
    OpenSwap {
        /// Sets the Maker count to swap with. Swapping with less than 2 makers is not allowed to maintain client privacy.
        /// Adding more makers in the swap will incur more swap fees.
        #[clap(long, short = 'm', default_value = "2")]
        makers: usize,
        /// Sets the swap amount in sats.
        #[clap(long, short = 'a', default_value = "20000")]
        amount: u64,
        /// Maximum contracts the swap may split into; bounded because every
        /// split costs both sides allocation and keygen work.
        #[clap(
            long = "tx-count",
            default_value = "2",
            value_parser = clap::value_parser!(u32).range(1..=MAX_TX_COUNT as i64)
        )]
        tx_count: u32,
        /// Per-hop maximums (Taproot only), e.g. `1,3,1`: makers + 1 entries, the
        /// first capping the taker's own funding and each next one a maker's
        /// forwarding. Overrides `--tx-count`.
        #[clap(
            long = "tx-counts",
            value_delimiter = ',',
            value_parser = clap::value_parser!(u32).range(1..=MAX_TX_COUNT as i64)
        )]
        tx_counts: Option<Vec<u32>>,
        /// Maximum inputs per forwarding tx whose fee the taker covers.
        #[clap(
            long = "max-input-budget",
            default_value = "2",
            value_parser = clap::value_parser!(u32).range(1..=MAX_TX_COUNT as i64)
        )]
        max_input_budget: u32,
        /// Swap feerate in sats/vB; values below the 1 sat/vB relay floor are rejected.
        #[clap(long, default_value = "1")]
        feerate: u64,
        /// Protocol version to use: "legacy" or "taproot"
        #[clap(long, default_value = "legacy")]
        protocol: String,
        /// Manually specify maker addresses: the bare onion host, as the port is
        /// fixed. Can be repeated.
        /// When set, these makers are used directly instead of auto-discovery.
        #[clap(long = "maker-address")]
        maker_addresses: Vec<String>,
        /// Automatically select UTXOs instead of interactive picker.
        #[clap(long)]
        auto_select: bool,
        /// PaySwap: settle the swap to this third-party address. The swap
        /// amount then means the exact amount the receiver gets.
        #[clap(long = "payment-address")]
        payment_address: Option<String>,
        /// Skip the confirmation prompt and proceed immediately.
        #[clap(long, short = 'y')]
        yes: bool,
    },
    /// Recover from all failed swaps
    Recover,

    /// Swap on-chain BTC for Lightning balance via a maker (submarine swap-in).
    #[cfg(feature = "lightning")]
    LnSwapIn {
        /// Swap amount in sats (received on Lightning).
        #[clap(long, short = 'a')]
        amount: u64,
        /// Maker address; picked from the offerbook when omitted.
        #[clap(long = "maker-address")]
        maker_address: Option<String>,
        /// On-chain refund locktime in blocks (default derived from the invoice CLTV).
        #[clap(long)]
        locktime: Option<u16>,
        /// Confirmations required on the HTLC funding output.
        #[clap(long, default_value = "1")]
        min_confirmations: u32,
    },

    /// Swap on-chain BTC for on-chain BTC through two makers, with Lightning
    /// as the middle hop. Needs no Lightning node of your own: maker 1 takes
    /// the on-chain funds and forwards over Lightning to maker 2, which pays
    /// you back on-chain.
    #[cfg(feature = "lightning-core")]
    LnSwapRouted {
        /// On-chain amount in sats to receive back. Both makers' fees are
        /// funded on top of this.
        #[clap(long, short = 'a')]
        amount: u64,
        /// First maker address; picked from the offerbook when omitted.
        #[clap(long = "first-maker")]
        first_maker: Option<String>,
        /// Second maker address; picked from the offerbook when omitted.
        #[clap(long = "second-maker")]
        second_maker: Option<String>,
        /// Second hop's refund locktime in blocks (the first hop gets more).
        #[clap(long)]
        locktime: Option<u16>,
        /// Confirmations required on each HTLC funding output.
        #[clap(long, default_value = "1")]
        min_confirmations: u32,
    },

    /// Pay a Lightning invoice with on-chain BTC, through a maker. Needs no
    /// Lightning node of your own: the maker pays the invoice, and the
    /// preimage it publishes on-chain to take your coins is the payment's
    /// receipt.
    ///
    /// The amount comes from the invoice. The maker's fee is funded on top
    /// of it, out of the same wallet.
    #[cfg(feature = "lightning-core")]
    LnPay {
        /// The BOLT11 invoice to pay.
        #[clap(long, short = 'i')]
        invoice: String,
        /// Maker address; picked from the offerbook when omitted.
        #[clap(long = "maker-address")]
        maker_address: Option<String>,
        /// On-chain refund locktime in blocks (default derived from the invoice CLTV).
        #[clap(long)]
        locktime: Option<u16>,
        /// Confirmations required on the HTLC funding output.
        #[clap(long, default_value = "1")]
        min_confirmations: u32,
    },

    /// Receive on-chain BTC from someone paying over Lightning, through a
    /// maker. Needs no Lightning node of your own: the maker writes the
    /// invoice, you hand it to the payer, and you are paid on-chain.
    ///
    /// Prints the invoice and then waits for it to be paid, so leave it
    /// running. Nothing is committed until the payment arrives.
    #[cfg(feature = "lightning-core")]
    LnReceive {
        /// On-chain amount in sats to receive. The payer is asked for this
        /// plus the maker's fee.
        #[clap(long, short = 'a')]
        amount: u64,
        /// Maker address; picked from the offerbook when omitted.
        #[clap(long = "maker-address")]
        maker_address: Option<String>,
        /// On-chain refund locktime in blocks (default 144, about a day).
        #[clap(long)]
        locktime: Option<u16>,
        /// Confirmations required on the HTLC funding output.
        #[clap(long, default_value = "1")]
        min_confirmations: u32,
        /// Longest to wait for the payer, in minutes. The maker's invoice
        /// expires on its own schedule, so the wait ends at whichever comes
        /// first.
        #[clap(long, default_value = "60", value_parser = clap::value_parser!(u32).range(2..=60))]
        wait_minutes: u32,
    },

    /// List the Lightning swaps this wallet still has records for, without
    /// resolving any of them. `ln-recover` is what acts on them.
    ///
    /// Reads the wallet file only: no chain sync and no recovery of any
    /// kind, so it never broadcasts.
    #[cfg(feature = "lightning-core")]
    LnSwaps,
    /// Resolve the Lightning swaps on record: claim where we hold the
    /// preimage and the maker has authorized it, refund through the timelock
    /// otherwise, and forget records with nothing on-chain behind them.
    ///
    /// `recover` does this too, alongside its full coinswap recovery. Like
    /// every command that opens the wallet, this one first starts (or
    /// attempts) any coinswap recovery already pending at startup, which can
    /// broadcast; that recovery may still be running in the background, for
    /// example while a refund matures, when the Lightning records are
    /// resolved. Opening the wallet also runs one Lightning recovery pass,
    /// so a record may already be resolved before this command acts, and it
    /// then reports only what is left. Beyond that it acts only on the
    /// Lightning records.
    ///
    /// A record whose recovery fails is reported and kept, and the others
    /// still run; the command then exits with an error.
    #[cfg(feature = "lightning-core")]
    LnRecover,
    /// Swap Lightning balance for on-chain BTC via a maker (reverse submarine swap).
    #[cfg(feature = "lightning")]
    LnSwapOut {
        /// Swap amount in sats (received on-chain).
        #[clap(long, short = 'a')]
        amount: u64,
        /// Maker address; picked from the offerbook when omitted.
        #[clap(long = "maker-address")]
        maker_address: Option<String>,
        /// On-chain refund locktime in blocks.
        #[clap(long)]
        locktime: Option<u16>,
        /// Confirmations required on the HTLC funding output.
        #[clap(long, default_value = "1")]
        min_confirmations: u32,
    },

    /// Back up an existing wallet.
    ///
    /// Use `-w, --WALLET` to select a different wallet.
    ///
    /// The backup will be created in the current working directory with the filename:
    /// `<wallet_name>-backup.json`.
    ///
    /// Backups contain the master key and are always encrypted; you will be
    /// prompted interactively to enter a passphrase.
    ///
    /// Needs the Bitcoin Core or Electrum backend running.
    ///
    #[clap(verbatim_doc_comment)]
    Backup,

    /// Restore a wallet from a backup file or from its seed phrase.
    ///
    /// `--backup-file <FILE>` restores from an encrypted backup. If no wallet name
    /// is given with `-w, --WALLET`, the backup's original name is kept.
    ///
    /// `--mnemonic` prompts for the seed phrase at a hidden prompt, and the wallet
    /// is named `taker-wallet` unless `-w` says otherwise. It recovers funds,
    /// announced fidelity bonds and no open swaps.
    #[clap(group(clap::ArgGroup::new("source").required(true).args(["mnemonic", "backup_file"])))]
    Restore {
        #[clap(long)]
        mnemonic: bool,
        #[clap(long, short = 'f')]
        backup_file: Option<String>,
        /// First block Bitcoin Core rescans from. Default: the backup's, else genesis.
        #[clap(long)]
        birthday: Option<u64>,
        /// Unused addresses in a row that end the search. Default: 100.
        #[clap(long)]
        address_gap: Option<u32>,
        /// A bond made without an announcement, as `INDEX:LOCKTIME`. Repeatable.
        #[clap(long)]
        bond_hint: Vec<BondHint>,
    },
    /// Show the wallet's seed phrase and confirm you wrote it down.
    ///
    /// Works offline on an existing wallet file: no backend is needed and
    /// nothing syncs. The passphrase is asked at a hidden prompt, never taken
    /// from `-p`. Runs only with stdout on a terminal. Re-type the words it
    /// asks for to record the backup.
    ShowSeed,
    /// Store the original seed phrase in a wallet that has none.
    ///
    /// For wallets made before phrases were stored. Asks for the passphrase
    /// and the phrase at hidden prompts, and accepts only the phrase that
    /// derives this wallet's key.
    AttachSeed,
    /// List the swaps in this wallet, with the fees paid.
    /// With --swap-id, show the full report of that swap.
    ///
    /// Works offline: it only reads the wallet file, so no backend or Tor is
    /// needed. It asks for the wallet passphrase unless one is given.
    ListSwaps {
        /// Show only this swap, in full.
        #[clap(long, short = 's')]
        swap_id: Option<String>,
        /// Most rows to list, newest first. The default is 100, the most 10000.
        /// A swap can take two rows. The totals always cover every row.
        #[clap(long, short = 'n')]
        limit: Option<u32>,
    },
    /// Verify the deniability proof for a specific swap.
    VerifyDeniability {
        /// The swap ID to verify.
        #[clap(long, short = 's')]
        swap_id: String,
    },
}

impl Commands {
    /// Whether the command opens Tor circuits. The rest only need the
    /// blockchain backend, so they run without a Tor control port.
    fn needs_tor(&self) -> bool {
        match self {
            Commands::FetchOffers
            | Commands::ListOffers
            | Commands::PollMaker { .. }
            | Commands::RemoveMaker { .. }
            | Commands::OpenSwap { .. } => true,
            #[cfg(feature = "lightning")]
            Commands::LnSwapIn { .. } | Commands::LnSwapOut { .. } => true,
            #[cfg(feature = "lightning-core")]
            Commands::LnSwapRouted { .. } | Commands::LnPay { .. } | Commands::LnReceive { .. } => {
                true
            }
            // Reads the wallet's own records; talks to nobody.
            #[cfg(feature = "lightning-core")]
            Commands::LnSwaps => false,
            // Recovery spends on-chain and talks to the backend, not to a
            // maker over Tor.
            #[cfg(feature = "lightning-core")]
            Commands::LnRecover => false,
            Commands::ListUtxo
            | Commands::ListUtxoRegular
            | Commands::ListUtxoSwap
            | Commands::ListUtxoContract
            | Commands::GetBalances
            | Commands::GetNewAddress
            | Commands::SendToAddress { .. }
            | Commands::BlocklistAdd { .. }
            | Commands::BlocklistRemove { .. }
            | Commands::Recover
            | Commands::Backup
            | Commands::Restore { .. }
            | Commands::ShowSeed
            | Commands::AttachSeed
            | Commands::ListSwaps { .. }
            | Commands::VerifyDeniability { .. } => false,
        }
    }
}

fn parse_protocol(s: &str) -> Result<ProtocolVersion, TakerError> {
    match s.to_lowercase().as_str() {
        "legacy" => Ok(ProtocolVersion::Legacy),
        "taproot" => Ok(ProtocolVersion::Taproot),
        _ => Err(TakerError::General(format!(
            "Unknown protocol '{}'. Use 'legacy' or 'taproot'.",
            s
        ))),
    }
}

/// Display all makers with per-state counts and a summary line.
fn display_makers_with_summary(
    wallet: &Wallet,
    makers: &[MakerOfferCandidate],
) -> Result<(), TakerError> {
    let (mut good, mut banned, mut unavailable) = (0, 0, 0);
    let (tip_height, tip_time) = wallet.chain_tip()?;
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    for maker in makers {
        match maker.state {
            MakerState::Good => good += 1,
            MakerState::Banned(_) => banned += 1,
            MakerState::Unavailable(_) => unavailable += 1,
        }
        println!(
            "{}",
            display_offer(wallet, maker, tip_height, tip_time, now_ts)?
        );
    }
    println!(
        "\nOfferbook summary → good: {}, banned: {}, unavailable: {} (total: {})",
        good,
        banned,
        unavailable,
        makers.len()
    );
    Ok(())
}

/// Format a maker offer candidate as a human-readable string.
fn display_offer(
    wallet: &Wallet,
    candidate: &MakerOfferCandidate,
    tip_height: u64,
    tip_time: u64,
    now_ts: u64,
) -> Result<String, TakerError> {
    let header = format!(
        r#"
    Maker
    ─────
    Address        : {address}
    Protocol       : {protocol}
    State          : {state}
    "#,
        address = candidate.address,
        protocol = candidate
            .protocol
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "Unknown".into()),
        state = format_state(&candidate.state, now_ts),
    );

    let Some(offer) = &candidate.offer else {
        return Ok(header);
    };

    let bond = &offer.fidelity.bond;
    // A banned maker's last offer can outlive its bond.
    let bond_value = match wallet.calculate_bond_value(bond, tip_height, tip_time) {
        Ok(value) => value.to_string(),
        Err(e) if e.is_expired_bond() => "Expired".to_string(),
        Err(e) => return Err(e.into()),
    };

    Ok(format!(
        r#"{header}

    Offer
    ─────
    Name           : {name}
    Base Fee       : {base_fee}
    Amount Fee %   : {amount_fee:.4}
    Time Fee %     : {time_fee:.4}

    Limits
    ──────
    Min Size       : {min_size}
    Max Size       : {max_size}
    Required Conf. : {confirms}
    Min Locktime   : {locktime}

    Fidelity Bond
    ─────────────
    Outpoint       : {outpoint}
    Value          : {bond_value}
    Expiry         : {expiry}
    "#,
        header = header.trim_end(),
        name = offer.name,
        base_fee = offer.base_fee,
        amount_fee = offer.amount_relative_fee_pct,
        time_fee = offer.time_relative_fee_pct,
        min_size = offer.min_size,
        max_size = offer.max_size,
        confirms = offer.required_confirms,
        locktime = offer.minimum_locktime,
        outpoint = bond.outpoint(),
        bond_value = bond_value,
        expiry = bond.lock_time,
    ))
}

/// Runs the taker, and exits like SIGINT when a passphrase prompt is cancelled.
fn main() -> Result<(), TakerError> {
    match run() {
        // Ctrl-C at a passphrase prompt: exit as SIGINT would.
        Err(TakerError::IO(e)) if e.kind() == std::io::ErrorKind::Interrupted => {
            std::process::exit(130)
        }
        Err(TakerError::Wallet(e)) if e.is_prompt_cancelled() => std::process::exit(130),
        result => result,
    }
}

/// Parses the arguments and runs one command. Commands that only read the
/// wallet file run before the backend and Tor are set up.
fn run() -> Result<(), TakerError> {
    let mut args = Cli::parse();
    let mut wallet_password = args.password.take().map(Zeroizing::new);
    setup_taker_logger(
        LevelFilter::from_str(&args.verbosity).unwrap(),
        matches!(
            args.command,
            Commands::Recover
                | Commands::FetchOffers
                | Commands::Backup
                | Commands::Restore { .. }
                | Commands::OpenSwap { .. }
        ),
        args.data_directory.clone(), // default path handled inside the function.
    );

    let wallet_name = args
        .wallet_name
        .clone()
        .unwrap_or_else(|| "taker-wallet".to_string());

    let data_dir = match args.data_directory.clone() {
        Some(dir) => dir,
        None => openswap::utill::get_taker_dir()?,
    };
    // Offline: no config file, backend or wallet sync.
    if matches!(args.command, Commands::ShowSeed | Commands::AttachSeed) {
        if wallet_password.is_some() || args.password_file.is_some() {
            return Err(TakerError::General(
                "seed commands never take the passphrase on the command line; \
                 leave out -p and --password-file and type it at the prompt"
                    .to_string(),
            ));
        }
        let path = data_dir.join("wallets").join(&wallet_name);
        match args.command {
            Commands::ShowSeed => seed_cli::show_seed(&path)?,
            _ => seed_cli::attach_seed(&path)?,
        }
        return Ok(());
    }
    if let Some(file) = &args.password_file {
        wallet_password = Some(openswap::utill::read_password_file(file)?);
    }
    // Offline too: the reports are in the wallet file.
    if let Commands::ListSwaps { swap_id, limit } = &args.command {
        let path = data_dir.join("wallets").join(&wallet_name);
        if !path.exists() {
            return Err(TakerError::General(format!("no wallet file at {path:?}")));
        }
        let password = match wallet_password {
            Some(password) => password,
            None => openswap::utill::prompt_password("Enter wallet passphrase: ".to_string())?,
        };
        println!(
            "{}",
            Wallet::swap_list_json_from_file(
                &path,
                password,
                swap_id.as_deref(),
                limit.map(|n| n as usize)
            )?
        );
        return Ok(());
    }
    let wallet_path = data_dir.join("wallets").join(&wallet_name);
    if matches!(args.command, Commands::Backup) && !wallet_path.try_exists()? {
        return Err(TakerError::General(format!(
            "no wallet at {wallet_path:?} to back up"
        )));
    }

    // Offline for the same reason, and more: starting a taker runs coinswap
    // recovery, which can broadcast, and a listing must not change anything.
    #[cfg(feature = "lightning-core")]
    if let Commands::LnSwaps = &args.command {
        let path = data_dir.join("wallets").join(&wallet_name);
        if !path.exists() {
            return Err(TakerError::General(format!("no wallet file at {path:?}")));
        }
        let password = match wallet_password {
            Some(password) => password,
            None => openswap::utill::prompt_password("Enter wallet passphrase: ".to_string())?,
        };
        let swaps = Taker::list_lightning_swaps_from_file(&path, password)?;
        if swaps.is_empty() {
            println!("No Lightning swaps on record");
        }
        for swap in swaps {
            let funding = match (swap.funding_outpoint, swap.value_sat) {
                (Some(outpoint), Some(value)) => format!("{outpoint} ({value} sats)"),
                // No outpoint means nothing was committed on-chain, which is
                // why recovery can drop such a record.
                _ => "not funded".to_string(),
            };
            println!(
                "{} {} locktime {} funding {} preimage {} authorized {}",
                swap.swap_id,
                swap.direction,
                swap.locktime,
                funding,
                swap.holds_preimage,
                swap.claim_authorized,
            );
        }
        return Ok(());
    }
    // Static settings live in the file (auto-created with defaults if missing).
    // Read it here, before the backend bakes the proxy address in, so a
    // non-default `socks_port` reaches Tor instead of being silently ignored.
    let file_config = TakerConfig::new(Some(&data_dir.join("config.toml")))?;

    // Build the unified taker config (also used by the Restore branch).
    // `--electrum` selects the Electrum backend; otherwise Bitcoin Core.
    let backend = match args.electrum_url.as_ref() {
        Some(url) => openswap::wallet::BackendConfig::Electrum(openswap::wallet::ElectrumConfig {
            url: url.clone(),
            socks5: args
                .electrum_tor
                .then(|| format!("127.0.0.1:{}", file_config.socks_port)),
            ..Default::default()
        }),
        None => openswap::wallet::BackendConfig::CoreRpc(CoreRpcConfig {
            url: args.rpc.clone(),
            auth: Auth::UserPass(args.auth.0.clone(), args.auth.1.clone()),
            wallet_name: wallet_name.clone(),
            zmq_addr: CoreRpcConfig::resolve_zmq_addr(args.zmq.as_deref(), &args.rpc),
        }),
    };

    if matches!(args.command, Commands::Backup) {
        Wallet::backup_existing_interactive(&wallet_path, &backend, wallet_password)?;
        return Ok(());
    }

    if let Commands::Restore {
        ref backup_file,
        birthday,
        address_gap,
        ref bond_hint,
        ..
    } = args.command
    {
        let defaults = RestoreOptions::default();
        openswap::taker::Taker::restore_wallet(
            args.data_directory,
            args.wallet_name.clone(),
            backend,
            backup_file.as_ref(),
            RestoreOptions {
                birthday,
                address_gap: address_gap.unwrap_or(defaults.address_gap),
                bond_hints: bond_hint.clone(),
                ..defaults
            },
        )?;
        return Ok(());
    }

    Wallet::init_interactive(&wallet_path, &backend, wallet_password.as_deref().cloned())?;

    // CLI wins where a flag exists; the file fills in the rest.
    let config = TakerInitConfig {
        data_dir: Some(data_dir),
        socks_port: file_config.socks_port,
        check_blocklist: Some(file_config.check_blocklist),
        control_port: Some(file_config.control_port),
        ldk_server_url: file_config.ldk_server_url.clone(),
        ldk_api_key_path: file_config.ldk_api_key_path.clone(),
        ldk_tls_cert_path: file_config.ldk_tls_cert_path.clone(),
        tor_auth_password: args.tor_auth.clone().or_else(|| {
            (!file_config.tor_auth_password.is_empty()).then_some(file_config.tor_auth_password)
        }),
        password: wallet_password.as_mut().map(|p| std::mem::take(&mut **p)),
        wallet_name: wallet_name.clone(),
        ..TakerInitConfig::default()
    }
    .with_backend(backend.clone());
    let config = if args.command.needs_tor() {
        config
    } else {
        config.without_tor_check()
    };

    let mut taker = Taker::init(config)?;

    // Sync wallet after initialization. Blocklist edits only touch the local
    // JSON file, so they skip the chain sync.
    if !matches!(
        args.command,
        Commands::BlocklistAdd { .. } | Commands::BlocklistRemove { .. }
    ) {
        lock_debug!(taker.get_wallet().write())
            .unwrap()
            .sync_and_save(&openswap::utill::NO_SHUTDOWN)?;
    }

    match &args.command {
        Commands::ListUtxo => {
            let wallet = lock_debug!(taker.get_wallet().read()).unwrap();
            let utxos = wallet.list_all_utxo_spend_info();
            for utxo in utxos {
                let utxo = UTXO::from_utxo_data(utxo);
                println!("{}", serde_json::to_string_pretty(&utxo)?);
            }
        }
        Commands::ListUtxoRegular => {
            let wallet = lock_debug!(taker.get_wallet().read()).unwrap();
            let utxos = wallet.list_descriptor_utxo_spend_info();
            for utxo in utxos {
                let utxo = UTXO::from_utxo_data(utxo);
                println!("{}", serde_json::to_string_pretty(&utxo)?);
            }
        }
        Commands::ListUtxoSwap => {
            let wallet = lock_debug!(taker.get_wallet().read()).unwrap();
            let utxos = wallet.list_incoming_swap_coin_utxo_spend_info();
            for utxo in utxos {
                let utxo = UTXO::from_utxo_data(utxo);
                println!("{}", serde_json::to_string_pretty(&utxo)?);
            }
        }
        Commands::ListUtxoContract => {
            let wallet = lock_debug!(taker.get_wallet().read()).unwrap();
            let utxos = wallet.list_live_timelock_contract_spend_info();
            for utxo in utxos {
                let utxo = UTXO::from_utxo_data(utxo);
                println!("{}", serde_json::to_string_pretty(&utxo)?);
            }
        }
        Commands::GetBalances => {
            let wallet = lock_debug!(taker.get_wallet().read()).unwrap();
            let balances = wallet.get_balances()?;
            println!(
                "{}",
                to_string_pretty(&json!({
                    "regular": balances.regular.to_sat(),
                    "contract": balances.contract.to_sat(),
                    "swap": balances.swap.to_sat(),
                    "spendable": balances.spendable.to_sat(),
                }))
                .unwrap()
            );
        }
        Commands::GetNewAddress => {
            let mut wallet = lock_debug!(taker.get_wallet().write()).unwrap();
            let address = wallet.get_next_external_address(AddressType::P2TR)?;
            println!("{address:?}");
        }
        Commands::SendToAddress {
            address,
            amount,
            feerate,
        } => {
            let amount = Amount::from_sat(*amount);

            #[cfg(not(feature = "integration-test"))]
            let manually_selected_outpoints = {
                let wallet = lock_debug!(taker.get_wallet().read()).unwrap();
                Some(
                    openswap::utill::interactive_select(wallet.list_all_utxo_spend_info(), amount)?
                        .iter()
                        .map(|(utxo, _)| bitcoin::OutPoint::new(utxo.txid, utxo.vout))
                        .collect::<Vec<_>>(),
                )
            };
            #[cfg(feature = "integration-test")]
            let manually_selected_outpoints = None;

            let mut wallet = lock_debug!(taker.get_wallet().write()).unwrap();
            let txid = wallet.send_to_address(
                amount.to_sat(),
                address.clone(),
                *feerate,
                manually_selected_outpoints,
            )?;
            println!("{txid}");
        }
        Commands::FetchOffers => {
            use std::time::Instant;

            println!("Waiting for offerbook synchronization to complete…");
            let sync_start = Instant::now();

            // Block until the offerbook sync cycle completes (includes Nostr discovery wait).
            taker.sync_offerbook_and_wait()?;

            println!("Offerbook synchronized in {:.2?}", sync_start.elapsed());

            let offerbook = taker.fetch_offers()?;
            let makers = offerbook.all_makers();

            if makers.is_empty() {
                println!("No makers found in offerbook");
                return Ok(());
            }

            println!("\nDiscovered {} makers\n", makers.len());

            let wallet = lock_debug!(taker.get_wallet().read()).unwrap();
            display_makers_with_summary(&wallet, &makers)?;
        }
        Commands::ListOffers => {
            let offerbook = taker.fetch_offers()?;
            let makers = offerbook.all_makers();

            if makers.is_empty() {
                println!(
                    "No makers in local offerbook. Run `fetch-offers` to sync from the network."
                );
                return Ok(());
            }

            println!("\n{} makers in local offerbook\n", makers.len());

            let wallet = lock_debug!(taker.get_wallet().read()).unwrap();
            display_makers_with_summary(&wallet, &makers)?;
        }
        Commands::PollMaker { address } => {
            let result = taker.poll_maker(address.clone())?;
            let wallet = lock_debug!(taker.get_wallet().read()).unwrap();
            let (tip_height, tip_time) = wallet.chain_tip()?;
            let now_ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or(Duration::ZERO)
                .as_secs();
            println!(
                "{}",
                display_offer(&wallet, &result, tip_height, tip_time, now_ts)?
            );
        }
        Commands::RemoveMaker { address } => {
            let removed = taker.remove_maker(address.clone())?;
            if removed {
                println!("Removed maker {address} from offerbook");
            } else {
                println!("No maker with address {address} in offerbook");
            }
        }
        Commands::BlocklistAdd { address, label } => {
            let outcome = taker.add_blocklist_entry(address.clone(), label.clone())?;
            println!("Added: {}, updated: {}", outcome.added, outcome.updated);
        }
        Commands::BlocklistRemove { address } => {
            let removed = taker.remove_blocklist_entry(address.clone())?;
            println!("Removed: {removed}");
        }
        Commands::OpenSwap {
            makers,
            amount,
            tx_count,
            tx_counts,
            max_input_budget,
            feerate,
            protocol,
            maker_addresses,
            auto_select,
            payment_address,
            yes,
        } => {
            let protocol_version = parse_protocol(protocol)?;

            #[cfg(not(feature = "integration-test"))]
            let manually_selected_outpoints = if !auto_select {
                let target_amount = Amount::from_sat(*amount);
                let wallet = lock_debug!(taker.get_wallet().read()).unwrap();
                Some(
                    openswap::utill::interactive_select(
                        wallet.list_all_utxo_spend_info(),
                        target_amount,
                    )?
                    .iter()
                    .map(|(utxo, _)| bitcoin::OutPoint::new(utxo.txid, utxo.vout))
                    .collect::<Vec<_>>(),
                )
            } else {
                None
            };
            #[cfg(feature = "integration-test")]
            let manually_selected_outpoints = {
                let _ = auto_select;
                None
            };

            let mut swap_params =
                SwapParams::new(protocol_version, Amount::from_sat(*amount), *makers);
            swap_params.tx_count = *tx_count;
            if let Some(tx_counts) = tx_counts {
                swap_params.tx_counts = tx_counts.clone();
            }
            swap_params.max_input_budget = *max_input_budget;
            swap_params.feerate = *feerate;
            swap_params.manually_selected_outpoints = manually_selected_outpoints;
            if !maker_addresses.is_empty() {
                swap_params.preferred_makers = Some(maker_addresses.clone());
            }
            if let Some(address) = payment_address {
                swap_params.payment_address = Some(address.parse().map_err(|e| {
                    TakerError::General(format!("Invalid payment address '{address}': {e}"))
                })?);
            }

            // Phase 1: Prepare — discover makers, negotiate, get fee summary.
            let summary = taker.prepare_swap(swap_params)?;

            println!("\n========== Swap Summary ==========");
            println!("Swap ID:   {}", summary.swap_id);
            println!("Protocol:  {:?}", summary.protocol);
            println!("Sending:   {}", summary.send_amount);
            println!();
            for (i, maker) in summary.makers.iter().enumerate() {
                println!("  Hop {}: {} ({:?})", i, maker.address, maker.protocol);
                println!(
                    "         Fees: base={} sats, amt={:.4}%, time={:.6}%",
                    maker.base_fee, maker.amount_relative_fee_pct, maker.time_relative_fee_pct
                );
                println!(
                    "         Locktime: {} blocks, Estimated fee: {} sats",
                    maker.locktime, maker.estimated_fee_sats
                );
            }
            println!();
            println!(
                "Maximum total cost (ceiling): {}",
                summary.total_estimated_fee
            );
            if let Some(payment) = &summary.payment {
                println!("Estimated receive:   0 (settled to the payment receiver)");
                println!();
                println!("--- Payment (PaySwap) ---");
                println!("Receiver:            {}", payment.address);
                println!("Receiver gets:       {} (exact)", payment.amount);
                println!("Settlement budget:   {}", payment.settlement_budget);
                println!("Route amount:        {}", summary.send_amount);
                // Miner fees priced into the route, not an extra on top; the
                // ceiling line above is the whole-cost bound, hop-0 included.
                println!(
                    "Route miner fees (est.): {}",
                    payment.taker_funding_fee_estimate
                );
            } else {
                println!("Estimated receive:   {}", summary.estimated_receive_amount);
            }
            println!("==================================\n");

            // In integration tests, skip the confirmation prompt.
            #[cfg(feature = "integration-test")]
            let _ = yes;
            #[cfg(not(feature = "integration-test"))]
            if !yes {
                print!("Proceed with this swap? [y/N] ");
                use std::io::{self, Write};
                io::stdout().flush().unwrap();
                let mut input = String::new();
                io::stdin()
                    .read_line(&mut input)
                    .map_err(|e| TakerError::General(format!("Failed to read input: {:?}", e)))?;
                let input = input.trim().to_lowercase();
                if input != "y" && input != "yes" {
                    println!("Swap cancelled.");
                    return Ok(());
                }
            }

            // Not `?`: returning here drops the Taker, killing the recovery loop
            // `start_swap` just spawned. Wait for it first.
            if let Err(e) = taker.start_swap(&summary.swap_id) {
                log::error!("Swap failed: {e:?}");
                if !taker.wait_for_recovery() {
                    log::warn!("Recovery did not finish; run `taker recover`");
                }
                return Err(e);
            }
        }
        Commands::Recover => {
            // Lightning swaps are tracked separately from coinswaps, so
            // "no coinswap to recover" must not skip them — nor make the
            // command fail when the Lightning side recovered fine. Any
            // other coinswap error still propagates.
            let coinswap = match taker.recover_active_swap() {
                Ok(()) => {
                    if !taker.wait_for_recovery() {
                        log::warn!("Recovery did not finish; re-run `taker recover`");
                    }
                    Ok(())
                }
                // "Nothing to recover" is not a failure of this command when
                // the Lightning side still has work; every other error is.
                Err(TakerError::NothingToRecover) => {
                    println!("No unfinished coinswaps to recover");
                    Ok(())
                }
                Err(e) => Err(e),
            };
            #[cfg(feature = "lightning-core")]
            for outcome in taker.recover_lightning_swaps()? {
                println!("{outcome}");
            }
            coinswap?;
        }
        #[cfg(feature = "lightning")]
        Commands::LnSwapIn {
            amount,
            maker_address,
            locktime,
            min_confirmations,
        } => {
            let report =
                taker.lightning_swap_in(openswap::taker::lightning_swap::LnSwapParams {
                    amount: Amount::from_sat(*amount),
                    maker_address: maker_address.clone(),
                    locktime: *locktime,
                    min_confirmations: *min_confirmations,
                })?;
            println!(
                "swap-in complete: {} sats to Lightning via {} (fee {} sats, HTLC {})",
                report.amount.to_sat(),
                report.maker,
                report.fee.to_sat(),
                report.funding_outpoint
            );
        }
        #[cfg(feature = "lightning-core")]
        Commands::LnSwapRouted {
            amount,
            first_maker,
            second_maker,
            locktime,
            min_confirmations,
        } => {
            let report = taker.lightning_swap_routed(
                openswap::taker::lightning_swap::LnRoutedSwapParams {
                    amount: Amount::from_sat(*amount),
                    first_maker: first_maker.clone(),
                    second_maker: second_maker.clone(),
                    locktime: *locktime,
                    min_confirmations: *min_confirmations,
                },
            )?;
            println!(
                "routed swap {}: sent {} sats via {}, received {} sats via {} \
                 (fees {} + {} sats, claim {})",
                if report.claim_confirmed {
                    "complete"
                } else {
                    "claimed, awaiting confirmation"
                },
                report.sent.to_sat(),
                report.first_maker,
                report.received.to_sat(),
                report.second_maker,
                report.first_fee.to_sat(),
                report.second_fee.to_sat(),
                report.claim_txid
            );
        }
        #[cfg(feature = "lightning")]
        Commands::LnSwapOut {
            amount,
            maker_address,
            locktime,
            min_confirmations,
        } => {
            let report =
                taker.lightning_swap_out(openswap::taker::lightning_swap::LnSwapParams {
                    amount: Amount::from_sat(*amount),
                    maker_address: maker_address.clone(),
                    locktime: *locktime,
                    min_confirmations: *min_confirmations,
                })?;
            println!(
                "swap-out {}: {} sats to on-chain via {} (fee {} sats, claim {})",
                if report.claim_confirmed {
                    "complete"
                } else {
                    "claimed, awaiting confirmation"
                },
                report.amount.to_sat(),
                report.maker,
                report.fee.to_sat(),
                report.claim_txid.map(|t| t.to_string()).unwrap_or_default()
            );
        }
        #[cfg(feature = "lightning-core")]
        Commands::LnPay {
            invoice,
            maker_address,
            locktime,
            min_confirmations,
        } => {
            let report =
                taker.lightning_pay_invoice(openswap::taker::lightning_swap::LnPayParams {
                    invoice: invoice.clone(),
                    maker_address: maker_address.clone(),
                    locktime: *locktime,
                    min_confirmations: *min_confirmations,
                })?;
            match (report.preimage, report.sweep_txid) {
                (Some(preimage), _) => println!(
                    "invoice paid: {} sats via {} (fee {} sats, HTLC {}). Proof of payment \
                     (preimage): {}",
                    report.amount.to_sat(),
                    report.maker,
                    report.fee.to_sat(),
                    report.funding_outpoint,
                    preimage.to_lower_hex_string()
                ),
                // The HTLC is gone but the witness could not be read, so
                // the coins are spent and only the payee can say whether
                // that bought anything. Never printed as a refundable
                // state: there is nothing left to refund.
                (None, Some(sweep)) => println!(
                    "no receipt, and the HTLC looks taken: {} sats via {} (fee {} sats, HTLC \
                     {}, taken in {}). The spend carried no preimage this wallet could read, so \
                     there is no proof of payment to show -- ask the payee whether it arrived. \
                     `ln-swaps` keeps the record until that spend confirms, because one still \
                     in a mempool can be evicted.",
                    report.amount.to_sat(),
                    report.maker,
                    report.fee.to_sat(),
                    report.funding_outpoint,
                    sweep
                ),
                // Said plainly, because the money is committed either way:
                // the maker can still take the HTLC, and only the locktime
                // passing with it unspent means the payment did not happen.
                (None, None) => println!(
                    "invoice paid for, but no receipt yet: {} sats via {} (fee {} sats, HTLC \
                     {}). No spend of the HTLC has been seen -- the maker may still take it, \
                     or this wallet's watcher may not have been able to say. Ask the payee \
                     whether the payment arrived; `ln-swaps` keeps the record, and \
                     `ln-recover` refunds it only if the locktime passes with the HTLC still \
                     unspent.",
                    report.amount.to_sat(),
                    report.maker,
                    report.fee.to_sat(),
                    report.funding_outpoint
                ),
            }
        }
        #[cfg(feature = "lightning-core")]
        Commands::LnReceive {
            amount,
            maker_address,
            locktime,
            min_confirmations,
            wait_minutes,
        } => {
            let report = taker.lightning_receive_onchain(
                openswap::taker::lightning_swap::LnReceiveParams {
                    amount: Amount::from_sat(*amount),
                    maker_address: maker_address.clone(),
                    locktime: *locktime,
                    min_confirmations: *min_confirmations,
                    wait: Some(Duration::from_secs(u64::from(*wait_minutes) * 60)),
                },
                // Printed rather than returned: the command blocks from here
                // until someone pays, and an invoice nobody can see is an
                // invoice nobody can pay.
                &|ready| {
                    println!(
                        "Ask your payer for {} sats ({} on-chain plus {} the maker charges), \
                         by paying this invoice within {} minutes:",
                        (ready.amount + ready.fee).to_sat(),
                        ready.amount.to_sat(),
                        ready.fee.to_sat(),
                        // Rounded, not truncated: a 3,599-second window is
                        // an hour to anyone being asked to pay in it.
                        (ready.payable_for.as_secs() + 30) / 60
                    );
                    println!("{}", ready.invoice);
                    println!("Waiting for the payment. Leave this running.");
                },
            )?;
            let claim = report.claim_txid.map(|t| t.to_string()).unwrap_or_default();
            if report.claim_confirmed {
                println!(
                    "payment received on-chain: {} sats via {} (fee {} sats, claim {})",
                    report.amount.to_sat(),
                    report.maker,
                    report.fee.to_sat(),
                    claim
                );
            } else {
                // Not yet received: a claim in the mempool can be replaced,
                // or lose to the maker's refund. Recovery keeps it alive.
                println!(
                    "payout claimed but not yet confirmed: {} sats via {} (fee {} sats, claim \
                     {}). Until it confirms the payment is not final -- `ln-swaps` keeps the \
                     record and `ln-recover` rebroadcasts the claim.",
                    report.amount.to_sat(),
                    report.maker,
                    report.fee.to_sat(),
                    claim
                );
            }
        }
        Commands::Backup | Commands::Restore { .. } | Commands::ShowSeed | Commands::AttachSeed => {
            // Handled above before taker init
            unreachable!()
        }
        Commands::ListSwaps { .. } => {
            // Handled above before taker init
            unreachable!()
        }
        #[cfg(feature = "lightning-core")]
        Commands::LnRecover => {
            // A failure must reach the exit status: scripts run this.
            let outcomes = taker.recover_lightning_swaps()?;
            if outcomes.is_empty() {
                println!("No Lightning swaps to recover");
            }
            outcomes.iter().for_each(|outcome| println!("{outcome}"));
        }
        #[cfg(feature = "lightning-core")]
        Commands::LnSwaps => {
            // Handled above before taker init
            unreachable!()
        }
        Commands::VerifyDeniability { swap_id } => {
            require_valid_proof(taker.verify_deniability(swap_id)?)?;
            println!("Proof valid: swap participated in a completed openswap");
        }
    }

    Ok(())
}

/// Turns an invalid deniability proof into an error, so `verify-deniability`
/// exits non-zero and scripts cannot take it for a valid one.
fn require_valid_proof(valid: bool) -> Result<(), TakerError> {
    if valid {
        Ok(())
    } else {
        Err(TakerError::General(
            "Proof invalid for this swap ID".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    #[cfg(not(feature = "integration-test"))]
    use openswap::{
        security::{load_sensitive_struct, SerdeJson},
        wallet::WalletBackup,
    };
    #[cfg(not(feature = "integration-test"))]
    use std::path::Path;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(["taker"].iter().chain(args))
    }

    /// Released builds hash backup passwords 600,000 times, test builds once.
    /// A bin test links the released library, so only here can it be checked.
    #[cfg(not(feature = "integration-test"))]
    #[test]
    fn opens_a_v023_release_backup() {
        let file = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/restore/v023/backup-release.json");
        let (backup, material) =
            load_sensitive_struct::<WalletBackup, SerdeJson>(&file, Some("v023-fixture".into()))
                .unwrap();
        assert!(material.is_some());
        assert_eq!(backup.file_name, "w1");
    }

    /// Wallet and recovery commands skip the Tor check; market commands keep it.
    #[test]
    fn only_market_commands_need_tor() {
        let needs = |args: &[&str]| parse(args).unwrap().command.needs_tor();
        assert!(needs(&["fetch-offers"]));
        assert!(needs(&["open-swap"]));
        assert!(needs(&["poll-maker", "-m", "x.onion"]));
        for cmd in [
            "get-balances",
            "get-new-address",
            "list-utxo",
            "recover",
            "backup",
            "list-swaps",
        ] {
            assert!(!needs(&[cmd]), "{} must not need Tor", cmd);
        }
        assert!(!needs(&["blocklist-remove", "bcrt1qxyz"]));
        // The Lightning commands that reach a maker need it too, and the
        // ones that only read the wallet do not. Named here because the
        // match is exhaustive: a new command must be classified, but
        // nothing makes it classified correctly.
        #[cfg(feature = "lightning-core")]
        {
            assert!(needs(&["ln-pay", "--invoice", "lnbcrt1"]));
            assert!(needs(&["ln-receive", "--amount", "40000"]));
            assert!(needs(&["ln-swap-routed", "--amount", "40000"]));
            assert!(!needs(&["ln-swaps"]));
            assert!(!needs(&["ln-recover"]));
        }
    }

    #[test]
    fn an_invalid_deniability_proof_is_an_error() {
        assert!(require_valid_proof(true).is_ok());
        assert!(require_valid_proof(false).is_err());
    }

    #[test]
    fn password_file_excludes_the_argv_password() {
        let cli = parse(&["--password-file", "/run/secrets/pw", "fetch-offers"]).unwrap();
        assert_eq!(cli.password_file, Some(PathBuf::from("/run/secrets/pw")));
        assert!(parse(&["-p", "x", "--password-file", "pw", "fetch-offers"]).is_err());
    }

    #[test]
    fn restore_needs_exactly_one_source() {
        assert!(parse(&["restore"]).is_err());
        assert!(parse(&["restore", "--mnemonic", "-f", "b.json"]).is_err());
        assert!(parse(&["restore", "--mnemonic"]).is_ok());
        assert!(parse(&["restore", "-f", "b.json"]).is_ok());
    }

    #[test]
    fn restore_reads_options_and_keeps_wallet_name_unset() {
        let cli = parse(&[
            "restore",
            "--mnemonic",
            "--birthday",
            "100",
            "--address-gap",
            "250",
            "--bond-hint",
            "3:900000",
            "--bond-hint",
            "4:900001",
        ])
        .unwrap();
        assert_eq!(cli.wallet_name, None);
        let Commands::Restore {
            birthday,
            address_gap,
            bond_hint,
            ..
        } = cli.command
        else {
            panic!("expected restore")
        };
        assert_eq!((birthday, address_gap), (Some(100), Some(250)));
        assert_eq!(bond_hint[1].index, 4);
        assert_eq!(bond_hint[0].locktime, LockTime::from_consensus(900000));
    }

    #[test]
    fn bond_hint_rejects_malformed_values() {
        for bad in ["3", "x:1", "3:y", ":", "2147483648:900000"] {
            assert!(bad.parse::<BondHint>().is_err());
        }
    }
}
