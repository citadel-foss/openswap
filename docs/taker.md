# Taker Tutorial

The **Taker** is the party that initiates the openswap. It discovers makers, requests offers from them and selects suitable makers for the swap.

The Taker tries BIP324 first with every maker, and talks to makers that serve [BIP324](https://github.com/bitcoin/bips/blob/master/bip-0324.mediawiki) over it: the connection is encrypted, and the maker must sign the session with its offer's key before it learns a swap id. A maker from a release before BIP324 hangs up on the handshake, and the Taker then talks to it in plaintext, as older releases did. A plaintext connection has neither encryption nor that signature.

A maker known by its onion is reached through that address, which authenticates the maker on first contact, and Tor encrypts the connection end to end, so nobody on the path can break the handshake to fake an older maker. Once a maker has answered over BIP324 with a Hello that lists `bip324-v1`, the offerbook records it for good, even if the Taker then turns the maker down. When the Taker already knows the maker's offer key, it refuses a session not signed with that key, and records the maker only after one is, so another peer cannot lock the real maker out. The record survives stale pruning, rediscovery, removal and a restart. The Taker never talks plaintext to that maker again, and a maker that stops serving BIP324 stays unreachable. Plaintext is only for makers that have never listed `bip324-v1`.

A maker can also run without Tor, known by its Nostr key, its `npub`, which its fidelity bond commits to. The Taker reaches such a maker only through the Nostr relays, never at an address, and always over BIP324: there is no plaintext fallback. The session travels as events encrypted to the maker's `npub`, so only that maker can answer. Relays see both sides' IP addresses and who talks to whom, but not what is said. A Taker with `connection_type = "clearnet"`, or run with `--clearnet`, needs no Tor: it reaches its relays directly and uses only these makers. A Taker over Tor uses both kinds and reaches the relays through Tor, each session on a circuit of its own, so a relay cannot link the sessions of one swap by their circuit.

In this tutorial, we will guide you through the process of setting up and running the taker, and conducting a openswap.

## Setup

## Taker CLI

The taker CLI is an application that allows you to perform openswaps as a taker.

> **Warning:**  
> Taker wallet files contain private keys required to spend your funds. Ensure these wallet files are backed up securely, and take appropriate measures to protect your private keys.

### Start the Blockchain Backend (Pre-requisite)

`Taker` talks to a **Bitcoin Core** node (RPC + ZMQ) by default, and can use an **Electrum** server instead via `--electrum` — either way running on the **custom signet**, with mainnet use experimental (check the [bitcoind doc](./bitcoind.md)). The examples below use Bitcoin Core.

> **Important:**  
> The marketplace runs on our **custom signet**, where we test. Mainnet use is experimental. Makers announce themselves separately on each network, so you only find makers on the network your node runs.

To start `bitcoind`:

```bash
$ bitcoind
```

**Note:** If you don't have `bitcoind` installed or need help setting it up, refer to the [bitcoind demo documentation](./bitcoind.md).

**Electrum backend:** the taker can run against an Electrum server instead of Bitcoin Core via `--electrum <URL>`. Electrum servers do not serve full blocks, so chain-based fidelity-bond discovery is unavailable on this path — maker discovery relies on nostr relays only. An Esplora backend that restores block scanning is future work.

### Usage

Run the `taker` command to see the list of available commands and options:

```bash
$ ./taker --help
```

This will display a detailed guide about the app and its capabilities.

#### **Output:**

```bash
A simple command line app to operate as openswap client.

The app works as a regular Bitcoin wallet with the added capability to perform openswaps. It can talk to either a Bitcoin Core node (over RPC + ZMQ — the default) or an Electrum-protocol server (via `--electrum`). Both paths support the full swap flow and the `restore` subcommand. It runs on the custom signet; mainnet use is experimental. Suggested faucet for getting signet coins: <https://faucet.openswap.live/>

For more detailed usage information, please refer: <https://github.com/citadel-foss/openswap/blob/master/docs/taker.md>

This is early beta, and there are known and unknown bugs. Please report issues at: <https://github.com/citadel-foss/openswap/issues>

Usage: taker [OPTIONS] <COMMAND>

Commands:
  list-utxo           Lists all utxos we know about along with their spend info. This is useful for debugging
  list-utxo-regular   Lists all single signature wallet Utxos. These are all non-swap regular wallet utxos
  list-utxo-swap      Lists all utxos received in incoming swaps
  list-utxo-contract  Lists all utxos that we need to claim via timelock. If you see entries in this list, do a `taker recover` to claim them
  get-balances        Get total wallet balances of different categories. regular: All single signature regular wallet coins (seed balance). swap: All 2of2 multisig coins received in swaps. contract: All live contract transaction balance locked in timelocks. If you see value in this field, you have unfinished or malfinished swaps. You can claim them back with the recover command. spendable: Spendable amount in wallet (regular + swap balance)
  get-new-address     Returns a new address
  send-to-address     Send to an external wallet address
  fetch-offers        Update the offerbook with current market offers and display them
  list-offers         List makers from the locally cached offerbook without triggering a network sync
  poll-maker          Fetch an offer from a single maker address, verify the fidelity proof, and store the result in the offerbook. Adds the maker if absent
  remove-maker        Remove a maker from the local offerbook by address
  blocklist-add       Add or update an address in the funding-source blocklist
  blocklist-remove    Remove an address from the funding-source blocklist
  open-swap           Initiate the openswap process
  recover             Recover from all failed swaps
  backup              Backup the selected wallet.
  restore             Restore a wallet from a backup file
  list-swaps          List the swaps in this wallet, with the fees paid. With --swap-id, show the full report of that swap
  verify-deniability  Verify the deniability proof for a specific swap
  help                Print this message or the help of the given subcommand(s)

Options:
  -d, --data-directory <DATA_DIRECTORY>
          Optional data directory. Default value: "~/.openswap/taker"

  -r, --ADDRESS:PORT <ADDRESS:PORT>
          Bitcoin Core RPC address:port value. Conflicts with `--electrum`
          
          [default: 127.0.0.1:38332]

  -z, --ZMQ <ZMQ>
          Bitcoin Core ZMQ address:port value. Defaults to the RPC host on port 28332

  -a, --USER:PASSWORD <USER:PASSWORD>
          Bitcoin Core RPC authentication string. Ex: username:password. Conflicts with `--electrum`
          
          [default: user:password]

  -t, --tor-auth <TOR_AUTH>
          

      --electrum <ELECTRUM_URL>
          Electrum server URL (e.g. `tcp://localhost:50001`). When set, the wallet is initialised against an Electrum backend instead of Bitcoin Core. Mutually exclusive with the Bitcoin Core flags (-r/--ADDRESS:PORT, -z/--ZMQ, -a/--USER:PASSWORD). Electrum servers do not serve full blocks, so chain-based fidelity-bond discovery is unavailable — maker discovery relies on nostr relays only

      --electrum-tor
          Route the Electrum backend through the Tor SOCKS proxy on `socks_port`. Works with an onion or a clearnet server; an onion URL needs it. Peer-to-peer Tor is unaffected either way

  -w, --WALLET <WALLET>
          Sets the taker wallet's name. If the wallet file already exists, it will load that wallet. Default: taker-wallet

  -p, --PASSWORD <PASSWORD>
          Password for the encryption of the wallet. Required when creating a new wallet (wallet files are always encrypted) and to open an encrypted one. Visible to other users in /proc while the process runs; prefer `--password-file`

      --password-file <PASSWORD_FILE>
          Read the wallet password from this file (one trailing newline is dropped). Keeps the password off the command line

  -v, --verbosity <VERBOSITY>
          Sets the verbosity level of debug.log file
          
          [default: info]
          [possible values: off, error, warn, info, debug, trace]

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```

If you build the taker with `--features lightning`, it also has the `ln-swap-in`, `ln-swap-out`, and `ln-swap-routed` commands. See [the Lightning doc](./lightning.md).

### Key Points About Command Arguments

- The wallet passphrase creates and opens the encrypted wallet file. Use either `--password-file <FILE>` (one trailing newline is dropped) or `-p`/`--PASSWORD`. Prefer the file because other users can see `-p` in the process list. Most commands that open a wallet require one of these flags. `backup` and `list-swaps` prompt for the passphrase if you omit both flags. `restore` prompts for the new wallet's passphrase. `show-seed` and `attach-seed` refuse both flags and ask at a hidden prompt. See [wallet security](./wallet-security.md).

- The `-r` or `--ADDRESS:PORT` option specifies the Bitcoin Core RPC address and port. By default, this is set to `127.0.0.1:38332`.

- The `-z` or `--ZMQ` option specifies the Bitcoin Core ZMQ address. If omitted, it defaults to the RPC host on port `28332`.

- The `-a` or `--USER:PASSWORD` option specifies the Bitcoin Core RPC authentication. By default, this is set to **`user:password`**.

- The `--electrum <ELECTRUM_URL>` option switches the wallet to an Electrum backend instead of Bitcoin Core (e.g. `tcp://localhost:50001`). It is mutually exclusive with `-r`, `-z`, and `-a`. Add `--electrum-tor` to route the Electrum connection through the Tor SOCKS proxy (required for onion servers). Peer-to-peer Tor is unaffected either way.

- The `-v` or `--verbosity` option sets the log level of the `debug.log` file (default: `info`).

- #### If you're using the **default configuration**:

  - You don't need to include these arguments.

- #### If you're using a **custom configuration**:
  - Pass your custom values using the `-r` and `-a` options, like this:

```bash
  $ ./taker -r 127.0.0.1:38332 -a myuser:mypass --password-file ./wallet.pass <SUBCOMMAND>
```

> **Note:** The tutorial's bare `taker <SUBCOMMAND>` examples assume `--password-file` or `-p` for commands that require it. `backup` and `list-swaps` prompt if you omit both flags. `restore` asks for the new wallet's passphrase. `show-seed` and `attach-seed` ask for the current one at a hidden prompt.

> **Note:** Only the market commands need the Tor control port: `fetch-offers`, `list-offers`, `poll-maker`, `remove-maker`, `open-swap` and the `ln-swap-*` commands. Wallet commands such as `get-new-address`, `get-balances`, `send-to-address`, `recover` and `backup` need only the blockchain backend. With `--electrum-tor`, that backend uses the Tor SOCKS proxy, so Tor must run for these commands too.

## For this tutorial, we'll assume a custom configuration with port 38332. Output examples will reflect this setup.

> **Note:** The sample outputs were captured on **regtest**, so they show `bcrt1...` addresses and `Bitcoin Network: regtest` log lines. On the custom signet, addresses are `tb1...` and the network name differs — the commands are the same.

---

## Setting Up Your Wallet

### Generate a New Address

Before you can perform openswaps, you need to fund your wallet. First, generate a new receiving address:

```bash
$ taker get-new-address
```

**Output:**

```bash
tb1p...
```

This returns a new taproot receiving address from the taker's wallet. On the custom signet it starts with `tb1p`. On regtest it starts with `bcrt1p`, and the signet faucet cannot fund it.

Now we can use the signet faucet to send some coins to this address. Use [this faucet](https://faucet.openswap.live/) to get some signet coins.

### Check Wallet Balances

Once you have some coins in your wallet, you can check your balance by running the following command:

```bash
$ taker get-balances
```

**Output:**

```json
{
  "contract": 0,
  "regular": 232560,
  "spendable": 251239,
  "swap": 18679
}
```

The balance categories are explained as follows:
- **contract**: All live contract transaction balance locked in timelocks (if you see value here, you have unfinished or failed swaps)
- **regular**: All single signature regular wallet coins (seed balance)
- **spendable**: Total spendable amount in wallet (regular + swap balance)
- **swap**: All 2of2 multisig coins received in swaps

Mining rewards enter the spendable balance at 101 confirmations. In wallet
transaction history, both Core and Electrum label a confirmed reward
`immature` through 100 confirmations and `generate` from 101 onward.

### List All UTXOs

To view all UTXOs in your wallet, use this command:

```bash
$ taker list-utxo
```

**Output:**

```bash
{
  "addr": "tb1qhfgd9u7y8usez37dl9uglv3s6wnugppmy2xeps",
  "amount": 18679,
  "confirmations": 2,
  "utxo_type": "swept-incoming-swap"
}
{
  "addr": "tb1qrsg2ls8exyzthjt2rsvkjhuag0a269867m3e0f",
  "amount": 232560,
  "confirmations": 3,
  "utxo_type": "regular"
}
```

This lists all UTXOs the wallet knows about, along with their spend info — useful for debugging.

### List Regular UTXOs

To view only single signature wallet UTXOs, run:

```bash
$ taker list-utxo-regular
```

**Output:**

```bash
{
  "addr": "tb1qrsg2ls8exyzthjt2rsvkjhuag0a269867m3e0f",
  "amount": 232560,
  "confirmations": 3,
  "utxo_type": "regular"
}
```

This lists all single signature wallet UTXOs. These are all non-swap regular wallet UTXOs.

### List Swap UTXOs

To view UTXOs received from incoming swaps, run:

```bash
$ taker list-utxo-swap
```

**Output:**

```bash
{
  "addr": "tb1qhfgd9u7y8usez37dl9uglv3s6wnugppmy2xeps",
  "amount": 18679,
  "confirmations": 2,
  "utxo_type": "swept-incoming-swap"
}
```

This lists all UTXOs received in incoming swaps. In this example the wallet holds one swept swap coin; on a fresh wallet that has never swapped, this list is empty.

### List Contract UTXOs

To check for any locked funds from failed swaps, run:

```bash
$ taker list-utxo-contract
```

**Output:**

```bash
```

This lists all UTXOs that we need to claim via timelock. If you see entries in this list, you should run the `recover` command to claim them.

### Fetch Available Offers

Now we are ready to initiate a openswap. We are first going to sync the offer book to get a list of available makers:

```bash
$ taker fetch-offers
```

This blocks until the offerbook sync cycle completes (including Nostr-based maker discovery), then prints each discovered maker with its state, offer terms, and fidelity bond details, followed by a summary line:

```bash
Waiting for offerbook synchronization to complete…
Offerbook synchronized in <elapsed>

Discovered 2 makers


    Maker
    ─────
    Address        : rywnaguli5qwad2ayqyu3673acyyl5dw7bsjifhge4zohftfi76ybbid.onion
    Protocol       : Unified
    State          : Good

    Offer
    ─────
    Name           : default-maker
    Base Fee       : 500
    Amount Fee %   : 0.0025
    Time Fee %     : 0.0001

    Limits
    ──────
    Min Size       : 1500
    Max Size       : 49949540
    Required Conf. : 1
    Min Locktime   : 10

    Fidelity Bond
    ─────────────
    Outpoint       : 21e3902cc0a2b94602fa94a7d3664f1a4d861df84af5049a334d5ddf402ed7f5:0
    Value          : <amount> BTC
    Expiry         : 28864

...

Offerbook summary → good: 2, banned: 0, unavailable: 0 (total: 2)
```

### List Cached Offers

To list the makers the taker already knows, without requesting a sync:

```bash
$ taker list-offers
```

This prints the same per-maker display as `fetch-offers`, from the offerbook the taker holds in memory at that moment. To work out what each bond is worth, it reads the block height and block times from your Bitcoin Core node or Electrum server. If the book has makers and that backend does not answer, the command fails.

A sync removes a maker once it sees a block height past the locktime signed in the maker's bond. A sync that cannot read the block height removes no maker for an expired bond. These makers stay listed, with `Expired` in the bond's value field:

- a banned maker
- a maker that has announced a new bond but has not proven it yet
- any maker with an expired bond, until the taker's first search for makers has finished

`list-offers` does not wait for a sync. The taker also syncs in the background, so a maker shown as `Expired` can be gone the next time you list.

### Poll or Remove a Single Maker

You can fetch and verify the offer of one specific maker (adding it to the offerbook if absent):

```bash
$ taker poll-maker --address <maker-onion-address>
```

And remove a maker from the local offerbook by address:

```bash
$ taker remove-maker --address <maker-onion-address>
```

When a sync removes a maker because its bond expired or was spent, the taker still remembers the maker's key. It rejects an offer from that address signed with a different key. If you know the maker changed its key on purpose, run `remove-maker` for the address. This clears the saved key, even if `list-offers` no longer shows the maker.

### Block Funding Sources

The blocklist lets your node refuse a swap when the coins paid to you come from an address you listed. Set `check_blocklist = true` in the config file to turn the check on. See [the blocklist doc](./blocklist.md) for how the check works.

Add an address, with an optional note:

```bash
$ taker blocklist-add <address> --label <note>
Added: 1, updated: 0
```

If the address is already listed, the command replaces its note. It then prints `Added: 0, updated: 1`.

Remove an address:

```bash
$ taker blocklist-remove <address>
Removed: 1
```

If the address is not listed, the command prints `Removed: 0`.

### Initiate a OpenSwap

Now we can initiate a openswap with the makers:

```bash
$ taker open-swap
```

This initiates a openswap with the default parameters (2 makers, 20,000 sats, legacy protocol). To see all available options, run:

```bash
$ taker open-swap --help
```

**Output:**

```bash
Initiate the openswap process

Usage: taker open-swap [OPTIONS]

Options:
  -m, --makers <MAKERS>
          Sets the Maker count to swap with. Swapping with less than 2 makers is not allowed to maintain client privacy. Adding more makers in the swap will incur more swap fees [default: 2]
  -a, --amount <AMOUNT>
          Sets the swap amount in sats [default: 20000]
      --tx-count <TX_COUNT>
          Maximum contracts the swap may split into; bounded because every split costs both sides allocation and keygen work [default: 2]
      --tx-counts <TX_COUNTS>
          Per-hop maximums (Taproot only), e.g. `1,3,1`: makers + 1 entries, the first capping the taker's own funding and each next one a maker's forwarding. Overrides `--tx-count`
      --max-input-budget <MAX_INPUT_BUDGET>
          Maximum inputs per forwarding tx whose fee the taker covers [default: 2]
      --feerate <FEERATE>
          Swap feerate in sats/vB; values below the 1 sat/vB relay floor are rejected [default: 1]
      --protocol <PROTOCOL>
          Protocol version to use: "legacy" or "taproot" [default: legacy]
      --maker-address <MAKER_ADDRESSES>
          Manually specify maker addresses: the bare onion host, as the port is fixed. Can be repeated. When set, these makers are used directly instead of auto-discovery
      --auto-select
          Automatically select UTXOs instead of interactive picker
      --payment-address <PAYMENT_ADDRESS>
          PaySwap: settle the swap to this third-party address. The swap amount then means the exact amount the receiver gets
  -y, --yes
          Skip the confirmation prompt and proceed immediately
  -h, --help
          Print help
```

The `--tx-count`, `--tx-counts`, `--max-input-budget`, and `--feerate` parameters are explained in [the fee policy](./fee-policy.md).

By default, the command opens an interactive UTXO picker so you can choose which coins fund the swap; pass `--auto-select` to let the wallet pick them automatically.

The swap runs in two phases. First it prepares the swap — discovering makers, negotiating with each hop, and computing the fees — then prints a summary and asks for confirmation:

```bash
========== Swap Summary ==========
Swap ID:   <swap-id>
Protocol:  Legacy
Sending:   0.00020000 BTC

  Hop 0: ewaexd2es2uzr34wp26cj5zgph7bug7znmmxolvwzmoeedbiyfgz3wqd.onion (Legacy)
         Fees: base=500 sats, amt=0.0025%, time=0.000100%
         Locktime: 40 blocks, Estimated fee: 502 sats
  Hop 1: rywnaguli5qwad2ayqyu3673acyyl5dw7bsjifhge4zohftfi76ybbid.onion (Legacy)
         Fees: base=500 sats, amt=0.0025%, time=0.000100%
         Locktime: 20 blocks, Estimated fee: 501 sats

Maximum total cost (ceiling): <amount> BTC
Estimated receive:   <amount> BTC
==================================

Proceed with this swap? [y/N]
```

The swap ID is randomly generated and independent of the swap's cryptographic material, so it cannot be used to locate the swap's contracts on-chain. It is a local handle for referring to the swap, for example with `verify-deniability`. `list-swaps` shows it again later.

Confirm with `y` (or pass `-y`/`--yes` upfront) to execute the swap.

With `--payment-address <addr>` (PaySwap), the summary changes. **Maximum total cost (ceiling)** still bounds what you pay. Your estimated receive then reads 0. The money settles to the receiver instead of returning to you. A payment section lists the receiver, the exact amount the receiver gets, and **Route miner fees (est.)**. Those miner fees already sit inside the ceiling. They are not an extra charge.

The process typically takes several minutes to complete. You can monitor the swap progress by watching the debug log in a new terminal:

```bash
tail -f ~/.openswap/taker/debug.log
```

```bash
INFO openswap::taker::api - Preparing openswap: amount=0.00020000 BTC, makers=2, protocol=Legacy
INFO openswap::taker::api - Preparing openswap with id: <swap-id>
INFO openswap::taker::api - Discovering makers for 2 hops...
INFO openswap::taker::api - Selected 2 makers (+ <n> spares): #1 <hop-0-address>, #2 <hop-1-address>
INFO openswap::taker::api - Negotiating swap details with makers...
INFO openswap::taker::api - Connecting to maker 0 at <hop-0-address>
INFO openswap::taker::api - Handshake complete, protocol: Legacy
INFO openswap::taker::api - Maker 0 accepted swap with tweakable point
.
.
.
INFO openswap::taker::api - Swap prepared: id=<swap-id>, estimated_fee=<amount> BTC, estimated_receive=<amount> BTC
INFO openswap::taker::api - Starting openswap execution for id: <swap-id>
INFO openswap::taker::api - Initializing swap funding...
INFO openswap::taker::api - Created <n> outgoing swapcoins for funding
INFO openswap::taker::legacy_swap - Starting multi-hop Legacy swap with ProofOfFunding flow
INFO openswap::taker::legacy_swap - Processing maker 1 of 2: <hop-0-address>
INFO openswap::taker::legacy_swap - Step 1: Requesting sender contract signatures from maker 0
INFO openswap::taker::legacy_swap - Broadcasting funding transactions and waiting for confirmation
INFO openswap::taker::legacy_swap - Sending ProofOfFunding to maker 0
.
.
.
INFO openswap::taker::legacy_swap - Multi-hop Legacy swap contract exchange completed
INFO openswap::taker::api - Finalizing swap...
INFO openswap::taker::api - Swap finalized successfully
INFO openswap::taker::api - Swept <n> incoming swapcoins
INFO openswap::taker::api - OpenSwap completed successfully: <swap-report>
```

### Recovering Failed Swaps

If a swap fails for any reason, the funds might be locked in a timelock contract. To check if you have any such locked funds, run:

```bash
$ taker list-utxo-contract
```

**Output:**

```bash
```

If you see any UTXOs in the output, you can recover them using the `recover` command:

```bash
$ taker recover
```

**Output:**

```bash
WARN openswap::taker::api - Starting swap recovery...
No unfinished coinswaps to recover
```

This command recovers the funds from all failed swaps. In this example, your wallet holds no unfinished swap. The command has nothing to recover and exits.

A contract can stay locked on purpose. Once your node receives its coins from a swap, the contract you sent is owed to the first maker, the one you paid directly. Your node takes it back only after that maker takes back its own contract. At that point nobody else can ever claim yours.

### Backing Up the Wallet

To back up an existing wallet, run:

```bash
$ taker backup
```

Use `-w` to select another wallet. If the wallet file is missing, the command exits with an error.

The backup is created in the current working directory as `<wallet_name>-backup.json`. Backups contain the master key and are always encrypted. If you omit `--password-file` and `-p`, the command asks for the wallet passphrase to open the wallet. It then asks for the current wallet passphrase to authorize the export, followed by a separate passphrase to encrypt the backup file. All prompts hide your input.

Backup and restore both need your Bitcoin Core or Electrum backend running and reachable. They stop with an error if it is not.

A backup holds your keys, your fidelity bond records and your swept-coin tags. It does not hold swaps in progress or your swap history. The reports live inside the wallet file, and a backup or a seed restore cannot rebuild them, so keep the wallet file if you want them. If swaps are open, `taker backup` prints how many. Finish them first. See [wallet security](wallet-security.md) for the full list.

### Your Seed Phrase

A new wallet seals its seed phrase in the wallet file and prints nothing. The taker warns on every command until you confirm a backup. Show the phrase and confirm it:

```bash
$ taker -w <wallet_name> show-seed
```

The command works offline and asks for the passphrase at a hidden prompt, never from `-p` or `--password-file`. It prints only to a terminal, not a pipe. Write the words down, then re-type the words it asks for. The command records the confirmation only when no other `taker` command is running on this wallet, and says so if it cannot. Wait for the other command to finish, then run `show-seed` again.

A wallet made before phrases were stored has none, and `show-seed` says so. It never invents one. If you still have the original phrase, store it with `taker -w <wallet_name> attach-seed`. It accepts only the phrase that derives this wallet's key. Otherwise keep an encrypted backup, or sweep the coins to a new wallet.

### Restoring a Wallet

You can restore from a backup file or from your seed phrase.

> **Before you restore:** finish or refund every open swap. A restore cannot bring back swaps in progress, including Lightning swaps. Stop every process that uses the old wallet. Keep the old wallet files.

From a backup file:

```bash
$ taker restore --backup-file <backup-file>
```

If you give no `-w` wallet name, the wallet keeps the name stored in the backup. Otherwise it uses the name you give.

From your seed phrase:

```bash
$ taker -w <wallet_name> restore --mnemonic
```

The command first asks for a passphrase to encrypt the new wallet file. Then it asks for the phrase at a hidden prompt. It never takes the phrase as an argument. Without `-w`, the wallet is named `taker-wallet`. OpenSwap has no BIP39 passphrase, so a wallet made with one elsewhere will restore as an empty wallet.

A restore refuses to overwrite an existing wallet. Pick a new name or move the old file.

Three options control how far the restore searches:

- `--birthday <HEIGHT>`: the first block to scan from. Pick a block before your wallet's first transaction. The default is the backup's birthday, or block 0 for a phrase. A late birthday skips older coins.
- `--address-gap <N>`: how many unused addresses in a row end the search. The default is 100. The lowest value is 20 and the highest is 100000. The gap plus your highest used address number must stay within 100000, or the restore stops with an error. Raise it if you used many addresses without receiving coins.
- `--bond-hint <INDEX:LOCKTIME>`: a fidelity bond made without an announcement. You can repeat it. The restore checks each hint against the chain.

After the restore, the command lists the bond indexes it found. It also names each hint that found no bond. Check that hint for a typo.

A restore that stops early resumes with the same options the next time you open the wallet.

### Listing Your Swaps

```bash
$ taker list-swaps
{
  "totals": {
    "succeeded": 1,
    "failed": 0,
    "recovered": 0,
    "fees_paid": 3706,
    "fees_earned": 0,
    "unreadable_reports": 0
  },
  "swaps": [
    {
      "swap_id": "<swap_id>",
      "role": "Taker",
      "status": "Success",
      "network": "regtest",
      "end_timestamp": 1767225600,
      "incoming_amount": 496294,
      "outgoing_amount": 500000,
      "fee_paid": 3706
    }
  ],
  "omitted": 0
}
```

The newest 100 rows are listed. Use `--limit <N>` for more, up to 10000. `omitted` says how many older rows were left out, and the totals always cover every row. A swap can take two rows: a failed swap that was later recovered has its report and a recovery. `fee_paid` includes the mining fee. A failed swap shows no fee, because it is not final, and it is left out of `fees_paid`. A recovery shows as `RecoveryHashlock` or `RecoveryTimelock`.

The command only reads the wallet file. It never writes to it, and it works while another taker is running. It needs no Bitcoin node, no Tor and no sync, and it asks for the wallet passphrase unless you pass `-p` or `--password-file`. A wallet file from an older version has to be upgraded first, which reading would not do for you. Run any other command, such as `get-balances`, to upgrade it.

To see the whole report of one swap, pass its id. This prints the UTXOs too, but not the deniability proof. If a report for that id was saved by a newer version, the command says so instead of saying the swap is unknown:

```bash
$ taker list-swaps --swap-id <swap_id>
```

### Verifying a Deniability Proof

After a completed swap, you can verify the deniability proof for a specific swap ID:

```bash
$ taker verify-deniability --swap-id <swap_id>

Proof valid: swap participated in a completed openswap
```

If the proof is missing, is invalid or can't be checked, the command prints an error on stderr and exits with status 1.

## Data, Config and Wallets

The taker stores all its data in a data directory. By default, the data directory is located at `$HOME/.openswap/taker`. You can change the data directory by passing the `--data-directory` option to the `taker` command.

The data directory contains the following files:

1. `config.toml` - The configuration file for the taker.
2. `debug.log` - The log file for the taker.
3. `wallets` directory - Contains the wallet files for the taker.
4. `offerbook.json` - The locally cached offerbook of known makers, updated by `fetch-offers` and `poll-maker`.
5. `swap_tracker.cbor` - Only present if you used v0.2.3. This release never writes it. The upgrade reads it once to check that nothing is open. Delete it after every wallet is upgraded.

**Default Taker Configuration (`~/.openswap/taker/config.toml`):**

```toml
control_port = 9051
socks_port = 9050
tor_auth_password = 
# How to reach makers and Nostr relays: "tor" or "clearnet".
# Over clearnet only makers known by their npub are used, over the relays.
connection_type = "tor"
check_blocklist = false
```
 
- `control_port`: The Tor Control Port. Check the [tor doc](tor.md) for more details.
- `socks_port`: The Tor Socks Port. Check the [tor doc](tor.md) for more details.
- `tor_auth_password`: Optional password for Tor control authentication; empty by default.
- `connection_type`: `tor` (the default) or `clearnet`. A clearnet Taker needs no Tor. It uses only makers known by their `npub`, reached over the Nostr relays, and leaves onion makers out of its listings, routes and polls. It keeps them in its offerbook, so a return to Tor still checks them against the offers it knew. `--clearnet` sets it for one run.
- `check_blocklist`: Set to `true` to refuse swaps funded from a listed address. Off by default. See the [blocklist doc](blocklist.md).
- `ldk_server_url`, `ldk_api_key_path`, `ldk_tls_cert_path`: Optional keys that connect the taker to a Lightning node. They are absent by default. See the [Lightning doc](lightning.md).

Every number and `true`/`false` value must be readable. If one is not, `taker` stops at startup and names the key. It does not fall back to the default. Put comments on their own line, not after a value. Booleans are lowercase.

### Wallets

The taker uses wallet files to store the wallet data. The wallet files are stored in the `wallets` directory. These wallet files should be safely backed up as they contain the private keys to the wallet.

## Upgrading and downgrading

This release is a one-time break. After it, later releases stay compatible with each other.

### Before you upgrade

1. **Stop every v0.2.3 process** that uses this data directory. This includes `makerd` and any `taker` on the same wallet.
2. Do not skip step 1. An old process that keeps running can overwrite the new swap keys. That can lose funds.
3. Finish every open swap on v0.2.3. Start v0.2.3 once if a swap is half done. The new version refuses to upgrade a wallet with open work. It changes nothing and tells you why.

### What the upgrade does

1. The first start loads your old wallet and checks that nothing is open.
2. It saves private copies of your old wallet and old swap report. They end in `.v023`. Only you can read them.
3. It writes the new wallet file. Your swap reports move into it.
4. It deletes the old report file.

The new wallet file also keeps the swap state that older versions kept in tracker files.

### After you upgrade

1. Upgrade every wallet in this data directory.
2. Then delete `maker_swap_tracker.cbor` and `swap_tracker.cbor` by hand. The software never deletes them. They hold swap secrets in clear text.
3. Keep the `.v023` copies for as long as you may go back.

### Going back

v0.2.3 cannot open the new wallet. The `.v023` copies are only a snapshot from the moment of the upgrade. Any swap you started after that is missing from them. Restoring them over the new files **erases the keys for those swaps and can lose funds**.

Go back only like this:

1. Keep your daemons running until every swap you started after the upgrade has finished and is gone from the wallet. Pending refunds need them.
2. Stop every daemon that uses this data directory.
3. Make a fresh copy of the whole new wallet file and keep it.
4. Restore the `.v023` copies.

### Later releases

- A newer wallet may need a feature your build does not have. Your build then refuses to open it and names the missing feature. Upgrade and try again.
- The `require_features` setting lists features you insist on. Each one counts only in the swaps it belongs to. For example, `taproot` counts in Taproot swaps only. It does not turn Legacy swaps off. `bip324-v1` is about the connection, not the swap: with it, your node deals only with a Maker it reached over BIP324 and refuses a plaintext one, also when it fetches offers. A name your node does not know counts in every swap. The list must sit on one line. That line takes no comment.
- Changing the default of `require_features` in a later release counts as a break.

### A coin that stays locked

Before your node sends funding, it saves the coin as committed. Your node then keeps that coin until a timelock refund, or until a confirmed transaction spends its inputs elsewhere. A crash between the save and the send can leave a coin held this way. A failed send does the same, for example when your node loses its connection to the backend.

- **If the funding reached the chain**, leave your node running. The refund frees the coin when its timelock matures.
- **If the funding never left your node**, recovery sends the saved funding and then refunds it. This holds for Legacy and Taproot swaps alike. Leave your node running until the refund confirms. You pay the network fees of those transactions. Do not edit the wallet file.
