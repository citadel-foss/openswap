# Maker-cli Tutorial

`maker-cli` is a straightforward command-line tool designed as an RPC client for `makerd`. It allows you to connect to the server, retrieve vital information, and manage various server operations efficiently.

In this guide, we'll walk you through how to use `maker-cli` to get the most out of your `makerd` setup. Let's get started!

> ### **Important Note**
>
> `makerd` answers `maker-cli` before it sets up its fidelity bond, so also while it waits for funds or for the bond to confirm. It takes swaps only once it is fully set up. While it sets up the bond at startup it refuses `send-to-address`, so a spend cannot race the bond for the same coins. A plain `maker-cli stop` during that wait stops it right away, since no swap can be in progress yet.
>
> 👉 **Before starting this tutorial**, ensure your `makerd` setup is complete.  
> If you're unsure how to set it up, check out our [Makerd Setup Guide](./makerd.md) first, and then return to this tutorial.

> ### **Backup and restore**
>
> `maker-cli` has no backup or restore command. Use `makerd backup` and `makerd restore` with the maker stopped. See the [Makerd guide](./makerd.md).

---

## Getting Started with `maker-cli`

### View All Available Commands

To see the full list of arguments and options available in `maker-cli`, run the following command:

```bash
$ ./maker-cli --help
```

This will display a detailed guide about the app and its capabilities.

#### **Output:**

```bash
A simple command line app to operate the makerd server.

The app works as an RPC client for makerd, useful to access the server, retrieve information, and manage server operations.

For more detailed usage information, please refer: <https://github.com/citadel-foss/openswap/blob/master/docs/maker-cli.md>

This is early beta, and there are known and unknown bugs. Please report issues at: <https://github.com/citadel-foss/openswap/issues>

Usage: maker-cli [OPTIONS] <COMMAND>

Commands:
  send-ping           Sends a ping to makerd. Will return a pong
  list-utxo           Lists all utxos in the wallet. Including fidelity bonds
  list-utxo-swap      Lists utxos received from incoming swaps
  list-utxo-contract  Lists HTLC contract utxos
  list-utxo-fidelity  Lists fidelity bond utxos
  get-balances        Get total wallet balances of different categories. regular: All single signature regular wallet coins (seed balance). swap: All 2of2 multisig coins received in swaps. contract: All live contract transaction balance locked in timelocks. If you see value in this field, you have unfinished or malfinished swaps. makerd recovers them on its own. fidelity: All coins locked in fidelity bonds. spendable: Spendable amount in wallet (regular + swap balance)
  get-new-address     Gets a new bitcoin receiving address
  send-to-address     Send Bitcoin to an external address and return the txid
  show-tor-address    Show the server tor address
  show-data-dir       Show the data directory path
  stop                Stop makerd after the swaps in progress finish, within an hour at most. New swaps are refused meanwhile. Returns before makerd has exited
  show-fidelity       Show all the fidelity bonds, current and previous, with an (index, {bond_proof, is_spent}) tuple
  sync-wallet         Sync the Maker wallet with the current blockchain state
  list-swaps          List the swaps this maker has done, with the fees earned. With --swap-id, show the full report of that swap
  verify-deniability  Verify the deniability proof for a specific swap
  blocklist-add       Add or update an address in the funding-source blocklist
  blocklist-remove    Remove an address from the funding-source blocklist
  help                Print this message or the help of the given subcommand(s)

Options:
  -p, --rpc-port <RPC_PORT>
          Sets the rpc-port of Makerd
          
          [default: 127.0.0.1:6103]

  -d, --data-directory <DATA_DIRECTORY>
          Maker data directory used to read the RPC authentication cookie

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```

### Key Points About the Arguments

- The `rpc-port` option specifies the RPC port that `makerd` listens on. By default, this is set to **`127.0.0.1:6103`**.

- The `-d` or `--data-directory` option points `maker-cli` at the maker's data directory. It defaults to `~/.openswap/maker` and is used to read the **`rpc_cookie`** file that `makerd` writes on startup — every RPC request is authenticated with this token. If you started `makerd` with a custom `--data-directory`, pass the same directory to `maker-cli`.

- #### If you're using the **default configuration**:

  - You don't need to include the `rpc-port` argument.

- #### If you're using a **custom configuration**:
  - Pass your custom port number using the `-p` or `--rpc-port` option, like this:

```bash
  $ ./maker-cli -p 127.0.0.1:6104 <SUBCOMMAND>
```

## For this tutorial, we'll assume the default configuration is being used. Output examples will reflect this setup.

---

## Exploring Maker CLI Commands

### SendPing

To check if `makerd` is listening to RPC requests from `maker-cli`, use the `send-ping` command.

Run:

```bash
$ ./maker-cli send-ping
```

**Output:**

```bash
success
```

This sends a ping to `makerd` and will return a pong, confirming that the maker server is listening and responding to requests.

---

### ShowDataDir

To get the maker server's data directory, use this command:

```bash
$ ./maker-cli show-data-dir
```

**Output:**

```bash
<home_directory>/.openswap/maker
```

This is where all the maker's data is stored.

---

### ShowTorAddress

If your maker server is running on `Tor`, find its Tor address using this command:

```bash
$ ./maker-cli show-tor-address
```

**Output:**

```bash
<maker's tor_address>
```

This shows the server's Tor address, which is our maker server's identity on the Tor network.

---

### ShowFidelity

When setting up `makerd`, we fund the maker's wallet and create a fidelity bond. To see details about our existing fidelity bond, use:

```bash
$ ./maker-cli show-fidelity
```

**Output:**

```json
[
  {
    "index": 0,
    "outpoint": "6c06a925066b0cf8adb400e53001b20587729407bce7dcb95dcacd038950b0e4:0",
    "amount": 10000,
    "status": "Live",
    "bond_value": 904
  }
]
```

This shows our maker's fidelity bond in a clean JSON format:

- **index**: The bond index (0 for the first/current bond)
- **outpoint**: The transaction output point (txid:vout) where the bond is locked
- **amount**: The amount locked in the fidelity bond (10,000 sats by default)
- **status**: Current status of the bond ("Live" means active and unspent, "Unconfirmed" means broadcast but not yet mined, "Expired" means its timelock has passed but it is not redeemed yet, "Redeemed" means it has been spent after expiry)
- **bond_value**: The calculated bond value (shown for live bonds, and 0 for expired ones)

> **Note:** Currently, a maker can have only one active (unexpired) fidelity bond at a time. `makerd` automatically creates a new bond once the previous one expires and is redeemed.

---

### ListFidelityUTXOs

To view fidelity UTXOs in the maker's wallet, run:

```bash
$ ./maker-cli list-utxo-fidelity
```

**Output:**

```bash
[
  {
    "addr": "tb1qttutr6nuum6e5neyddukxrzvnx87eksteu9vzx6xfmrfc30cppqspa6ut2",
    "amount": 10000,
    "confirmations": 1,
    "utxo_type": "fidelity-bond"
  }
]
```

This lists fidelity bond UTXOs. Since only one live fidelity bond is allowed at a time, this shows a single UTXO of `10,000 sats`. Use `show-fidelity` for the bond's outpoint (txid:vout); this listing shows address, amount, and type only.

---

### CheckFidelityBalance

To check the balance of our fidelity UTXOs, use:

```bash
$ ./maker-cli get-balances
```

**Output:**

```json
{
  "contract": 0,
  "fidelity": 10000,
  "regular": 989773,
  "spendable": 989773,
  "swap": 0
}
```

This command shows the total wallet balances of different categories:

- **contract**: All live contract transaction balance locked in timelocks. If you see value in this field, you have unfinished or failed swaps. `makerd` claims these coins back on its own. `maker-cli` has no recover command.
- **fidelity**: All coins locked in fidelity bonds
- **regular**: All single signature regular wallet coins (seed balance)
- **spendable**: Spendable amount in wallet (regular + swap balance)
- **swap**: All 2of2 multisig coins received in swaps

This confirms the balance of our fidelity UTXOs matches the amount we set when creating the bond.

---

For more details about fidelity bonds, refer to the [Fidelity Bond Documentation](https://github.com/citadel-foss/OpenSwap-Protocol-Specification/blob/main/general%20specs/fidelity.md).

---

Next, we’ll explore other UTXOs and balances in OpenSwap.

### Other UTXOs and Their Balances

#### Swap UTXOs

```bash
$ ./maker-cli list-utxo-swap
[]
```

This lists UTXOs received from incoming swaps. Since we have not done any swaps yet, we have no swap UTXOs and thus no swap balances.

#### Contract UTXOs

```bash
$ ./maker-cli list-utxo-contract
[]
```

This lists HTLC contract UTXOs. As mentioned above: We haven't taken part in any swaps yet. That means we have no unsuccessful swaps. Therefore, we have no `contract UTXOs` and no balance in this category.

Both categories show zero balances as confirmed by our `get-balances` output:

```bash
$ ./maker-cli get-balances
{
  "contract": 0,
  "fidelity": 10000,
  "regular": 989773,
  "spendable": 989773,
  "swap": 0
}
```

> **IMPORTANT:**  
> We need to manually check UTXOs and their balances using the `list-utxo` and `get-balances` commands, respectively.
> The `list-utxo` command returns all UTXOs present in the maker wallet, including the fidelity UTXOs.
> The `get-balances` command returns the total wallet balances of different categories, including normal UTXOs, swap UTXOs, contract UTXOs, fidelity UTXOs, and spendable UTXOs (normal + swap UTXOs).

Let's find them out:

```bash
$ ./maker-cli list-utxo
[
  {
    "addr": "tb1qttutr6nuum6e5neyddukxrzvnx87eksteu9vzx6xfmrfc30cppqspa6ut2",
    "amount": 10000,
    "confirmations": 1,
    "utxo_type": "fidelity-bond"
  },
  {
    "addr": "tb1p...",
    "amount": 989773,
    "confirmations": 1,
    "utxo_type": "regular"
  }
]
```

This lists all UTXOs in the wallet, including fidelity bonds. We created a funding transaction to fund the maker wallet and establish the fidelity bonds. As a result, the command displays two UTXOs:

1. The **fidelity UTXO** (which we've already seen).
2. The **normal funding UTXO**.

### Breakdown:

- Initially, we funded the wallet with `0.01 BTC` (1,000,000 sats).
- `10,000 sats` were locked in the fidelity bond.
- `227 sats` were paid as the mining fee for the fidelity transaction. The transaction is 227 vB, and `fidelity_feerate` defaults to 1 sat/vB.

The remaining balance after these transactions is:

**989,773 sats** = **1,000,000 sats** (total funding) - **10,000 sats** (for the fidelity bond) - **227 sats** (mining fees).

We can verify this balance by running the `get-balances` command, which shows the total wallet balances of different categories:

```bash
$ ./maker-cli get-balances
{
  "contract": 0,
  "fidelity": 10000,
  "regular": 989773,
  "spendable": 989773,
  "swap": 0
}
```

---

### Deriving an Address from the Maker's Wallet:

To derive a new external address from the maker's wallet, use the `get-new-address` command with `maker-cli`.

```bash
$ ./maker-cli get-new-address

<maker's external address>
```

This gets a new bitcoin receiving address from the maker's wallet.

### Spending `10,000 sats` from the Maker's Wallet:

Next, let's send `10,000 sats` from the maker's wallet to an external address.

#### **Step 1**: Derive an External Address Using `bitcoin-cli`'s `getnewaddress` Command

```bash
$ bitcoin-cli getnewaddress
```

#### **Step 2**: Use `maker-cli`'s `send-to-address` Command to Send the Amount to the Derived Address

The `send-to-address` command allows us to send Bitcoin to an external address. To view the available options for this command, run the `--help` option:

```bash
$ ./maker-cli send-to-address --help

Send Bitcoin to an external address and return the txid

Usage: maker-cli send-to-address [OPTIONS] --address <ADDRESS> --amount <AMOUNT>

Options:
  -t, --address <ADDRESS>  Recipient's address
  -a, --amount <AMOUNT>    Amount to send in sats
  -f, --feerate <FEERATE>  Feerate in sats/vByte. Defaults to the 1 sats/vByte relay floor; below-floor or non-finite values are rejected
  -h, --help               Print help
```

> **Note:**  
> The transaction fee is specified as a fee rate in sats/vByte via the `--feerate` option. If you omit it, `maker-cli` uses 1 sat/vByte, the lowest rate the network forwards. `maker-cli` rejects any lower rate. It also rejects values that are not real numbers.

Let's now send `10,000 sats` to the derived address, with a fee rate of 2 sats/vByte:

```bash
$ ./maker-cli send-to-address --amount 10000 --address <derived address> --feerate 2

<txid>
```

This command will create a transaction, send `10,000 sats` from the maker's wallet to the derived address, broadcast the transaction to the network, and return the transaction ID in hex format.

### Transaction Confirmation and Wallet Synchronization:

Once the transaction is broadcasted to the network, it will need to be confirmed. After confirmation, we have to sync our wallet to catch the latest updates:

```bash
$ ./maker-cli sync-wallet
success
```

This syncs the maker wallet with the current blockchain state. On `makerd`, we will see:

```bash
INFO openswap::maker::rpc::server - Initializing wallet sync
INFO openswap::maker::rpc::server - Completed wallet sync
```

### Checking Wallet Balances and UTXOs:

Finally, we can check the wallet's updated balances and the list of UTXOs as done previously.

---

### **Fidelity UTXOs**:

```bash
$ ./maker-cli list-utxo-fidelity

[
  {
    "addr": "tb1qttutr6nuum6e5neyddukxrzvnx87eksteu9vzx6xfmrfc30cppqspa6ut2",
    "amount": 10000,
    "confirmations": 1,
    "utxo_type": "fidelity-bond"
  }
]

$ ./maker-cli get-balances

{
  "contract": 0,
  "fidelity": 10000,
  "regular": 979489,
  "spendable": 979489,
  "swap": 0
}
```

> **NOTE**: Fidelity UTXOs are not used for spending purposes. These UTXOs can only be spent after the fidelity bond expires, which `makerd` handles automatically during bond renewal. This is why the UTXO list and balance remain unchanged.

---

### **Swap UTXOs**:

```bash
$ ./maker-cli list-utxo-swap
[]

$ ./maker-cli get-balances
{
  "contract": 0,
  "fidelity": 10000,
  "regular": 979489,
  "spendable": 979489,
  "swap": 0
}
```

---

### **Contract UTXOs**:

```bash
$ ./maker-cli list-utxo-contract
[]

$ ./maker-cli get-balances
{
  "contract": 0,
  "fidelity": 10000,
  "regular": 979489,
  "spendable": 979489,
  "swap": 0
}
```

---

### **Total UTXOs**:

```bash
$ ./maker-cli list-utxo

[
  {
    "addr": "tb1qttutr6nuum6e5neyddukxrzvnx87eksteu9vzx6xfmrfc30cppqspa6ut2",
    "amount": 10000,
    "confirmations": 1,
    "utxo_type": "fidelity-bond"
  },
  {
    "addr": "tb1p...",
    "amount": 979489,
    "confirmations": 1,
    "utxo_type": "regular"
  }
]

$ ./maker-cli get-balances
{
  "contract": 0,
  "fidelity": 10000,
  "regular": 979489,
  "spendable": 979489,
  "swap": 0
}
```

After sending `10,000 sats` with a `284 sats` mining fee (142 vB at 2 sats/vByte), the spendable balance dropped from `989,773` to `979,489` sats. The change went back into the regular wallet UTXO.

---

### ListSwaps

Shows every swap the maker has done, newest first, and how much fee it earned:

```bash
$ ./maker-cli list-swaps
{
  "totals": {
    "succeeded": 1,
    "failed": 0,
    "recovered": 0,
    "fees_paid": 0,
    "fees_earned": 658,
    "unreadable_reports": 0
  },
  "swaps": [
    {
      "swap_id": "<swap_id>",
      "role": "Maker",
      "status": "Success",
      "network": "regtest",
      "end_timestamp": 1767225600,
      "incoming_amount": 499827,
      "outgoing_amount": 498569,
      "fee_earned": 658
    }
  ],
  "omitted": 0
}
```

- It lists the newest 100 rows. Use `--limit <N>` for more, up to 10000. `omitted` says how many older rows were left out. A recovered swap can have both a swap report and a recovery.
- `fees_earned` adds up the service fee of every completed swap. It leaves out the mining fee the maker gets back.
- A maker only writes a report when a swap completes or is recovered. A swap that failed before that does not show up.
- A recovery shows as `RecoveryHashlock` or `RecoveryTimelock`, with no amounts.
- `unreadable_reports` counts reports saved by a newer version that this one cannot read. They are kept, but not listed.

Use `--since` and `--until` to filter by swap completion time or recovery time. Both take Unix timestamps in seconds. The start is inclusive and the end is exclusive. You can supply either bound on its own.

```bash
$ ./maker-cli list-swaps --since 1793491200 --until 1796083200 --limit 0
```

This shows totals for November 2026 UTC. The totals cover the whole requested range, even when the row limit hides some or all rows. `unreadable_reports` always counts across the wallet. Date filters require a `makerd` version that supports them and cannot be used with `--swap-id`.

To see the whole report of one swap, pass its id:

```bash
$ ./maker-cli list-swaps --swap-id <swap_id>
```

This prints the UTXOs too, but not the deniability proof. Use `verify-deniability` to check that. If the id is not in the wallet, the command prints an error on stderr and exits with status 1. If a report for that id was saved by a newer version, the error says so.

---

### VerifyDeniability

After a completed swap, you can verify the deniability proof for a specific swap ID (`list-swaps` shows the ids):

```bash
$ ./maker-cli verify-deniability --swap-id <swap_id>

Proof valid: swap participated in a completed openswap
```

If the proof is missing or doesn't check out, the command prints `Proof invalid or not found for this swap ID`.

---

### Blocklist

The blocklist is a list of addresses you refuse to take coins from. Your node uses it only when `config.toml` sets `check_blocklist = true`. Your node then refuses a swap if the coins paid into it come straight from a listed address.

To add an address, with an optional label:

```bash
$ ./maker-cli blocklist-add <address> --label "<why it is blocked>"

Added: 1, updated: 0
```

If the address is already listed, the command updates its label and prints `Added: 0, updated: 1`.

To remove an address:

```bash
$ ./maker-cli blocklist-remove <address>

Removed: 1
```

If the address was not listed, the command prints `Removed: 0`.

Both commands edit `blocklist.json` in the parent of the maker data directory. By default, that is `~/.openswap/blocklist.json`. The taker reads the same file. Your node reads the file again for every swap. That way, a change applies to the next swap without a restart. See the [blocklist doc](./blocklist.md) for how matching works.

---

### **Shutting Down Maker Server**:

After performing all functionalities, we can stop the maker server using the `stop` command.

```bash
$ ./maker-cli stop

Shutdown Initiated
makerd takes no new swaps and exits once the swaps in progress finish, within an hour at most.
This command returns before makerd has exited: wait for the process to end.
Run `maker-cli stop --now` to stop at once. Swaps in progress then settle on-chain.
```

`stop` drains the maker. It does not wait for the swap to finish inside the command: it asks makerd to drain and returns at once, and makerd stops itself later. A script that goes on to back up or upgrade must wait for the `makerd` process to exit first.

While it drains, makerd:

- refuses new swaps with the normal reject message, so a taker picks another maker before any funds move. The taker does not ban the maker for it. This covers Lightning swap requests too.
- lets every on-chain swap it has already admitted finish, including the sweep and the final bookkeeping after the swap completes. A taker that dropped its connection can reconnect for a swap makerd already knows.
- keeps recovery and the watchtower running.
- exits once no swap is left. With no swap in progress, that is right away.

The wait ends after one hour at most. Then makerd stops anyway, logs how many swaps were left, and recovers them after the restart as it does today. The limit keeps a peer that holds a swap open without funding it from blocking the stop. Running `stop` again does not start the hour over.

makerd does not wait for work that is already saved and picked up again after a restart, because that can take hours (timelocks, HTLCs):

- a swap whose taker went away and that moved into recovery,
- recovery that runs at startup,
- Lightning swaps already in progress.

To stop at once, run `maker-cli stop --now`. This also works while makerd is draining, and it is how to cut a drain short. `SIGINT` and `SIGTERM` stop makerd at once too. In Docker, `SIGTERM` is followed by `SIGKILL` after about ten seconds, and Docker starts the container again when makerd exits by itself. A graceful stop there is `./docker-setup stop`, which drains the maker and then stops the stack. See [Docker](./docker.md). A `makerd` from before this release answers `stop` with "unknown request" and does not stop; use `stop --now` with it.

Once the maker server shuts down, we'll see the following logs indicating the shutdown process:

```bash
 INFO openswap::maker::server - [6102] Server shutting down...
 INFO openswap::maker::server - shutdown_phase_start pid=... component=maker:6102 phase=wallet_save
 INFO openswap::maker::server - shutdown_phase_done pid=... component=maker:6102 phase=wallet_save outcome=ok
 INFO openswap::maker::server - [6102] Server shutdown complete
```

On shutdown, `makerd` also removes the `rpc_cookie` file from the data directory.

---

And that's it! Now you are ready to be a maker in the OpenSwap network. Start your maker servers, perform swaps, and enjoy earning fees from takers who swap with you.
