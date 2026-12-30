# Lightning Swaps

Openswap can move value between the Bitcoin blockchain and the Lightning
Network using **submarine swaps**. This document covers what the feature does,
how to turn it on, and how to use it as a taker or a maker.

> **Note:**
> Lightning support is compiled out by default. Stock binaries do **not**
> include it, and a maker built without it will politely decline Lightning
> requests rather than dropping the connection.

## What you can do

| Command | You send | You receive | Needs your own Lightning node? |
|---|---|---|---|
| `ln-swap-in` | on-chain BTC | Lightning balance | **Yes** |
| `ln-swap-out` | Lightning balance | on-chain BTC | **Yes** |
| `ln-swap-routed` | on-chain BTC | on-chain BTC | **No** |
| `ln-pay` | on-chain BTC | a paid Lightning invoice | **No** |
| `ln-receive` | a Lightning invoice someone pays | on-chain BTC | **No** |

Three of these need no Lightning node of your own.

`ln-swap-routed` sends your coins through two makers with Lightning as the
middle hop, so you get a swap with a Lightning-shaped privacy profile without
running a Lightning node at all. The first maker takes your on-chain funds and
forwards over Lightning to the second maker, which pays you back on-chain.

`ln-pay` and `ln-receive` put someone else on the Lightning side. With
`ln-pay` you hand the maker an invoice written by whoever you are paying: it
pays them, and the preimage it must publish on-chain to take your coins is
your receipt. With `ln-receive` the maker writes an invoice on a hash you
chose, you pass that invoice to whoever is paying you, and their payment
reaches you as coins. Either way the atomicity is the same as a swap's: the
maker can only have the coins by paying, and can only be paid by releasing
the coins.

## Building with Lightning enabled

Lightning comes in two cargo features:

| Feature | What it adds | Who needs it |
|---|---|---|
| `lightning` | Everything below, plus the `ldk-server` node client | Makers, and takers doing `ln-swap-in` / `ln-swap-out` |
| `lightning-core` | `ln-swap-routed`, `ln-pay`, `ln-receive`, `ln-swaps`, `ln-recover`; no node client, no async runtime | Takers who never run a Lightning node |

```bash
# maker, or a taker with its own Lightning node
$ cargo build --release --features lightning
# a taker that never touches Lightning itself
$ cargo build --release --features lightning-core
```

`lightning` includes `lightning-core`. Without either, the `ln-*`
subcommands do not exist. A `lightning-core` taker ignores `ldk_server_url`
(it logs a warning if one is set), and `ln-swap-in` / `ln-swap-out` do not
exist in it. `makerd` needs the full `lightning` feature to serve any
Lightning swap: a maker built with only `lightning-core` advertises no
Lightning offer, and refuses to start while its wallet holds Lightning swaps
in flight, since it could not settle or refund them.

## The Lightning backend (`ldk-server`)

Openswap does not embed a Lightning node. It talks over gRPC to an
[`ldk-server`](https://github.com/lightningdevkit/ldk-server) sidecar that you
run and fund yourself. You need this for `ln-swap-in` and `ln-swap-out`, and as
a maker offering Lightning; you do **not** need it for `ln-swap-routed`,
`ln-pay` or `ln-receive`.

`ldk-server` generates two credentials on first start, both inside its data
directory:

| Credential | Location |
|---|---|
| TLS certificate | `<data_dir>/tls.crt` |
| API key | `<data_dir>/<network>/api_key` |

The default data directory is `~/.ldk-server` on Linux and
`~/Library/Application Support/ldk-server` on macOS. The default gRPC address is
`127.0.0.1:3536`.

The API key file holds raw bytes, not text. Point openswap at the file and it
handles the encoding itself — do not try to paste the contents into the config.

## Taker setup

Add these keys to the taker config at `~/.openswap/taker/config.toml`:

```toml
# LDK Server gRPC address (host:port, no scheme)
ldk_server_url = 127.0.0.1:3536
# Path to the LDK Server API key file
ldk_api_key_path = /home/you/.ldk-server/regtest/api_key
# Path to the LDK Server TLS certificate (optional)
ldk_tls_cert_path = /home/you/.ldk-server/tls.crt
```

Set `ldk_server_url` and `ldk_api_key_path` together. `ldk_tls_cert_path` is
optional. Without it, your node reads `tls.crt` from ldk-server's default data
directory. Your node turns Lightning off and logs the reason in two cases:
`ldk_server_url` has no `ldk_api_key_path` beside it, or your node cannot read
a credential file. The taker still starts. On-chain swaps work as usual.

Openswap verifies the backend at startup with a real call. If the sidecar is
unreachable you will see this in the log, and the `ln-swap-*` commands will
fail with:

```
no lightning backend configured (set ldk_server_url)
```

### Swap in: on-chain to Lightning

```bash
$ ./taker ln-swap-in --amount 100000
```

```
swap-in complete: 100000 sats to Lightning via <maker> (fee 503 sats, HTLC <outpoint>)
```

You fund an on-chain HTLC; the maker pays you the same amount over Lightning.

### Swap out: Lightning to on-chain

```bash
$ ./taker ln-swap-out --amount 100000
```

```
swap-out complete: 100000 sats to on-chain via <maker> (fee 503 sats, claim <txid>)
```

You pay the maker's hold invoice; the maker funds an on-chain HTLC that you
claim.

### Routed swap: on-chain to on-chain, no Lightning node

```bash
$ ./taker ln-swap-routed --amount 100000
```

```
routed swap complete: sent 101006 sats via <maker1>, received 100000 sats via <maker2> (fees 503 + 503 sats, claim <txid>)
```

`--amount` is what you want to **receive**. Both makers' fees are funded on top
of it, so the amount leaving your wallet is larger.

### Pay a Lightning invoice with on-chain coins

```bash
$ ./taker ln-pay --invoice lnbcrt400u1p...
```

```
invoice paid: 40000 sats via <maker> (fee 501 sats, HTLC <outpoint>). Proof of payment (preimage): <64 hex chars>
```

The amount comes from the invoice; the maker's fee is funded on top of it out
of the same wallet. There is no `--amount`.

The preimage printed at the end is the invoice's proof of payment, the same
thing a Lightning wallet would show you. It arrives on-chain: the maker has to
publish it to take the HTLC you funded.

If the command ends without one it says which case it is in, because the two
are not the same:

- **No spend of the HTLC seen.** The maker may still take it, or this wallet's
  watcher may not have been able to say. Only the locktime passing with the
  HTLC still unspent means the payment never happened. `ln-swaps` keeps the
  record until then, and `ln-recover` refunds it — or, if it finds the HTLC
  was taken after all, prints the preimage then, which is the receipt this
  run did not get to see.
- **The HTLC is already taken, but the spend carried no preimage this wallet
  could read.** The payee is the one to ask whether the payment arrived. The
  record is kept until that spend confirms, because one still sitting in a
  mempool can be evicted — only then is there nothing left to refund.

An invoice too close to its expiry is refused before any coins move: the
funding has to confirm before the maker will pay, and an invoice that expires
in the meantime leaves you with nothing to do but wait out a refund. The window
required is **ten minutes per required confirmation plus ten minutes** to pay —
20 minutes at the default `--min-confirmations 1` — so a short-lived invoice
from a payee's checkout page may be refused. Ask for one with a longer expiry.

An invoice for another chain is refused the same way, before anything is
committed: it would pass every other check a swap makes and fail only when the
maker's node was finally asked to pay it.

Paying the same invoice twice is refused once this wallet knows the first HTLC
was spent — either because `ln-pay` watched it happen, or because `ln-recover`
later found it spent and recorded the hash on its way to dropping the record.
An interrupted run is therefore still covered, as long as recovery runs before
the retry; a wallet restored from a backup or a seed is not, since the memory
lives in the wallet file. Treat an invoice you have already paid as spent in
any case: its preimage is on the chain, and a second HTLC on the same hash can
be swept by a maker that pays nothing. Taking it published the preimage on-chain, and a second HTLC
on the same hash could be swept by a maker that never paid anything — the
preimage it needs is already public. BOLT11 invoices are single-use; ask the
payee for a new one.

### Receive on-chain coins from a Lightning payer

```bash
$ ./taker ln-receive --amount 100000
```

```
Ask your payer for 100503 sats (100000 on-chain plus 503 the maker charges), by paying this invoice within 54 minutes:
lnbcrt1005030n1p...
Waiting for the payment. Leave this running.
```

```
payment received on-chain: 100000 sats via <maker> (fee 503 sats, claim <txid>)
```

`--amount` is what you want to **receive**; the payer is asked for that plus
the maker's fee. The command blocks from the moment it has an invoice until
someone pays it, the invoice expires, or `--wait-minutes` runs out (60 by
default), so leave it running. The window printed for the payer is whichever of
those comes first, less a few minutes: the maker gives up on an unpaid swap on
a clock that started before this one, so the wait stops short of it rather
than spending its last prompts on a maker that has already forgotten the swap.
That is why an hour-long invoice is offered to the payer as 54 minutes. Nothing is committed on either side until the payment
arrives, so an invoice nobody pays costs you nothing.

### Common options

| Flag | Meaning |
|---|---|
| `-a, --amount <SATS>` | Swap amount. Required. |
| `--maker-address <ADDR>` | Pick a specific maker. Omit to choose from the offerbook. |
| `--locktime <BLOCKS>` | Refund timelock on the on-chain HTLC. |
| `--min-confirmations <N>` | Confirmations required on the HTLC funding output. Default `1`. |
| `--wait-minutes <N>` | `ln-receive` only: how long to wait for the payer, 2 to 60. Default `60`. |

`ln-swap-routed` uses `--first-maker` and `--second-maker` instead of
`--maker-address`, and its `--locktime` sets the second hop's refund window —
the first hop automatically gets more, so the leg you funded stays locked until
after the leg you are claiming.

For `ln-swap-out`, `ln-swap-routed` and `ln-receive`, `--locktime` defaults to
**144 blocks** (about a day). For `ln-swap-in` and `ln-pay` it is derived from
the invoice's CLTV when you omit it.

`ln-pay`'s default is larger than the invoice's final CLTV delta alone, because
the maker caps the whole payment's route at what is left of the locktime: a
payee that is not the maker's own channel peer needs a forwarding allowance on
top, and a route that does not fit fails *after* your HTLC is funded, leaving
nothing to do but wait out the refund. For a typical 42-block invoice the
default is 222 blocks. A shorter `--locktime` is accepted — it is the right
choice when you know the payee is the maker's peer — but it warns, because
that is the trade being made.

`ln-pay` takes `--invoice` rather than `--amount`, and `ln-receive` takes no
invoice at all: the maker writes that one.

Makers are only offered a Lightning swap if their offer advertises suitable
terms, so you can run these commands against a mixed offerbook safely. If
nothing matches you get:

```
no maker in the offerbook advertises suitable Lightning terms
```

## Maker setup

A maker opts in with the same keys, in `~/.openswap/maker/config.toml`.
`ldk_server_url` and `ldk_api_key_path` are required. `ldk_tls_cert_path` is
optional, as on the taker side:

```toml
ldk_server_url = 127.0.0.1:3536
ldk_api_key_path = /home/you/.ldk-server/regtest/api_key
# Optional
ldk_tls_cert_path = /home/you/.ldk-server/tls.crt
```

As on the taker side, a misconfigured or unreachable sidecar disables Lightning
and logs the reason instead of failing startup. Your on-chain swap business
keeps running either way — that is deliberate, so a Lightning outage never takes
your maker offline. The one exception is a wallet with Lightning swaps still in
flight: their HTLCs need the node to be settled or refunded, so the maker
refuses to start, naming what is missing (an unset `ldk_server_url` or
`ldk_api_key_path`, an unreadable key, an unreachable sidecar), until the
backend is back.

### What gets advertised

When Lightning is working, your offer gains a Lightning section that takers can
filter on. Openswap computes it from live state each time a taker asks for your
offer, so it tracks reality rather than a number you configured:

- **`swap_in` / `swap_out`** — whether you serve each direction at all.
- **`max_swap_in`** — bounded by your **outbound** channel capacity, since you
  pay over Lightning.
- **`max_swap_out`** — bounded by your **inbound** channel capacity *and* your
  on-chain wallet, since you receive over Lightning and pay out on-chain. The
  taker pays the amount plus your fee over Lightning, so the fee is taken out
  of the inbound capacity first.
- **`min_size`** — your usual minimum swap amount.
- **`base_fee` / `amount_relative_fee_pct`** — reused from your existing fee
  settings (see [the fee policy](./fee-policy.md)); there is no separate
  Lightning fee schedule.

The two directions draw on genuinely different resources, so they are sized
separately. It is normal for one to be larger than the other, or for only one
to be served. If you have no usable capacity in either direction, the Lightning
section is simply omitted from your offer.

Your maker also runs two background threads while Lightning is enabled: an
event pump that routes node events to the right swap, and a watchdog that
settles or refunds swaps whose final message never arrived.

## When something goes wrong

Every Lightning swap is backed by an on-chain HTLC with a refund branch, and the
state needed to claim or refund it is written to your (encrypted) wallet file
*before* any value is committed. A crash or a maker that disappears mid-swap
does not cost you the funds.

To finish anything left over:

```bash
$ ./taker recover
```

`recover` handles both coinswaps and Lightning swaps. If there are no
coinswaps outstanding it says so and continues to the Lightning side rather
than stopping:

```
No unfinished coinswaps to recover
```

Because recovery depends on the refund branch becoming spendable, leave the
node running — or re-run `recover` later — until it reports the swap as
resolved. A maker restarting mid-swap recovers the same way: its records are
restored into the live swap map on startup so it can still sweep or refund.

Swap-in sweeps, a taker's HTLC funding, first swap-out claims and swap-in
recovery refunds are priced at the node's fee estimate. A spend whose fee at
the estimate would pass half the HTLC value goes out at the highest rate
that stays within half, or at the fixed 2 sat/vB when that would leave a
dust output, and a first claim asks at most 500 sat/vB. A taker refuses a
swap-in whose funding fee at the estimate would pass half the HTLC value,
before it records the swap or moves any coin. A maker's sweep outbidding a
taker's refund that races it is not held to half.

## Upgrading and downgrading

Lightning swap state lives in your wallet file. A build without Lightning refuses a wallet that holds Lightning swaps and names the missing feature. Build with `--features lightning-core` (or `lightning`) to open it. The upgrade steps for the wallet itself are in the [maker doc](makerd.md#upgrading-and-downgrading) and the [taker doc](taker.md#upgrading-and-downgrading).

## Current limitations

- By default, every swap direction is exercised only against
  `MockLightningBackend`. The mock shares a ledger between its nodes and
  emits real signed bolt11, so the protocol and verification code run for
  real, but it never routes a payment. The `live_ldk` integration tests
  drive `LdkServerBackend` against real `ldk-server` sidecars (a routed swap
  and the `maker-cli` Lightning commands), but only when `LDK_SERVER_EXEC`
  names a sidecar built from the patched branch; unset, they skip, and CI
  does not build one yet:

  ```bash
  LDK_SERVER_EXEC=/path/to/ldk-server \
    cargo nextest run --all-features --test integration -E 'test(live_ldk)'
  ```

  The construction that could cost a maker the swap amount on late funding
  ([#1239](https://github.com/citadel-foss/openswap/issues/1239)) is fixed,
  and makers admit swap-outs again: a swap-out HTLC's claim branch now
  requires a maker authorization secret alongside the preimage, and the maker
  releases it only once the funding is confirmed on the active chain and the
  held payment will still be settleable after the latest claim the secret
  allows. The claim branch never expires, so that is when the maker's refund
  becomes final: the hold invoice's delta therefore scales with the swap's
  locktime (about `locktime + 87` blocks), and swap-out locktimes above 774
  are refused so the hold still fits a default route budget. That delta
  assumes the maker's refund confirms within 12 blocks of its branch opening
  (`CLAIM_CONF_BUDGET`) and then reaches 6 confirmations before the held
  payment must settle. The watchdog starts the refund when the live, unspent
  HTLC output has at least `locktime` confirmations, which makes the refund
  eligible for the next block even if the stored funding height is stale or
  missing. The refund signals BIP125 replaceability. For each block it misses,
  the maker replaces it at a higher feerate (at least the replacement
  increment, and the backend's urgent estimate where it has one), escalating
  towards its cap, half the HTLC value, never a dust output and never
  above the 10,000 sat/vB a node relays by default (bitcoind's
  `maxfeerate`, which an Electrum server's bitcoind applies too), by the end
  of those 12 blocks. A replacement must pay at least one increment more
  than the refund it replaces, so when the next step would pass the cap the
  current refund is kept: the fee can stop up to one replacement increment
  below the cap. Every replaced refund stays on record, so whichever one
  confirms closes the swap. The remaining risk is a fee spike beyond that
  cap, or miners otherwise holding the refund out for the whole budget: the
  held payment's deadline can then pass while the taker can still claim
  on-chain, costing the maker the swap amount.
  `swap_out_claim_without_authorization_is_rejected`
  executes the script on-chain, so bitcoind, not a unit test, is what rejects
  an unauthorized claim.
- Swap-out needs a maker whose `ldk-server` can set a hold invoice's
  `min_final_cltv_expiry_delta`. A maker settles only after reading the
  preimage from the taker's on-chain claim, which cannot happen until the
  funding confirms; a stock sidecar's few-block hold window is far too narrow,
  and the maker refuses the swap rather than risk it. Upstream `ldk-node` has
  the capability (PR #1137) but `ldk-server` does not expose it yet, so a
  maker offering swap-out runs a patched sidecar. Swap-in and the taker side
  are unaffected: a taker only pays the invoice.
- `ln-receive` inherits that same requirement from the maker's side: the
  invoice it hands to a payer is a hold invoice, so a maker can only serve it
  with the patched sidecar. `ln-pay` does not — the maker pays an ordinary
  invoice there, and settles immediately.
- If `ln-receive` exits before the maker funds — a dropped connection, a
  Ctrl-C — the next command that opens the wallet for swapping drops its
  record, because a swap-out record with nothing on-chain behind it is one
  recovery is right to forget. (`ln-swaps` is not one of those commands: it
  reads the file and leaves the record alone, so it still lists it.) The
  invoice stays payable at the maker until it expires, and nothing funds it
  once this side has stopped prompting, so a payer who pays after that point
  has their payment held and then failed back. Nobody loses principal, but
  the payer's money is tied up meanwhile: if the command stops, tell them not
  to pay.
- `ln-receive` waits for a payer for as long as the maker's invoice stays
  payable, and at most an hour. It holds one of that maker's few concurrent
  Lightning swap slots while it waits, so it is not a standing payment
  address: run it when you expect to be paid.
- `ln-pay`'s swap is keyed by the invoice's payment hash, which everyone the
  invoice was shared with already knows — unlike every other flow, whose id
  comes from a secret the taker generates. A maker will not take two swaps on
  one id, so anyone holding the invoice can ask that maker for it first and
  leave the honest payment refused until the maker's watchdog expires the
  squat (25 to 36 blocks). The refusal names the maker's reason, so the
  remedy is to retry with `--maker-address` elsewhere; nothing is at risk
  either way.
- `ln-pay` reports the preimage as the payment's receipt, and the receipt can
  be missing even when the payment happened — it is read from the maker's
  sweep, so a sweep the taker's watcher cannot produce leaves the payment
  proven only to the payee. The command says which case it is in.
- Requires an external `ldk-server` sidecar; there is no embedded node.
- The `ldk-server` dependency is pinned to a specific upstream commit, so build
  it from the matching revision.
- Lightning is off by default and must be compiled in.
