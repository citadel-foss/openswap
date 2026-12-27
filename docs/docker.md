# OpenSwap Docker

A dockerized version of the **Complete OpenSwap Backend**.

The Docker stack runs up to three containers: `bitcoind`, Tor, and `makerd`. The `makerd` image also holds the `maker-cli` and `taker` apps.

Various subsets of the stack can be used for different application needs and environments.

## Overview

The Docker setup provides a complete environment for running any OpenSwap applications:

- **Single unified Dockerfile** containing all OpenSwap components
- **Alpine Linux 3.20** base image for minimal size
- **Rust 1.90.0** for building the applications
- **Custom Bitcoin Mutinynet image** for Signet testing
- **External Tor image** (`osminogin/tor-simple`)
- **Interactive configuration** with automatic service detection
- **Docker Compose Profiles** for flexible deployment
- **OpenSwap binaries:** `makerd`, `maker-cli`, `taker`

## Architecture

This is an overview for the docker stack with default settings for all nodes:

```mermaid
graph TD
    bitcoind["<b>Bitcoind</b><br/>Bitcoin Node<br/>RPC Port (Default: 38332)<br/>ZMQ Port (Default: 28332)"]
    tor["<b>Tor</b><br/>Tor Proxy<br/>SOCKS Port (Default: 9050)<br/>Control Port (Default: 9051)"]
    makerd["<b>Makerd</b><br/>Network Port (Default: 6102) <br/>RPC Port (Default: 6103)"]
    
    bitcoin_vol["bitcoin-data"]
    tor_vol["tor-data"]
    maker_vol["maker-data"]
    
    makerd <-->|"RPC calls <br> (on bitcoind rpc-port)"| bitcoind
    makerd -->|SOCKS proxy| tor
    makerd -->|Control commands| tor
    
    bitcoind --> bitcoin_vol
    tor --> tor_vol
    makerd --> maker_vol
    
    style bitcoind fill:#f9a825
    style tor fill:#7d4698
    style makerd fill:#3498db
    style bitcoin_vol fill:#ecf0f
    style tor_vol fill:#ecf0f
    style maker_vol fill:#fcf0f
```

All three containers share your host network. Bitcoind RPC and ZMQ and the Tor ports listen only on `127.0.0.1`.

The Docker setup uses:

- `docker/Dockerfile` - Unified image containing `makerd`, `maker-cli`, and `taker`
- `docker/Dockerfile.bitcoin-mutinynet` - Custom Bitcoin Core image for Mutinynet
- `docker-compose.yml` - Single parameterized compose file
- External images: `osminogin/tor-simple` for Tor

## Quick Start

### Using the Setup Script (Recommended)

The `docker-setup` script provides an interactive way to configure and run OpenSwap:

```bash
git clone https://github.com/citadel-foss/openswap.git
cd openswap

# Interactive configuration
./docker-setup configure

# Build the Docker image
./docker-setup build

# (Optional) Build the Bitcoin Mutinynet image if needed
./docker-setup build-bitcoin

# Start the complete stack
./docker-setup start

# Show the seed phrase and confirm your backup
./docker-setup show-seed

# Check status
./docker-setup status

# View maker logs with the bundled Tor
./docker-setup logs makerd-internal
# View maker logs with your own Tor
./docker-setup logs makerd
```

### Configuration Options

The setup script will prompt for:

1. **Bitcoin Core Configuration**:
   - Data directory path
   - Network selection (signet or regtest)
   - Use existing Bitcoin Core instance or spawn new one
   - Custom RPC and ZMQ ports

2. **Tor Configuration**:
   - Detect existing Tor instance
   - Use external Tor or spawn containerized version
   - Custom SOCKS and control ports

3. **Service Ports**:
   - Makerd RPC port (default: 6103)

4. **Maker Wallet**:
   - Wallet passphrase. The maker wallet is always encrypted, so makerd needs it on every start.

The script saves your settings and RPC password in `.docker-config`. It keeps the wallet passphrase in a separate 0600 `.docker-wallet-passphrase` file. It passes the passphrase to the maker as a Docker secret. Keep both files private. On your next run, the script moves any older wallet passphrase out of `.docker-config`.

On the first start, run `./docker-setup start`. The script creates the wallet and starts the maker in the background. It prints no seed phrase. Once the log shows `RPC socket binding successful`, run `./docker-setup show-seed` to show the seed and confirm your backup. You can do this before funding the wallet. It needs a terminal and asks for the passphrase at a hidden prompt. The running maker holds the wallet, so the script stops the maker, runs `show-seed`, and starts the maker again. Docker keeps no log of that run. The maker warns in its log until you confirm. To view the words while the maker runs without recording the confirmation, use `docker exec -it openswap-makerd makerd -w <wallet> show-seed`, where `<wallet>` is your `BITCOIN_WALLET_NAME` (default `openswap-maker`). To add the original phrase to an older wallet that has none, run `./docker-setup attach-seed`.

## Building Docker Images

The build process creates a single image containing all binaries:

```bash
git clone https://github.com/citadel-foss/openswap.git
cd openswap

# Build using the setup script
./docker-setup build

# Build Bitcoin Mutinynet image
./docker-setup build-bitcoin

# Or build manually
docker build -f docker/Dockerfile -t openswap/openswap:latest .
```

### Available Images

- **openswap**: Contains `makerd`, `maker-cli`, and `taker`
- **bitcoin-mutinynet**: Custom Bitcoin Core node for Mutinynet network

## Running Applications

### Makerd (Maker Daemon)

Run the maker daemon with persistent data storage:

```bash
# Using the setup script (recommended)
./docker-setup start

# First create the wallet (no seed is printed)
docker run --rm \
  --network host \
  -v openswap-maker-data:/home/openswap/.openswap \
  openswap/openswap:latest makerd \
    -r 127.0.0.1:38332 \
    -a user:password \
    -p <wallet-passphrase> init-wallet

# Then run the maker in the background
docker run -d \
  --name openswap-makerd \
  --network host \
  -v openswap-maker-data:/home/openswap/.openswap \
  openswap/openswap:latest makerd \
    -r 127.0.0.1:38332 \
    -a user:password \
    -p <wallet-passphrase>
```

The container shares your host network. That way makerd reaches Tor and `bitcoind` on your machine. Makerd always encrypts its wallet. You must give it the passphrase on every start, with `-p` as here or with `--password-file` on a file you mount into the container. Add `-t <tor-password>` if your Tor control port uses a password. The direct `docker run` commands store `-p` in the container settings, where `docker inspect` shows it. The setup script passes it as a Docker secret instead.

**Ports:**
- `6102`: Maker network port for openswap protocol
- `6103`: Maker RPC port for `maker-cli` commands

### Maker CLI

Control the maker daemon:

```bash
# Using the setup script
./docker-setup maker-cli send-ping
./docker-setup maker-cli get-balances
./docker-setup maker-cli stop

# Or manually, inside the running makerd container
docker exec -it openswap-makerd maker-cli send-ping
docker exec -it openswap-makerd maker-cli get-balances
docker exec -it openswap-makerd maker-cli stop
```

`maker-cli stop` drains the maker: it takes no new swaps and exits once the swaps in progress finish, within an hour at most. The command returns before the container has exited.

Docker starts a container again when its process exits by itself, and the compose file uses `restart: unless-stopped`. So after a drain, makerd comes back on its own. Use `./docker-setup stop` instead. It drains the maker, waits for it to exit, and then stops the stack, so the maker stays down. `./docker-setup restart` does the same and then starts the stack again. The seed commands also drain the maker before they stop it. If you interrupt the drain, the script restores the restart policy and starts the maker if it has already exited.

The script gives the lookup of the running maker's RPC port up to five seconds and gives the stop request up to 45 seconds. It stops immediately when an older maker reports that it does not support the drain request. The stack stays running if the port lookup, authentication, or drain request fails, or if the script cannot read makerd's state after retrying.

Once makerd accepts the request, the script waits up to 65 minutes, including time spent querying Docker. The script temporarily disables automatic restarts during the drain so a new maker cannot accept swaps while Compose is stopping. If a replacement appears, the script waits for its RPC endpoint and drains it within the same deadline. If the deadline expires or the replacement cannot be drained, the script leaves the stack running and restores the restart policy. Use --now to force an immediate stop.

Run one lifecycle command at a time from the same checkout. If the script was killed or Docker was unreachable during cleanup, check the live policy with `docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' openswap-makerd`. If the drain left it at `no`, restore the Compose default with `docker update --restart=unless-stopped openswap-makerd` and start the maker if needed. On systems without `flock`, remove a stale `.docker-lifecycle.lock` directory with `rmdir` only after confirming the previous command has exited.

Draining a running maker requires GNU coreutils `timeout`. On macOS, install coreutils (for example, `brew install coreutils`) to make `gtimeout` available. Add `--now` (for example `./docker-setup stop --now`) to stop at once. Swaps in progress then settle on-chain.

To do it by hand, run `docker exec openswap-makerd maker-cli -p 127.0.0.1:<rpc-port> stop`. The port is the `rpc_port` line in the maker's `config.toml` (default 6103). Wait until the maker's log says it has shut down, and then run `docker stop openswap-makerd`. Docker may already have started the maker again by then. It waits a few seconds before it does anything, and `docker stop` keeps it down. A plain `docker stop` stops the maker at once.

### Taker

Run taker operations:

```bash
# Using the setup script
./docker-setup taker --help

# Or manually
docker run --rm \
  -v openswap-taker-data:/home/openswap/.openswap \
  --network host \
  openswap/openswap:latest taker --help
```

## Docker Compose Setup

The setup script uses a standard `docker-compose.yml` with environment variables and profiles. It needs Docker Compose v2.6.0 or later, which can read the wallet passphrase secret from the environment. For a complete setup with all services:

```bash
# Start all services (Bitcoin Core, Tor, Makerd)
./docker-setup start

# Note: Running docker compose directly requires setting environment variables.
# It is recommended to use the setup script which handles this for you.

# Check status
./docker-setup status

# View maker logs with the bundled Tor
./docker-setup logs makerd-internal
# View maker logs with your own Tor
./docker-setup logs makerd
```

## Data Persistence

All application data is stored in Docker volumes:

- `bitcoin-data`: Bitcoin blockchain data
- `tor-data`: Tor configuration and data
- `maker-data`: Maker configuration and wallet data

## Troubleshooting

### Check logs

```bash
# using setup script, with the bundled Tor
./docker-setup logs makerd-internal
# using setup script, with your own Tor
./docker-setup logs makerd

# or directly with docker-compose (requires env vars)
docker compose logs -f makerd-internal   # or makerd with your own Tor
```

### Interactive debugging

```bash
# enter container for debugging
./docker-setup shell

# or manually
docker run --rm -it openswap/openswap:latest sh
```
