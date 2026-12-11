//! Lightning swaps against mock Lightning nodes, behind the `lightning`
//! feature.

mod draining_maker;
mod e2e;
mod maker_restart;
mod offer_limits;
mod routed;
mod swap_in;
mod swap_out;

use std::{
    collections::HashSet,
    sync::{
        atomic::{
            AtomicBool,
            Ordering::{Relaxed, SeqCst},
        },
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use bitcoin::{Amount, Network, OutPoint, Transaction, Txid};
use bitcoind::{bitcoincore_rpc::RpcApi, BitcoinD};
use openswap::{
    lightning::{swap::SPEND_FEERATE_ENV, LightningBackend, MockLightningBackend},
    maker::{
        lightning_handlers::{LnDirection, DROP_SWAP_OUT_CLAIMED},
        MakerServer,
    },
    taker::error::TakerError,
};

use crate::test_framework::{confirmations, TestFramework, World};

/// Names the market feerate HTLC spends see, and clears it on drop so it
/// cannot leak into another test in this process.
pub(crate) struct SpendFeerate;

impl SpendFeerate {
    pub(crate) fn set(rate: f64) -> Self {
        let guard = SpendFeerate;
        guard.set_rate(rate);
        guard
    }

    pub(crate) fn set_rate(&self, rate: f64) {
        std::env::set_var(SPEND_FEERATE_ENV, rate.to_string());
    }
}

impl Drop for SpendFeerate {
    fn drop(&mut self) {
        std::env::remove_var(SPEND_FEERATE_ENV);
    }
}

/// Pauses block generation and returns the framework and the first maker.
pub(crate) fn paused_maker(world: &World) -> (Arc<TestFramework>, Arc<MakerServer>) {
    let framework = world.framework().clone();
    let maker = world.makers()[0].inner().clone();
    maker_restart::pause_block_generation(&framework);
    (framework, maker)
}

/// Resumes block generation and shuts `maker` down.
pub(crate) fn finish(framework: &TestFramework, maker: &MakerServer) {
    framework.set_block_gen_paused(false);
    maker.shutdown.store(true, Relaxed);
    maker.watch_service.shutdown();
}

/// Stops `maker` and starts it again from its wallet store on `ln`.
pub(crate) fn restart_maker(
    world: &mut World,
    maker: Arc<MakerServer>,
    ln: &Arc<MockLightningBackend>,
) -> Arc<MakerServer> {
    let mut config = maker.config.clone();
    // `init` consumes the passphrase, so a restart has to supply it again.
    config.password = Some("integration-test".to_string());
    maker.shutdown.store(true, Relaxed);
    maker.watch_service.shutdown();
    drop(maker);
    world.drop_makers();
    let mut restarted = MakerServer::init(config).expect("maker restarts");
    restarted.set_lightning_backend(ln.clone() as Arc<dyn LightningBackend>);
    world.adopt_makers([Arc::new(restarted)]);
    world.makers()[0].inner().clone()
}

/// The fee `txid` paid: its inputs' values less its outputs'.
pub(crate) fn tx_fee(bitcoind: &BitcoinD, txid: &Txid) -> Amount {
    let tx = bitcoind.client.get_raw_transaction(txid, None).unwrap();
    let spent: Amount = tx
        .input
        .iter()
        .map(|input| {
            let prev = bitcoind
                .client
                .get_raw_transaction(&input.previous_output.txid, None)
                .unwrap();
            prev.output[input.previous_output.vout as usize].value
        })
        .sum();
    spent - tx.output.iter().map(|output| output.value).sum::<Amount>()
}

/// The mempool transaction spending `outpoint`, if any.
pub(crate) fn mempool_spend_of(bitcoind: &BitcoinD, outpoint: OutPoint) -> Option<Transaction> {
    bitcoind
        .client
        .get_raw_mempool()
        .unwrap()
        .into_iter()
        .filter_map(|txid| bitcoind.client.get_raw_transaction(&txid, None).ok())
        .find(|tx| {
            tx.input
                .iter()
                .any(|input| input.previous_output == outpoint)
        })
}

/// Mines one block holding exactly `txs`, raw transactions or mempool
/// txids, in that order; nothing else in the mempool confirms with them.
pub(crate) fn mine_only(bitcoind: &BitcoinD, txs: &[String]) -> Result<(), String> {
    let address = bitcoind
        .client
        .get_new_address(None, None)
        .unwrap()
        .require_network(Network::Regtest)
        .unwrap();
    bitcoind
        .client
        .call::<serde_json::Value>(
            "generateblock",
            &[
                serde_json::json!(address.to_string()),
                serde_json::json!(txs),
            ],
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Mines empty blocks until the tip is at least `height`.
pub(crate) fn mine_empty_to(bitcoind: &BitcoinD, height: u64) {
    while bitcoind.client.get_block_count().unwrap() < height {
        mine_only(bitcoind, &[]).unwrap();
    }
}

/// The txid of the spend a recovery pass broadcast, from its outcome lines.
pub(crate) fn recovery_txid(history: &[String]) -> Option<Txid> {
    history.iter().find_map(|line| {
        let (_, outcome) = line.split_once(": ")?;
        let txid = match outcome.strip_prefix("recovered via ") {
            Some(txid) => txid,
            None => outcome.strip_prefix("recovery ")?.split_once(' ')?.0,
        };
        txid.parse().ok()
    })
}

/// The only swap `maker` has on record, by id.
pub(crate) fn sole_swap_id(maker: &MakerServer) -> String {
    let swaps = maker.ln_swaps.lock().unwrap();
    assert_eq!(swaps.len(), 1, "expected one swap on record");
    swaps.keys().next().unwrap().clone()
}

/// The swap-out call's error, which must say that the maker did not confirm
/// settlement and that recovery finishes the swap.
pub(crate) fn assert_left_to_recovery(result: Result<impl std::fmt::Debug, TakerError>) {
    let message = format!(
        "{:?}",
        result.expect_err("a swap the maker never confirmed must not report success")
    );
    assert!(
        message.contains("did not confirm settlement")
            && message.contains("recover_lightning_swaps"),
        "the error must leave the swap to recovery: {}",
        message
    );
}

/// Waits for the thread [`stop_maker_at_claim_notice`] returned, after
/// checking the maker got the notice.
pub(crate) fn join_after_claim_notice(stopping: JoinHandle<()>) {
    assert!(
        !DROP_SWAP_OUT_CLAIMED.load(SeqCst),
        "the maker never got the claim notice"
    );
    stopping.join().unwrap();
}

/// Mines empty blocks until `txid`'s output, a swap-out HTLC of `locktime`
/// blocks, is past its CSV with a block to spare.
pub(crate) fn mine_past_csv(bitcoind: &BitcoinD, txid: &Txid, locktime: u16) {
    let funded_at =
        bitcoind.client.get_block_count().unwrap() - confirmations(bitcoind, txid) as u64 + 1;
    mine_empty_to(bitcoind, funded_at + locktime as u64 + 1);
}

/// Stands in for the paused block generator while it lives: a block a
/// second, leaving out every transaction that spends a swap-out HTLC `maker`
/// funded, and whatever builds on one. A taker's claim of such an HTLC stays
/// in the mempool, where a refund can still replace it.
pub(crate) struct MinerSkippingHtlcSpends {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl MinerSkippingHtlcSpends {
    pub(crate) fn start(framework: Arc<TestFramework>, maker: Arc<MakerServer>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let thread = thread::spawn({
            let stop = stop.clone();
            move || {
                let bitcoind = &framework.bitcoind;
                while !stop.load(SeqCst) {
                    // Read before the mempool: a maker records its funding
                    // before it sends it, and a claim needs that funding
                    // mined, so a claim in this snapshot is of a record
                    // already read.
                    let htlcs: HashSet<OutPoint> = maker
                        .ln_swaps
                        .lock()
                        .unwrap()
                        .values()
                        .filter(|swap| swap.direction == LnDirection::SwapOut)
                        .filter_map(|swap| swap.funding.map(|(outpoint, _)| outpoint))
                        .collect();
                    if let Ok(pool) = bitcoind.client.get_raw_mempool_verbose() {
                        // Parents before children.
                        let mut entries: Vec<_> = pool.into_iter().collect();
                        entries.sort_by_key(|(_, entry)| entry.ancestor_count);
                        let mut skipped = HashSet::new();
                        let mut mined = Vec::new();
                        for (txid, _) in entries {
                            let skip = match bitcoind.client.get_raw_transaction(&txid, None) {
                                Ok(tx) => tx.input.iter().any(|input| {
                                    htlcs.contains(&input.previous_output)
                                        || skipped.contains(&input.previous_output.txid)
                                }),
                                Err(_) => true,
                            };
                            if skip {
                                skipped.insert(txid);
                            } else {
                                mined.push(txid.to_string());
                            }
                        }
                        // A transaction can leave the mempool after the
                        // snapshot; the next block tries again.
                        if let Err(e) = mine_only(bitcoind, &mined) {
                            log::warn!("a block skipping HTLC spends failed: {e}");
                        }
                    }
                    thread::sleep(Duration::from_secs(1));
                }
            }
        });
        MinerSkippingHtlcSpends {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for MinerSkippingHtlcSpends {
    fn drop(&mut self) {
        self.stop.store(true, SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Has `maker` drop the next `SwapOutClaimed` it receives, then stops it, as
/// a maker that goes down just as the taker's claim reaches it: it settles
/// nothing and sends no `SwapOutComplete`, and its watchdog settles nothing
/// either until it is back.
pub(crate) fn stop_maker_at_claim_notice(maker: Arc<MakerServer>) -> JoinHandle<()> {
    DROP_SWAP_OUT_CLAIMED.store(true, SeqCst);
    thread::spawn(move || {
        while DROP_SWAP_OUT_CLAIMED.load(SeqCst) && !maker.is_shutdown() {
            thread::sleep(Duration::from_millis(10));
        }
        maker.shutdown.store(true, SeqCst);
    })
}
