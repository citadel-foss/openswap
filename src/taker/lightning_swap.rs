//! Taker-side driver for Lightning submarine swaps.
//!
//! Both directions run over a single maker connection using the standard
//! hello/offer handshake followed by the `Lightning` message family. The
//! maker is chosen explicitly or from the offerbook (first good maker whose
//! offer advertises Lightning terms covering the amount).
//!
//! A third flow, [`Taker::lightning_swap_routed`], chains the two through
//! *two* makers: the taker pays on-chain to maker 1, maker 1 forwards over
//! Lightning to maker 2, and maker 2 pays the taker back on-chain. The taker
//! needs no Lightning node of its own for that one — Lightning is purely the
//! makers' settlement rail.
//!
//! Crash safety: an [`LnPendingSwap`] record is written to the (encrypted)
//! wallet store before any value is committed, and removed when the swap
//! resolves. [`Taker::recover_lightning_swaps`] spends whatever those
//! records can still claim — the hashlock branch when the preimage is ours
//! (swap-out), the timelock branch otherwise (swap-in refund).

use std::{
    net::TcpStream,
    sync::Arc,
    time::{Duration, Instant},
};

use bitcoin::{
    hashes::sha256,
    secp256k1::rand::{rngs::OsRng, RngCore},
    Amount, OutPoint, Transaction, Txid,
};

use crate::{
    lightning::{
        invoice::verify_invoice,
        swap::{
            htlc_funding_feerate, htlc_spend_feerate, pending_htlc_spend, pending_spend_fees,
            reads_refund_inputs, SwapHtlc,
        },
        InvoiceParams, LightningBackend, LnEvent, Preimage,
    },
    maker::lightning_handlers::{outbid_refund, refund_bid, refund_fee},
    protocol::{
        common_messages::{GetOffer, MakerToTakerMessage, Offer, TakerToMakerMessage},
        features::{choose_pins, unmet_for_flow},
        lightning_messages::{
            LightningMakerMessage, LightningOffer, LightningTakerMessage, LnHtlcFunded,
            LnSwapInRequest, LnSwapOutClaimed, LnSwapOutPaid, LnSwapOutRequest,
        },
    },
    utill::{
        generate_keypair, read_message_assembled_within, read_message_until, send_message,
        MESSAGE_ASSEMBLY_TIMEOUT,
    },
    wallet::{AddressType, AnyBlockchain, LnPendingSwap},
};

use super::{
    api::{Taker, TakerInitConfig},
    error::TakerError,
};

/// Bound on every wait for a maker message or Lightning event.
const LN_STEP_TIMEOUT: Duration = Duration::from_secs(300);

/// Safety margin (blocks) added over the invoice CLTV delta when deriving
/// the default swap-in locktime.
const CLTV_SAFETY_MARGIN: u16 = 12;

/// Default headroom over the CLTV floor for the swap-in refund locktime.
const DEFAULT_LOCKTIME_HEADROOM: u16 = 48;

/// Default swap-out refund locktime (maker's branch) in blocks.
const DEFAULT_SWAP_OUT_LOCKTIME: u16 = 144;

/// Extra blocks the first hop's refund gets over the second hop's in a
/// routed swap. The hop we fund must stay locked until after the hop we
/// claim from has resolved, or we could be refunded on one leg while still
/// exposed on the other.
const ROUTED_HOP_TIMELOCK_MARGIN: u16 = 48;

/// How long to listen for an early rejection from the first maker before
/// assuming it accepted and is working on the payment.
const EARLY_REJECT_WINDOW: Duration = Duration::from_secs(5);

/// Hard ceiling on a maker's fee, as a percentage of the swap amount.
///
/// `advertised_fee` alone is no protection: its inputs come from the
/// maker's own offer, so the maker sets both the ceiling and the charge.
/// This is the bound the taker applies regardless of what was advertised.
const MAX_FEE_PERCENT: u64 = 5;

/// Fails one of recovery's two chain lookups, as a backend error would:
/// 1 the confirmed-spend check, 2 the mempool check. Set by tests.
#[cfg(feature = "integration-test")]
pub static FAIL_RECOVERY_LOOKUP: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Parameters of a Lightning submarine swap.
#[derive(Debug, Clone)]
pub struct LnSwapParams {
    /// Swap amount (what the taker receives).
    pub amount: Amount,
    /// Maker address; `None` picks the first suitable maker from the
    /// offerbook.
    pub maker_address: Option<String>,
    /// On-chain refund locktime override (blocks, CSV).
    pub locktime: Option<u16>,
    /// Confirmations required on the HTLC funding output.
    pub min_confirmations: u32,
}

/// Outcome of a completed Lightning swap.
#[derive(Debug, Clone)]
pub struct LnSwapReport {
    /// Swap identifier (hex payment hash).
    pub swap_id: String,
    /// Maker that served the swap.
    pub maker: String,
    /// Swap amount.
    pub amount: Amount,
    /// Fee paid to the maker.
    pub fee: Amount,
    /// The on-chain HTLC funding outpoint.
    pub funding_outpoint: OutPoint,
    /// The taker's on-chain claim (swap-out only).
    pub claim_txid: Option<Txid>,
}

/// Parameters of a routed (two-maker) Lightning swap.
#[derive(Debug, Clone)]
pub struct LnRoutedSwapParams {
    /// On-chain amount the taker receives back from the second maker. The
    /// taker funds this plus both makers' fees.
    pub amount: Amount,
    /// First maker: receives the taker's on-chain funds and forwards over
    /// Lightning. `None` picks one from the offerbook.
    pub first_maker: Option<String>,
    /// Second maker: receives Lightning and funds the taker's on-chain
    /// payout. `None` picks one from the offerbook.
    pub second_maker: Option<String>,
    /// Refund locktime of the second hop, in blocks. The first hop gets
    /// `ROUTED_HOP_TIMELOCK_MARGIN` more.
    pub locktime: Option<u16>,
    /// Confirmations required on each HTLC funding output.
    pub min_confirmations: u32,
}

/// Outcome of a completed routed swap.
#[derive(Debug, Clone)]
pub struct LnRoutedSwapReport {
    /// Swap identifier (hex payment hash), shared by both hops.
    pub swap_id: String,
    /// Maker that took the on-chain funds and paid over Lightning.
    pub first_maker: String,
    /// Maker that received Lightning and paid out on-chain.
    pub second_maker: String,
    /// Total on-chain amount the taker committed (amount + both fees).
    pub sent: Amount,
    /// On-chain amount the taker received back.
    pub received: Amount,
    /// Fee charged by the first maker.
    pub first_fee: Amount,
    /// Fee charged by the second maker.
    pub second_fee: Amount,
    /// Outpoint the taker funded for the first hop.
    pub funding_outpoint: OutPoint,
    /// The taker's claim of the second hop's HTLC.
    pub claim_txid: Txid,
}

/// Builds the taker's Lightning backend from config. Shared with the maker
/// so a fix to one reaches both.
pub(crate) fn init_lightning_backend(
    config: &TakerInitConfig,
    network: bitcoin::Network,
) -> Option<Arc<dyn LightningBackend>> {
    crate::lightning::backend_from_settings(
        config.ldk_server_url.as_ref(),
        config.ldk_api_key_path.as_ref(),
        config.ldk_tls_cert_path.as_ref(),
        network,
    )
}

/// The maker's advertised fee for this amount; the accepted fee must not
/// exceed it. Must mirror the maker's own formula.
///
/// The percentage is peer-supplied, so the arithmetic is done in a way that
/// cannot produce a negative, NaN, or wrapped result: a nonsensical offer
/// yields a fee the caller will reject rather than a panic.
fn advertised_fee(offer: &LightningOffer, amount: Amount) -> Amount {
    let pct = if offer.amount_relative_fee_pct.is_finite() {
        offer.amount_relative_fee_pct.max(0.0)
    } else {
        f64::INFINITY
    };
    let relative = amount.to_sat() as f64 * pct / 100.0;
    let total = offer.base_fee as f64 + relative;
    if !total.is_finite() || total < 0.0 || total > u64::MAX as f64 {
        return Amount::MAX_MONEY;
    }
    Amount::from_sat(total.ceil() as u64)
}

/// The most this taker will pay a maker for a swap of `amount`, whatever
/// the offer says.
fn max_acceptable_fee(amount: Amount) -> Amount {
    Amount::from_sat(amount.to_sat().saturating_mul(MAX_FEE_PERCENT) / 100)
}

/// Rejects a quoted fee that exceeds either the maker's own advertised
/// terms or this taker's hard ceiling.
fn check_fee(quoted: Amount, advertised: Amount, amount: Amount) -> Result<(), TakerError> {
    if quoted > advertised {
        return Err(general(format!(
            "maker fee {quoted} exceeds its advertised {advertised}"
        )));
    }
    let ceiling = max_acceptable_fee(amount);
    if quoted > ceiling {
        return Err(general(format!(
            "maker fee {quoted} exceeds {MAX_FEE_PERCENT}% of the swap amount ({ceiling})"
        )));
    }
    Ok(())
}

/// Satoshis as millisatoshis. A swap amount large enough to overflow the
/// conversion is rejected rather than wrapped into a small one.
fn msat(amount: Amount) -> Result<u64, TakerError> {
    amount
        .to_sat()
        .checked_mul(1000)
        .ok_or_else(|| general(format!("{amount} is too large to express in millisatoshis")))
}

/// `amount + fee`, rejected rather than panicking on overflow. The fee is
/// bounded by `check_fee` first, so this only fires on an absurd amount.
fn total_with_fee(amount: Amount, fee: Amount) -> Result<Amount, TakerError> {
    amount
        .checked_add(fee)
        .ok_or_else(|| general(format!("{amount} plus a fee of {fee} overflows")))
}

/// An invoice's final CLTV delta as a locktime-sized value. The wire
/// locktime is a `u16`, so a delta that does not fit cannot be covered by
/// any locktime we could send. Reject it rather than truncate: `as u16`
/// turns 65,536 into 0, which then passes every check below it.
fn cltv_delta_blocks(delta: u64) -> Result<u16, TakerError> {
    if delta > u16::MAX as u64 {
        return Err(general(format!(
            "invoice cltv delta {delta} exceeds the largest locktime this protocol can express"
        )));
    }
    Ok(delta as u16)
}

fn general(msg: impl Into<String>) -> TakerError {
    TakerError::General(msg.into())
}

/// Reads the maker's reply to `GetOffer`.
fn read_offer(socket: &mut TcpStream) -> Result<Offer, TakerError> {
    let bytes = read_message_assembled_within(socket, MESSAGE_ASSEMBLY_TIMEOUT)
        .map_err(|e| general(format!("offer reply: {e:?}")))?;
    let msg: MakerToTakerMessage =
        serde_cbor::from_slice(&bytes).map_err(|e| general(format!("bad offer: {e:?}")))?;
    match msg {
        MakerToTakerMessage::Offer(offer) => Ok(*offer),
        other => Err(general(format!("expected Offer, got {other:?}"))),
    }
}

/// A maker connection with the hello/offer handshake completed.
struct LnMakerConn {
    socket: TcpStream,
    address: String,
    ln_offer: LightningOffer,
    /// Exact feature names this swap uses, sent in its request.
    pins: Vec<String>,
}

impl LnMakerConn {
    fn send(&mut self, msg: LightningTakerMessage) -> Result<(), TakerError> {
        send_message(
            &mut self.socket,
            &TakerToMakerMessage::Lightning(Box::new(msg)),
        )
        .map_err(|e| general(format!("send to maker failed: {e:?}")))
    }

    /// Listens briefly for an early rejection. A maker that refuses replies
    /// at once, while one that accepted stays silent until its side of the
    /// swap resolves, so silence here means "working on it".
    ///
    /// The caller must not read this connection again afterwards: a read
    /// that times out mid-frame would leave the stream unaligned.
    fn check_no_early_reject(&mut self, window: Duration) -> Result<(), TakerError> {
        let deadline = Instant::now() + window;
        let early = read_message_until(&mut self.socket, deadline);
        match early {
            Ok(bytes) => match serde_cbor::from_slice::<MakerToTakerMessage>(&bytes) {
                Ok(MakerToTakerMessage::Lightning(ln)) => match *ln {
                    LightningMakerMessage::Reject(reject) => {
                        Err(general(format!("maker rejected swap: {}", reject.reason)))
                    }
                    other => Err(general(format!("unexpected early reply: {other}"))),
                },
                Ok(MakerToTakerMessage::Unsupported(unsupported)) => Err(general(format!(
                    "maker does not support {}: {}",
                    unsupported.what, unsupported.reason
                ))),
                Ok(other) => Err(general(format!("unexpected early reply: {other:?}"))),
                Err(e) => Err(general(format!("bad maker message: {e:?}"))),
            },
            Err(e) => {
                log::debug!("no early reply from maker (expected): {e:?}");
                Ok(())
            }
        }
    }

    /// Reads the next Lightning-family reply, surfacing `Reject` and
    /// `Unsupported` as errors.
    fn read_ln(&mut self) -> Result<LightningMakerMessage, TakerError> {
        let bytes = read_message_assembled_within(&mut self.socket, MESSAGE_ASSEMBLY_TIMEOUT)
            .map_err(|e| general(format!("read from maker failed: {e:?}")))?;
        let msg: MakerToTakerMessage = serde_cbor::from_slice(&bytes)
            .map_err(|e| general(format!("bad maker message: {e:?}")))?;
        match msg {
            MakerToTakerMessage::Lightning(ln) => match *ln {
                LightningMakerMessage::Reject(reject) => {
                    Err(general(format!("maker rejected swap: {}", reject.reason)))
                }
                other => Ok(other),
            },
            MakerToTakerMessage::Unsupported(unsupported) => Err(general(format!(
                "maker does not support {}: {}",
                unsupported.what, unsupported.reason
            ))),
            other => Err(general(format!("unexpected maker message: {other:?}"))),
        }
    }
}

impl Taker {
    /// Injects a Lightning backend (tests only).
    #[cfg(feature = "integration-test")]
    pub fn set_lightning_backend(&mut self, backend: Arc<dyn LightningBackend>) {
        self.lightning = Some(backend);
    }

    fn ln_backend(&self) -> Result<Arc<dyn LightningBackend>, TakerError> {
        self.lightning
            .clone()
            .ok_or_else(|| general("no lightning backend configured (set ldk_server_url)"))
    }

    /// Picks a maker for a Lightning swap: the explicit address, or the
    /// first good offerbook maker advertising suitable Lightning terms.
    fn select_lightning_maker(
        &self,
        explicit: Option<String>,
        swap_in: bool,
        amount: Amount,
    ) -> Result<String, TakerError> {
        if let Some(address) = explicit {
            return Ok(address);
        }
        let makers = self.offerbook.good_makers()?;
        makers
            .iter()
            .find(|m| {
                m.offer.lightning.is_some_and(|ln| {
                    let (served, max_size) = ln.direction_limits(swap_in);
                    served && amount.to_sat() >= ln.min_size && amount.to_sat() <= max_size
                })
            })
            .map(|m| m.address.to_string())
            .ok_or_else(|| general("no maker in the offerbook advertises suitable Lightning terms"))
    }

    /// Connects, runs the hello/offer handshake and checks the maker's live
    /// Lightning terms cover this swap.
    fn connect_ln_maker(
        &self,
        address: &str,
        swap_in: bool,
        amount: Amount,
    ) -> Result<LnMakerConn, TakerError> {
        let flow = if swap_in { "ln-swap-in" } else { "ln-swap-out" };
        let (mut socket, features) = self
            .net_connect_with(address, &[flow.to_string()])
            .map_err(|e| general(format!("hello failed: {e:?}")))?;
        let pins = choose_pins(flow, &features);
        // Checked before anything is funded or paid.
        unmet_for_flow(&self.require_features, &pins, flow).map_err(|missing| {
            general(format!("maker cannot meet required features {missing:?}"))
        })?;

        send_message(&mut socket, &TakerToMakerMessage::GetOffer(GetOffer))
            .map_err(|e| general(format!("get offer failed: {e:?}")))?;
        let offer = read_offer(&mut socket)?;
        let ln_offer = offer
            .lightning
            .ok_or_else(|| general("maker does not offer Lightning swaps"))?;
        let (served, max_size) = ln_offer.direction_limits(swap_in);
        if !served {
            return Err(general("maker does not offer this swap direction"));
        }
        if amount.to_sat() < ln_offer.min_size || amount.to_sat() > max_size {
            return Err(general(format!(
                "amount {} outside maker's {} range [{}, {}]",
                amount,
                if swap_in { "swap-in" } else { "swap-out" },
                ln_offer.min_size,
                max_size
            )));
        }
        Ok(LnMakerConn {
            socket,
            address: address.to_string(),
            ln_offer,
            pins,
        })
    }

    /// Waits for a matching Lightning event on our own node.
    fn wait_ln_event(
        &self,
        ln: &Arc<dyn LightningBackend>,
        payment_hash: &sha256::Hash,
        mut matches: impl FnMut(&LnEvent) -> bool,
        what: &str,
    ) -> Result<LnEvent, TakerError> {
        let deadline = Instant::now() + LN_STEP_TIMEOUT;
        loop {
            match ln
                .poll_event()
                .map_err(|e| general(format!("lightning poll: {e:?}")))?
            {
                Some(event) => {
                    let event_hash = match &event {
                        LnEvent::PaymentClaimable { payment_hash, .. }
                        | LnEvent::PaymentSuccessful { payment_hash, .. }
                        | LnEvent::PaymentFailed { payment_hash, .. } => *payment_hash,
                        LnEvent::PaymentReceived { payment_hash, .. } => *payment_hash,
                        _ => None,
                    };
                    if event_hash == Some(*payment_hash) && matches(&event) {
                        return Ok(event);
                    }
                    log::debug!("ignoring lightning event: {event:?}");
                    // Checked here too: a backend emitting a steady stream of
                    // events for other payments would otherwise never reach
                    // the deadline, and never sleep either.
                    if Instant::now() > deadline {
                        return Err(general(format!("timed out waiting for {what}")));
                    }
                }
                None => {
                    if Instant::now() > deadline {
                        return Err(general(format!("timed out waiting for {what}")));
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }
    }

    fn save_pending_swap(&self, swap_id: &str, record: LnPendingSwap) -> Result<(), TakerError> {
        let mut wallet = self.write_wallet()?;
        wallet
            .store
            .ln_pending_swaps
            .insert(swap_id.to_string(), record);
        wallet.save_to_disk()?;
        Ok(())
    }

    /// Recovery asks Core what spends an HTLC with `gettxspendingprevout`,
    /// which Core added in 24.0, so a Lightning swap on Core needs it, as the
    /// maker does. Checked before any value moves.
    fn require_core_v24(&self) -> Result<(), TakerError> {
        if let AnyBlockchain::CoreRPC(core) = &self.read_wallet()?.blockchain {
            core.require_v24_for_lightning(true)?;
        }
        Ok(())
    }

    /// Records that a swap-out claim is about to be sent. From then on the
    /// preimage may be public, and recovery outbids the maker's refund.
    fn mark_claim_sent(&self, swap_id: &str) -> Result<(), TakerError> {
        let mut wallet = self.write_wallet()?;
        if let Some(record) = wallet.store.ln_pending_swaps.get_mut(swap_id) {
            record.claim_sent = true;
        }
        wallet.save_to_disk()?;
        Ok(())
    }

    /// Test-only: set every swap-out record's `claim_sent` to `sent` and
    /// return what each read before.
    #[cfg(feature = "integration-test")]
    pub fn set_ln_claims_sent_for_test(&self, sent: bool) -> Result<Vec<bool>, TakerError> {
        let mut wallet = self.write_wallet()?;
        let before = wallet
            .store
            .ln_pending_swaps
            .values_mut()
            .filter(|record| !record.is_swap_in)
            .map(|record| std::mem::replace(&mut record.claim_sent, sent))
            .collect();
        wallet.save_to_disk()?;
        Ok(before)
    }

    /// Test-only: point every record at `outpoint` and return what each named
    /// before.
    #[cfg(feature = "integration-test")]
    pub fn set_ln_outpoints_for_test(
        &self,
        outpoint: OutPoint,
    ) -> Result<Vec<Option<OutPoint>>, TakerError> {
        let mut wallet = self.write_wallet()?;
        let before = wallet
            .store
            .ln_pending_swaps
            .values_mut()
            .map(|record| record.outpoint.replace(outpoint))
            .collect();
        wallet.save_to_disk()?;
        Ok(before)
    }

    fn remove_pending_swap(&self, swap_id: &str) -> Result<(), TakerError> {
        let mut wallet = self.write_wallet()?;
        wallet.store.ln_pending_swaps.remove(swap_id);
        wallet.save_to_disk()?;
        Ok(())
    }

    /// Funds `address` with `value` from the wallet and returns the
    /// confirmed outpoint.
    fn fund_htlc_output(
        &self,
        htlc: &SwapHtlc,
        value: Amount,
        min_confirmations: u32,
        swap_id: &str,
    ) -> Result<(OutPoint, Amount), TakerError> {
        let network = self.read_wallet()?.store.network;
        let address = htlc
            .address(network)
            .map_err(|e| general(format!("htlc address: {e}")))?;
        let spk = address.script_pubkey();

        // Build and record the funding, then broadcast. The transaction fixes
        // its own outpoint before it reaches the network, and a crash between
        // a broadcast and its record would strand the HTLC: recovery treats a
        // record without an outpoint as "nothing was committed" and discards
        // the only copy of our branch key.
        let (outpoint, actual_value) = {
            let mut wallet = self.write_wallet()?;
            // Priced to confirm while the maker still waits for it, as the
            // maker prices its swap-out funding: at the relay floor a busy
            // chain leaves it unconfirmed and the swap is abandoned.
            let feerate = htlc_funding_feerate(&wallet.blockchain);
            // One split, one destination: an HTLC output is a single exact
            // payment, with no hop to reimburse and nothing to randomize.
            // A Lightning HTLC is a script-path P2WSH contract, priced like
            // the Legacy protocol's rather than Taproot's.
            let plan = wallet.plan_funding(
                value,
                1,
                feerate,
                u32::MAX,
                None,
                None,
                None,
                crate::protocol::ProtocolVersion::Legacy,
            )?;
            let result = wallet.execute_funding_plan(&plan, &[address], feerate)?;
            let tx = result
                .funding_txes
                .into_iter()
                .next()
                .ok_or_else(|| general("no funding tx created"))?;
            // Locate the HTLC by its script: a positional fallback could point
            // at the change output, whose value we cannot spend with the
            // HTLC's keys.
            let vout = tx
                .output
                .iter()
                .position(|output| output.script_pubkey == spk)
                .ok_or_else(|| general("funding tx has no HTLC output"))?
                as u32;
            let outpoint = OutPoint {
                txid: tx.compute_txid(),
                vout,
            };
            let actual_value = tx.output[vout as usize].value;
            if let Some(record) = wallet.store.ln_pending_swaps.get_mut(swap_id) {
                record.outpoint = Some(outpoint);
                record.value = Some(actual_value);
            }
            wallet.save_to_disk()?;
            wallet.send_tx(&tx)?;
            (outpoint, actual_value)
        };
        let _ = self.watch_service.register_watch_request(outpoint, spk);

        log::info!("HTLC funding broadcast: {outpoint}, waiting for {min_confirmations} conf");
        self.read_wallet()?.wait_for_tx_confirmation(
            &[outpoint.txid],
            min_confirmations,
            None,
            None,
        )?;
        Ok((outpoint, actual_value))
    }

    /// Swap-in: pay on-chain BTC, receive Lightning balance.
    pub fn lightning_swap_in(&mut self, params: LnSwapParams) -> Result<LnSwapReport, TakerError> {
        self.require_core_v24()?;
        let ln = self.ln_backend()?;
        let address =
            self.select_lightning_maker(params.maker_address.clone(), true, params.amount)?;
        let mut conn = self.connect_ln_maker(&address, true, params.amount)?;
        let expected_fee = advertised_fee(&conn.ln_offer, params.amount);

        // Fresh preimage, hold invoice on our node, refund key.
        let mut preimage_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut preimage_bytes);
        let preimage = Preimage(preimage_bytes);
        let payment_hash = preimage.payment_hash();
        let swap_id = payment_hash.to_string();
        let (timelock_pubkey, timelock_privkey) = generate_keypair();

        let invoice = ln
            .create_hold_invoice(
                payment_hash,
                InvoiceParams {
                    amount_msat: Some(msat(params.amount)?),
                    description: format!("swap-in {swap_id}"),
                    expiry_secs: 3600,
                },
            )
            .map_err(|e| general(format!("hold invoice: {e:?}")))?;

        // The refund locktime must clear our own invoice's CLTV window; the
        // maker enforces the same bound on its side.
        let cltv_delta = cltv_delta_blocks(
            verify_invoice(&invoice.invoice, &payment_hash, msat(params.amount)?)
                .map_err(|e| general(format!("own invoice failed verification: {e}")))?
                .min_final_cltv_expiry_delta,
        )?;
        let locktime = match params.locktime {
            Some(locktime) => locktime,
            None => cltv_delta
                .checked_add(DEFAULT_LOCKTIME_HEADROOM)
                .ok_or_else(|| {
                    general(format!(
                        "invoice cltv delta {cltv_delta} leaves no room for a default locktime"
                    ))
                })?,
        };
        if locktime < cltv_delta.saturating_add(CLTV_SAFETY_MARGIN) {
            return Err(general(format!(
                "locktime {locktime} too short for invoice cltv delta {cltv_delta}"
            )));
        }

        conn.send(LightningTakerMessage::SwapInRequest(LnSwapInRequest {
            swap_id: swap_id.clone(),
            invoice: invoice.invoice,
            payment_hash,
            amount: params.amount,
            locktime,
            min_confirmations: params.min_confirmations,
            taker_timelock_pubkey: timelock_pubkey,
            features: conn.pins.clone(),
        }))?;
        let accept = match conn.read_ln()? {
            LightningMakerMessage::SwapInAccept(accept) => accept,
            other => return Err(general(format!("expected SwapInAccept, got {other}"))),
        };
        if accept.swap_id != swap_id
            || accept.locktime != locktime
            || accept.min_confirmations != params.min_confirmations
        {
            return Err(general("maker echoed different terms"));
        }
        check_fee(accept.fee, expected_fee, params.amount)?;

        let htlc = SwapHtlc::new(
            &accept.maker_hashlock_pubkey,
            &timelock_pubkey,
            &payment_hash,
            locktime,
        );

        // Recovery record first, then commit funds.
        self.save_pending_swap(
            &swap_id,
            LnPendingSwap {
                is_swap_in: true,
                preimage: Some(preimage.0),
                redeemscript: htlc.redeemscript().clone(),
                locktime,
                privkey: timelock_privkey,
                outpoint: None,
                value: None,
                claim_sent: false,
            },
        )?;
        let funding_value = total_with_fee(params.amount, accept.fee)?;
        let (outpoint, actual_value) =
            self.fund_htlc_output(&htlc, funding_value, params.min_confirmations, &swap_id)?;

        #[cfg(feature = "integration-test")]
        let announced_value = if self.behavior == super::api::TakerBehavior::ForgeSwapInFundedValue
        {
            actual_value + Amount::from_sat(1)
        } else {
            actual_value
        };
        #[cfg(not(feature = "integration-test"))]
        let announced_value = actual_value;
        conn.send(LightningTakerMessage::SwapInFunded(LnHtlcFunded {
            swap_id: swap_id.clone(),
            outpoint,
            value: announced_value,
        }))?;

        // The maker verifies and pays our hold invoice; claim it with the
        // preimage the moment it parks.
        self.wait_ln_event(
            &ln,
            &payment_hash,
            |event| matches!(event, LnEvent::PaymentClaimable { .. }),
            "maker's payment",
        )?;
        ln.claim_held_payment(&preimage)
            .map_err(|e| general(format!("claim held payment: {e:?}")))?;
        log::info!("Swap-in {swap_id}: Lightning payment claimed");

        // The maker's completion note is informational; a dropped socket
        // here does not affect our side.
        match conn.read_ln() {
            Ok(LightningMakerMessage::SwapInComplete(_)) => {}
            Ok(other) => log::warn!("unexpected closing message: {other}"),
            Err(e) => log::debug!("no completion message from maker: {e:?}"),
        }

        self.remove_pending_swap(&swap_id)?;
        Ok(LnSwapReport {
            swap_id,
            maker: conn.address,
            amount: params.amount,
            fee: accept.fee,
            funding_outpoint: outpoint,
            claim_txid: None,
        })
    }

    /// Swap-out: pay Lightning balance, receive on-chain BTC.
    pub fn lightning_swap_out(&mut self, params: LnSwapParams) -> Result<LnSwapReport, TakerError> {
        self.require_core_v24()?;
        let ln = self.ln_backend()?;
        let address =
            self.select_lightning_maker(params.maker_address.clone(), false, params.amount)?;
        let mut conn = self.connect_ln_maker(&address, false, params.amount)?;
        let expected_fee = advertised_fee(&conn.ln_offer, params.amount);

        let mut preimage_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut preimage_bytes);
        let preimage = Preimage(preimage_bytes);
        let payment_hash = preimage.payment_hash();
        let swap_id = payment_hash.to_string();
        let (hashlock_pubkey, hashlock_privkey) = generate_keypair();
        let locktime = params.locktime.unwrap_or(DEFAULT_SWAP_OUT_LOCKTIME);

        conn.send(LightningTakerMessage::SwapOutRequest(LnSwapOutRequest {
            swap_id: swap_id.clone(),
            payment_hash,
            amount: params.amount,
            locktime,
            min_confirmations: params.min_confirmations,
            taker_hashlock_pubkey: hashlock_pubkey,
            features: conn.pins.clone(),
        }))?;
        let accept = match conn.read_ln()? {
            LightningMakerMessage::SwapOutAccept(accept) => accept,
            other => return Err(general(format!("expected SwapOutAccept, got {other}"))),
        };
        if accept.swap_id != swap_id
            || accept.locktime != locktime
            || accept.min_confirmations != params.min_confirmations
        {
            return Err(general("maker echoed different terms"));
        }
        check_fee(accept.fee, expected_fee, params.amount)?;
        // Never pay an invoice we did not verify: it must commit to OUR
        // payment hash and the agreed amount, or the maker could settle
        // instantly without funding anything.
        verify_invoice(
            &accept.invoice,
            &payment_hash,
            msat(total_with_fee(params.amount, accept.fee)?)?,
        )
        .map_err(|e| general(format!("maker invoice failed verification: {e}")))?;

        let htlc = SwapHtlc::new(
            &hashlock_pubkey,
            &accept.maker_timelock_pubkey,
            &payment_hash,
            locktime,
        );
        self.save_pending_swap(
            &swap_id,
            LnPendingSwap {
                is_swap_in: false,
                preimage: Some(preimage.0),
                redeemscript: htlc.redeemscript().clone(),
                locktime,
                privkey: hashlock_privkey,
                outpoint: None,
                value: None,
                claim_sent: false,
            },
        )?;

        // Pay the hold invoice: the payment parks at the maker (it cannot
        // settle without our preimage) and prompts it to fund the HTLC.
        // Keep the payment's worst-case resolution inside the on-chain
        // window we are about to claim within, so a swap cannot straddle the
        // HTLC's timelock.
        let cltv_bound = (locktime as u32).saturating_sub(CLTV_SAFETY_MARGIN as u32);
        ln.pay_invoice(&accept.invoice, None, Some(cltv_bound))
            .map_err(|e| general(format!("pay invoice: {e:?}")))?;
        conn.send(LightningTakerMessage::SwapOutPaid(LnSwapOutPaid {
            swap_id: swap_id.clone(),
        }))?;
        let funded = match conn.read_ln()? {
            LightningMakerMessage::SwapOutFunded(funded) => funded,
            other => return Err(general(format!("expected SwapOutFunded, got {other}"))),
        };
        if funded.swap_id != swap_id {
            return Err(general("funding for a different swap"));
        }

        // Verify the funding against our own script derivation, then claim.
        self.read_wallet()?.wait_for_tx_confirmation(
            &[funded.outpoint.txid],
            params.min_confirmations,
            None,
            None,
        )?;
        let funding_tx = {
            use crate::wallet::blockchain::Blockchain;
            self.read_wallet()?
                .blockchain
                .get_raw_transaction(&funded.outpoint.txid, None)?
        };
        let output = funding_tx
            .output
            .get(funded.outpoint.vout as usize)
            .ok_or_else(|| general("funding vout out of range"))?
            .clone();
        if funded.value != output.value {
            return Err(general("announced funding value mismatch"));
        }
        htlc.validate_funding_output(&output, params.amount)
            .map_err(|e| general(format!("bad funding output: {e}")))?;
        // Screen the transaction that confirmed, before recording its outpoint:
        // recovery claims any recorded outpoint, so a refused one must never
        // reach the record.
        self.screen_funding_tx(&funding_tx)?;
        {
            let mut wallet = self.write_wallet()?;
            if let Some(record) = wallet.store.ln_pending_swaps.get_mut(&swap_id) {
                record.outpoint = Some(funded.outpoint);
                record.value = Some(output.value);
            }
            wallet.save_to_disk()?;
        }
        #[cfg(feature = "integration-test")]
        if self.behavior == super::api::TakerBehavior::StopBeforeSwapOutClaim {
            return Err(general("Test: stopped before the swap-out claim"));
        }

        let destination = self
            .write_wallet()?
            .get_next_external_address(AddressType::P2WPKH)?
            .script_pubkey();
        let feerate = htlc_spend_feerate(&self.read_wallet()?.blockchain);
        let claim_tx = htlc
            .create_hashlock_spend(
                funded.outpoint,
                output.value,
                &hashlock_privkey,
                &preimage,
                destination,
                feerate,
            )
            .map_err(|e| general(format!("claim build: {e}")))?;
        self.mark_claim_sent(&swap_id)?;
        let claim_txid = self.read_wallet()?.send_tx(&claim_tx)?;
        log::info!("Swap-out {swap_id}: on-chain claim broadcast: {claim_txid}");
        #[cfg(feature = "integration-test")]
        if self.behavior == super::api::TakerBehavior::StopAfterSwapOutClaim {
            return Err(general(format!(
                "Test: stopped after the swap-out claim {claim_txid}"
            )));
        }

        // Courtesy notification so the maker settles immediately.
        let _ = conn.send(LightningTakerMessage::SwapOutClaimed(LnSwapOutClaimed {
            swap_id: swap_id.clone(),
            claim_txid,
        }));
        let completed = match conn.read_ln() {
            Ok(LightningMakerMessage::SwapOutComplete(_)) => true,
            Ok(other) => {
                log::warn!("unexpected closing message: {other}");
                false
            }
            Err(e) => {
                log::debug!("no completion message from maker: {e:?}");
                false
            }
        };

        // Our Lightning payment settles when the maker uses the on-chain
        // preimage.
        let settled = match self.wait_ln_event(
            &ln,
            &payment_hash,
            |event| matches!(event, LnEvent::PaymentSuccessful { .. }),
            "payment settlement",
        ) {
            Ok(_) => true,
            Err(e) => {
                log::warn!("swap-out {swap_id}: settlement not observed: {e:?}");
                false
            }
        };
        // A maker refund can still replace the claim, so the record, our way
        // back to the HTLC, stays until the swap is seen to be settled;
        // recovery removes it once the HTLC is resolved on chain.
        if !completed && !settled {
            return Err(general(format!(
                "swap-out {swap_id}: the maker did not confirm settlement; the record is kept                  and recover_lightning_swaps finishes the swap"
            )));
        }

        self.remove_pending_swap(&swap_id)?;
        let _ = self.write_wallet()?.sync_and_save(&Default::default());
        Ok(LnSwapReport {
            swap_id,
            maker: conn.address,
            amount: params.amount,
            fee: accept.fee,
            funding_outpoint: funded.outpoint,
            claim_txid: Some(claim_txid),
        })
    }

    /// Routed swap: on-chain to maker 1, Lightning from maker 1 to maker 2,
    /// on-chain back to the taker. Needs no Lightning node on this side.
    ///
    /// The taker collects maker 2's hold invoice first and hands it to maker
    /// 1, so the single Lightning payment of the swap runs between the two
    /// makers. One preimage governs all three legs: the taker's claim of
    /// maker 2's HTLC publishes it on-chain, which lets maker 2 settle the
    /// held payment, which in turn releases it to maker 1 for its own claim.
    pub fn lightning_swap_routed(
        &mut self,
        params: LnRoutedSwapParams,
    ) -> Result<LnRoutedSwapReport, TakerError> {
        self.require_core_v24()?;
        let mut preimage_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut preimage_bytes);
        let preimage = Preimage(preimage_bytes);
        let payment_hash = preimage.payment_hash();
        let swap_id = payment_hash.to_string();
        // Distinct keys: both hops share the payment hash, but each needs its
        // own recovery record (different branch, key and outpoint).
        let in_key = format!("{swap_id}-in");
        let out_key = format!("{swap_id}-out");
        // Hop 1 is ours to refund; hop 2 is ours to claim.
        let (timelock_pubkey, timelock_privkey) = generate_keypair();
        let (hashlock_pubkey, hashlock_privkey) = generate_keypair();
        let out_locktime = params.locktime.unwrap_or(DEFAULT_SWAP_OUT_LOCKTIME);

        // ---- Hop 2 first: maker 1 cannot pay an invoice that does not exist ----
        let address2 =
            self.select_lightning_maker(params.second_maker.clone(), false, params.amount)?;
        let mut conn2 = self.connect_ln_maker(&address2, false, params.amount)?;
        let expected_fee2 = advertised_fee(&conn2.ln_offer, params.amount);

        conn2.send(LightningTakerMessage::SwapOutRequest(LnSwapOutRequest {
            swap_id: swap_id.clone(),
            payment_hash,
            amount: params.amount,
            locktime: out_locktime,
            min_confirmations: params.min_confirmations,
            taker_hashlock_pubkey: hashlock_pubkey,
            features: conn2.pins.clone(),
        }))?;
        let accept2 = match conn2.read_ln()? {
            LightningMakerMessage::SwapOutAccept(accept) => accept,
            other => return Err(general(format!("expected SwapOutAccept, got {other}"))),
        };
        if accept2.swap_id != swap_id
            || accept2.locktime != out_locktime
            || accept2.min_confirmations != params.min_confirmations
        {
            return Err(general("second maker echoed different terms"));
        }
        check_fee(accept2.fee, expected_fee2, params.amount)?;

        // What maker 1 must forward over Lightning: our payout plus maker 2's
        // fee. Verified against the invoice we are about to hand over, since
        // maker 1 will check the same thing and reject a mismatch.
        let middle_amount = total_with_fee(params.amount, accept2.fee)?;
        let cltv_delta = cltv_delta_blocks(
            verify_invoice(&accept2.invoice, &payment_hash, msat(middle_amount)?)
                .map_err(|e| general(format!("second maker's invoice failed verification: {e}")))?
                .min_final_cltv_expiry_delta,
        )?;

        // The hop we fund must outlive the hop we claim from, and must also
        // clear the Lightning claim window maker 1 is exposed to.
        let in_locktime = out_locktime.saturating_add(ROUTED_HOP_TIMELOCK_MARGIN);
        if in_locktime < cltv_delta.saturating_add(CLTV_SAFETY_MARGIN) {
            return Err(general(format!(
                "first hop locktime {in_locktime} too short for invoice cltv delta {cltv_delta}"
            )));
        }

        // ---- Hop 1: hand maker 2's invoice to maker 1 ----
        let address1 =
            self.select_lightning_maker(params.first_maker.clone(), true, middle_amount)?;
        if address1 == address2 {
            return Err(general(
                "routed swap needs two distinct makers; one maker would see both ends",
            ));
        }
        let mut conn1 = self.connect_ln_maker(&address1, true, middle_amount)?;
        let expected_fee1 = advertised_fee(&conn1.ln_offer, middle_amount);

        conn1.send(LightningTakerMessage::SwapInRequest(LnSwapInRequest {
            swap_id: swap_id.clone(),
            invoice: accept2.invoice.clone(),
            payment_hash,
            amount: middle_amount,
            locktime: in_locktime,
            min_confirmations: params.min_confirmations,
            taker_timelock_pubkey: timelock_pubkey,
            features: conn1.pins.clone(),
        }))?;
        let accept1 = match conn1.read_ln()? {
            LightningMakerMessage::SwapInAccept(accept) => accept,
            other => return Err(general(format!("expected SwapInAccept, got {other}"))),
        };
        if accept1.swap_id != swap_id
            || accept1.locktime != in_locktime
            || accept1.min_confirmations != params.min_confirmations
        {
            return Err(general("first maker echoed different terms"));
        }
        check_fee(accept1.fee, expected_fee1, middle_amount)?;

        let htlc1 = SwapHtlc::new(
            &accept1.maker_hashlock_pubkey,
            &timelock_pubkey,
            &payment_hash,
            in_locktime,
        );
        let htlc2 = SwapHtlc::new(
            &hashlock_pubkey,
            &accept2.maker_timelock_pubkey,
            &payment_hash,
            out_locktime,
        );

        // Recovery records before any value moves. Hop 2 has no outpoint yet;
        // it is filled in once maker 2 funds.
        self.save_pending_swap(
            &in_key,
            LnPendingSwap {
                is_swap_in: true,
                preimage: Some(preimage.0),
                redeemscript: htlc1.redeemscript().clone(),
                locktime: in_locktime,
                privkey: timelock_privkey,
                outpoint: None,
                value: None,
                claim_sent: false,
            },
        )?;
        self.save_pending_swap(
            &out_key,
            LnPendingSwap {
                is_swap_in: false,
                preimage: Some(preimage.0),
                redeemscript: htlc2.redeemscript().clone(),
                locktime: out_locktime,
                privkey: hashlock_privkey,
                outpoint: None,
                value: None,
                claim_sent: false,
            },
        )?;

        let sent = total_with_fee(middle_amount, accept1.fee)?;
        let (outpoint1, value1) =
            self.fund_htlc_output(&htlc1, sent, params.min_confirmations, &in_key)?;
        conn1.send(LightningTakerMessage::SwapInFunded(LnHtlcFunded {
            swap_id: swap_id.clone(),
            outpoint: outpoint1,
            value: value1,
        }))?;
        // Maker 1 goes quiet here until it learns the preimage — which cannot
        // happen until we claim hop 2 — so only a rejection would arrive now.
        // Nothing is read from this connection afterwards; maker 1 sweeps on
        // its own once the preimage reaches it over Lightning.
        conn1.check_no_early_reject(EARLY_REJECT_WINDOW)?;
        log::info!("routed swap {swap_id}: hop 1 funded at {outpoint1}");

        // ---- Maker 1 pays maker 2; maker 2 then funds our payout ----
        conn2.send(LightningTakerMessage::SwapOutPaid(LnSwapOutPaid {
            swap_id: swap_id.clone(),
        }))?;
        let funded2 = match conn2.read_ln()? {
            LightningMakerMessage::SwapOutFunded(funded) => funded,
            other => return Err(general(format!("expected SwapOutFunded, got {other}"))),
        };
        if funded2.swap_id != swap_id {
            return Err(general("funding announced for a different swap"));
        }
        self.read_wallet()?.wait_for_tx_confirmation(
            &[funded2.outpoint.txid],
            params.min_confirmations,
            None,
            None,
        )?;
        let funding_tx = {
            use crate::wallet::blockchain::Blockchain;
            self.read_wallet()?
                .blockchain
                .get_raw_transaction(&funded2.outpoint.txid, None)?
        };
        let output2 = funding_tx
            .output
            .get(funded2.outpoint.vout as usize)
            .ok_or_else(|| general("funding vout out of range"))?
            .clone();
        if funded2.value != output2.value {
            return Err(general("announced funding value mismatch"));
        }
        htlc2
            .validate_funding_output(&output2, params.amount)
            .map_err(|e| general(format!("bad funding output: {e}")))?;
        // As in a swap-out: screen before recording, so recovery never claims
        // a refused hop 2. Not claiming keeps the preimage from maker 1.
        self.screen_funding_tx(&funding_tx)?;
        {
            let mut wallet = self.write_wallet()?;
            if let Some(record) = wallet.store.ln_pending_swaps.get_mut(&out_key) {
                record.outpoint = Some(funded2.outpoint);
                record.value = Some(output2.value);
            }
            wallet.save_to_disk()?;
        }

        // ---- Claim hop 2: publishes the preimage that unlocks hop 1 ----
        let destination = self
            .write_wallet()?
            .get_next_external_address(AddressType::P2WPKH)?
            .script_pubkey();
        let feerate = htlc_spend_feerate(&self.read_wallet()?.blockchain);
        let claim_tx = htlc2
            .create_hashlock_spend(
                funded2.outpoint,
                output2.value,
                &hashlock_privkey,
                &preimage,
                destination,
                feerate,
            )
            .map_err(|e| general(format!("claim build: {e}")))?;
        self.mark_claim_sent(&out_key)?;
        let claim_txid = self.read_wallet()?.send_tx(&claim_tx)?;
        log::info!("routed swap {swap_id}: hop 2 claimed in {claim_txid}");

        let _ = conn2.send(LightningTakerMessage::SwapOutClaimed(LnSwapOutClaimed {
            swap_id: swap_id.clone(),
            claim_txid,
        }));
        let completed = match conn2.read_ln() {
            Ok(LightningMakerMessage::SwapOutComplete(_)) => true,
            Ok(other) => {
                log::warn!("unexpected closing message: {other}");
                false
            }
            Err(e) => {
                log::debug!("no completion message from second maker: {e:?}");
                false
            }
        };
        // Without the second maker's word that it settled, its refund can
        // still win hop 2, and then the first maker never sweeps hop 1: both
        // records stay, so recovery can refund hop 1 or claim hop 2.
        if !completed {
            return Err(general(format!(
                "routed swap {swap_id}: the second maker did not confirm settlement; the                  records are kept and recover_lightning_swaps finishes the swap"
            )));
        }

        self.remove_pending_swap(&out_key)?;
        self.remove_pending_swap(&in_key)?;
        let _ = self.write_wallet()?.sync_and_save(&Default::default());

        Ok(LnRoutedSwapReport {
            swap_id,
            first_maker: conn1.address.clone(),
            second_maker: conn2.address.clone(),
            sent,
            received: params.amount,
            first_fee: accept1.fee,
            second_fee: accept2.fee,
            funding_outpoint: outpoint1,
            claim_txid,
        })
    }

    /// The claim from `build` that replaces `refund`, the maker's pending
    /// refund racing it, priced as the maker prices its sweep against a
    /// taker's refund. `None` when the refund cannot be priced or the HTLC
    /// cannot pay enough to replace it.
    fn outbid_maker_refund(
        &self,
        refund: &Transaction,
        outpoint: OutPoint,
        value: Amount,
        market: f64,
        build: impl Fn(f64) -> Result<Transaction, TakerError>,
    ) -> Result<Option<Transaction>, TakerError> {
        let (family, own) = match pending_spend_fees(&self.wallet, &refund.compute_txid()) {
            Ok(Some(fees)) => fees,
            Ok(None) => return Ok(None),
            Err(e) => {
                log::warn!("cannot read what spends from the maker's refund: {e:?}");
                (None, None)
            }
        };
        let own = match own {
            Some(own) => Some(own),
            None => maker_refund_fee(&self.read_wallet()?.blockchain, refund, outpoint, value),
        };
        let Some((paid, to_beat, _)) = refund_bid(family, own) else {
            return Ok(None);
        };
        let increment = self.read_wallet()?.blockchain.replacement_increment_rate();
        let claim = outbid_refund(build, value, market, increment, refund, paid, to_beat)?;
        Ok(claim.map(|(claim, _)| claim))
    }

    /// Resolves persisted Lightning swap records: claims with the preimage
    /// where we hold it, refunds through the timelock otherwise. Returns a
    /// human-readable line per record describing what happened.
    pub fn recover_lightning_swaps(&mut self) -> Result<Vec<String>, TakerError> {
        let records: Vec<(String, LnPendingSwap)> = self
            .read_wallet()?
            .store
            .ln_pending_swaps
            .iter()
            .map(|(id, record)| (id.clone(), record.clone()))
            .collect();

        let mut outcomes = Vec::new();
        for (swap_id, record) in records {
            let (outpoint, value) = match (record.outpoint, record.value) {
                (Some(outpoint), Some(value)) => (outpoint, value),
                _ => {
                    // Nothing was ever committed on-chain.
                    self.remove_pending_swap(&swap_id)?;
                    outcomes.push(format!("{swap_id}: no on-chain commitment; forgotten"));
                    continue;
                }
            };
            let htlc = SwapHtlc::from_redeemscript(record.redeemscript.clone(), record.locktime);
            let script = htlc
                .script_pubkey()
                .map_err(|e| general(format!("htlc spk: {e}")))?;

            // A confirmed spend closes the record. A spend still in the
            // mempool is left alone: priced at a newer rate, a rebuild could
            // replace our own earlier recovery, or the maker's sweep, and
            // evict whatever spends its output. The exception is a maker's
            // refund once a claim of ours has gone out: the preimage may be
            // public by then, so the claim outbids it. Never sent, the claim
            // stays back from a pending refund. A failed lookup skips the
            // record until the next run. The lookups stay cheap on Core, with
            // no block scan.
            let (confirmed, live) = {
                use crate::wallet::blockchain::Blockchain;
                let wallet = self.read_wallet()?;
                (
                    wallet.blockchain.is_confirmed_spend(&outpoint, &script),
                    wallet
                        .blockchain
                        .get_tx_out(&outpoint.txid, outpoint.vout, Some(true)),
                )
            };
            #[cfg(feature = "integration-test")]
            let (confirmed, live) = {
                use crate::wallet::WalletError;
                let failed = || WalletError::General("Test: lookup failed".to_string());
                match FAIL_RECOVERY_LOOKUP.load(std::sync::atomic::Ordering::SeqCst) {
                    1 => (Err(failed()), live),
                    2 => (confirmed, Err(failed())),
                    _ => (confirmed, live),
                }
            };
            let racing = match (confirmed, live) {
                (Ok(true), _) => {
                    self.remove_pending_swap(&swap_id)?;
                    outcomes.push(format!("{swap_id}: already resolved on-chain"));
                    continue;
                }
                (Ok(false), Ok(Some(_))) => None,
                (Ok(false), Ok(None)) => {
                    // Not unspent: a spend is pending, or the node does not
                    // hold the funding at all. Only our claim reveals the
                    // preimage, so a swap-out's pending spend without it is
                    // the maker's refund.
                    let pending =
                        pending_htlc_spend(&self.read_wallet()?.blockchain, &outpoint, &script);
                    match pending {
                        Ok(Some(spend)) => {
                            let claim = !record.is_swap_in;
                            let ours = claim && htlc.extract_preimage(&spend).is_some();
                            if claim && record.claim_sent && !ours {
                                Some(spend)
                            } else {
                                // Our claim, pending, on a record not yet
                                // marked, as one an older build sent.
                                if ours && !record.claim_sent {
                                    self.mark_claim_sent(&swap_id)?;
                                }
                                outcomes.push(format!(
                                    "{swap_id}: spend pending, awaiting confirmation"
                                ));
                                continue;
                            }
                        }
                        // No spend of it is seen, as when the funding was
                        // evicted, reorged out or never sent. Nothing is sent
                        // for it, which would hand the backend the claim and
                        // its preimage, and every run looks again.
                        Ok(None) => {
                            outcomes.push(format!(
                                "{swap_id}: funding {outpoint} not found, \
                                 checked again on the next run"
                            ));
                            continue;
                        }
                        Err(e) => {
                            outcomes.push(format!("{swap_id}: spend status unknown: {e:?}"));
                            continue;
                        }
                    }
                }
                (Err(e), _) | (Ok(false), Err(e)) => {
                    outcomes.push(format!("{swap_id}: spend status unknown: {e:?}"));
                    continue;
                }
            };

            let destination = self
                .write_wallet()?
                .get_next_external_address(AddressType::P2WPKH)?
                .script_pubkey();
            let feerate = htlc_spend_feerate(&self.read_wallet()?.blockchain);
            let preimage = if record.is_swap_in {
                None
            } else {
                Some(Preimage(record.preimage.ok_or_else(|| {
                    general("swap-out record without preimage")
                })?))
            };
            let build = |rate| {
                match &preimage {
                    // Claim with our own preimage.
                    Some(preimage) => htlc.create_hashlock_spend(
                        outpoint,
                        value,
                        &record.privkey,
                        preimage,
                        destination.clone(),
                        rate,
                    ),
                    // Our money, refund branch (CSV-gated).
                    None => htlc.create_timelock_spend(
                        outpoint,
                        value,
                        &record.privkey,
                        destination.clone(),
                        rate,
                    ),
                }
                .map_err(|e| general(format!("recovery spend build: {e}")))
            };
            let spend = match racing {
                None => build(feerate)?,
                Some(refund) => {
                    match self.outbid_maker_refund(&refund, outpoint, value, feerate, build)? {
                        Some(claim) => claim,
                        None => {
                            outcomes.push(format!(
                                "{swap_id}: cannot replace the maker's pending refund {} yet",
                                refund.compute_txid()
                            ));
                            continue;
                        }
                    }
                }
            };

            // A record is the only copy of the key that reaches this HTLC, so
            // it is dropped on one condition alone: the outpoint has a
            // *confirmed* spend. Neither a successful broadcast nor an
            // ambiguous backend error qualifies — a mempool spend can still
            // be evicted or reorged out, and deleting on one strands the
            // HTLC for good.
            if !record.is_swap_in {
                self.mark_claim_sent(&swap_id)?;
            }
            let broadcast = self.read_wallet()?.send_tx(&spend);
            match &broadcast {
                Ok(txid) => log::info!("{swap_id}: recovery spend broadcast in {txid}"),
                Err(e) => log::debug!("{swap_id}: recovery spend not accepted: {e:?}"),
            }

            let settled = {
                use crate::wallet::blockchain::Blockchain;
                self.read_wallet()?
                    .blockchain
                    .is_confirmed_spend(&outpoint, &script)
            };
            match settled {
                Ok(true) => {
                    self.remove_pending_swap(&swap_id)?;
                    outcomes.push(match broadcast {
                        Ok(txid) => format!("{swap_id}: recovered via {txid}"),
                        Err(_) => format!("{swap_id}: already resolved on-chain"),
                    });
                }
                Ok(false) => outcomes.push(match broadcast {
                    Ok(txid) => {
                        format!("{swap_id}: recovery {txid} broadcast, awaiting confirmation")
                    }
                    Err(e) if format!("{e:?}").contains("non-BIP68-final") => format!(
                        "{swap_id}: refund not yet mature (locktime {}); retry later",
                        record.locktime
                    ),
                    Err(e) => format!("{swap_id}: not yet recovered: {e:?}"),
                }),
                // The chain query itself failed, which says nothing about the
                // outpoint. Keep the record and retry later.
                Err(e) => outcomes.push(format!("{swap_id}: spend status unknown: {e:?}")),
            }
        }
        let _ = self.write_wallet()?.sync_and_save(&Default::default());
        Ok(outcomes)
    }
}

/// What the maker's `refund` pays in fees, from every input it spends, since
/// the maker can add its own. Inputs besides the HTLC are read only where
/// [`reads_refund_inputs`] allows, so on Electrum only a refund spending the
/// HTLC alone is priced here.
fn maker_refund_fee(
    chain: &AnyBlockchain,
    refund: &Transaction,
    htlc: OutPoint,
    value: Amount,
) -> Option<Amount> {
    use crate::wallet::blockchain::Blockchain;
    refund_fee(refund, htlc, value, |txid| {
        reads_refund_inputs(chain)
            .then(|| chain.get_raw_transaction(txid, None).ok())
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An Electrum read has no deadline, so a maker's refund with an input of
    /// its own is not priced by reading it.
    #[test]
    fn a_makers_refund_inputs_are_not_read_on_electrum() {
        use crate::wallet::{blockchain::mock_electrum, Electrum, ElectrumConfig};
        use bitcoin::hashes::Hash;

        let server = mock_electrum(|_, _| Ok(serde_json::Value::Null));
        let chain = AnyBlockchain::Electrum(
            Electrum::new(&ElectrumConfig {
                url: server.url.clone(),
                max_retries: 0,
                ..Default::default()
            })
            .expect("connect to mock electrum"),
        );
        let spend = |byte| bitcoin::TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([byte; 32]), 0),
            ..Default::default()
        };
        let htlc = spend(1).previous_output;
        let value = Amount::from_sat(40_000);
        let mut refund = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![spend(1)],
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(39_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };
        assert_eq!(
            maker_refund_fee(&chain, &refund, htlc, value),
            Some(Amount::from_sat(1_000))
        );
        refund.input.push(spend(2));
        assert_eq!(maker_refund_fee(&chain, &refund, htlc, value), None);
        assert!(
            !server
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|method| method == "blockchain.transaction.get"),
            "an input was read with no deadline"
        );
    }

    /// The delta is a `u64` on the invoice but the wire locktime is a
    /// `u16`. A truncating cast maps 65,536 to 0, which then satisfies
    /// every locktime check and lets a counterparty hand us an invoice
    /// whose real claim window outlives our on-chain refund.
    #[test]
    fn cltv_delta_above_u16_is_rejected_not_truncated() {
        assert_eq!(cltv_delta_blocks(42).unwrap(), 42);
        assert_eq!(cltv_delta_blocks(u16::MAX as u64).unwrap(), u16::MAX);
        assert!(cltv_delta_blocks(u16::MAX as u64 + 1).is_err());
        assert!(cltv_delta_blocks(u64::MAX).is_err());
    }

    /// `amount + fee` and the millisatoshi conversion both take an amount
    /// that arrives unbounded from the CLI.
    #[test]
    fn oversized_amounts_are_rejected_not_wrapped() {
        assert_eq!(msat(Amount::from_sat(1)).unwrap(), 1000);
        assert!(msat(Amount::from_sat(u64::MAX)).is_err());
        assert_eq!(
            total_with_fee(Amount::from_sat(10), Amount::from_sat(5)).unwrap(),
            Amount::from_sat(15)
        );
        assert!(total_with_fee(Amount::from_sat(u64::MAX), Amount::from_sat(1)).is_err());
    }

    /// A maker connection whose peer sends `message` one byte every 3 s,
    /// starting at once. The connection's read timeout is 5 s, so each byte
    /// lands inside it. The peer stops once the reader hangs up.
    fn slow_maker(message: LightningMakerMessage) -> (LnMakerConn, std::thread::JoinHandle<()>) {
        let (socket, peer) = slow_peer(&MakerToTakerMessage::Lightning(Box::new(message)));
        (maker_conn(socket), peer)
    }

    fn maker_conn(socket: TcpStream) -> LnMakerConn {
        LnMakerConn {
            socket,
            address: String::new(),
            ln_offer: LightningOffer {
                swap_in: true,
                swap_out: true,
                base_fee: 0,
                amount_relative_fee_pct: 0.0,
                min_size: 0,
                max_swap_in: 0,
                max_swap_out: 0,
            },
            pins: Vec::new(),
        }
    }

    /// A socket whose peer sends `message` as `slow_maker` describes.
    fn slow_peer(message: &MakerToTakerMessage) -> (TcpStream, std::thread::JoinHandle<()>) {
        use std::io::Write as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let body = serde_cbor::to_vec(message).unwrap();
        let frame = [&(body.len() as u32).to_be_bytes()[..], &body].concat();
        let peer = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            for (i, byte) in frame.iter().enumerate() {
                if i > 0 {
                    std::thread::sleep(Duration::from_secs(3));
                }
                if socket.write_all(&[*byte]).is_err() {
                    return;
                }
            }
        });
        (socket, peer)
    }

    /// Longer than `MESSAGE_ASSEMBLY_TIMEOUT` at one byte every 3 s.
    fn long_swap_id() -> String {
        "a".repeat(64)
    }

    /// A maker reply sent one byte at a time, each inside the read timeout,
    /// fails once the message assembly limit passes, instead of holding the
    /// swap until the maker finishes. Takes about a minute.
    #[test]
    fn ln_reply_sent_slowly_fails_within_the_assembly_limit() {
        let assembly = MESSAGE_ASSEMBLY_TIMEOUT;
        let (mut conn, peer) = slow_maker(LightningMakerMessage::SwapOutComplete(
            crate::protocol::lightning_messages::LnSwapOutComplete {
                swap_id: long_swap_id(),
            },
        ));
        let start = Instant::now();
        let read = conn.read_ln();
        let took = start.elapsed();
        drop(conn);
        peer.join().unwrap();
        assert!(read.is_err(), "{:?}", read);
        assert!(
            took >= assembly && took < assembly + Duration::from_secs(10),
            "took {:?}",
            took
        );
    }

    fn early_reject_peers() -> (LnMakerConn, TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (maker_conn(socket), listener.accept().unwrap().0)
    }

    /// The first byte arrives late, then the peer stalls in the prefix or body.
    #[test]
    fn early_reject_window_is_not_stretched_by_a_slow_reply() {
        use std::io::Write as _;

        let window = Duration::from_millis(400);
        for partial in [&[0, 0][..], &[0, 0, 0, 8, 1]] {
            let (mut conn, mut peer) = early_reject_peers();
            let (start_tx, start_rx) = std::sync::mpsc::channel();
            let sender = std::thread::spawn(move || {
                start_rx.recv().unwrap();
                std::thread::sleep(Duration::from_millis(250));
                peer.write_all(partial).unwrap();
                peer
            });
            let start = Instant::now();
            start_tx.send(()).unwrap();
            let early = conn.check_no_early_reject(window);
            let took = start.elapsed();
            let mut peer = sender.join().unwrap();
            assert!(early.is_ok(), "{:?}", early);
            assert!(
                took >= window && took < window + Duration::from_millis(150),
                "took {:?}",
                took
            );
            assert_eq!(conn.socket.read_timeout().unwrap(), None);

            // The consumed prefix/body is gone. The next byte on maker 1's
            // stream is a continuation, so the route cannot read another frame.
            peer.write_all(&[7]).unwrap();
            let mut next = [0];
            assert_eq!(conn.socket.peek(&mut next).unwrap(), 1);
            assert_eq!(next, [7]);
        }
    }

    #[test]
    fn early_reject_silence_and_complete_rejection() {
        let (mut conn, _silent_peer) = early_reject_peers();
        let previous = Some(Duration::from_secs(2));
        conn.socket.set_read_timeout(previous).unwrap();
        let window = Duration::from_millis(100);
        let start = Instant::now();
        conn.check_no_early_reject(window).unwrap();
        assert!(start.elapsed() >= window);
        assert_eq!(conn.socket.read_timeout().unwrap(), previous);

        let (mut conn, mut peer) = early_reject_peers();
        conn.socket.set_read_timeout(previous).unwrap();
        let reject = LightningMakerMessage::Reject(crate::protocol::lightning_messages::LnReject {
            swap_id: long_swap_id(),
            reason: "funding refused".into(),
        });
        send_message(&mut peer, &MakerToTakerMessage::Lightning(Box::new(reject))).unwrap();
        let err = conn.check_no_early_reject(window).unwrap_err();
        assert!(format!("{err:?}").contains("maker rejected swap: funding refused"));
        assert_eq!(conn.socket.read_timeout().unwrap(), previous);
    }

    /// An offer reply sent one byte at a time, each inside the read timeout,
    /// fails once the message assembly limit passes. The read gives up
    /// before decoding, so the message sent does not need to be an offer.
    /// Takes about a minute.
    #[test]
    fn offer_sent_slowly_fails_within_the_assembly_limit() {
        let assembly = MESSAGE_ASSEMBLY_TIMEOUT;
        let (mut socket, peer) = slow_peer(&MakerToTakerMessage::Lightning(Box::new(
            LightningMakerMessage::SwapOutComplete(
                crate::protocol::lightning_messages::LnSwapOutComplete {
                    swap_id: long_swap_id(),
                },
            ),
        )));
        let start = Instant::now();
        let offer = read_offer(&mut socket);
        let took = start.elapsed();
        drop(socket);
        peer.join().unwrap();
        let error = format!("{:?}", offer.unwrap_err());
        assert!(error.contains("TimedOut"), "{}", error);
        assert!(
            took >= assembly && took < assembly + Duration::from_secs(10),
            "took {:?}",
            took
        );
    }
}
