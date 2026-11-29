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
//! wallet store before any value is committed. A swap-in's record is removed
//! when the swap resolves; a swap-out's (and a routed second hop's) stays
//! until a spend of its funding outpoint confirms. That spend is usually our
//! claim, but a maker's refund also ends the record, so its removal is not
//! proof the claim confirmed. [`Taker::recover_lightning_swaps`] spends
//! whatever those records can still claim — the hashlock branch when the
//! preimage is ours (swap-out), the timelock branch otherwise (swap-in
//! refund) — and asks the maker again for swap-out funding whose reply was
//! lost.

use std::{
    net::TcpStream,
    sync::Arc,
    time::{Duration, Instant},
};

use bitcoin::{
    hashes::sha256,
    secp256k1::rand::{rngs::OsRng, RngCore},
    Amount, OutPoint, ScriptBuf, Transaction, Txid,
};

use crate::{
    blocklist::BlocklistError,
    lightning::{
        invoice::verify_invoice, swap::SwapHtlc, InvoiceParams, LightningBackend, LightningError,
        LnEvent, PaymentOutcome, Preimage,
    },
    protocol::{
        common_messages::{GetOffer, MakerToTakerMessage, Offer, TakerToMakerMessage},
        features::{choose_pins, unmet_for_flow},
        lightning_messages::{
            LightningMakerMessage, LightningOffer, LightningTakerMessage, LnHtlcFunded,
            LnSwapInRequest, LnSwapOutClaimed, LnSwapOutPaid, LnSwapOutRequest,
        },
    },
    utill::{generate_keypair, read_message, send_message, MIN_RELAY_FEE_RATE},
    wallet::{AddressType, AnyBlockchain, LnFundingResume, LnPendingSwap, Wallet, WalletError},
};

use super::{
    api::{connect_to_maker, handshake_with_maker, Taker, TakerInitConfig},
    error::TakerError,
};

/// Bound on every wait for a maker message or Lightning event.
const LN_STEP_TIMEOUT: Duration = Duration::from_secs(300);

/// Safety margin (blocks) added over the invoice CLTV delta when deriving
/// the default swap-in locktime.
const CLTV_SAFETY_MARGIN: u16 = 12;

/// Confirmations a record's spend needs before recovery drops the record.
///
/// The record is the only copy of the key that rebuilds our claim or
/// refund, and dropping it cannot be undone. A shallower spend can still be
/// reorged out, and if it is not mined again nothing could spend the HTLC
/// for us. Six is LDK's `ANTI_REORG_DELAY`: the reorg depth our Lightning
/// node already assumes does not happen, and the depth after which it stops
/// rebroadcasting its own claims. A deeper reorg is not ruled out.
const RECORD_RETENTION_DEPTH: u32 = 6;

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
        let previous = self.socket.read_timeout().ok().flatten();
        if self.socket.set_read_timeout(Some(window)).is_err() {
            return Ok(());
        }
        let early = read_message(&mut self.socket);
        let _ = self.socket.set_read_timeout(previous);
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
        read_ln_reply(&mut self.socket)
    }
}

/// Reads the next Lightning-family reply on `socket`, surfacing `Reject` and
/// `Unsupported` as errors.
fn read_ln_reply(socket: &mut TcpStream) -> Result<LightningMakerMessage, TakerError> {
    let bytes =
        read_message(socket).map_err(|e| general(format!("read from maker failed: {e:?}")))?;
    let msg: MakerToTakerMessage =
        serde_cbor::from_slice(&bytes).map_err(|e| general(format!("bad maker message: {e:?}")))?;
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
        let bytes =
            read_message(&mut socket).map_err(|e| general(format!("offer reply: {e:?}")))?;
        let msg: MakerToTakerMessage =
            serde_cbor::from_slice(&bytes).map_err(|e| general(format!("bad offer: {e:?}")))?;
        let offer: Offer = match msg {
            MakerToTakerMessage::Offer(offer) => *offer,
            other => return Err(general(format!("expected Offer, got {other:?}"))),
        };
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
            // One split, one destination: an HTLC output is a single exact
            // payment, with no hop to reimburse and nothing to randomize.
            // A Lightning HTLC is a script-path P2WSH contract, priced like
            // the Legacy protocol's rather than Taproot's.
            let plan = wallet.plan_funding(
                value,
                1,
                MIN_RELAY_FEE_RATE,
                u32::MAX,
                None,
                None,
                None,
                crate::protocol::ProtocolVersion::Legacy,
            )?;
            let result = wallet.execute_funding_plan(&plan, &[address], MIN_RELAY_FEE_RATE)?;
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
                payout_script: None,
                resume: None,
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
                payout_script: None,
                // Saved just before we pay, so from here on the maker may
                // fund, and a lost reply can be asked for again.
                resume: Some(LnFundingResume {
                    maker: conn.address.clone(),
                    amount: params.amount,
                    min_confirmations: params.min_confirmations,
                }),
            },
        )?;

        // Pay the hold invoice: the payment parks at the maker (it cannot
        // settle without our preimage) and prompts it to fund the HTLC.
        // Keep the payment's worst-case resolution inside the on-chain
        // window we are about to claim within, so a swap cannot straddle the
        // HTLC's timelock.
        let cltv_bound = (locktime as u32).saturating_sub(CLTV_SAFETY_MARGIN as u32);
        if let Err(e) = ln.pay_invoice(&accept.invoice, None, Some(cltv_bound)) {
            self.drop_unsent_payment(&swap_id, &e)?;
            return Err(general(format!("pay invoice: {e:?}")));
        }
        conn.send(LightningTakerMessage::SwapOutPaid(LnSwapOutPaid {
            swap_id: swap_id.clone(),
        }))?;
        #[cfg(feature = "integration-test")]
        if self.behavior == super::api::TakerBehavior::DropSwapOutFundingReply {
            return Err(general("dropped the connection before the funding reply"));
        }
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
        let destination = record_funding(
            &mut *self.write_wallet()?,
            &swap_id,
            funded.outpoint,
            output.value,
        )?;
        let claim_tx = htlc
            .create_hashlock_spend(
                funded.outpoint,
                output.value,
                &hashlock_privkey,
                &preimage,
                destination,
            )
            .map_err(|e| general(format!("claim build: {e}")))?;
        let claim_txid = self.read_wallet()?.send_tx(&claim_tx)?;
        log::info!("Swap-out {swap_id}: on-chain claim broadcast: {claim_txid}");

        // Courtesy notification so the maker settles immediately.
        let _ = conn.send(LightningTakerMessage::SwapOutClaimed(LnSwapOutClaimed {
            swap_id: swap_id.clone(),
            claim_txid,
        }));
        match conn.read_ln() {
            Ok(LightningMakerMessage::SwapOutComplete(_)) => {}
            Ok(other) => log::warn!("unexpected closing message: {other}"),
            Err(e) => log::debug!("no completion message from maker: {e:?}"),
        }

        // Our Lightning payment settles when the maker uses the on-chain
        // preimage; informational for the report.
        if let Err(e) = self.wait_ln_event(
            &ln,
            &payment_hash,
            |event| matches!(event, LnEvent::PaymentSuccessful { .. }),
            "payment settlement",
        ) {
            log::warn!("swap-out {swap_id}: settlement not observed: {e:?}");
        }

        // The record stays after the claim is sent. The maker may already
        // have settled with the preimage, so a claim that is evicted or
        // reorged out must still be rebuilt. `recover_lightning_swaps` drops
        // the record once a spend of the funding is `RECORD_RETENTION_DEPTH`
        // blocks deep.
        self.sync_wallet_once()?;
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
                payout_script: None,
                resume: None,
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
                payout_script: None,
                resume: Some(LnFundingResume {
                    maker: conn2.address.clone(),
                    amount: params.amount,
                    min_confirmations: params.min_confirmations,
                }),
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
        let destination = record_funding(
            &mut *self.write_wallet()?,
            &out_key,
            funded2.outpoint,
            output2.value,
        )?;

        // ---- Claim hop 2: publishes the preimage that unlocks hop 1 ----
        let claim_tx = htlc2
            .create_hashlock_spend(
                funded2.outpoint,
                output2.value,
                &hashlock_privkey,
                &preimage,
                destination,
            )
            .map_err(|e| general(format!("claim build: {e}")))?;
        let claim_txid = self.read_wallet()?.send_tx(&claim_tx)?;
        log::info!("routed swap {swap_id}: hop 2 claimed in {claim_txid}");

        let _ = conn2.send(LightningTakerMessage::SwapOutClaimed(LnSwapOutClaimed {
            swap_id: swap_id.clone(),
            claim_txid,
        }));
        match conn2.read_ln() {
            Ok(LightningMakerMessage::SwapOutComplete(_)) => {}
            Ok(other) => log::warn!("unexpected closing message: {other}"),
            Err(e) => log::debug!("no completion message from second maker: {e:?}"),
        }

        // Hop 2's record stays for recovery, as in a swap-out. Hop 1 needs
        // nothing more from us: maker 1 sweeps it with the preimage our claim
        // publishes. Recovery never reads hop 1 for a claim already sent.
        self.remove_pending_swap(&in_key)?;
        self.sync_wallet_once()?;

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

    /// Resolves persisted Lightning swap records: claims with the preimage
    /// where we hold it, refunds through the timelock otherwise. Returns a
    /// human-readable line per record describing what happened.
    pub fn recover_lightning_swaps(&mut self) -> Result<Vec<String>, TakerError> {
        let mut records: Vec<(String, LnPendingSwap)> = self
            .read_wallet()?
            .store
            .ln_pending_swaps
            .iter()
            .map(|(id, record)| (id.clone(), record.clone()))
            .collect();
        // Claims and refunds we can already build go first: none of them
        // should wait behind a maker asked for funding it never confirmed.
        records.sort_by_key(|(_, record)| record.outpoint.is_none() || record.value.is_none());
        // Read the tip before any script history. Electrum drops cached
        // script answers when a tip read finds a new tip, but not on the
        // first read of a connection: history this pass reads must come after
        // a tip is known, so a block landing mid-pass is seen. A pass that
        // cannot read the tip does not start.
        if !records.is_empty() {
            use crate::wallet::blockchain::Blockchain;
            self.read_wallet()?.blockchain.get_block_count()?;
        }

        let mut outcomes = Vec::new();
        for (swap_id, record) in &records {
            let (outpoint, value) = match (record.outpoint, record.value) {
                (Some(outpoint), Some(value)) => (outpoint, value),
                _ => match self.recover_funding(swap_id, record, &records, &mut outcomes)? {
                    Some(funding) => funding,
                    None => continue,
                },
            };
            let htlc = SwapHtlc::from_redeemscript(record.redeemscript.clone(), record.locktime);
            // A claim reveals the preimage. This build saves the payout
            // script just before a record's first claim, so a swap-out
            // record with resume data and no script when the pass began has
            // never sent one, whether it was funded then or its funding was
            // recovered from the maker above: its first claim needs the
            // agreed confirmations and waits for the refund window. A routed
            // second hop's first claim also waits on its first hop, as when
            // its funding was resumed, and a direct swap-out's on our
            // payment. A claim already sent is always sent again, and a
            // record from an older build, without resume data, is claimed as
            // before.
            let first_claim = match &record.resume {
                Some(resume) if !record.is_swap_in && record.payout_script.is_none() => {
                    Some(resume)
                }
                _ => None,
            };
            let agreed = record.resume.as_ref().map_or(0, |r| r.min_confirmations);
            let hold = |chain: &AnyBlockchain| {
                let first_hop = |hop: &LnPendingSwap| first_hop_state(chain, hop, agreed).ok();
                match first_hop_hold(swap_id, &records, first_hop) {
                    Some((why, _)) => Some(why),
                    None if direct_payment_failed(swap_id, |hash| self.payment_outcome(hash)) => {
                        Some("outbound payment failed")
                    }
                    None => None,
                }
            };
            // Funding recovered above was checked before it was recorded.
            let withheld = match first_claim {
                Some(resume) if record.outpoint.is_some() => first_claim_withheld(
                    &self.read_wallet()?.blockchain,
                    resume,
                    record.locktime,
                    &outpoint.txid,
                    hold,
                ),
                _ => None,
            };

            // A record is the only copy of the key that reaches this HTLC, so
            // it is dropped on one condition alone: the outpoint has a spend
            // [`RECORD_RETENTION_DEPTH`] blocks deep. Neither a successful
            // broadcast, a shallower spend nor an ambiguous backend error
            // qualifies — each can still be evicted or reorged out, and
            // deleting on one strands the HTLC for good.
            let broadcast = match withheld {
                Some(why) => Err(general(why)),
                None => {
                    let destination = payout_script(&mut *self.write_wallet()?, swap_id)?;
                    let spend = if record.is_swap_in {
                        // Our money, refund branch (CSV-gated).
                        htlc.create_timelock_spend(outpoint, value, &record.privkey, destination)
                    } else {
                        // Claim with our own preimage.
                        let preimage = Preimage(
                            record
                                .preimage
                                .ok_or_else(|| general("swap-out record without preimage"))?,
                        );
                        htlc.create_hashlock_spend(
                            outpoint,
                            value,
                            &record.privkey,
                            &preimage,
                            destination,
                        )
                    }
                    .map_err(|e| general(format!("recovery spend build: {e}")))?;
                    // The chain moves while the maker answers, screening runs
                    // and the saves above complete, so a first claim is
                    // checked again as the last step before it goes out.
                    // This narrows the gap; a block can still land between
                    // this read and the broadcast.
                    let wallet = self.read_wallet()?;
                    let late = first_claim.and_then(|resume| {
                        first_claim_withheld(
                            &wallet.blockchain,
                            resume,
                            record.locktime,
                            &outpoint.txid,
                            hold,
                        )
                    });
                    match late {
                        None => wallet.send_tx(&spend).map_err(TakerError::from),
                        Some(why) => {
                            drop(wallet);
                            // Nothing was broadcast, so the script this pass
                            // saved is taken back: the next pass still sees
                            // a first claim and checks the funding again.
                            forget_payout_script(&mut *self.write_wallet()?, swap_id)?;
                            Err(general(why))
                        }
                    }
                }
            };
            match &broadcast {
                Ok(txid) => log::info!("{swap_id}: recovery spend broadcast in {txid}"),
                Err(e) => log::debug!("{swap_id}: recovery spend not accepted: {e:?}"),
            }

            let script = htlc
                .script_pubkey()
                .map_err(|e| general(format!("htlc spk: {e}")))?;
            let settled =
                {
                    use crate::wallet::blockchain::Blockchain;
                    let wallet = self.read_wallet()?;
                    let chain = &wallet.blockchain;
                    // A reorg between Core's funding-height and UTXO reads can
                    // make orphaned funding look spent. Keep the key on a tip change.
                    on_one_chain(chain, || Ok(chain.is_confirmed_spend(&outpoint, &script)?))
                        .and_then(|spent| match spent {
                            false => Ok(None),
                            true => on_one_chain(chain, || spend_depth(chain, &outpoint, &script))
                                .map(Some),
                        })
                };
            match settled {
                Ok(Some(depth)) if depth >= RECORD_RETENTION_DEPTH => {
                    self.remove_pending_swap(swap_id)?;
                    outcomes.push(match broadcast {
                        Ok(txid) => format!("{swap_id}: recovered via {txid}"),
                        Err(_) => format!("{swap_id}: already resolved on-chain"),
                    });
                }
                Ok(Some(depth)) => outcomes.push(format!(
                    "{swap_id}: spend has {depth} of the {RECORD_RETENTION_DEPTH} confirmations \
                     before the record is dropped; kept"
                )),
                Ok(None) => outcomes.push(match broadcast {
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
        self.sync_wallet_once()?;
        Ok(outcomes)
    }

    fn payment_outcome(&self, hash: sha256::Hash) -> Option<PaymentOutcome> {
        self.lightning.as_ref()?.payment_outcome(hash).ok()
    }

    /// Handles a record with no funding outpoint. Returns the funding once a
    /// resumed swap-out has it verified and saved; otherwise reports what
    /// happened in `outcomes`.
    fn recover_funding(
        &self,
        key: &str,
        record: &LnPendingSwap,
        records: &[(String, LnPendingSwap)],
        outcomes: &mut Vec<String>,
    ) -> Result<Option<(OutPoint, Amount)>, TakerError> {
        let payment = |hash| self.payment_outcome(hash);
        let agreed = record.resume.as_ref().map_or(0, |r| r.min_confirmations);
        let first_hop = |hop: &LnPendingSwap| {
            let wallet = self.read_wallet().ok()?;
            let chain = &wallet.blockchain;
            on_one_chain(chain, || first_hop_state(chain, hop, agreed)).ok()
        };
        let decide = || unfunded_action(key, record, records, payment, first_hop);
        let Some(resume) = self.settle_unfunded(key, decide(), outcomes)? else {
            return Ok(None);
        };
        match self.resume_funding(key, record, resume) {
            Ok(Resumed::Claimable((outpoint, value))) => {
                // The reply can take minutes. Decide again before the claim
                // reveals the preimage: hop 1's refund may have confirmed, or
                // our payment failed, in the meantime.
                match decide() {
                    Unfunded::Resume(_) => {}
                    // Held, not resolved: the checked funding is recorded
                    // with no payout script, so later passes still apply the
                    // first-claim checks and need no reply from the maker.
                    Unfunded::Keep(why) => {
                        save_funding(&mut *self.write_wallet()?, key, outpoint, value)?;
                        outcomes.push(format!("{key}: {why}; funding {outpoint} recorded; kept"));
                        return Ok(None);
                    }
                    forget => {
                        self.settle_unfunded(key, forget, outcomes)?;
                        return Ok(None);
                    }
                }
                record_funding(&mut *self.write_wallet()?, key, outpoint, value)?;
                log::info!("{key}: funding {outpoint} recovered from the maker");
                Ok(Some((outpoint, value)))
            }
            // Recorded without a claim, so asking the maker stops here. No
            // claim goes out, so this needs no second decision.
            Ok(Resumed::WindowClosed((outpoint, value), confirmations)) => {
                save_funding(&mut *self.write_wallet()?, key, outpoint, value)?;
                outcomes.push(format!(
                    "{key}: claim withheld: funding has {confirmations} of the {} confirmations \
                     before the maker can refund; funding {outpoint} recorded",
                    record.locktime
                ));
                Ok(None)
            }
            Ok(Resumed::Waiting) => {
                outcomes.push(format!(
                    "{key}: funding announced, waiting for {} confirmation(s)",
                    resume.min_confirmations
                ));
                Ok(None)
            }
            // The maker answers with the same funding every time, and we will
            // never claim this one, so the record has nothing left to do.
            Err(TakerError::Blocklist(BlocklistError::BlockedAddress { .. })) => {
                self.remove_pending_swap(key)?;
                outcomes.push(format!("{key}: funding refused by screening; forgotten"));
                Ok(None)
            }
            Err(e) => {
                outcomes.push(format!("{key}: funding not recovered yet: {e:?}"));
                Ok(None)
            }
        }
    }

    /// Carries out an [`Unfunded`] decision: drops or keeps the record and
    /// reports it, or returns the resume data when the maker is to be asked.
    fn settle_unfunded<'a>(
        &self,
        key: &str,
        action: Unfunded<'a>,
        outcomes: &mut Vec<String>,
    ) -> Result<Option<&'a LnFundingResume>, TakerError> {
        match action {
            Unfunded::Forget(why) => {
                self.remove_pending_swap(key)?;
                outcomes.push(format!("{key}: {why}; forgotten"));
                Ok(None)
            }
            Unfunded::Keep(why) => {
                outcomes.push(format!("{key}: {why}; kept"));
                Ok(None)
            }
            Unfunded::Resume(resume) => Ok(Some(resume)),
        }
    }

    /// Drops a swap-out's record when `pay_invoice` failed before the node
    /// took the payment on: nothing was paid, so the maker has nothing to
    /// fund. Any other failure may follow a payment in flight, and the
    /// record stays for recovery.
    fn drop_unsent_payment(&self, swap_id: &str, error: &LightningError) -> Result<(), TakerError> {
        if payment_never_sent(error) {
            self.remove_pending_swap(swap_id)?;
        }
        Ok(())
    }

    /// Asks the maker for a swap-out's funding again. `SwapOutPaid` is
    /// idempotent: once the maker has funded, it answers with the same
    /// `SwapOutFunded`. Returns the funding once it is checked, screened and
    /// either confirmed or past its claim window.
    fn resume_funding(
        &self,
        key: &str,
        record: &LnPendingSwap,
        resume: &LnFundingResume,
    ) -> Result<Resumed<(OutPoint, Amount)>, TakerError> {
        let swap_id = key.strip_suffix("-out").unwrap_or(key);
        // Hello only: the offer and its limits were settled when the swap
        // was agreed, and a maker may stop offering swap-outs meanwhile.
        // Replies wait at most `LN_STEP_TIMEOUT`, not the general maker
        // timeout, so one silent maker cannot hold up the rest of the pass.
        let mut socket = connect_to_maker(
            &resume.maker,
            self.config.connection_type,
            self.config.socks_port,
            LN_STEP_TIMEOUT,
        )
        .map_err(|e| general(format!("hello failed: {e:?}")))?;
        handshake_with_maker(&mut socket, &["ln-swap-out".to_string()])
            .map_err(|e| general(format!("hello failed: {e:?}")))?;
        send_message(
            &mut socket,
            &TakerToMakerMessage::Lightning(Box::new(LightningTakerMessage::SwapOutPaid(
                LnSwapOutPaid {
                    swap_id: swap_id.to_string(),
                },
            ))),
        )
        .map_err(|e| general(format!("send to maker failed: {e:?}")))?;
        let funded = match read_ln_reply(&mut socket)? {
            LightningMakerMessage::SwapOutFunded(funded) => funded,
            other => return Err(general(format!("expected SwapOutFunded, got {other}"))),
        };
        let checked = check_resumed_funding(
            &self.read_wallet()?.blockchain,
            swap_id,
            record,
            resume,
            &funded,
        )?;
        let funding = (funded.outpoint, funded.value);
        // As in the swap itself: never record funding we refuse to claim.
        Ok(match checked {
            Resumed::Waiting => Resumed::Waiting,
            Resumed::Claimable(funding_tx) => {
                self.screen_funding_tx(&funding_tx)?;
                Resumed::Claimable(funding)
            }
            Resumed::WindowClosed(funding_tx, confirmations) => {
                self.screen_funding_tx(&funding_tx)?;
                Resumed::WindowClosed(funding, confirmations)
            }
        })
    }
}

/// Whether a failed `pay_invoice` proves no payment was started. ldk-server
/// answers an invalid or unauthenticated request with `InvalidRequestError`
/// or `AuthError` before ldk-node takes the payment on. Other codes are
/// shared with failures after a payment was accepted (`InternalServerError`
/// also covers failing to store an in-flight payment), and a timeout or a
/// lost connection says nothing either way.
fn payment_never_sent(error: &LightningError) -> bool {
    match error {
        LightningError::InvalidInvoice(_) => true,
        LightningError::Api { code, .. } => code == "InvalidRequestError" || code == "AuthError",
        _ => false,
    }
}

/// What the chain says about a routed swap's funded first hop.
#[derive(Debug, Clone, Copy, PartialEq)]
enum FirstHop {
    /// Funding seen but not in a block, as after a reorg: maker 1 has no
    /// confirmed HTLC to take with the preimage.
    Unconfirmed,
    /// Mined, but short of the confirmations the route agreed per HTLC, as
    /// after a reorg: the live swap claims hop 2 only once hop 1 has them.
    Shallow,
    /// Unspent, and our refund cannot be mined yet.
    Unspent,
    /// Unspent, but our refund can be mined in the next block.
    RefundMature,
    /// Spent by a confirmed transaction.
    Spent,
}

/// What recovery does with a record that has no funding outpoint.
#[derive(Debug, PartialEq)]
enum Unfunded<'a> {
    /// Nothing can have been funded for it: drop it.
    Forget(&'static str),
    /// Ask the maker for the funding again.
    Resume(&'a LnFundingResume),
    /// It may have been funded and there is no way to ask: keep it.
    Keep(&'static str),
}

/// Decides what to do with a record that has no funding outpoint. A missing
/// outpoint alone does not mean nothing was funded: a swap-out's funding
/// reply can be lost after we paid. `records` is the whole set, so a routed
/// second hop can look at its first; `payment` looks up our outbound
/// Lightning payment, and `first_hop` the chain state of a funded first hop;
/// each is `None` when it cannot be read.
fn unfunded_action<'a>(
    key: &str,
    record: &'a LnPendingSwap,
    records: &[(String, LnPendingSwap)],
    payment: impl FnOnce(sha256::Hash) -> Option<PaymentOutcome>,
    first_hop: impl FnOnce(&LnPendingSwap) -> Option<FirstHop>,
) -> Unfunded<'a> {
    // We fund a swap-in ourselves and save its outpoint before broadcasting.
    if record.is_swap_in {
        return Unfunded::Forget("no on-chain commitment");
    }
    if key.ends_with("-out") {
        // While this hop has no outpoint we have not claimed it.
        if let Some((why, resolved)) = first_hop_hold(key, records, first_hop) {
            return if resolved {
                Unfunded::Forget(why)
            } else {
                Unfunded::Keep(why)
            };
        }
    } else if direct_payment_failed(key, payment) {
        return Unfunded::Forget("payment failed");
    }
    match &record.resume {
        Some(resume) => Unfunded::Resume(resume),
        None => Unfunded::Keep("paid swap-out without a funding outpoint"),
    }
}

/// Why a routed second hop under `key` must not reveal the preimage with a
/// first claim, and whether its first hop is resolved for good. `None` while
/// the first hop's funding has the agreed confirmations and is unspent, and
/// our refund of it cannot be mined yet, and for a key that is not a second
/// hop. A claim already sent has revealed the preimage and goes out again
/// whatever the first hop's state, so this is only for a claim not yet sent.
/// `records` is the pass's snapshot; `first_hop` reads a funded first hop,
/// `None` when it cannot.
fn first_hop_hold(
    key: &str,
    records: &[(String, LnPendingSwap)],
    first_hop: impl FnOnce(&LnPendingSwap) -> Option<FirstHop>,
) -> Option<(&'static str, bool)> {
    // Maker 2 funds only once maker 1 has paid it, and maker 1 pays only for
    // our first-hop funding, whose outpoint is saved before it is broadcast.
    let first_hop_key = format!("{}-in", key.strip_suffix("-out")?);
    match records.iter().find(|(id, _)| *id == first_hop_key) {
        Some((_, hop)) if hop.outpoint.is_none() => Some(("first hop never funded", true)),
        // The live swap removes the first hop's record only after it saved
        // this hop's payout script and sent its claim, and a record with a
        // payout script never comes here. So recovery removed it: as never
        // funded, or once its spend was [`RECORD_RETENTION_DEPTH`] blocks
        // deep while nothing had revealed the preimage maker 1 needs, so that
        // spend was our refund. Nothing on this hop is ours to claim, and
        // claiming it would reveal the preimage after we were refunded.
        None => Some(("first hop already resolved", true)),
        // The same holds while the record is still here: decided from the
        // chain, not from which record this pass visits first. Until the
        // record goes, a reorg can still undo the refund, so this hop is
        // kept with it.
        Some((_, hop)) => match first_hop(hop) {
            Some(FirstHop::Spent) => Some(("first hop already resolved", false)),
            // Our refund of hop 1 can confirm at any block now, even while
            // it waits unconfirmed: claiming hop 2 would reveal the preimage
            // maker 1 needs too late for it to be repaid.
            Some(FirstHop::RefundMature) => Some(("first hop refund mature", false)),
            // Back in the mempool, maker 1 can lose its HTLC to an eviction
            // or a conflicting spend after the preimage is out. Wait until
            // it is mined again.
            Some(FirstHop::Unconfirmed) => Some(("first hop unconfirmed", false)),
            // A shallower reorg can still take maker 1's HTLC after the
            // preimage is out. Wait for the depth maker 1 paid against.
            Some(FirstHop::Shallow) => Some(("first hop short of the agreed confirmations", false)),
            Some(FirstHop::Unspent) => None,
            None => Some(("first hop status unknown", false)),
        },
    }
}

/// Reads a funded first hop's state. `min_confirmations` is the route's
/// agreed depth per HTLC, saved with hop 2's resume data; 0 when hop 2 has
/// none. Read it inside the caller's [`on_one_chain`] decision.
fn first_hop_state(
    chain: &AnyBlockchain,
    hop: &LnPendingSwap,
    min_confirmations: u32,
) -> Result<FirstHop, TakerError> {
    use crate::wallet::blockchain::Blockchain;
    let outpoint = hop
        .outpoint
        .ok_or_else(|| general("first hop has no funding outpoint"))?;
    let script = SwapHtlc::from_redeemscript(hop.redeemscript.clone(), hop.locktime)
        .script_pubkey()
        .map_err(|e| general(format!("htlc spk: {e}")))?;
    if chain.is_confirmed_spend(&outpoint, &script)? {
        return Ok(FirstHop::Spent);
    }
    // Our refund can be mined in the next block once the funding has
    // `locktime` confirmations (BIP68), and recovery broadcasts it.
    Ok(match funding_confirmations(chain, &outpoint.txid)? {
        0 => FirstHop::Unconfirmed,
        n if n < min_confirmations => FirstHop::Shallow,
        n if n >= hop.locktime as u32 => FirstHop::RefundMature,
        _ => FirstHop::Unspent,
    })
}

/// Only direct swap-out keys are payment hashes. A missing outbound record
/// or failed lookup leaves the payment's outcome unknown.
fn direct_payment_failed(
    key: &str,
    payment: impl FnOnce(sha256::Hash) -> Option<PaymentOutcome>,
) -> bool {
    key.parse().ok().and_then(payment) == Some(PaymentOutcome::Failed)
}

/// What a resent `SwapOutFunded` that passed its checks allows.
#[derive(Debug)]
enum Resumed<T> {
    /// Short of the agreed confirmations: nothing to record yet.
    Waiting,
    /// Record it, then send the first claim.
    Claimable(T),
    /// The maker can refund too soon for a first claim: record it without
    /// one. The first-claim check then withholds the claim, and the spend
    /// check drops the record once a spend of its outpoint is
    /// [`RECORD_RETENTION_DEPTH`] blocks deep. Holds the funding's
    /// confirmations.
    WindowClosed(T, u32),
}

/// Checks a resent `SwapOutFunded` the way the swap does before claiming:
/// our swap, an output paying our HTLC exactly the agreed amount, the value
/// the maker announced, and the agreed confirmations. Returns the funding
/// transaction, unless it lacks confirmations while its claim window is
/// still open.
fn check_resumed_funding(
    chain: &AnyBlockchain,
    swap_id: &str,
    record: &LnPendingSwap,
    resume: &LnFundingResume,
    funded: &LnHtlcFunded,
) -> Result<Resumed<Transaction>, TakerError> {
    use crate::wallet::blockchain::Blockchain;
    if funded.swap_id != swap_id {
        return Err(general("funding for a different swap"));
    }
    let funding_tx = chain.get_raw_transaction(&funded.outpoint.txid, None)?;
    let output = funding_tx
        .output
        .get(funded.outpoint.vout as usize)
        .ok_or_else(|| general("funding vout out of range"))?;
    if funded.value != output.value {
        return Err(general("announced funding value mismatch"));
    }
    SwapHtlc::from_redeemscript(record.redeemscript.clone(), record.locktime)
        .validate_funding_output(output, resume.amount)
        .map_err(|e| general(format!("bad funding output: {e}")))?;
    let confirmations = on_one_chain(chain, || {
        funding_confirmations(chain, &funded.outpoint.txid)
    })?;
    if !claim_window_open(confirmations, record.locktime) {
        return Ok(Resumed::WindowClosed(funding_tx, confirmations));
    }
    if confirmations < resume.min_confirmations {
        return Ok(Resumed::Waiting);
    }
    Ok(Resumed::Claimable(funding_tx))
}

/// Runs `read` between two reads of the best block and refuses its answer
/// if the best block changed meanwhile, including a replacement at the same
/// height: the answer could then mix history from before a reorg with a
/// tip from after it. The first read also lets Electrum drop script history
/// cached under an older tip.
fn on_one_chain<T>(
    chain: &AnyBlockchain,
    read: impl FnOnce() -> Result<T, TakerError>,
) -> Result<T, TakerError> {
    use crate::wallet::blockchain::Blockchain;
    let best = || -> Result<_, TakerError> {
        let info = chain.get_blockchain_info()?;
        Ok((info.blocks, info.best_block_hash))
    };
    let before = best()?;
    let answer = read()?;
    if best()? != before {
        return Err(general("the chain changed during the lookup"));
    }
    Ok(answer)
}

/// Read the count inside the caller's [`on_one_chain`] decision.
fn funding_confirmations(chain: &AnyBlockchain, txid: &Txid) -> Result<u32, TakerError> {
    use crate::wallet::blockchain::Blockchain;
    Ok(chain
        .get_raw_transaction_info(txid, None)?
        .confirmations
        .unwrap_or(0))
}

/// Confirmations of the mined spend of `outpoint`; an error when no mined
/// spend is found. Read it inside the caller's [`on_one_chain`] decision.
fn spend_depth(
    chain: &AnyBlockchain,
    outpoint: &OutPoint,
    script: &bitcoin::Script,
) -> Result<u32, TakerError> {
    let spend = chain
        .confirmed_spending_transaction(outpoint, script)?
        .ok_or_else(|| general("confirmed spend not found"))?;
    funding_confirmations(chain, &spend.compute_txid())
}

/// Check the funding's eligibility, then `hold` (a routed second hop's first
/// hop, or a direct swap-out's payment), before the final tip read: both
/// hops are read from one chain, and a slow Lightning lookup cannot hide a
/// change of chain.
fn first_claim_withheld(
    chain: &AnyBlockchain,
    resume: &LnFundingResume,
    locktime: u16,
    txid: &Txid,
    hold: impl FnOnce(&AnyBlockchain) -> Option<&'static str>,
) -> Option<String> {
    let decision = on_one_chain(chain, || {
        let confirmations = funding_confirmations(chain, txid)?;
        Ok(if confirmations < resume.min_confirmations {
            Some(format!(
                "claim withheld: funding has {confirmations} of the {} confirmations agreed",
                resume.min_confirmations
            ))
        } else if !claim_window_open(confirmations, locktime) {
            Some(format!(
                "claim withheld: funding has {confirmations} of the {locktime} confirmations \
             before the maker can refund"
            ))
        } else {
            hold(chain).map(|why| format!("claim withheld: {why}"))
        })
    });
    decision.unwrap_or_else(|e| {
        Some(format!(
            "claim withheld: funding confirmations unknown: {e:?}"
        ))
    })
}

/// Whether a first claim still has `CLTV_SAFETY_MARGIN` blocks to itself
/// before the maker's refund can be mined, which BIP68 allows once the
/// funding has `locktime` confirmations. A claim that loses to the refund
/// hands the maker the preimage, and with it our payment.
fn claim_window_open(confirmations: u32, locktime: u16) -> bool {
    confirmations.saturating_add(CLTV_SAFETY_MARGIN as u32) <= locktime as u32
}

/// Saves a verified funding outpoint, then the payout script, before the
/// claim that reveals the preimage is broadcast. Returns the payout script.
fn record_funding(
    wallet: &mut Wallet,
    key: &str,
    outpoint: OutPoint,
    value: Amount,
) -> Result<ScriptBuf, TakerError> {
    save_funding(wallet, key, outpoint, value)?;
    payout_script(wallet, key)
}

/// Saves a verified funding outpoint without a payout script.
fn save_funding(
    wallet: &mut Wallet,
    key: &str,
    outpoint: OutPoint,
    value: Amount,
) -> Result<(), TakerError> {
    let record = wallet
        .store
        .ln_pending_swaps
        .get_mut(key)
        .ok_or_else(|| general(format!("{key}: recovery record missing")))?;
    record.outpoint = Some(outpoint);
    record.value = Some(value);
    wallet.save_to_disk()?;
    Ok(())
}

/// Takes the payout script off a record whose first claim was withheld
/// before any broadcast, and saves that, so the claim still counts as never
/// sent. Only for a script saved in the same recovery pass: once a claim to
/// it may have gone out, the script stays. If the save fails the error is
/// returned and the record in memory keeps no script, so this process still
/// checks the funding before claiming; the file may keep the script from
/// the last save that succeeded.
fn forget_payout_script(wallet: &mut Wallet, key: &str) -> Result<(), TakerError> {
    let record = wallet
        .store
        .ln_pending_swaps
        .get_mut(key)
        .ok_or_else(|| general(format!("{key}: recovery record missing")))?;
    if record.payout_script.take().is_some() {
        wallet.save_to_disk()?;
    }
    Ok(())
}

/// The script a record's claim or refund pays to. Chosen once and saved
/// with the record before any spend uses it, so a rebuilt spend is the same
/// transaction as the one it replaces and recovery passes do not walk the
/// wallet's receive addresses.
fn payout_script(wallet: &mut Wallet, key: &str) -> Result<ScriptBuf, TakerError> {
    payout_script_with(wallet, key, Wallet::save_to_disk)
}

/// [`payout_script`], with the save that records a new script passed in so
/// a test can make that save alone fail.
fn payout_script_with(
    wallet: &mut Wallet,
    key: &str,
    save: impl FnOnce(&Wallet) -> Result<(), WalletError>,
) -> Result<ScriptBuf, TakerError> {
    let missing = || general(format!("{key}: recovery record missing"));
    let saved = wallet.store.ln_pending_swaps.get(key).ok_or_else(missing)?;
    if let Some(script) = &saved.payout_script {
        return Ok(script.clone());
    }
    let script = wallet
        .get_next_external_address(AddressType::P2WPKH)?
        .script_pubkey();
    wallet
        .store
        .ln_pending_swaps
        .get_mut(key)
        .ok_or_else(missing)?
        .payout_script = Some(script.clone());
    if let Err(e) = save(wallet) {
        // Not on disk, so no spend may use it: the next try picks and saves
        // a script before anything is broadcast.
        if let Some(record) = wallet.store.ln_pending_swaps.get_mut(key) {
            record.payout_script = None;
        }
        return Err(e.into());
    }
    Ok(script)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        lightning::MockLightningBackend,
        protocol::{common_messages::Hello, lightning_messages::LnReject},
        wallet::{
            blockchain::{mock_electrum, scripthash, MockElectrum},
            test_wallet, Electrum, ElectrumConfig,
        },
    };
    use bitcoin::{
        absolute::LockTime, consensus::encode::serialize_hex, hashes::Hash, transaction::Version,
        TxIn, TxOut,
    };
    use serde_json::{json, Value};
    use std::{
        net::TcpListener,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Mutex,
        },
        thread,
    };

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

    const AMOUNT: Amount = Amount::from_sat(50_000);

    /// What the mock Electrum server knows: each transaction with its height
    /// (0 in the mempool) and every broadcast it was sent.
    #[derive(Default)]
    struct Chain {
        txs: Vec<(Transaction, u64)>,
        broadcasts: Vec<Transaction>,
        /// Runs once, after the server answers the first history request
        /// for this scripthash.
        after_history: Option<(String, AfterHistory)>,
        /// Each runs once, in order, after the server answers a
        /// `transaction.get` for the first remaining entry's txid.
        after_tx_get: Vec<(Txid, AfterHistory)>,
        /// Refuse every broadcast with this message.
        refuse: Option<&'static str>,
        /// Scripthashes and txids whose lookups get a server error.
        failing: Vec<String>,
        /// When set, the tip broadcasts are checked against for BIP68: an
        /// input with a block-based relative lock is refused until its
        /// funding has that many confirmations in the next block.
        csv_tip: Option<u64>,
        /// The height an accepted broadcast is put at; 0 is the mempool.
        broadcast_height: u64,
    }

    impl Chain {
        /// Puts `tx` at `height`, or drops it with `None` (evicted, or
        /// reorged out without returning to the mempool).
        fn set(&mut self, tx: &Transaction, height: Option<u64>) {
            self.txs
                .retain(|(known, _)| known.compute_txid() != tx.compute_txid());
            if let Some(height) = height {
                self.txs.push((tx.clone(), height));
            }
        }

        fn script_of(&self, outpoint: &OutPoint) -> Option<ScriptBuf> {
            self.txs
                .iter()
                .find(|(tx, _)| tx.compute_txid() == outpoint.txid)
                .and_then(|(tx, _)| tx.output.get(outpoint.vout as usize))
                .map(|output| output.script_pubkey.clone())
        }

        /// Every transaction paying to, or spending from, the script.
        fn history(&self, hash: &str) -> Value {
            let touches = |tx: &Transaction| {
                tx.output
                    .iter()
                    .any(|o| scripthash(&o.script_pubkey) == hash)
                    || tx.input.iter().any(|i| {
                        self.script_of(&i.previous_output)
                            .is_some_and(|s| scripthash(&s) == hash)
                    })
            };
            Value::Array(
                self.txs
                    .iter()
                    .filter(|(tx, _)| touches(tx))
                    .map(|(tx, height)| json!({ "tx_hash": tx.compute_txid(), "height": height }))
                    .collect(),
            )
        }

        fn broadcast(&mut self, tx: Transaction) -> Result<Value, Value> {
            self.broadcasts.push(tx.clone());
            let txid = tx.compute_txid();
            let spends_same = |known: &Transaction| {
                known.input.iter().any(|i| {
                    tx.input
                        .iter()
                        .any(|j| i.previous_output == j.previous_output)
                })
            };
            let immature = |tip: u64| {
                tx.input.iter().any(|input| {
                    let Some(bitcoin::relative::LockTime::Blocks(blocks)) =
                        input.sequence.to_relative_lock_time()
                    else {
                        return false;
                    };
                    let mined = self
                        .txs
                        .iter()
                        .find(|(k, _)| k.compute_txid() == input.previous_output.txid)
                        .map(|(_, height)| *height)
                        .filter(|height| *height > 0);
                    blocks.value() > 0
                        && mined.is_none_or(|height| {
                            (tip + 1).saturating_sub(height) < blocks.value() as u64
                        })
                })
            };
            let refusal = match self.refuse {
                Some(reason) => Some(reason),
                None if self.csv_tip.is_some_and(immature) => Some("non-BIP68-final"),
                None if self.txs.iter().any(|(k, _)| k.compute_txid() == txid) => {
                    Some("txn-already-known")
                }
                None if self.txs.iter().any(|(k, _)| spends_same(k)) => {
                    Some("txn-mempool-conflict")
                }
                None => None,
            };
            if let Some(reason) = refusal {
                return Err(json!({ "code": -26, "message": reason }));
            }
            self.txs.push((tx, self.broadcast_height));
            Ok(json!(txid))
        }
    }

    type AfterHistory = Box<dyn FnOnce(&mut Chain) + Send>;

    fn serve(chain: &Arc<Mutex<Chain>>) -> MockElectrum {
        let chain = chain.clone();
        mock_electrum(move |method, params| {
            let mut chain = chain.lock().unwrap();
            let key = params[0].as_str().unwrap_or_default();
            if chain.failing.iter().any(|failing| failing == key)
                && method != "blockchain.transaction.broadcast"
            {
                return Err(json!({ "code": 1, "message": "daemon error" }));
            }
            match method {
                "blockchain.scripthash.get_history" => {
                    let answer = chain.history(key);
                    if chain
                        .after_history
                        .as_ref()
                        .is_some_and(|(hash, _)| hash == key)
                    {
                        let (_, hook) = chain.after_history.take().unwrap();
                        hook(&mut chain);
                    }
                    Ok(answer)
                }
                "blockchain.transaction.get" => {
                    let txid = params[0].as_str().unwrap();
                    let answer = chain
                        .txs
                        .iter()
                        .find(|(tx, _)| tx.compute_txid().to_string() == txid)
                        .map(|(tx, _)| json!(serialize_hex(tx)))
                        .ok_or_else(|| {
                            json!({ "code": 2, "message": "No such mempool or blockchain transaction" })
                        });
                    if chain
                        .after_tx_get
                        .first()
                        .is_some_and(|(next, _)| next.to_string() == txid)
                    {
                        let (_, hook) = chain.after_tx_get.remove(0);
                        hook(&mut chain);
                    }
                    answer
                }
                "blockchain.transaction.broadcast" => {
                    let hex = params[0].as_str().unwrap();
                    chain.broadcast(bitcoin::consensus::encode::deserialize_hex(hex).unwrap())
                }
                _ => Ok(Value::Null),
            }
        })
    }

    /// Reconnects the taker's wallet at `tip` with a fresh cache, as a
    /// restarted taker would see the chain.
    fn connect(taker: &Taker, server: &MockElectrum, tip: u64) {
        server.set_tip(
            tip,
            &bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header,
        );
        taker.write_wallet().unwrap().blockchain = AnyBlockchain::Electrum(
            Electrum::new(&ElectrumConfig {
                url: server.url.clone(),
                // A failed lookup must fail at once, not back off and retry.
                max_retries: 0,
                ..Default::default()
            })
            .expect("connect to mock electrum"),
        );
    }

    /// A swap-out as the taker records it, and the maker's funding.
    struct SwapOut {
        id: String,
        record: LnPendingSwap,
        funding: Transaction,
        outpoint: OutPoint,
    }

    fn swap_out(maker: &str) -> SwapOut {
        let preimage = Preimage([7; 32]);
        let (taker_pubkey, taker_key) = generate_keypair();
        let (maker_pubkey, _) = generate_keypair();
        let htlc = SwapHtlc::new(&taker_pubkey, &maker_pubkey, &preimage.payment_hash(), 30);
        let funding = funding_paying(htlc.script_pubkey().unwrap(), AMOUNT);
        let outpoint = OutPoint::new(funding.compute_txid(), 0);
        SwapOut {
            id: preimage.payment_hash().to_string(),
            record: LnPendingSwap {
                is_swap_in: false,
                preimage: Some(preimage.0),
                redeemscript: htlc.redeemscript().clone(),
                locktime: 30,
                privkey: taker_key,
                outpoint: None,
                value: None,
                payout_script: None,
                resume: Some(LnFundingResume {
                    maker: maker.to_string(),
                    amount: AMOUNT,
                    min_confirmations: 1,
                }),
            },
            funding,
            outpoint,
        }
    }

    /// Pays `value` to `script_pubkey`, spending a coin derived from that
    /// output: fundings that pay different outputs spend different coins, so
    /// one chain can hold them all.
    fn funding_paying(script_pubkey: ScriptBuf, value: Amount) -> Transaction {
        let output = TxOut {
            value,
            script_pubkey,
        };
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(
                    Txid::hash(&bitcoin::consensus::serialize(&output)),
                    0,
                ),
                ..Default::default()
            }],
            output: vec![output],
        }
    }

    /// The record as the swap leaves it once the funding is confirmed.
    fn funded(swap: &SwapOut) -> LnPendingSwap {
        LnPendingSwap {
            outpoint: Some(swap.outpoint),
            value: Some(AMOUNT),
            ..swap.record.clone()
        }
    }

    fn taker_with(dir: &std::path::Path, chain: &Arc<Mutex<Chain>>) -> (Taker, MockElectrum) {
        let server = serve(chain);
        let taker = Taker::for_test(test_wallet(&dir.join("wallet")), dir);
        connect(&taker, &server, 101);
        (taker, server)
    }

    fn record(taker: &Taker, id: &str) -> Option<LnPendingSwap> {
        taker
            .read_wallet()
            .unwrap()
            .store
            .ln_pending_swaps
            .get(id)
            .cloned()
    }

    fn external_index(taker: &Taker) -> u32 {
        *taker.read_wallet().unwrap().get_external_index()
    }

    #[test]
    fn cleanup_keeps_the_key_when_funding_disappears_during_the_spend_check() {
        use crate::{
            wallet::blockchain::{CoreRPC, CoreRpcConfig},
            watch_tower::watcher::tests::{mock_core_rpc, Node},
        };

        for fail_final_tip in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let swap = swap_out("unused:1");
            let (mut taker, _server) =
                taker_with(dir.path(), &Arc::new(Mutex::new(Chain::default())));
            taker.save_pending_swap(&swap.id, funded(&swap)).unwrap();
            payout_script(&mut taker.write_wallet().unwrap(), &swap.id).unwrap();
            let saved = record(&taker, &swap.id).unwrap();

            // Chain A contains the unspent funding. Chain B replaces its tip at
            // the same height and contains neither the funding nor a spender.
            let mut node = Node::default();
            node.mine(vec![]);
            node.mine(vec![swap.funding]);
            let tip_a = node.answer("getblockhash", &json!([1])).unwrap();
            let tip_b = json!(bitcoin::BlockHash::from_byte_array([2; 32]));
            assert_ne!(tip_a, tip_b);
            let funding_chain = Mutex::new(Some(node));
            let outpoint = swap.outpoint;
            let (url, calls) = mock_core_rpc(move |method, params| {
                let mut chain = funding_chain.lock().unwrap();
                match method {
                    "getblockcount" => Ok(json!(1)),
                    // The trailing best-effort wallet sync exits at its version
                    // check. This fixture serves chain reads, not wallet RPCs.
                    "getnetworkinfo" => Ok(json!({ "version": 210100 })),
                    "getblockchaininfo" => {
                        if chain.is_none() && fail_final_tip {
                            return Err(json!({ "code": -1, "message": "tip unavailable" }));
                        }
                        Ok(json!({
                            "chain": "regtest", "blocks": 1, "headers": 1,
                            "bestblockhash": if chain.is_some() { &tip_a } else { &tip_b },
                            "difficulty": 1.0, "mediantime": 0, "verificationprogress": 1.0,
                            "initialblockdownload": false, "chainwork": "00", "size_on_disk": 0,
                            "pruned": false, "warnings": ""
                        }))
                    }
                    "getblockheader" => {
                        let header = chain.take().unwrap().answer(method, params)?;
                        assert_eq!(header["confirmations"], 1);
                        Ok(header)
                    }
                    "gettxout" => {
                        assert!(chain.is_none());
                        assert_eq!(params, &json!([outpoint.txid, outpoint.vout, false]));
                        Ok(Value::Null)
                    }
                    "getrawtransaction" if chain.is_some() => {
                        chain.as_ref().unwrap().answer(method, params)
                    }
                    _ => Err(json!({ "code": -1, "message": "RPC unavailable" })),
                }
            });
            taker.write_wallet().unwrap().blockchain = AnyBlockchain::CoreRPC(
                CoreRPC::new(&CoreRpcConfig {
                    url,
                    ..Default::default()
                })
                .unwrap(),
            );

            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert!(calls
                .lock()
                .unwrap()
                .windows(3)
                .any(|calls| { calls == ["getrawtransaction", "getblockheader", "gettxout"] }));
            let (stored, _) = crate::wallet::WalletStore::read_from_disk(
                &dir.path().join("wallet"),
                Some("test-password".into()),
            )
            .unwrap();
            assert_eq!(stored.ln_pending_swaps.get(&swap.id), Some(&saved));
            let reason = if fail_final_tip {
                "tip unavailable"
            } else {
                "the chain changed"
            };
            assert!(
                outcomes[0].contains("spend status unknown") && outcomes[0].contains(reason),
                "{:?}",
                outcomes
            );
        }
    }

    /// A kept swap-out record rebuilds the same claim on every pass: one
    /// payout script, saved before the first broadcast, and no new address
    /// per pass. So a claim evicted from the mempool goes back out unchanged.
    /// Before, each pass took a new address and built a different claim,
    /// which the mempool refused as a conflict while the first was there.
    #[test]
    fn kept_claim_is_rebuilt_unchanged_after_eviction() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        chain.lock().unwrap().set(&swap.funding, Some(100));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        taker.save_pending_swap(&swap.id, funded(&swap)).unwrap();
        let index = external_index(&taker);

        let first = taker.recover_lightning_swaps().unwrap();
        assert!(first[0].contains("awaiting confirmation"), "{:?}", first);
        let claim = chain.lock().unwrap().broadcasts[0].clone();
        assert_eq!(claim.input[0].previous_output, swap.outpoint);
        let payout = record(&taker, &swap.id).unwrap().payout_script;
        assert_eq!(payout, Some(claim.output[0].script_pubkey.clone()));
        assert_eq!(external_index(&taker), index + 1);
        // The script is on disk, not only in memory.
        let path = dir.path().join("wallet");
        let (stored, _) =
            crate::wallet::WalletStore::read_from_disk(&path, Some("test-password".into()))
                .unwrap();
        assert_eq!(stored.ln_pending_swaps[&swap.id].payout_script, payout);

        // A pass with the claim still in the mempool sends the same claim.
        taker.recover_lightning_swaps().unwrap();
        // Evicted: the next pass sends it again, unchanged.
        chain.lock().unwrap().set(&claim, None);
        connect(&taker, &server, 101);
        let third = taker.recover_lightning_swaps().unwrap();
        assert!(third[0].contains("awaiting confirmation"), "{:?}", third);
        let chain = chain.lock().unwrap();
        assert_eq!(chain.broadcasts.len(), 3);
        assert!(chain.broadcasts.iter().all(|tx| *tx == claim));
        assert!(chain.txs.iter().any(|(tx, _)| *tx == claim));
        assert_eq!(external_index(&taker), index + 1);
        assert_eq!(record(&taker, &swap.id).unwrap().payout_script, payout);
    }

    /// The record goes only when the claim is 6 deep on the chain the
    /// backend serves now: not while the claim waits in the mempool, not
    /// after a reorg drops the block that held it, and not while the lookup
    /// fails.
    #[test]
    fn kept_claim_is_dropped_only_once_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        chain.lock().unwrap().set(&swap.funding, Some(100));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        taker.save_pending_swap(&swap.id, funded(&swap)).unwrap();
        taker.recover_lightning_swaps().unwrap();
        let claim = chain.lock().unwrap().broadcasts[0].clone();

        // Mined at 102, then a reorg replaces that block and the claim is
        // gone. The kept record sends it again.
        chain.lock().unwrap().set(&claim, Some(102));
        chain.lock().unwrap().set(&claim, None);
        connect(&taker, &server, 103);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcomes[0].contains("awaiting confirmation"),
            "{:?}",
            outcomes
        );
        assert!(record(&taker, &swap.id).is_some());
        assert_eq!(chain.lock().unwrap().broadcasts.last(), Some(&claim));

        // A failed lookup says nothing about the spend.
        chain.lock().unwrap().failing = vec![scripthash(&swap.funding.output[0].script_pubkey)];
        connect(&taker, &server, 103);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcomes[0].contains("spend status unknown"),
            "{:?}",
            outcomes
        );
        assert!(record(&taker, &swap.id).is_some());

        // 6 deep on the current chain: dropped.
        chain.lock().unwrap().failing.clear();
        chain.lock().unwrap().set(&claim, Some(104));
        connect(&taker, &server, 109);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(outcomes[0].contains("already resolved"), "{:?}", outcomes);
        assert!(record(&taker, &swap.id).is_none());
        assert!(taker.recover_lightning_swaps().unwrap().is_empty());
    }

    /// Serves one maker connection per entry of `replies`: answers the
    /// Hello, checks the `SwapOutPaid` is for `swap_id`, then sends the reply,
    /// or closes on `None`.
    fn fake_maker(swap_id: &str, replies: Vec<Option<LightningMakerMessage>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let swap_id = swap_id.to_string();
        thread::spawn(move || {
            for reply in replies {
                let (socket, _) = listener.accept().unwrap();
                answer_paid(socket, &swap_id, reply);
            }
        });
        address
    }

    /// A maker that answers every `SwapOutPaid` for `swap_id` with `reply`,
    /// and the number of connections it has served.
    fn counting_maker(swap_id: &str, reply: LightningMakerMessage) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let served = Arc::new(AtomicUsize::new(0));
        let (swap_id, count) = (swap_id.to_string(), served.clone());
        thread::spawn(move || {
            for socket in listener.incoming() {
                count.fetch_add(1, Ordering::SeqCst);
                answer_paid(socket.unwrap(), &swap_id, Some(reply.clone()));
            }
        });
        (address, served)
    }

    /// A maker that notes how many broadcasts `chain` had seen when each
    /// connection arrived, then rejects whatever it is asked.
    fn observing_maker(chain: &Arc<Mutex<Chain>>) -> (String, Arc<Mutex<Vec<usize>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (chain, noted) = (chain.clone(), seen.clone());
        thread::spawn(move || {
            for socket in listener.incoming() {
                let mut socket = socket.unwrap();
                noted
                    .lock()
                    .unwrap()
                    .push(chain.lock().unwrap().broadcasts.len());
                let read = |socket: &mut TcpStream| -> TakerToMakerMessage {
                    serde_cbor::from_slice(&read_message(socket).unwrap()).unwrap()
                };
                read(&mut socket);
                let hello = Hello {
                    features: vec!["ln-swap-out".to_string()],
                };
                send_message(&mut socket, &MakerToTakerMessage::Hello(hello)).unwrap();
                read(&mut socket);
                let reject = LightningMakerMessage::Reject(LnReject {
                    swap_id: String::new(),
                    reason: "unknown swap".into(),
                });
                let reject = MakerToTakerMessage::Lightning(Box::new(reject));
                send_message(&mut socket, &reject).unwrap();
            }
        });
        (address, seen)
    }

    /// Answers the Hello, checks the `SwapOutPaid` is for `swap_id`, then
    /// sends `reply`, or closes on `None`.
    fn answer_paid(mut socket: TcpStream, swap_id: &str, reply: Option<LightningMakerMessage>) {
        let read = |socket: &mut TcpStream| -> TakerToMakerMessage {
            serde_cbor::from_slice(&read_message(socket).unwrap()).unwrap()
        };
        assert!(matches!(read(&mut socket), TakerToMakerMessage::Hello(_)));
        let hello = Hello {
            features: vec!["ln-swap-out".to_string()],
        };
        send_message(&mut socket, &MakerToTakerMessage::Hello(hello)).unwrap();
        match read(&mut socket) {
            TakerToMakerMessage::Lightning(msg) => match *msg {
                LightningTakerMessage::SwapOutPaid(paid) => assert_eq!(paid.swap_id, swap_id),
                other => panic!("expected SwapOutPaid, got {}", other),
            },
            other => panic!("expected a Lightning message, got {:?}", other),
        }
        if let Some(reply) = reply {
            let reply = MakerToTakerMessage::Lightning(Box::new(reply));
            send_message(&mut socket, &reply).unwrap();
        }
    }

    fn funded_reply(swap: &SwapOut) -> LightningMakerMessage {
        LightningMakerMessage::SwapOutFunded(LnHtlcFunded {
            swap_id: swap.id.clone(),
            outpoint: swap.outpoint,
            value: AMOUNT,
        })
    }

    /// A paid swap-out whose funding reply was lost: recovery asks the maker
    /// again with `SwapOutPaid`, checks the answer, saves the outpoint and
    /// payout script, and claims. Before, the record was deleted as "no
    /// on-chain commitment" and the claim key with it.
    #[test]
    fn lost_funding_reply_is_resumed_and_claimed() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let mut swap = swap_out("unused:1");
        let maker = fake_maker(&swap.id, vec![Some(funded_reply(&swap))]);
        swap.record.resume.as_mut().unwrap().maker = maker;
        chain.lock().unwrap().set(&swap.funding, Some(101));
        let (mut taker, _server) = taker_with(dir.path(), &chain);
        taker
            .save_pending_swap(&swap.id, swap.record.clone())
            .unwrap();

        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcomes[0].contains("awaiting confirmation"),
            "{:?}",
            outcomes
        );
        let kept = record(&taker, &swap.id).unwrap();
        assert_eq!(
            (kept.outpoint, kept.value),
            (Some(swap.outpoint), Some(AMOUNT))
        );
        let claim = chain.lock().unwrap().broadcasts[0].clone();
        assert_eq!(claim.input[0].previous_output, swap.outpoint);
        assert_eq!(
            kept.payout_script,
            Some(claim.output[0].script_pubkey.clone())
        );
    }

    /// A resent funding is checked as the swap checks it before claiming.
    /// Anything short of a confirmed output paying our HTLC the agreed amount
    /// leaves the record as it was, with nothing broadcast, for a later pass.
    #[test]
    fn resumed_funding_is_checked_before_it_is_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        let (mut taker, server) = taker_with(dir.path(), &chain);
        let short = funding_paying(swap.funding.output[0].script_pubkey.clone(), AMOUNT / 2);
        let elsewhere = funding_paying(ScriptBuf::from_bytes(vec![0x51]), AMOUNT);
        let announce = |tx: &Transaction, value: Amount| {
            LightningMakerMessage::SwapOutFunded(LnHtlcFunded {
                swap_id: swap.id.clone(),
                outpoint: OutPoint::new(tx.compute_txid(), 0),
                value,
            })
        };
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let cases = vec![
            (
                "unconfirmed",
                Some(fake_maker(&swap.id, vec![Some(funded_reply(&swap))])),
                Some(0),
                false,
                "waiting for 1 confirmation",
            ),
            (
                "value announced wrong",
                Some(fake_maker(
                    &swap.id,
                    vec![Some(announce(&swap.funding, AMOUNT + Amount::ONE_SAT))],
                )),
                Some(101),
                false,
                "announced funding value mismatch",
            ),
            (
                "short funding",
                Some(fake_maker(
                    &swap.id,
                    vec![Some(announce(&short, AMOUNT / 2))],
                )),
                Some(101),
                false,
                "bad funding output",
            ),
            (
                "another script",
                Some(fake_maker(
                    &swap.id,
                    vec![Some(announce(&elsewhere, AMOUNT))],
                )),
                Some(101),
                false,
                "bad funding output",
            ),
            (
                "another swap",
                Some(fake_maker(
                    &swap.id,
                    vec![Some(LightningMakerMessage::SwapOutFunded(LnHtlcFunded {
                        swap_id: Preimage([8; 32]).payment_hash().to_string(),
                        outpoint: swap.outpoint,
                        value: AMOUNT,
                    }))],
                )),
                Some(101),
                false,
                "different swap",
            ),
            (
                "rejected",
                Some(fake_maker(
                    &swap.id,
                    vec![Some(LightningMakerMessage::Reject(LnReject {
                        swap_id: swap.id.clone(),
                        reason: "held payment not observed".into(),
                    }))],
                )),
                Some(101),
                false,
                "maker rejected swap",
            ),
            (
                "no reply",
                Some(fake_maker(&swap.id, vec![None])),
                Some(101),
                false,
                "read from maker failed",
            ),
            (
                "unreachable",
                Some(closed.to_string()),
                Some(101),
                false,
                "hello failed",
            ),
            (
                "lookup fails",
                Some(fake_maker(&swap.id, vec![Some(funded_reply(&swap))])),
                Some(101),
                true,
                "funding not recovered yet",
            ),
        ];
        for (case, maker, height, failing, expected) in cases {
            let mut pending = swap.record.clone();
            pending.resume.as_mut().unwrap().maker = maker.unwrap();
            taker.save_pending_swap(&swap.id, pending.clone()).unwrap();
            {
                let mut chain = chain.lock().unwrap();
                chain.failing = if failing {
                    vec![swap.funding.compute_txid().to_string()]
                } else {
                    Vec::new()
                };
                chain.set(&swap.funding, height);
                chain.set(&short, Some(101));
                chain.set(&elsewhere, Some(101));
            }
            connect(&taker, &server, 101);
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert_eq!(outcomes.len(), 1, "{case}: {outcomes:?}");
            assert!(outcomes[0].contains(expected), "{}: {:?}", case, outcomes);
            assert_eq!(record(&taker, &swap.id), Some(pending), "{case}");
            assert!(chain.lock().unwrap().broadcasts.is_empty(), "{}", case);
        }
    }

    /// Without an outpoint, a record is dropped only when nothing can have
    /// been funded for it. Before, every such record was dropped.
    #[test]
    fn unfunded_records_are_dropped_only_when_nothing_was_funded() {
        let swap = swap_out("maker:1");
        let legacy = LnPendingSwap {
            resume: None,
            ..swap.record.clone()
        };
        let swap_in = LnPendingSwap {
            is_swap_in: true,
            ..legacy.clone()
        };
        let resume = swap.record.resume.as_ref();
        let no_lookup = |_| -> Option<PaymentOutcome> { panic!("no payment to look up") };
        let no_spend = |_: &LnPendingSwap| -> Option<FirstHop> { panic!("no hop to look up") };

        // A swap-in is ours to fund, and its outpoint is saved before that.
        assert_eq!(
            unfunded_action(&swap.id, &swap_in, &[], no_lookup, no_spend),
            Unfunded::Forget("no on-chain commitment")
        );

        // Direct swap-out: only a failed payment proves nothing was paid for.
        let preimage = Preimage([1; 32]);
        for (outcome, for_resume, for_legacy) in [
            (
                Some(PaymentOutcome::Failed),
                Unfunded::Forget("payment failed"),
                Unfunded::Forget("payment failed"),
            ),
            (
                Some(PaymentOutcome::Pending),
                Unfunded::Resume(resume.unwrap()),
                Unfunded::Keep("paid swap-out without a funding outpoint"),
            ),
            (
                Some(PaymentOutcome::Settled(preimage)),
                Unfunded::Resume(resume.unwrap()),
                Unfunded::Keep("paid swap-out without a funding outpoint"),
            ),
            (
                Some(PaymentOutcome::NotFound),
                Unfunded::Resume(resume.unwrap()),
                Unfunded::Keep("paid swap-out without a funding outpoint"),
            ),
            (
                None,
                Unfunded::Resume(resume.unwrap()),
                Unfunded::Keep("paid swap-out without a funding outpoint"),
            ),
        ] {
            assert_eq!(
                unfunded_action(&swap.id, &swap.record, &[], |_| outcome, no_spend),
                for_resume
            );
            assert_eq!(
                unfunded_action(&swap.id, &legacy, &[], |_| outcome, no_spend),
                for_legacy
            );
        }

        // Routed second hop: maker 2 funds only after our first hop is
        // funded, and that outpoint is saved before its broadcast.
        let out_key = format!("{}-out", swap.id);
        let in_key = format!("{}-in", swap.id);
        let first_hop = |outpoint| {
            vec![(
                in_key.clone(),
                LnPendingSwap {
                    outpoint,
                    ..swap_in.clone()
                },
            )]
        };
        for hop in [&swap.record, &legacy] {
            assert_eq!(
                unfunded_action(&out_key, hop, &first_hop(None), no_lookup, no_spend),
                Unfunded::Forget("first hop never funded")
            );
        }
        // Hop 1 funded and positively unspent: maker 2 may have funded hop 2.
        let funded_first_hop = first_hop(Some(swap.outpoint));
        let unspent = |_: &LnPendingSwap| Some(FirstHop::Unspent);
        assert_eq!(
            unfunded_action(
                &out_key,
                &swap.record,
                &funded_first_hop,
                no_lookup,
                unspent
            ),
            Unfunded::Resume(resume.unwrap())
        );
        assert_eq!(
            unfunded_action(&out_key, &legacy, &funded_first_hop, no_lookup, unspent),
            Unfunded::Keep("paid swap-out without a funding outpoint")
        );
        for hop in [&swap.record, &legacy] {
            // Hop 1 funded but unreadable: kept, nobody asked.
            assert_eq!(
                unfunded_action(&out_key, hop, &funded_first_hop, no_lookup, |_| None),
                Unfunded::Keep("first hop status unknown")
            );
            // Hop 1's refund can confirm at any block: kept, nobody asked.
            assert_eq!(
                unfunded_action(&out_key, hop, &funded_first_hop, no_lookup, |_| {
                    Some(FirstHop::RefundMature)
                }),
                Unfunded::Keep("first hop refund mature")
            );
            // Hop 1's spend confirmed, or its record gone once that spend is
            // deep enough: the spend can only be our refund while hop 2 has
            // no outpoint, and nothing on hop 2 is ours to claim. Hop 2 goes
            // with hop 1's record, since a reorg can undo the refund first.
            assert_eq!(
                unfunded_action(&out_key, hop, &funded_first_hop, no_lookup, |_| {
                    Some(FirstHop::Spent)
                }),
                Unfunded::Keep("first hop already resolved")
            );
            assert_eq!(
                unfunded_action(&out_key, hop, &[], no_lookup, no_spend),
                Unfunded::Forget("first hop already resolved")
            );
        }
    }

    /// A routed second hop without an outpoint is asked for while its first
    /// hop is funded and unresolved. After a restart from the wallet on disk,
    /// the pass in which the first hop's refund is 6 deep drops hop 1's
    /// record, and the next drops hop 2's, without contacting maker 2 again.
    /// Before, the second hop was kept and maker 2 was asked on every pass,
    /// with no end.
    #[test]
    fn resolved_first_hop_drops_second_hop_without_asking_the_maker() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let first = swap_out("unused:1");
        let mut second = swap_out("unused:1");
        let unknown = LightningMakerMessage::Reject(LnReject {
            swap_id: second.id.clone(),
            reason: "unknown swap".into(),
        });
        let (maker, asked) = counting_maker(&second.id, unknown);
        second.record.resume.as_mut().unwrap().maker = maker;
        let (in_key, out_key) = (format!("{}-in", first.id), format!("{}-out", first.id));
        chain.lock().unwrap().set(&first.funding, Some(100));
        chain.lock().unwrap().refuse = Some("non-BIP68-final");
        let (mut taker, server) = taker_with(dir.path(), &chain);
        let hop1 = LnPendingSwap {
            is_swap_in: true,
            resume: None,
            ..funded(&first)
        };
        taker.save_pending_swap(&in_key, hop1).unwrap();
        taker
            .save_pending_swap(&out_key, second.record.clone())
            .unwrap();

        // Hop 1 funded, refund not yet mature: maker 2 is asked, hop 2 kept.
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert_eq!(outcomes.len(), 2, "{:?}", outcomes);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(record(&taker, &out_key), Some(second.record.clone()));

        // Restart from the wallet on disk.
        drop(taker);
        let path = dir.path().join("wallet");
        let wallet = Wallet::load_or_init(
            &path,
            AnyBlockchain::Electrum(
                Electrum::new(&ElectrumConfig {
                    url: server.url.clone(),
                    max_retries: 0,
                    ..Default::default()
                })
                .unwrap(),
            ),
            Some("test-password".into()),
        )
        .unwrap();
        let mut taker = Taker::for_test(wallet, dir.path());
        assert_eq!(record(&taker, &out_key), Some(second.record.clone()));
        assert!(record(&taker, &in_key).is_some());

        // Our refund of hop 1 is 6 deep: that pass drops hop 1, and hop 2
        // goes on the next.
        let refund = Transaction {
            input: vec![TxIn {
                previous_output: first.outpoint,
                ..Default::default()
            }],
            ..funding_paying(ScriptBuf::from_bytes(vec![0x51]), AMOUNT)
        };
        chain.lock().unwrap().refuse = None;
        chain.lock().unwrap().set(&refund, Some(102));
        connect(&taker, &server, 107);
        let mut outcomes = taker.recover_lightning_swaps().unwrap();
        outcomes.sort();
        assert_eq!(
            outcomes,
            [
                format!("{in_key}: already resolved on-chain"),
                format!("{out_key}: first hop already resolved; kept"),
            ]
        );
        assert_eq!(
            taker.recover_lightning_swaps().unwrap(),
            [format!("{out_key}: first hop already resolved; forgotten")]
        );
        assert!(taker.recover_lightning_swaps().unwrap().is_empty());
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        let (stored, _) =
            crate::wallet::WalletStore::read_from_disk(&path, Some("test-password".into()))
                .unwrap();
        assert!(stored.ln_pending_swaps.is_empty());
    }

    /// Claims and refunds of records with a known outpoint go out before
    /// recovery asks any maker for missing funding, so a slow maker cannot
    /// hold them up.
    #[test]
    fn funded_records_are_claimed_before_any_maker_is_asked() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        chain.lock().unwrap().set(&swap.funding, Some(100));
        let (mut taker, _server) = taker_with(dir.path(), &chain);
        taker.save_pending_swap(&swap.id, funded(&swap)).unwrap();
        let (maker, seen) = observing_maker(&chain);
        for i in 0..10u8 {
            let id = Preimage([100 + i; 32]).payment_hash().to_string();
            let mut pending = swap.record.clone();
            pending.resume.as_mut().unwrap().maker = maker.clone();
            taker.save_pending_swap(&id, pending).unwrap();
        }

        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert_eq!(outcomes.len(), 11, "{:?}", outcomes);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 10);
        assert!(
            seen.iter().all(|broadcasts| *broadcasts == 1),
            "a maker was asked before the funded claim went out: {:?}",
            seen
        );
    }

    /// A routed second hop without an outpoint is resumed only while its
    /// first hop is positively unspent. Once the first hop's refund is
    /// confirmed, the second hop is kept with the first hop's record and
    /// maker 2 not asked; it is dropped, again without asking, once that
    /// record goes with the refund 6 deep. While the first hop cannot be
    /// read, the second is kept and maker 2 not asked.
    #[test]
    fn second_hop_is_resumed_only_while_first_hop_is_unspent() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let first = swap_out("unused:1");
        let mut second = swap_out("unused:1");
        let unknown = LightningMakerMessage::Reject(LnReject {
            swap_id: second.id.clone(),
            reason: "unknown swap".into(),
        });
        let (maker, asked) = counting_maker(&second.id, unknown);
        second.record.resume.as_mut().unwrap().maker = maker;
        let (in_key, out_key) = (format!("{}-in", first.id), format!("{}-out", first.id));
        chain.lock().unwrap().set(&first.funding, Some(100));
        chain.lock().unwrap().refuse = Some("non-BIP68-final");
        let (mut taker, server) = taker_with(dir.path(), &chain);
        let hop1 = LnPendingSwap {
            is_swap_in: true,
            resume: None,
            ..funded(&first)
        };
        taker.save_pending_swap(&in_key, hop1.clone()).unwrap();
        taker
            .save_pending_swap(&out_key, second.record.clone())
            .unwrap();
        let records = vec![
            (in_key.clone(), hop1),
            (out_key.clone(), second.record.clone()),
        ];
        // Hop 2 considered while hop 1's record is still in the pass.
        let consider_hop2 = |taker: &Taker| {
            let mut outcomes = Vec::new();
            let funding = taker
                .recover_funding(&out_key, &second.record, &records, &mut outcomes)
                .unwrap();
            assert_eq!(funding, None);
            outcomes
        };

        // Hop 1 unspent: maker 2 is asked, hop 2 kept.
        let outcomes = consider_hop2(&taker);
        assert!(
            outcomes[0].contains("funding not recovered yet"),
            "{:?}",
            outcomes
        );
        assert_eq!(asked.load(Ordering::SeqCst), 1);

        // Hop 1 unreadable: hop 2 kept, maker 2 not asked.
        chain.lock().unwrap().failing = vec![scripthash(&first.funding.output[0].script_pubkey)];
        connect(&taker, &server, 101);
        assert_eq!(
            consider_hop2(&taker),
            [format!("{out_key}: first hop status unknown; kept")]
        );
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(record(&taker, &out_key), Some(second.record.clone()));

        // Hop 1's refund confirms; its record is still here. Hop 2 first:
        // kept, maker 2 not asked.
        let refund = Transaction {
            input: vec![TxIn {
                previous_output: first.outpoint,
                ..Default::default()
            }],
            ..funding_paying(ScriptBuf::from_bytes(vec![0x51]), AMOUNT)
        };
        {
            let mut chain = chain.lock().unwrap();
            chain.failing.clear();
            chain.refuse = None;
            chain.set(&refund, Some(102));
        }
        connect(&taker, &server, 103);
        assert_eq!(
            consider_hop2(&taker),
            [format!("{out_key}: first hop already resolved; kept")]
        );
        assert_eq!(record(&taker, &out_key), Some(second.record.clone()));
        assert!(record(&taker, &in_key).is_some());
        assert_eq!(asked.load(Ordering::SeqCst), 1);

        // The refund 6 deep, in whole passes: hop 1 goes, then hop 2, and
        // maker 2 is not asked.
        connect(&taker, &server, 107);
        let mut outcomes = taker.recover_lightning_swaps().unwrap();
        outcomes.sort();
        assert_eq!(outcomes.len(), 2, "{:?}", outcomes);
        assert!(outcomes.contains(&format!("{out_key}: first hop already resolved; kept")));
        assert!(outcomes.contains(&format!("{in_key}: already resolved on-chain")));
        assert!(record(&taker, &in_key).is_none());
        assert_eq!(
            taker.recover_lightning_swaps().unwrap(),
            [format!("{out_key}: first hop already resolved; forgotten")]
        );
        assert!(record(&taker, &out_key).is_none());
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    /// A maker that answers one `SwapOutPaid` for `swap_id` with `reply`,
    /// after running `meanwhile`.
    fn slow_maker(
        swap_id: &str,
        meanwhile: impl FnOnce() + Send + 'static,
        reply: LightningMakerMessage,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let swap_id = swap_id.to_string();
        thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let read = |socket: &mut TcpStream| -> TakerToMakerMessage {
                serde_cbor::from_slice(&read_message(socket).unwrap()).unwrap()
            };
            read(&mut socket);
            let hello = Hello {
                features: vec!["ln-swap-out".to_string()],
            };
            send_message(&mut socket, &MakerToTakerMessage::Hello(hello)).unwrap();
            match read(&mut socket) {
                TakerToMakerMessage::Lightning(msg) => match *msg {
                    LightningTakerMessage::SwapOutPaid(paid) => assert_eq!(paid.swap_id, swap_id),
                    other => panic!("expected SwapOutPaid, got {}", other),
                },
                other => panic!("expected a Lightning message, got {:?}", other),
            }
            meanwhile();
            let reply = MakerToTakerMessage::Lightning(Box::new(reply));
            send_message(&mut socket, &reply).unwrap();
        });
        address
    }

    /// Hop 1's refund confirms while recovery waits for maker 2's reply, and
    /// the reply arrives at once, while the backend still holds the script
    /// history it read before asking. Recovery decides again from the chain
    /// as it is now, so hop 2's funding is recorded without a payout script
    /// but not claimed, the record is kept with hop 1's, and the preimage
    /// stays private. The refund lands in a new block in one case and in a
    /// block replacing the tip at the same height in the other.
    #[test]
    fn second_hop_funding_is_rechecked_after_the_maker_replies() {
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let mut replacement = genesis;
        replacement.nonce += 1;
        for (refund_height, new_tip) in [(102, (102, genesis)), (101, (101, replacement))] {
            let dir = tempfile::tempdir().unwrap();
            let chain = Arc::new(Mutex::new(Chain::default()));
            let first = swap_out("unused:1");
            let mut second = swap_out("unused:1");
            let refund = Transaction {
                input: vec![TxIn {
                    previous_output: first.outpoint,
                    ..Default::default()
                }],
                ..funding_paying(ScriptBuf::from_bytes(vec![0x51]), AMOUNT)
            };
            let reply = LightningMakerMessage::SwapOutFunded(LnHtlcFunded {
                swap_id: second.id.clone(),
                outpoint: second.outpoint,
                value: AMOUNT,
            });
            let (in_key, out_key) = (format!("{}-in", first.id), format!("{}-out", first.id));
            chain.lock().unwrap().set(&first.funding, Some(100));
            chain.lock().unwrap().set(&second.funding, Some(101));
            let (taker, server) = taker_with(dir.path(), &chain);
            let server = Arc::new(server);
            // Runs after the first check has read hop 1, before the reply.
            let confirm_refund = {
                let (chain, server) = (chain.clone(), server.clone());
                move || {
                    chain.lock().unwrap().set(&refund, Some(refund_height));
                    server.set_tip(new_tip.0, &new_tip.1);
                }
            };
            second.record.resume.as_mut().unwrap().maker =
                slow_maker(&second.id, confirm_refund, reply);
            let hop1 = LnPendingSwap {
                is_swap_in: true,
                resume: None,
                ..funded(&first)
            };
            taker.save_pending_swap(&in_key, hop1.clone()).unwrap();
            taker
                .save_pending_swap(&out_key, second.record.clone())
                .unwrap();
            let records = vec![(in_key, hop1), (out_key.clone(), second.record.clone())];

            let mut outcomes = Vec::new();
            let funding = taker
                .recover_funding(&out_key, &second.record, &records, &mut outcomes)
                .unwrap();
            assert_eq!(funding, None, "refund at {}", refund_height);
            assert_eq!(
                outcomes,
                [format!(
                    "{out_key}: first hop already resolved; funding {} recorded; kept",
                    second.outpoint
                )]
            );
            assert_eq!(
                record(&taker, &out_key),
                Some(LnPendingSwap {
                    outpoint: Some(second.outpoint),
                    value: Some(AMOUNT),
                    ..second.record.clone()
                })
            );
            assert!(chain.lock().unwrap().broadcasts.is_empty());
        }
    }

    /// Maker 2 answers a lost funding reply, but hop 1 is held when recovery
    /// decides again: its state cannot be read, or a reorg left it short of
    /// the agreed depth. The checked funding is recorded without a payout
    /// script, so the first claim stays withheld while the hold lasts and
    /// maker 2 is not asked again. After a restart, with maker 2 gone and hop
    /// 1 settled, the claim goes out from the recorded funding. Before, the
    /// funding was dropped, and with maker 2 gone nothing could claim it.
    #[test]
    fn second_hop_funding_is_recorded_while_first_hop_is_held() {
        for (case, why) in [
            ("status unknown", "first hop status unknown"),
            ("shallow", "first hop short of the agreed confirmations"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let chain = Arc::new(Mutex::new(Chain::default()));
            let first = swap_out("unused:1");
            let mut second = swap_out("unused:1");
            let (in_key, out_key) = (format!("{}-in", first.id), format!("{}-out", first.id));
            // Both fundings have the agreed 2 confirmations at tip 101, and
            // our refund of hop 1 is refused until its CSV allows.
            chain.lock().unwrap().set(&first.funding, Some(100));
            chain.lock().unwrap().set(&second.funding, Some(100));
            chain.lock().unwrap().csv_tip = Some(101);
            let (mut taker, server) = taker_with(dir.path(), &chain);
            let server = Arc::new(server);
            // Runs after the first decision, before maker 2 replies. The
            // reorg replaces the tip at the same height and mines hop 1's
            // funding again in it.
            let hold = {
                let (chain, server, funding) =
                    (chain.clone(), server.clone(), first.funding.clone());
                move || {
                    let mut chain = chain.lock().unwrap();
                    match case {
                        "status unknown" => {
                            chain.failing = vec![funding.compute_txid().to_string()]
                        }
                        _ => {
                            chain.set(&funding, Some(101));
                            let mut replacement =
                                bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
                            replacement.nonce += 1;
                            server.set_tip(101, &replacement);
                        }
                    }
                }
            };
            let maker = slow_maker(&second.id, hold, funded_reply(&second));
            let resume = second.record.resume.as_mut().unwrap();
            resume.min_confirmations = 2;
            resume.maker = maker;
            taker
                .save_pending_swap(&in_key, first_hop_record(&first))
                .unwrap();
            taker
                .save_pending_swap(&out_key, second.record.clone())
                .unwrap();
            let recorded = LnPendingSwap {
                outpoint: Some(second.outpoint),
                value: Some(AMOUNT),
                ..second.record.clone()
            };

            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert!(
                outcome(&outcomes, &out_key).contains(why),
                "{}: {:?}",
                case,
                outcomes
            );
            assert_eq!(
                on_disk(dir.path(), &out_key),
                Some(recorded.clone()),
                "{case}"
            );
            assert_eq!(spends(&chain, second.outpoint), 0, "{case}");
            assert!(
                wallet_requires(dir.path()).contains(&"ln-funding-resume".to_string()),
                "{}",
                case
            );

            // Maker 2 is gone, and the hold lasts: withheld, not asked.
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert!(
                outcome(&outcomes, &out_key).contains("claim withheld")
                    && outcome(&outcomes, &out_key).contains(why),
                "{}: {:?}",
                case,
                outcomes
            );
            assert_eq!(
                on_disk(dir.path(), &out_key),
                Some(recorded.clone()),
                "{case}"
            );
            assert_eq!(spends(&chain, second.outpoint), 0, "{case}");

            // Restarted with hop 1 settled: claimed from the recorded funding.
            drop(taker);
            {
                let mut chain = chain.lock().unwrap();
                chain.failing.clear();
                chain.set(&first.funding, Some(100));
            }
            let mut taker = restarted(dir.path(), &server);
            connect(&taker, &server, 101);
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert_eq!(spends(&chain, second.outpoint), 1, "{case}: {outcomes:?}");
            let claimed = on_disk(dir.path(), &out_key).unwrap();
            assert!(claimed.payout_script.is_some(), "{}", case);
            assert_eq!(claimed.outpoint, Some(second.outpoint), "{case}");
        }
    }

    /// On a fresh backend connection no tip has been read. In the first
    /// recovery pass hop 1's own check reads its history, and a block
    /// confirming a spend of hop 1 lands right after, before hop 2 is
    /// considered. The pass reads the tip before any history, so hop 2's tip
    /// read sees the new block and the history cached before it is dropped:
    /// hop 2 is kept with hop 1's record and maker 2 never asked.
    #[test]
    fn first_recovery_pass_reads_the_tip_before_any_history() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let first = swap_out("unused:1");
        let mut second = swap_out("unused:1");
        let unknown = LightningMakerMessage::Reject(LnReject {
            swap_id: second.id.clone(),
            reason: "unknown swap".into(),
        });
        let (maker, asked) = counting_maker(&second.id, unknown);
        second.record.resume.as_mut().unwrap().maker = maker;
        let (in_key, out_key) = (format!("{}-in", first.id), format!("{}-out", first.id));
        chain.lock().unwrap().set(&first.funding, Some(100));
        chain.lock().unwrap().refuse = Some("non-BIP68-final");
        // A fresh connection at tip 101 that has read no tip yet.
        let (mut taker, server) = taker_with(dir.path(), &chain);
        let server = Arc::new(server);
        let spend = Transaction {
            input: vec![TxIn {
                previous_output: first.outpoint,
                ..Default::default()
            }],
            ..funding_paying(ScriptBuf::from_bytes(vec![0x51]), AMOUNT)
        };
        let new_block = {
            let server = server.clone();
            move |chain: &mut Chain| {
                chain.set(&spend, Some(102));
                server.set_tip(
                    102,
                    &bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header,
                );
            }
        };
        chain.lock().unwrap().after_history = Some((
            scripthash(&first.funding.output[0].script_pubkey),
            Box::new(new_block),
        ));
        let hop1 = LnPendingSwap {
            is_swap_in: true,
            resume: None,
            ..funded(&first)
        };
        taker.save_pending_swap(&in_key, hop1).unwrap();
        taker
            .save_pending_swap(&out_key, second.record.clone())
            .unwrap();

        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(chain.lock().unwrap().after_history.is_none());
        assert!(
            outcomes.contains(&format!("{out_key}: first hop already resolved; kept")),
            "{:?}",
            outcomes
        );
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        assert_eq!(record(&taker, &out_key), Some(second.record.clone()));
    }

    /// A pass that cannot read the tip does not start: nothing is read,
    /// broadcast or dropped, and the records stay for the next pass.
    #[test]
    fn recovery_pass_without_a_tip_does_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        chain.lock().unwrap().set(&swap.funding, Some(100));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        taker.save_pending_swap(&swap.id, funded(&swap)).unwrap();

        server.set_down(true);
        assert!(taker.recover_lightning_swaps().is_err());
        assert!(chain.lock().unwrap().broadcasts.is_empty());
        assert_eq!(record(&taker, &swap.id), Some(funded(&swap)));
        server.set_down(false);
    }

    /// A reorg returns the resumed funding to the mempool while the backend
    /// still holds the history that placed it in a block. The confirmation
    /// count reads the tip first, so it sees the new chain and the funding is
    /// not accepted for a claim.
    #[test]
    fn resumed_funding_count_reads_the_chain_after_a_reorg() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        chain.lock().unwrap().set(&swap.funding, Some(100));
        let (taker, server) = taker_with(dir.path(), &chain);
        let resume = swap.record.resume.clone().unwrap();
        let funded = LnHtlcFunded {
            swap_id: swap.id.clone(),
            outpoint: swap.outpoint,
            value: AMOUNT,
        };
        let check = |taker: &Taker| {
            check_resumed_funding(
                &taker.read_wallet().unwrap().blockchain,
                &swap.id,
                &swap.record,
                &resume,
                &funded,
            )
        };
        {
            use crate::wallet::blockchain::Blockchain;
            // A recovery pass reads the tip before anything else.
            let wallet = taker.read_wallet().unwrap();
            wallet.blockchain.get_block_count().unwrap();
        }
        assert!(matches!(check(&taker), Ok(Resumed::Claimable(_))));

        // Within the cache's lifetime, a block replacing the tip drops the
        // funding back into the mempool.
        let mut replacement = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        replacement.nonce += 1;
        chain.lock().unwrap().set(&swap.funding, Some(0));
        server.set_tip(101, &replacement);
        let result = check(&taker);
        assert!(
            matches!(result, Ok(Resumed::Waiting)),
            "{:?}",
            result.as_ref().map(|_| ())
        );
    }

    /// A reorg lands during the confirmation lookup itself, right after the
    /// backend read the funding's history: the funding goes back to the
    /// mempool and the tip moves, to a new height in one case and to a
    /// replacement at the same height in the other. The count would pair the
    /// old history with the old tip, so it is refused rather than used.
    #[test]
    fn funding_count_is_refused_when_the_chain_moves_during_it() {
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        let mut replacement = genesis;
        replacement.nonce += 1;
        for (height, header) in [(102, genesis), (101, replacement)] {
            let dir = tempfile::tempdir().unwrap();
            let chain = Arc::new(Mutex::new(Chain::default()));
            let swap = swap_out("unused:1");
            chain.lock().unwrap().set(&swap.funding, Some(100));
            let (taker, server) = taker_with(dir.path(), &chain);
            let server = Arc::new(server);
            let reorg = {
                let (server, funding) = (server.clone(), swap.funding.clone());
                move |chain: &mut Chain| {
                    chain.set(&funding, Some(0));
                    server.set_tip(height, &header);
                }
            };
            chain.lock().unwrap().after_history = Some((
                scripthash(&swap.funding.output[0].script_pubkey),
                Box::new(reorg),
            ));
            let resume = swap.record.resume.clone().unwrap();
            let funded = LnHtlcFunded {
                swap_id: swap.id.clone(),
                outpoint: swap.outpoint,
                value: AMOUNT,
            };
            let result = check_resumed_funding(
                &taker.read_wallet().unwrap().blockchain,
                &swap.id,
                &swap.record,
                &resume,
                &funded,
            );
            assert!(chain.lock().unwrap().after_history.is_none());
            assert!(
                result.is_err(),
                "tip {}: {:?}",
                height,
                result.as_ref().map(|_| ())
            );
        }
    }

    /// The count is used only when the best block was read both before and
    /// after the funding's history. A tip that cannot be read at all, or only
    /// after the history was read, refuses the count; a stable chain keeps
    /// the funding.
    #[test]
    fn funding_count_is_refused_when_the_tip_cannot_be_read() {
        const TIP: &str = "blockchain.headers.subscribe";
        for case in ["stable", "no tip", "tip lost after history"] {
            let dir = tempfile::tempdir().unwrap();
            let chain = Arc::new(Mutex::new(Chain::default()));
            let swap = swap_out("unused:1");
            chain.lock().unwrap().set(&swap.funding, Some(100));
            let (taker, server) = taker_with(dir.path(), &chain);
            let server = Arc::new(server);
            match case {
                "no tip" => server.drop_requests_for(Some(TIP)),
                "tip lost after history" => {
                    let server = server.clone();
                    chain.lock().unwrap().after_history = Some((
                        scripthash(&swap.funding.output[0].script_pubkey),
                        Box::new(move |_: &mut Chain| server.drop_requests_for(Some(TIP))),
                    ));
                }
                _ => {}
            }
            let resume = swap.record.resume.clone().unwrap();
            let funded = LnHtlcFunded {
                swap_id: swap.id.clone(),
                outpoint: swap.outpoint,
                value: AMOUNT,
            };
            let result = check_resumed_funding(
                &taker.read_wallet().unwrap().blockchain,
                &swap.id,
                &swap.record,
                &resume,
                &funded,
            );
            server.drop_requests_for(None);
            let accepted = matches!(result, Ok(Resumed::Claimable(_)));
            assert_eq!(
                accepted,
                case == "stable",
                "{}: {:?}",
                case,
                result.map(|_| ())
            );
            if case == "tip lost after history" {
                assert!(chain.lock().unwrap().after_history.is_none());
            }
        }
    }

    /// A block confirming a spend of hop 1 lands during the hop-1 check,
    /// right after the backend read hop 1's history. The check would see hop
    /// 1 unspent under the old tip, so it reports the status as unknown: hop
    /// 2 is kept and maker 2 is not asked.
    #[test]
    fn first_hop_check_is_refused_when_the_chain_moves_during_it() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let first = swap_out("unused:1");
        let mut second = swap_out("unused:1");
        let unknown = LightningMakerMessage::Reject(LnReject {
            swap_id: second.id.clone(),
            reason: "unknown swap".into(),
        });
        let (maker, asked) = counting_maker(&second.id, unknown);
        second.record.resume.as_mut().unwrap().maker = maker;
        let (in_key, out_key) = (format!("{}-in", first.id), format!("{}-out", first.id));
        chain.lock().unwrap().set(&first.funding, Some(100));
        let (taker, server) = taker_with(dir.path(), &chain);
        let server = Arc::new(server);
        let spend = Transaction {
            input: vec![TxIn {
                previous_output: first.outpoint,
                ..Default::default()
            }],
            ..funding_paying(ScriptBuf::from_bytes(vec![0x51]), AMOUNT)
        };
        let new_block = {
            let server = server.clone();
            move |chain: &mut Chain| {
                chain.set(&spend, Some(102));
                server.set_tip(
                    102,
                    &bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header,
                );
            }
        };
        chain.lock().unwrap().after_history = Some((
            scripthash(&first.funding.output[0].script_pubkey),
            Box::new(new_block),
        ));
        let hop1 = LnPendingSwap {
            is_swap_in: true,
            resume: None,
            ..funded(&first)
        };
        taker.save_pending_swap(&in_key, hop1.clone()).unwrap();
        taker
            .save_pending_swap(&out_key, second.record.clone())
            .unwrap();
        let records = vec![(in_key, hop1), (out_key.clone(), second.record.clone())];

        let mut outcomes = Vec::new();
        let funding = taker
            .recover_funding(&out_key, &second.record, &records, &mut outcomes)
            .unwrap();
        assert!(chain.lock().unwrap().after_history.is_none());
        assert_eq!(funding, None);
        assert_eq!(
            outcomes,
            [format!("{out_key}: first hop status unknown; kept")]
        );
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        assert_eq!(record(&taker, &out_key), Some(second.record.clone()));
    }

    /// A record funded at the agreed confirmations, whose payout-script save
    /// then failed, has never sent a claim. A reorg puts the funding back in
    /// the mempool before recovery runs: the first claim needs the agreed
    /// confirmations again, as when the swap first claimed, and the record
    /// is kept until they are back. A count that cannot be read withholds
    /// the claim too.
    #[test]
    fn first_claim_needs_the_agreed_confirmations() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        let mut swap = swap_out("unused:1");
        swap.record.resume.as_mut().unwrap().min_confirmations = 3;
        let claims = || {
            chain
                .lock()
                .unwrap()
                .broadcasts
                .iter()
                .filter(|tx| tx.input[0].previous_output == swap.outpoint)
                .count()
        };

        // Funded with the agreed 3 confirmations, then the payout-script
        // save fails, so no claim was built.
        chain.lock().unwrap().set(&swap.funding, Some(100));
        connect(&taker, &server, 102);
        taker.save_pending_swap(&swap.id, funded(&swap)).unwrap();
        let failed = payout_script_with(&mut taker.write_wallet().unwrap(), &swap.id, |_| {
            Err(WalletError::General("disk full".into()))
        });
        assert!(failed.is_err());

        // A reorg returns the funding to the mempool (0 confirmations), then
        // it is mined again one block short (2 of 3), then its count cannot
        // be read: no claim, and the record stays as it was.
        let cases: [(&str, Option<u64>, u64, bool); 3] = [
            ("mempool", Some(0), 103, false),
            ("one short", Some(104), 105, false),
            ("unknown", Some(104), 106, true),
        ];
        for (case, height, tip, failing) in cases {
            chain.lock().unwrap().set(&swap.funding, height);
            chain.lock().unwrap().failing = if failing {
                vec![swap.outpoint.txid.to_string()]
            } else {
                Vec::new()
            };
            connect(&taker, &server, tip);
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert!(
                outcomes[0].contains("claim withheld"),
                "{}: {:?}",
                case,
                outcomes
            );
            assert_eq!(claims(), 0, "{}", case);
            assert_eq!(record(&taker, &swap.id), Some(funded(&swap)), "{}", case);
        }

        // Exactly the agreed 3 confirmations again: claimed.
        chain.lock().unwrap().failing.clear();
        connect(&taker, &server, 106);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcomes[0].contains("awaiting confirmation"),
            "{:?}",
            outcomes
        );
        assert_eq!(claims(), 1);
        assert!(record(&taker, &swap.id).unwrap().payout_script.is_some());
    }

    /// A funded swap-out record whose claim was never sent has not released
    /// its preimage: here the payout-script save failed after the funding was
    /// recorded. Its first claim waits for the refund window like resumed
    /// funding: past the guard it is withheld and the record kept, and once
    /// the maker's refund is 6 deep the record goes, unclaimed. Inside the window it is
    /// claimed. A claim already sent, and a record from an older build, are
    /// claimed as before.
    #[test]
    fn first_claim_of_a_funded_record_waits_for_the_refund_window() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        let claims = |outpoint: OutPoint| {
            chain
                .lock()
                .unwrap()
                .broadcasts
                .iter()
                .filter(|tx| tx.input[0].previous_output == outpoint)
                .count()
        };

        // Unsent: the payout-script save fails after the funding is recorded.
        let unsent = swap_out("unused:1");
        chain.lock().unwrap().set(&unsent.funding, Some(100));
        taker.save_pending_swap("unsent", funded(&unsent)).unwrap();
        let failed = payout_script_with(&mut taker.write_wallet().unwrap(), "unsent", |_| {
            Err(WalletError::General("disk full".into()))
        });
        assert!(failed.is_err());
        // 20 confirmations: 10 blocks before the maker can refund.
        connect(&taker, &server, 119);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(outcomes[0].contains("claim withheld"), "{:?}", outcomes);
        assert_eq!(claims(unsent.outpoint), 0);
        assert_eq!(record(&taker, "unsent").unwrap().payout_script, None);
        // The maker's refund is 6 deep; the record goes without a claim.
        let refund = Transaction {
            input: vec![TxIn {
                previous_output: unsent.outpoint,
                ..Default::default()
            }],
            ..funding_paying(ScriptBuf::from_bytes(vec![0x51]), AMOUNT)
        };
        chain.lock().unwrap().set(&refund, Some(130));
        connect(&taker, &server, 135);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(outcomes[0].contains("already resolved"), "{:?}", outcomes);
        assert!(record(&taker, "unsent").is_none());
        assert_eq!(claims(unsent.outpoint), 0);

        // Unsent, inside the window: 18 confirmations, 12 blocks left.
        let early = swap_out("unused:1");
        chain.lock().unwrap().set(&early.funding, Some(100));
        taker.save_pending_swap("early", funded(&early)).unwrap();
        connect(&taker, &server, 117);
        taker.recover_lightning_swaps().unwrap();
        assert_eq!(claims(early.outpoint), 1);
        taker.remove_pending_swap("early").unwrap();

        // Sent before, and from an older build: claimed past the guard.
        let sent = swap_out("unused:1");
        let older = swap_out("unused:1");
        for (key, swap, pending) in [
            (
                "sent",
                &sent,
                LnPendingSwap {
                    payout_script: Some(ScriptBuf::from_bytes(vec![0x51])),
                    ..funded(&sent)
                },
            ),
            (
                "older",
                &older,
                LnPendingSwap {
                    resume: None,
                    ..funded(&older)
                },
            ),
        ] {
            chain.lock().unwrap().set(&swap.funding, Some(100));
            taker.save_pending_swap(key, pending).unwrap();
            connect(&taker, &server, 119);
            taker.recover_lightning_swaps().unwrap();
            assert_eq!(claims(swap.outpoint), 1, "{}", key);
            taker.remove_pending_swap(key).unwrap();
        }
    }

    /// The maker's refund can be mined once the funding has `locktime`
    /// confirmations. Resumed funding is accepted for a claim only while at
    /// least `CLTV_SAFETY_MARGIN` blocks remain before then; closer, at
    /// maturity and after it, it is refused a claim and reported as past its
    /// claim window, with its confirmations. A failed confirmation lookup is
    /// an error.
    #[test]
    fn resumed_funding_near_the_maker_refund_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        assert_eq!((swap.record.locktime, CLTV_SAFETY_MARGIN), (30, 12));
        chain.lock().unwrap().set(&swap.funding, Some(100));
        let (taker, server) = taker_with(dir.path(), &chain);
        let resume = swap.record.resume.clone().unwrap();
        let funded = LnHtlcFunded {
            swap_id: swap.id.clone(),
            outpoint: swap.outpoint,
            value: AMOUNT,
        };
        let check = |taker: &Taker| {
            check_resumed_funding(
                &taker.read_wallet().unwrap().blockchain,
                &swap.id,
                &swap.record,
                &resume,
                &funded,
            )
        };
        // Funding mined at 100 has `tip - 99` confirmations.
        for (confirmations, claimable) in [
            (17, true),
            (18, true),
            (19, false),
            (29, false),
            (30, false),
            (31, false),
        ] {
            connect(&taker, &server, 99 + confirmations);
            let result = check(&taker);
            let accepted = matches!(result, Ok(Resumed::Claimable(_)));
            assert_eq!(accepted, claimable, "{} confirmations", confirmations);
            if !claimable {
                assert!(
                    matches!(result, Ok(Resumed::WindowClosed(_, n)) if n as u64 == confirmations),
                    "{} confirmations",
                    confirmations
                );
            }
        }
        // The funding's history cannot be read: no confirmation count.
        chain.lock().unwrap().failing = vec![scripthash(&swap.funding.output[0].script_pubkey)];
        connect(&taker, &server, 117);
        assert!(check(&taker).is_err());
    }

    /// Once hop 1's refund is mature, recovery broadcasts it in the same
    /// pass, and it may sit unconfirmed in the mempool. An unfunded hop 2 is
    /// then kept without asking maker 2, so no claim reveals the preimage
    /// while that refund can still confirm. One block earlier hop 2 is still
    /// resumed, and a hop 2 whose claim was already sent is still claimed.
    #[test]
    fn mature_first_hop_refund_stops_second_hop_resume() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let first = swap_out("unused:1");
        let mut second = swap_out("unused:1");
        let unknown = LightningMakerMessage::Reject(LnReject {
            swap_id: second.id.clone(),
            reason: "unknown swap".into(),
        });
        let (maker, asked) = counting_maker(&second.id, unknown);
        second.record.resume.as_mut().unwrap().maker = maker;
        let (in_key, out_key) = (format!("{}-in", first.id), format!("{}-out", first.id));
        chain.lock().unwrap().set(&first.funding, Some(100));
        chain.lock().unwrap().set(&second.funding, Some(101));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        let hop1 = LnPendingSwap {
            is_swap_in: true,
            resume: None,
            ..funded(&first)
        };
        assert_eq!(hop1.locktime, 30);
        taker.save_pending_swap(&in_key, hop1).unwrap();
        taker
            .save_pending_swap(&out_key, second.record.clone())
            .unwrap();
        let spends = |outpoint: OutPoint| {
            chain
                .lock()
                .unwrap()
                .broadcasts
                .iter()
                .filter(|tx| tx.input[0].previous_output == outpoint)
                .count()
        };

        // 29 confirmations: hop 1's refund is not valid yet; maker 2 is asked.
        chain.lock().unwrap().refuse = Some("non-BIP68-final");
        connect(&taker, &server, 128);
        taker.recover_lightning_swaps().unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(record(&taker, &out_key), Some(second.record.clone()));

        // 30 confirmations: the refund goes out and waits in the mempool.
        chain.lock().unwrap().refuse = None;
        connect(&taker, &server, 129);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcomes.contains(&format!("{out_key}: first hop refund mature; kept")),
            "{:?}",
            outcomes
        );
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(record(&taker, &out_key), Some(second.record.clone()));
        assert!(chain
            .lock()
            .unwrap()
            .txs
            .iter()
            .any(|(tx, height)| *height == 0 && tx.input[0].previous_output == first.outpoint));
        assert_eq!(spends(second.outpoint), 0);

        // A hop 2 whose claim was already sent is still claimed.
        let sent = LnPendingSwap {
            payout_script: Some(ScriptBuf::from_bytes(vec![0x51])),
            ..funded(&second)
        };
        taker.save_pending_swap(&out_key, sent).unwrap();
        connect(&taker, &server, 129);
        taker.recover_lightning_swaps().unwrap();
        assert_eq!(spends(second.outpoint), 1);
    }

    /// Runs `step` on `taker` in a thread and returns its result with the
    /// taker, failing the test if it takes more than 30 seconds. The caller
    /// holds the taker until its checks are done: dropping a taker takes the
    /// wallet's write lock to save it.
    fn returned_within_30s<T: Send + 'static>(
        mut taker: Taker,
        step: impl FnOnce(&mut Taker) -> Result<T, TakerError> + Send + 'static,
    ) -> (Result<T, String>, Taker) {
        let (done, returned) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let result = step(&mut taker).map_err(|e| format!("{e:?}"));
            let _ = done.send((result, taker));
        });
        returned
            .recv_timeout(Duration::from_secs(30))
            .expect("the call did not return")
    }

    /// The backend goes down during a recovery pass, after the record's
    /// spend check read the HTLC's history. The wallet sync that ends the
    /// pass is best-effort: the pass returns its outcomes, the record is
    /// kept, and the wallet is not left locked. Before, the sync retried
    /// until the backend came back, holding the wallet's write lock.
    #[test]
    fn recovery_returns_when_the_backend_is_down_at_the_final_sync() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        chain.lock().unwrap().set(&swap.funding, Some(100));
        let (taker, server) = taker_with(dir.path(), &chain);
        let server = Arc::new(server);
        // A claim that may have been sent is broadcast again without the
        // first-claim checks; the spend check after it is the pass's last
        // chain read for the record.
        let sent = LnPendingSwap {
            payout_script: Some(ScriptBuf::from_bytes(vec![0x51])),
            ..funded(&swap)
        };
        taker.save_pending_swap(&swap.id, sent.clone()).unwrap();
        let down = {
            let server = server.clone();
            move |_: &mut Chain| server.set_down(true)
        };
        chain.lock().unwrap().after_history = Some((
            scripthash(&swap.funding.output[0].script_pubkey),
            Box::new(down),
        ));
        let wallet = taker.wallet.clone();

        let (outcomes, _taker) = returned_within_30s(taker, Taker::recover_lightning_swaps);
        let outcomes = outcomes.unwrap();

        assert!(chain.lock().unwrap().after_history.is_none());
        assert_eq!(spends(&chain, swap.outpoint), 1, "{:?}", outcomes);
        assert!(
            outcomes
                .iter()
                .any(|o| o.starts_with(&format!("{}: spend status unknown", swap.id))),
            "{:?}",
            outcomes
        );
        assert!(wallet.try_write().is_ok(), "the wallet is still locked");
        assert_eq!(on_disk(dir.path(), &swap.id), Some(sent));
    }

    /// The fee the fake makers below advertise and quote.
    const MAKER_FEE: Amount = Amount::from_sat(1_000);

    /// A maker offer with Lightning terms for one direction. Nothing on the
    /// Lightning path checks its bond.
    fn ln_offer(swap_in: bool) -> Offer {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let key = bitcoin::secp256k1::SecretKey::from_slice(&[1; 32]).unwrap();
        let pubkey = bitcoin::PublicKey::new(key.public_key(&secp));
        let bond = crate::wallet::FidelityBond {
            outpoint: OutPoint::null(),
            amount: Amount::ZERO,
            lock_time: LockTime::from_height(1_000).unwrap(),
            pubkey,
            conf_height: None,
            is_spent: false,
            bond_index: 0,
            tx: None,
            extra: Default::default(),
        };
        let cert_hash = bond.generate_cert_hash("maker", &pubkey);
        let digest = bitcoin::secp256k1::Message::from_digest(cert_hash.to_byte_array());
        Offer {
            base_fee: 0,
            amount_relative_fee_pct: 0.0,
            time_relative_fee_pct: 0.0,
            required_confirms: 1,
            minimum_locktime: 1,
            max_size: 1_000_000,
            min_size: 1,
            tweakable_point: pubkey,
            fidelity: crate::protocol::common_messages::FidelityProof {
                bond,
                cert_hash,
                cert_sig: secp.sign_ecdsa(&digest, &key),
            },
            tweak_chain_code: bitcoin::bip32::ChainCode::from([0; 32]),
            name: "maker".to_string(),
            lightning: Some(LightningOffer {
                swap_in,
                swap_out: !swap_in,
                base_fee: MAKER_FEE.to_sat(),
                amount_relative_fee_pct: 0.0,
                min_size: 1,
                max_swap_in: 1_000_000,
                max_swap_out: 1_000_000,
            }),
        }
    }

    /// Accepts a connection and answers its Hello and GetOffer as a maker
    /// serving `flow`.
    fn greet(listener: &TcpListener, flow: &str) -> TcpStream {
        let (mut socket, _) = listener.accept().unwrap();
        let read = |socket: &mut TcpStream| -> TakerToMakerMessage {
            serde_cbor::from_slice(&read_message(socket).unwrap()).unwrap()
        };
        assert!(matches!(read(&mut socket), TakerToMakerMessage::Hello(_)));
        let hello = Hello {
            features: vec![flow.to_string()],
        };
        send_message(&mut socket, &MakerToTakerMessage::Hello(hello)).unwrap();
        assert!(matches!(
            read(&mut socket),
            TakerToMakerMessage::GetOffer(_)
        ));
        let offer = ln_offer(flow == "ln-swap-in");
        send_message(&mut socket, &MakerToTakerMessage::Offer(Box::new(offer))).unwrap();
        socket
    }

    fn read_ln_request(socket: &mut TcpStream) -> LightningTakerMessage {
        match serde_cbor::from_slice(&read_message(socket).unwrap()).unwrap() {
            TakerToMakerMessage::Lightning(msg) => *msg,
            other => panic!("expected a Lightning message, got {:?}", other),
        }
    }

    fn send_ln_reply(socket: &mut TcpStream, reply: LightningMakerMessage) {
        let reply = MakerToTakerMessage::Lightning(Box::new(reply));
        send_message(socket, &reply).unwrap();
    }

    /// A maker that serves one swap-out: it quotes [`MAKER_FEE`] with a hold
    /// invoice on `ln`, funds the HTLC at height 100 once paid, and settles
    /// the payment with the preimage from the taker's claim. `on_claim` runs
    /// when the taker announces the claim, which it broadcasts first.
    fn swap_out_maker(
        chain: &Arc<Mutex<Chain>>,
        ln: Arc<MockLightningBackend>,
        on_claim: impl FnOnce() + Send + 'static,
    ) -> String {
        use crate::protocol::lightning_messages::{LnSwapOutAccept, LnSwapOutComplete};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let chain = chain.clone();
        thread::spawn(move || {
            let mut socket = greet(&listener, "ln-swap-out");
            let LightningTakerMessage::SwapOutRequest(request) = read_ln_request(&mut socket)
            else {
                panic!("expected SwapOutRequest");
            };
            let invoice = ln
                .create_hold_invoice(
                    request.payment_hash,
                    InvoiceParams {
                        amount_msat: Some((request.amount + MAKER_FEE).to_sat() * 1000),
                        ..Default::default()
                    },
                )
                .unwrap();
            let (timelock_pubkey, _) = generate_keypair();
            let accept = LnSwapOutAccept {
                swap_id: request.swap_id.clone(),
                invoice: invoice.invoice,
                fee: MAKER_FEE,
                maker_timelock_pubkey: timelock_pubkey,
                locktime: request.locktime,
                min_confirmations: request.min_confirmations,
            };
            send_ln_reply(&mut socket, LightningMakerMessage::SwapOutAccept(accept));
            let paid = read_ln_request(&mut socket);
            assert!(matches!(paid, LightningTakerMessage::SwapOutPaid(_)));
            let htlc = SwapHtlc::new(
                &request.taker_hashlock_pubkey,
                &timelock_pubkey,
                &request.payment_hash,
                request.locktime,
            );
            let funding = funding_paying(htlc.script_pubkey().unwrap(), request.amount);
            chain.lock().unwrap().set(&funding, Some(100));
            let funded = LnHtlcFunded {
                swap_id: request.swap_id.clone(),
                outpoint: OutPoint::new(funding.compute_txid(), 0),
                value: request.amount,
            };
            send_ln_reply(&mut socket, LightningMakerMessage::SwapOutFunded(funded));
            let LightningTakerMessage::SwapOutClaimed(claimed) = read_ln_request(&mut socket)
            else {
                panic!("expected SwapOutClaimed");
            };
            let claim = chain
                .lock()
                .unwrap()
                .broadcasts
                .iter()
                .find(|tx| tx.compute_txid() == claimed.claim_txid)
                .cloned()
                .expect("the claim was broadcast before it was announced");
            on_claim();
            let preimage = claim.input[0]
                .witness
                .iter()
                .filter(|item| item.len() == 32)
                .map(|item| {
                    let mut bytes = [0; 32];
                    bytes.copy_from_slice(item);
                    Preimage(bytes)
                })
                .find(|preimage| preimage.payment_hash() == request.payment_hash)
                .expect("the claim reveals the preimage");
            // Nothing to settle when another node made the payment.
            let _ = ln.claim_held_payment(&preimage);
            let complete = LnSwapOutComplete {
                swap_id: request.swap_id,
            };
            send_ln_reply(
                &mut socket,
                LightningMakerMessage::SwapOutComplete(complete),
            );
        });
        address
    }

    /// A maker that accepts one swap-in for [`MAKER_FEE`] and then stays
    /// silent, as maker 1 of a routed swap does until it learns the preimage.
    fn swap_in_maker() -> String {
        use crate::protocol::lightning_messages::LnSwapInAccept;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        thread::spawn(move || {
            let mut socket = greet(&listener, "ln-swap-in");
            let LightningTakerMessage::SwapInRequest(request) = read_ln_request(&mut socket) else {
                panic!("expected SwapInRequest");
            };
            let (hashlock_pubkey, _) = generate_keypair();
            let accept = LnSwapInAccept {
                swap_id: request.swap_id,
                maker_hashlock_pubkey: hashlock_pubkey,
                fee: MAKER_FEE,
                locktime: request.locktime,
                min_confirmations: request.min_confirmations,
            };
            send_ln_reply(&mut socket, LightningMakerMessage::SwapInAccept(accept));
            let funded = read_ln_request(&mut socket);
            assert!(matches!(funded, LightningTakerMessage::SwapInFunded(_)));
            // Open until the taker hangs up.
            let _ = read_message(&mut socket);
        });
        address
    }

    /// The backend goes down once a swap-out's claim is broadcast. The
    /// wallet sync that ends the swap is best-effort: the swap returns its
    /// report, the record stays for recovery, and the wallet is not left
    /// locked. Before, the sync retried until the backend came back,
    /// holding the wallet's write lock.
    #[test]
    fn swap_out_returns_when_the_backend_is_down_at_the_final_sync() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        let server = Arc::new(server);
        let (maker_ln, taker_ln) = MockLightningBackend::new_pair();
        taker.lightning = Some(taker_ln);
        let maker = {
            let server = server.clone();
            swap_out_maker(&chain, maker_ln, move || server.set_down(true))
        };
        let wallet = taker.wallet.clone();

        let (report, _taker) = returned_within_30s(taker, move |taker| {
            taker.lightning_swap_out(LnSwapParams {
                amount: AMOUNT,
                maker_address: Some(maker),
                locktime: Some(30),
                min_confirmations: 1,
            })
        });
        let report = report.unwrap();

        let claim = {
            let chain = chain.lock().unwrap();
            assert_eq!(chain.broadcasts.len(), 1);
            chain.broadcasts[0].clone()
        };
        assert_eq!(report.claim_txid, Some(claim.compute_txid()));
        assert_eq!(claim.input[0].previous_output, report.funding_outpoint);
        assert_eq!((report.amount, report.fee), (AMOUNT, MAKER_FEE));
        assert!(wallet.try_write().is_ok(), "the wallet is still locked");
        let kept = on_disk(dir.path(), &report.swap_id).expect("the record is kept");
        assert_eq!(kept.outpoint, Some(report.funding_outpoint));
        assert_eq!(kept.value, Some(AMOUNT));
        assert_eq!(
            kept.payout_script,
            Some(claim.output[0].script_pubkey.clone())
        );
    }

    /// As above, for a routed swap: the backend goes down once hop 2's claim
    /// is broadcast. The swap returns its report, hop 1's record goes as it
    /// does on success, and hop 2's stays for recovery.
    #[test]
    fn routed_swap_returns_when_the_backend_is_down_at_the_final_sync() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        // Hop 1 is funded from the wallet; it is mined when broadcast, so the
        // taker sees it confirmed on its first look.
        chain.lock().unwrap().broadcast_height = 100;
        let (taker, server) = taker_with(dir.path(), &chain);
        let server = Arc::new(server);
        crate::wallet::add_seed_coin(
            &mut taker.write_wallet().unwrap(),
            OutPoint::new(Txid::from_byte_array([9; 32]), 0),
            Amount::from_sat(200_000),
        );
        let first = swap_in_maker();
        let second = {
            let server = server.clone();
            let ln = Arc::new(MockLightningBackend::new());
            swap_out_maker(&chain, ln, move || server.set_down(true))
        };
        let wallet = taker.wallet.clone();

        let (report, _taker) = returned_within_30s(taker, move |taker| {
            taker.lightning_swap_routed(LnRoutedSwapParams {
                amount: AMOUNT,
                first_maker: Some(first),
                second_maker: Some(second),
                locktime: Some(30),
                min_confirmations: 1,
            })
        });
        let report = report.unwrap();

        let (funding, claim) = {
            let chain = chain.lock().unwrap();
            assert_eq!(chain.broadcasts.len(), 2);
            (chain.broadcasts[0].clone(), chain.broadcasts[1].clone())
        };
        assert_eq!(report.funding_outpoint.txid, funding.compute_txid());
        assert_eq!(report.claim_txid, claim.compute_txid());
        assert_eq!(report.received, AMOUNT);
        assert_eq!(report.sent, AMOUNT + MAKER_FEE + MAKER_FEE);
        assert!(wallet.try_write().is_ok(), "the wallet is still locked");
        let in_key = format!("{}-in", report.swap_id);
        assert_eq!(on_disk(dir.path(), &in_key), None);
        let out_key = format!("{}-out", report.swap_id);
        let kept = on_disk(dir.path(), &out_key).expect("hop 2's record is kept");
        assert_eq!(kept.outpoint, Some(claim.input[0].previous_output));
        assert_eq!(kept.value, Some(AMOUNT));
        assert_eq!(
            kept.payout_script,
            Some(claim.output[0].script_pubkey.clone())
        );
    }

    /// The save that records a new payout script fails after the address
    /// was taken. The script is not kept in memory, so nothing can claim to
    /// it; the next pass saves a script first and claims to that one.
    #[test]
    fn failed_payout_script_save_is_not_kept_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        chain.lock().unwrap().set(&swap.funding, Some(100));
        let (mut taker, _server) = taker_with(dir.path(), &chain);
        taker.save_pending_swap(&swap.id, funded(&swap)).unwrap();

        let failed = payout_script_with(&mut taker.write_wallet().unwrap(), &swap.id, |_| {
            Err(WalletError::General("disk full".into()))
        });
        assert!(failed.is_err());
        assert_eq!(record(&taker, &swap.id).unwrap().payout_script, None);
        assert!(chain.lock().unwrap().broadcasts.is_empty());

        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcomes[0].contains("awaiting confirmation"),
            "{:?}",
            outcomes
        );
        let path = dir.path().join("wallet");
        let (stored, _) =
            crate::wallet::WalletStore::read_from_disk(&path, Some("test-password".into()))
                .unwrap();
        let claim = chain.lock().unwrap().broadcasts[0].clone();
        assert_eq!(
            stored.ln_pending_swaps[&swap.id].payout_script,
            Some(claim.output[0].script_pubkey.clone())
        );
    }

    /// A payment the node refused before taking it on leaves nothing for
    /// the maker to fund, so the record goes. Any failure that may follow an
    /// accepted payment keeps it for recovery.
    #[test]
    fn refused_payment_drops_the_swap_record_only_when_nothing_was_sent() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        let (taker, _server) = taker_with(dir.path(), &chain);
        let api = |code: &str| LightningError::Api {
            code: code.into(),
            message: String::new(),
        };
        for (error, dropped) in [
            (LightningError::InvalidInvoice("no amount".into()), true),
            (api("InvalidRequestError"), true),
            (api("AuthError"), true),
            (api("InternalServerError"), false),
            (api("LightningError"), false),
            (LightningError::Timeout, false),
            (LightningError::Connection("reset".into()), false),
        ] {
            taker
                .save_pending_swap(&swap.id, swap.record.clone())
                .unwrap();
            taker.drop_unsent_payment(&swap.id, &error).unwrap();
            assert_eq!(record(&taker, &swap.id).is_none(), dropped, "{:?}", error);
        }
    }

    /// A swap-out record from before resume data existed is kept while our
    /// payment may still settle, and dropped once it has failed. The payment
    /// is read from the taker's own Lightning node.
    #[test]
    fn legacy_paid_swap_out_is_kept_until_its_payment_fails() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        let (mut taker, _server) = taker_with(dir.path(), &chain);
        let (maker_ln, taker_ln) = MockLightningBackend::new_pair();
        let hash = Preimage([7; 32]).payment_hash();
        let invoice = maker_ln
            .create_hold_invoice(hash, InvoiceParams::default())
            .unwrap();
        taker_ln
            .pay_invoice(&invoice.invoice, Some(1_000), None)
            .unwrap();
        taker.lightning = Some(taker_ln);
        let legacy = LnPendingSwap {
            resume: None,
            ..swap.record.clone()
        };
        taker.save_pending_swap(&swap.id, legacy).unwrap();

        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(outcomes[0].ends_with("kept"), "{:?}", outcomes);
        assert!(record(&taker, &swap.id).is_some());

        maker_ln.fail_held_payment(hash).unwrap();
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcomes[0].contains("payment failed; forgotten"),
            "{:?}",
            outcomes
        );
        assert!(record(&taker, &swap.id).is_none());
    }

    /// A swap-in refund that is not yet mature is kept and retried to one
    /// payout script, as before, without a new address on every pass. A
    /// swap-in record without an outpoint is still dropped.
    #[test]
    fn swap_in_records_keep_their_recovery_behaviour() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        chain.lock().unwrap().set(&swap.funding, Some(100));
        chain.lock().unwrap().refuse = Some("non-BIP68-final");
        let (mut taker, _server) = taker_with(dir.path(), &chain);
        let swap_in = LnPendingSwap {
            is_swap_in: true,
            preimage: None,
            resume: None,
            ..funded(&swap)
        };
        taker.save_pending_swap("refund", swap_in.clone()).unwrap();
        taker
            .save_pending_swap(
                "unfunded",
                LnPendingSwap {
                    outpoint: None,
                    value: None,
                    ..swap_in
                },
            )
            .unwrap();
        let index = external_index(&taker);

        let mut outcomes = taker.recover_lightning_swaps().unwrap();
        outcomes.sort();
        assert!(
            outcomes[0].starts_with("refund: refund not yet mature"),
            "{:?}",
            outcomes
        );
        assert!(outcomes[1].starts_with("unfunded: no on-chain commitment; forgotten"));
        taker.recover_lightning_swaps().unwrap();
        let chain = chain.lock().unwrap();
        assert_eq!(chain.broadcasts.len(), 2);
        assert_eq!(chain.broadcasts[0], chain.broadcasts[1]);
        assert_eq!(external_index(&taker), index + 1);
        assert!(record(&taker, "refund").is_some());
        assert!(record(&taker, "unfunded").is_none());
    }

    /// Screening refuses resent funding from a listed address. The maker
    /// sends the same funding every time and we will never claim it, so the
    /// record is dropped without a claim. This holds as well once the claim
    /// window has closed. Before, the window check returned first, so that
    /// funding was never screened.
    #[test]
    fn screened_out_resent_funding_is_dropped_unclaimed() {
        // At tip 101: 2 confirmations, or 19, past locktime 30 less the margin.
        for (case, funded_at) in [("window open", 100), ("window closed", 83)] {
            let dir = tempfile::tempdir().unwrap();
            let chain = Arc::new(Mutex::new(Chain::default()));
            let (listed_key, _) = generate_keypair();
            let listed = bitcoin::Address::p2wpkh(
                &bitcoin::CompressedPublicKey(listed_key.inner),
                bitcoin::Network::Regtest,
            );
            let parent = funding_paying(listed.script_pubkey(), AMOUNT * 2);
            let mut swap = swap_out("unused:1");
            swap.funding.input[0].previous_output = OutPoint::new(parent.compute_txid(), 0);
            swap.outpoint = OutPoint::new(swap.funding.compute_txid(), 0);
            swap.record.resume.as_mut().unwrap().maker =
                fake_maker(&swap.id, vec![Some(funded_reply(&swap))]);
            chain.lock().unwrap().set(&parent, Some(funded_at - 1));
            chain.lock().unwrap().set(&swap.funding, Some(funded_at));
            let (mut taker, _server) = taker_with(dir.path(), &chain);
            taker.config.check_blocklist = Some(true);
            taker.add_blocklist_entry(listed.to_string(), None).unwrap();
            taker
                .save_pending_swap(&swap.id, swap.record.clone())
                .unwrap();

            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert_eq!(
                outcomes,
                [format!(
                    "{}: funding refused by screening; forgotten",
                    swap.id
                )],
                "{case}"
            );
            assert!(record(&taker, &swap.id).is_none(), "{}", case);
            assert!(chain.lock().unwrap().broadcasts.is_empty(), "{}", case);
        }
    }

    /// The taker as a restart finds it: the wallet loaded from disk.
    fn restarted(dir: &std::path::Path, server: &MockElectrum) -> Taker {
        let wallet = Wallet::load_or_init(
            &dir.join("wallet"),
            AnyBlockchain::Electrum(
                Electrum::new(&ElectrumConfig {
                    url: server.url.clone(),
                    max_retries: 0,
                    ..Default::default()
                })
                .unwrap(),
            ),
            Some("test-password".into()),
        )
        .unwrap();
        Taker::for_test(wallet, dir)
    }

    /// A funded record with no payout script, whose claim window has closed,
    /// is withheld by the first-claim check without taking an address, also
    /// after a restart, and goes once its outpoint has a spend 6 deep.
    #[test]
    fn funded_record_past_the_claim_window_waits_for_its_spend() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        // 19 confirmations at tip 101: past locktime 30 less the margin.
        chain.lock().unwrap().set(&swap.funding, Some(83));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        taker.save_pending_swap(&swap.id, funded(&swap)).unwrap();
        let index = external_index(&taker);
        let withheld =
            "claim withheld: funding has 19 of the 30 confirmations before the maker can refund";

        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcome(&outcomes, &swap.id).contains(withheld),
            "{:?}",
            outcomes
        );
        assert_eq!(spends(&chain, swap.outpoint), 0);
        assert_eq!(on_disk(dir.path(), &swap.id), Some(funded(&swap)));
        assert_eq!(external_index(&taker), index);

        drop(taker);
        let mut taker = restarted(dir.path(), &server);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcome(&outcomes, &swap.id).contains(withheld),
            "{:?}",
            outcomes
        );
        assert_eq!(spends(&chain, swap.outpoint), 0);
        assert_eq!(on_disk(dir.path(), &swap.id), Some(funded(&swap)));
        assert_eq!(external_index(&taker), index);

        chain
            .lock()
            .unwrap()
            .set(&spending(swap.outpoint), Some(102));
        connect(&taker, &server, 107);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert_eq!(
            outcomes,
            [format!("{}: already resolved on-chain", swap.id)]
        );
        assert_eq!(on_disk(dir.path(), &swap.id), None);
    }

    /// A resent funding whose claim window has closed passes the same checks
    /// and screening as any other, then is recorded with no claim and no
    /// payout script. The maker is asked once: later passes withhold the
    /// claim from the record, also after a restart, and the record goes once
    /// its outpoint has a spend 6 deep. Before, nothing was recorded and
    /// every pass asked the maker again.
    #[test]
    fn resumed_funding_past_the_claim_window_is_recorded_without_a_claim() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let mut swap = swap_out("unused:1");
        let (maker, served) = counting_maker(&swap.id, funded_reply(&swap));
        swap.record.resume.as_mut().unwrap().maker = maker;
        // 19 confirmations at tip 101: past locktime 30 less the margin.
        chain.lock().unwrap().set(&swap.funding, Some(83));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        taker
            .save_pending_swap(&swap.id, swap.record.clone())
            .unwrap();
        let index = external_index(&taker);
        let withheld =
            "claim withheld: funding has 19 of the 30 confirmations before the maker can refund";

        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert_eq!(
            on_disk(dir.path(), &swap.id),
            Some(funded(&swap)),
            "{:?}",
            outcomes
        );
        assert!(
            outcome(&outcomes, &swap.id).contains(withheld),
            "{:?}",
            outcomes
        );
        assert_eq!(served.load(Ordering::SeqCst), 1);
        assert_eq!(spends(&chain, swap.outpoint), 0);
        assert_eq!(external_index(&taker), index);
        // A build without the first-claim checks would claim it.
        assert!(wallet_requires(dir.path()).contains(&"ln-funding-resume".to_string()));

        drop(taker);
        let mut taker = restarted(dir.path(), &server);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcome(&outcomes, &swap.id).contains(withheld),
            "{:?}",
            outcomes
        );
        assert_eq!(served.load(Ordering::SeqCst), 1);
        assert_eq!(spends(&chain, swap.outpoint), 0);
        assert_eq!(on_disk(dir.path(), &swap.id), Some(funded(&swap)));
        assert_eq!(external_index(&taker), index);

        chain
            .lock()
            .unwrap()
            .set(&spending(swap.outpoint), Some(102));
        connect(&taker, &server, 107);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert_eq!(
            outcomes,
            [format!("{}: already resolved on-chain", swap.id)]
        );
        assert_eq!(on_disk(dir.path(), &swap.id), None);
        assert_eq!(served.load(Ordering::SeqCst), 1);
    }

    /// If the payout script cannot be saved, nothing is broadcast and the
    /// record on disk still holds everything needed to claim later.
    #[test]
    fn unsaved_payout_script_broadcasts_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        chain.lock().unwrap().set(&swap.funding, Some(100));
        let (mut taker, _server) = taker_with(dir.path(), &chain);
        taker.save_pending_swap(&swap.id, funded(&swap)).unwrap();

        let path = dir.path().join("wallet");
        let aside = dir.path().join("wallet-aside");
        std::fs::rename(&path, &aside).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(taker.recover_lightning_swaps().is_err());
        assert!(chain.lock().unwrap().broadcasts.is_empty());
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&aside, &path).unwrap();
        let (stored, _) =
            crate::wallet::WalletStore::read_from_disk(&path, Some("test-password".into()))
                .unwrap();
        assert_eq!(stored.ln_pending_swaps[&swap.id], funded(&swap));
        assert_eq!(record(&taker, &swap.id).unwrap().payout_script, None);

        // The retry's claim pays the script that reached the disk.
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcomes[0].contains("awaiting confirmation"),
            "{:?}",
            outcomes
        );
        let (stored, _) =
            crate::wallet::WalletStore::read_from_disk(&path, Some("test-password".into()))
                .unwrap();
        let claim = chain.lock().unwrap().broadcasts[0].clone();
        assert_eq!(
            stored.ln_pending_swaps[&swap.id].payout_script,
            Some(claim.output[0].script_pubkey.clone())
        );
    }

    /// Broadcasts of a transaction spending `outpoint`, refused ones included.
    fn spends(chain: &Arc<Mutex<Chain>>, outpoint: OutPoint) -> usize {
        chain
            .lock()
            .unwrap()
            .broadcasts
            .iter()
            .filter(|tx| tx.input[0].previous_output == outpoint)
            .count()
    }

    /// The features the wallet file in `dir` requires of a reader.
    fn wallet_requires(dir: &std::path::Path) -> Vec<String> {
        let file: crate::security::EncryptedDataV2 =
            serde_cbor::from_slice(&std::fs::read(dir.join("wallet")).unwrap()).unwrap();
        file.requires
    }

    /// The record as the wallet file in `dir` holds it.
    fn on_disk(dir: &std::path::Path, id: &str) -> Option<LnPendingSwap> {
        let (stored, _) = crate::wallet::WalletStore::read_from_disk(
            &dir.join("wallet"),
            Some("test-password".into()),
        )
        .unwrap();
        stored.ln_pending_swaps.get(id).cloned()
    }

    /// A paid swap-out whose funding reply was lost, as in
    /// `lost_funding_reply_is_resumed_and_claimed`, needing
    /// `min_confirmations`, with its funding mined at `height` under `tip`.
    /// Screening is on, so a recovery pass reads the funding's parent after
    /// the resent funding has passed its checks, bounded confirmation count
    /// included, and before the funding is recorded or anything broadcast.
    /// Returns that parent's txid, for a hook to run at that point.
    fn resumed_swap_out(
        dir: &std::path::Path,
        min_confirmations: u32,
        height: u64,
        tip: u64,
    ) -> (Taker, Arc<MockElectrum>, Arc<Mutex<Chain>>, SwapOut, Txid) {
        let chain = Arc::new(Mutex::new(Chain::default()));
        let (listed_key, _) = generate_keypair();
        let listed = bitcoin::Address::p2wpkh(
            &bitcoin::CompressedPublicKey(listed_key.inner),
            bitcoin::Network::Regtest,
        );
        let parent = funding_paying(ScriptBuf::from_bytes(vec![0x51]), AMOUNT * 2);
        let mut swap = swap_out("unused:1");
        swap.funding.input[0].previous_output = OutPoint::new(parent.compute_txid(), 0);
        swap.outpoint = OutPoint::new(swap.funding.compute_txid(), 0);
        let maker = fake_maker(&swap.id, vec![Some(funded_reply(&swap))]);
        let resume = swap.record.resume.as_mut().unwrap();
        resume.maker = maker;
        resume.min_confirmations = min_confirmations;
        chain.lock().unwrap().set(&parent, Some(height - 1));
        chain.lock().unwrap().set(&swap.funding, Some(height));
        let (mut taker, server) = taker_with(dir, &chain);
        connect(&taker, &server, tip);
        taker.config.check_blocklist = Some(true);
        taker.add_blocklist_entry(listed.to_string(), None).unwrap();
        taker
            .save_pending_swap(&swap.id, swap.record.clone())
            .unwrap();
        (taker, Arc::new(server), chain, swap, parent.compute_txid())
    }

    /// Resent funding passes its checks with the agreed 3 of 3
    /// confirmations; then, before the claim, a block replacing the tip puts
    /// it at 2 of 3. The claim reveals the preimage, so it is withheld and
    /// the record kept, funded, with no payout script, on disk too: the next
    /// pass still checks the funding before a first claim, and withholds it
    /// again at 2 of 3. At 3 of 3 it claims once, to the script it saved
    /// first. That claim, once evicted, goes out again unchanged after the
    /// maker's refund has matured. Before, the pass claimed on a count read
    /// before the reorg.
    #[test]
    fn resumed_first_claim_is_withheld_when_the_funding_loses_depth_before_it() {
        let dir = tempfile::tempdir().unwrap();
        let (mut taker, server, chain, swap, parent) = resumed_swap_out(dir.path(), 3, 99, 101);
        let mut replacement = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        replacement.nonce += 1;
        let reorg = {
            let (server, funding) = (server.clone(), swap.funding.clone());
            move |chain: &mut Chain| {
                chain.set(&funding, Some(100));
                server.set_tip(101, &replacement);
            }
        };
        chain
            .lock()
            .unwrap()
            .after_tx_get
            .push((parent, Box::new(reorg)));

        for pass in ["reorg after the checks", "still 2 of 3"] {
            if pass == "still 2 of 3" {
                connect(&taker, &server, 101);
            }
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert!(chain.lock().unwrap().after_tx_get.is_empty(), "{}", pass);
            assert_eq!(spends(&chain, swap.outpoint), 0, "{}: {:?}", pass, outcomes);
            assert!(
                outcomes[0].contains("claim withheld: funding has 2 of the 3"),
                "{}: {:?}",
                pass,
                outcomes
            );
            assert_eq!(record(&taker, &swap.id), Some(funded(&swap)), "{}", pass);
            assert_eq!(
                on_disk(dir.path(), &swap.id),
                Some(funded(&swap)),
                "{}",
                pass
            );
            // Funded, its first claim not sent: a build without the
            // first-claim checks must refuse this wallet.
            assert!(
                wallet_requires(dir.path()).contains(&"ln-funding-resume".to_string()),
                "{}: {:?}",
                pass,
                wallet_requires(dir.path())
            );
        }

        // 3 of 3 again: one claim, paying the script saved before it.
        connect(&taker, &server, 102);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcomes[0].contains("awaiting confirmation"),
            "{:?}",
            outcomes
        );
        assert_eq!(spends(&chain, swap.outpoint), 1);
        let claim = chain.lock().unwrap().broadcasts[0].clone();
        let payout = Some(claim.output[0].script_pubkey.clone());
        assert_eq!(on_disk(dir.path(), &swap.id).unwrap().payout_script, payout);
        // Sent, but kept until the claim is deep enough: a build that would
        // drop it sooner must still refuse this wallet.
        assert!(wallet_requires(dir.path()).contains(&"ln-funding-resume".to_string()));

        // Evicted; the funding now has 31 confirmations, past the maker's
        // refund. A claim already sent goes out again, unchanged.
        chain.lock().unwrap().set(&claim, None);
        connect(&taker, &server, 130);
        taker.recover_lightning_swaps().unwrap();
        assert_eq!(spends(&chain, swap.outpoint), 2);
        assert_eq!(chain.lock().unwrap().broadcasts[1], claim);
    }

    /// Resent funding passes its checks at 18 confirmations, 12 blocks
    /// before the maker can refund at locktime 30; then a block arrives
    /// before the claim. At 19 the claim no longer has its safety margin: it
    /// is withheld, the record kept as funded without a payout script, and
    /// the next pass withholds it too.
    #[test]
    fn resumed_first_claim_is_withheld_when_the_refund_window_closes_before_it() {
        let dir = tempfile::tempdir().unwrap();
        let (mut taker, server, chain, swap, parent) = resumed_swap_out(dir.path(), 1, 100, 117);
        assert_eq!((swap.record.locktime, CLTV_SAFETY_MARGIN), (30, 12));
        let new_block = {
            let server = server.clone();
            move |_: &mut Chain| {
                server.set_tip(
                    118,
                    &bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header,
                );
            }
        };
        chain
            .lock()
            .unwrap()
            .after_tx_get
            .push((parent, Box::new(new_block)));

        for pass in ["block after the checks", "next pass"] {
            if pass == "next pass" {
                connect(&taker, &server, 118);
            }
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert!(chain.lock().unwrap().after_tx_get.is_empty(), "{}", pass);
            assert_eq!(spends(&chain, swap.outpoint), 0, "{}: {:?}", pass, outcomes);
            assert!(
                outcomes[0].contains("claim withheld: funding has 19 of the 30"),
                "{}: {:?}",
                pass,
                outcomes
            );
            assert_eq!(record(&taker, &swap.id), Some(funded(&swap)), "{}", pass);
            assert_eq!(
                on_disk(dir.path(), &swap.id),
                Some(funded(&swap)),
                "{}",
                pass
            );
        }
    }

    /// Resent funding passes its checks, then its confirmations cannot be
    /// read before the claim. Nothing shows the funding is still eligible,
    /// so the claim is withheld and the record kept as funded without a
    /// payout script. Once the lookup works, the next pass claims.
    #[test]
    fn resumed_first_claim_is_withheld_when_the_final_lookup_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (mut taker, server, chain, swap, parent) = resumed_swap_out(dir.path(), 1, 100, 101);
        let funding = swap.outpoint.txid.to_string();
        chain.lock().unwrap().after_tx_get.push((
            parent,
            Box::new(move |chain: &mut Chain| chain.failing = vec![funding]),
        ));

        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(chain.lock().unwrap().after_tx_get.is_empty());
        assert_eq!(spends(&chain, swap.outpoint), 0, "{:?}", outcomes);
        assert!(
            outcomes[0].contains("claim withheld: funding confirmations unknown"),
            "{:?}",
            outcomes
        );
        assert_eq!(record(&taker, &swap.id), Some(funded(&swap)));
        assert_eq!(on_disk(dir.path(), &swap.id), Some(funded(&swap)));

        chain.lock().unwrap().failing.clear();
        connect(&taker, &server, 101);
        taker.recover_lightning_swaps().unwrap();
        assert_eq!(spends(&chain, swap.outpoint), 1);
    }

    /// Pays a hold invoice for `hash` from a mock taker node and gives the
    /// taker that node, so the swap-out's outbound payment is pending.
    /// Returns the maker's node, which can fail the payment, and the taker's.
    fn pending_direct_payment(
        taker: &mut Taker,
        hash: sha256::Hash,
    ) -> (Arc<MockLightningBackend>, Arc<MockLightningBackend>) {
        let (maker, payer) = MockLightningBackend::new_pair();
        let invoice = maker
            .create_hold_invoice(hash, InvoiceParams::default())
            .unwrap();
        payer
            .pay_invoice(&invoice.invoice, Some(1_000), None)
            .unwrap();
        assert_eq!(
            payer.payment_outcome(hash).unwrap(),
            PaymentOutcome::Pending
        );
        taker.lightning = Some(payer.clone());
        (maker, payer)
    }

    /// Resumed funding's first claim is withheld (its count cannot be read),
    /// leaving the record funded with no payout script. The taker's payment
    /// then fails for good. Later passes find the funding eligible but send
    /// no claim, which would take the maker's coins for a payment that never
    /// arrived; the record stays, without a new address, until a spend of
    /// the funding 6 deep clears it. Before, the funded record skipped the
    /// payment check that guards a record without an outpoint.
    #[test]
    fn failed_direct_payment_withholds_a_resumed_first_claim_on_retry() {
        let dir = tempfile::tempdir().unwrap();
        let (mut taker, server, chain, swap, parent) = resumed_swap_out(dir.path(), 1, 100, 101);
        let hash = swap.id.parse().unwrap();
        let (maker, payer) = pending_direct_payment(&mut taker, hash);
        let funding = swap.outpoint.txid.to_string();
        chain
            .lock()
            .unwrap()
            .after_tx_get
            .push((parent, Box::new(move |chain| chain.failing = vec![funding])));
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcomes[0].contains("funding confirmations unknown"),
            "{:?}",
            outcomes
        );
        assert_eq!(spends(&chain, swap.outpoint), 0);
        let (stored, _) = crate::wallet::WalletStore::read_from_disk(
            &dir.path().join("wallet"),
            Some("test-password".into()),
        )
        .unwrap();
        assert_eq!(stored.ln_pending_swaps.get(&swap.id), Some(&funded(&swap)));
        taker.write_wallet().unwrap().store = stored;

        maker.fail_held_payment(hash).unwrap();
        assert_eq!(payer.payment_outcome(hash).unwrap(), PaymentOutcome::Failed);
        chain.lock().unwrap().failing.clear();
        chain.lock().unwrap().refuse = Some("mock broadcast refused");
        connect(&taker, &server, 101);
        let index = external_index(&taker);
        for _ in 0..2 {
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert_eq!(spends(&chain, swap.outpoint), 0, "{:?}", outcomes);
            assert!(outcomes[0].contains("payment failed"), "{:?}", outcomes);
            assert_eq!(on_disk(dir.path(), &swap.id), Some(funded(&swap)));
            assert_eq!(external_index(&taker), index);
        }

        // Only a spend 6 deep may clear this funded record.
        let mut spend = funding_paying(ScriptBuf::new(), AMOUNT);
        spend.input[0].previous_output = swap.outpoint;
        chain.lock().unwrap().set(&spend, Some(102));
        connect(&taker, &server, 107);
        taker.recover_lightning_swaps().unwrap();
        assert_eq!(spends(&chain, swap.outpoint), 0);
        assert!(on_disk(dir.path(), &swap.id).is_none());
    }

    /// The taker's payment is pending when recovery resumes the funding,
    /// and fails after the funding and payout script are saved, before the
    /// claim. The final check sees the failure: no claim, and the script
    /// this pass saved is taken back. When that save fails, the error is
    /// returned and the file keeps the script from the last save.
    #[test]
    fn newly_resumed_first_claim_rechecks_payment_after_preparation() {
        for fail_restore in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (mut taker, _server, chain, swap, parent) =
                resumed_swap_out(dir.path(), 1, 100, 101);
            let hash = swap.id.parse().unwrap();
            let (maker, payer) = pending_direct_payment(&mut taker, hash);
            let file = dir.path().join("wallet");
            let aside = dir.path().join("wallet-aside");
            let fail_payment = {
                let (file, aside) = (file.clone(), aside.clone());
                move |_: &mut Chain| {
                    maker.fail_held_payment(hash).unwrap();
                    if fail_restore {
                        std::fs::rename(&file, aside).unwrap();
                        std::fs::create_dir(file).unwrap();
                    }
                }
            };
            // The parent is read during screening. The next funding read
            // is the final count, after record_funding saved the script.
            chain.lock().unwrap().after_tx_get.extend([
                (parent, Box::new(|_: &mut Chain| {}) as AfterHistory),
                (swap.outpoint.txid, Box::new(fail_payment)),
            ]);
            let result = taker.recover_lightning_swaps();
            assert!(chain.lock().unwrap().after_tx_get.is_empty());
            assert_eq!(payer.payment_outcome(hash).unwrap(), PaymentOutcome::Failed);
            assert_eq!(spends(&chain, swap.outpoint), 0, "{:?}", result);
            assert_eq!(record(&taker, &swap.id), Some(funded(&swap)));
            if fail_restore {
                assert!(matches!(
                    result,
                    Err(TakerError::Wallet(WalletError::IO(_)))
                ));
                std::fs::remove_dir(&file).unwrap();
                std::fs::rename(aside, file).unwrap();
                let mut saved = on_disk(dir.path(), &swap.id).unwrap();
                assert!(saved.payout_script.take().is_some());
                assert_eq!(saved, funded(&swap));
            } else {
                let outcomes = result.unwrap();
                assert!(outcomes[0].contains("payment failed"), "{:?}", outcomes);
                assert_eq!(on_disk(dir.path(), &swap.id), Some(funded(&swap)));
            }
        }
    }

    /// No outbound record, or a lookup that fails, does not show the
    /// payment failed: the first claim goes out as before.
    #[test]
    fn unavailable_direct_payment_history_does_not_withhold_a_first_claim() {
        for rpc_error in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let chain = Arc::new(Mutex::new(Chain::default()));
            let (mut taker, _server) = taker_with(dir.path(), &chain);
            let swap = swap_out("unused:1");
            let hash = swap.id.parse().unwrap();
            let (_maker, payer) = pending_direct_payment(&mut taker, hash);
            if rpc_error {
                payer.fail_payment_record_lookups(true);
                assert!(payer.payment_outcome(hash).is_err());
            } else {
                payer.lose_payment_record(hash);
                assert_eq!(
                    payer.payment_outcome(hash).unwrap(),
                    PaymentOutcome::NotFound
                );
            }
            chain.lock().unwrap().set(&swap.funding, Some(100));
            taker.save_pending_swap(&swap.id, funded(&swap)).unwrap();
            taker.recover_lightning_swaps().unwrap();
            assert_eq!(spends(&chain, swap.outpoint), 1);
        }
    }

    /// A claim already sent may have published the preimage, so it is sent
    /// again, unchanged, even after the taker's payment has failed.
    #[test]
    fn failed_direct_payment_does_not_block_rebroadcast() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        let swap = swap_out("unused:1");
        let hash = swap.id.parse().unwrap();
        let (maker, _payer) = pending_direct_payment(&mut taker, hash);
        chain.lock().unwrap().set(&swap.funding, Some(100));
        taker.save_pending_swap(&swap.id, funded(&swap)).unwrap();
        taker.recover_lightning_swaps().unwrap();
        assert_eq!(spends(&chain, swap.outpoint), 1);
        let claim = chain.lock().unwrap().broadcasts[0].clone();
        chain.lock().unwrap().set(&claim, None);
        maker.fail_held_payment(hash).unwrap();

        connect(&taker, &server, 102);
        taker.recover_lightning_swaps().unwrap();
        assert_eq!(spends(&chain, swap.outpoint), 2);
        assert_eq!(chain.lock().unwrap().broadcasts[1], claim);
    }

    /// A routed second hop is not checked against a payment under its hash:
    /// with its first hop funded and unspent, its funded first claim goes
    /// out as before.
    #[test]
    fn funded_routed_claim_ignores_the_takers_own_payment_status() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let (mut taker, _server) = taker_with(dir.path(), &chain);
        let swap = swap_out("unused:1");
        let hash = swap.id.parse().unwrap();
        let (maker, _payer) = pending_direct_payment(&mut taker, hash);
        // Even an explicit failure under this hash at the taker's node says
        // nothing about maker 1's payment to maker 2.
        maker.fail_held_payment(hash).unwrap();
        chain.lock().unwrap().set(&swap.funding, Some(100));
        let first = swap_out("unused:1");
        chain.lock().unwrap().set(&first.funding, Some(100));
        taker
            .save_pending_swap(&format!("{}-in", swap.id), first_hop_record(&first))
            .unwrap();
        taker
            .save_pending_swap(&format!("{}-out", swap.id), funded(&swap))
            .unwrap();
        taker.recover_lightning_swaps().unwrap();
        assert_eq!(spends(&chain, swap.outpoint), 1);
    }

    /// Hop 1's record as a routed swap leaves it: funded by us, and refunded
    /// to us through its timelock.
    fn first_hop_record(first: &SwapOut) -> LnPendingSwap {
        LnPendingSwap {
            is_swap_in: true,
            resume: None,
            ..funded(first)
        }
    }

    /// A routed swap whose hop-2 funding is recorded and whose first claim
    /// was never sent, as a withheld claim leaves it: no payout script. Hop
    /// 1's funding is mined at 100, and its record saved when
    /// `with_first_hop`; hop 2's funding is mined at `hop2`. Returns hop 1,
    /// hop 2 and their keys.
    fn unsent_route(
        taker: &Taker,
        chain: &Arc<Mutex<Chain>>,
        with_first_hop: bool,
        hop2: u64,
    ) -> (SwapOut, SwapOut, String, String) {
        let (first, second) = (swap_out("unused:1"), swap_out("unused:1"));
        let (in_key, out_key) = (format!("{}-in", first.id), format!("{}-out", first.id));
        chain.lock().unwrap().set(&first.funding, Some(100));
        chain.lock().unwrap().set(&second.funding, Some(hop2));
        if with_first_hop {
            taker
                .save_pending_swap(&in_key, first_hop_record(&first))
                .unwrap();
        }
        taker.save_pending_swap(&out_key, funded(&second)).unwrap();
        (first, second, in_key, out_key)
    }

    /// A confirmed spend of `outpoint` stands in for our refund of hop 1.
    fn spending(outpoint: OutPoint) -> Transaction {
        Transaction {
            input: vec![TxIn {
                previous_output: outpoint,
                ..Default::default()
            }],
            ..funding_paying(ScriptBuf::from_bytes(vec![0x51]), AMOUNT)
        }
    }

    /// The outcome a recovery pass reported for `key`.
    fn outcome<'a>(outcomes: &'a [String], key: &str) -> &'a str {
        let prefix = format!("{key}: ");
        outcomes
            .iter()
            .find(|outcome| outcome.starts_with(&prefix))
            .unwrap_or_else(|| panic!("no outcome for {}: {:?}", key, outcomes))
    }

    /// Hop 1 is built as a routed swap builds it: maker 1 holds the hashlock
    /// branch, we hold the refund branch with a CSV of hop 2's locktime plus
    /// `ROUTED_HOP_TIMELOCK_MARGIN`, and the record keeps our refund key. The
    /// mock refuses broadcasts that BIP68 would refuse.
    ///
    /// Recovery resumes hop 2's funding from maker 2 and records it; then a
    /// reorg before the claim leaves it short of the agreed confirmations,
    /// so the first claim is withheld and the record kept, funded, with no
    /// payout script. Our refund of hop 1 is refused until its CSV allows the
    /// next block, then accepted, and is mined in that block, while a deeper
    /// reorg had put hop 2's funding back in the mempool; it is mined in the
    /// same block, and two blocks later hop 2 is eligible for its first claim
    /// again. A claim now would reveal the preimage after we were refunded,
    /// and take maker 2's coins as well: none is sent, while hop 1's record
    /// is kept with the refund 3 deep, in the pass that drops it at 6, once
    /// it is gone, or after a restart, no address
    /// is taken, and hop 2's funded record and key are kept. Before, a funded
    /// hop 2 skipped the first-hop checks.
    #[test]
    fn withheld_second_hop_claim_is_not_sent_after_first_hop_refund() {
        use bitcoin::{
            secp256k1::{Message, Secp256k1},
            sighash::{EcdsaSighashType, SighashCache},
            Sequence,
        };
        const FIRST_FUNDED: u64 = 96;
        let dir = tempfile::tempdir().unwrap();
        let (mut taker, server, chain, second, parent) = resumed_swap_out(dir.path(), 3, 99, 101);
        let (in_key, out_key) = (format!("{}-in", second.id), format!("{}-out", second.id));
        taker.remove_pending_swap(&second.id).unwrap();
        taker
            .save_pending_swap(&out_key, second.record.clone())
            .unwrap();

        // Hop 1, as `routed_swap` records it, funded before maker 2 funded
        // hop 2 at 99.
        let (maker1_hashlock, _) = generate_keypair();
        let (refund_pubkey, refund_key) = generate_keypair();
        let in_locktime = second.record.locktime + ROUTED_HOP_TIMELOCK_MARGIN;
        let preimage = Preimage(second.record.preimage.unwrap());
        let htlc1 = SwapHtlc::new(
            &maker1_hashlock,
            &refund_pubkey,
            &preimage.payment_hash(),
            in_locktime,
        );
        let first_funding = funding_paying(htlc1.script_pubkey().unwrap(), AMOUNT);
        let first = OutPoint::new(first_funding.compute_txid(), 0);
        chain
            .lock()
            .unwrap()
            .set(&first_funding, Some(FIRST_FUNDED));
        taker
            .save_pending_swap(
                &in_key,
                LnPendingSwap {
                    is_swap_in: true,
                    preimage: Some(preimage.0),
                    redeemscript: htlc1.redeemscript().clone(),
                    locktime: in_locktime,
                    privkey: refund_key,
                    outpoint: Some(first),
                    value: Some(AMOUNT),
                    payout_script: None,
                    resume: None,
                },
            )
            .unwrap();
        // Our refund can be mined from this height on.
        let refund_valid_from = FIRST_FUNDED + in_locktime as u64;
        // The taker and the mock's BIP68 check both see `tip`.
        fn at_tip(taker: &Taker, server: &MockElectrum, chain: &Mutex<Chain>, tip: u64) {
            connect(taker, server, tip);
            chain.lock().unwrap().csv_tip = Some(tip);
        }
        chain.lock().unwrap().csv_tip = Some(101);

        let mut replacement = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        replacement.nonce += 1;
        let reorg = {
            let (server, funding) = (server.clone(), second.funding.clone());
            move |chain: &mut Chain| {
                chain.set(&funding, Some(100));
                server.set_tip(101, &replacement);
            }
        };
        chain
            .lock()
            .unwrap()
            .after_tx_get
            .push((parent, Box::new(reorg)));

        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(chain.lock().unwrap().after_tx_get.is_empty());
        assert_eq!(spends(&chain, second.outpoint), 0, "{:?}", outcomes);
        assert!(
            outcome(&outcomes, &out_key).contains("claim withheld: funding has 2 of the 3"),
            "{:?}",
            outcomes
        );
        assert_eq!(on_disk(dir.path(), &out_key), Some(funded(&second)));
        // Funded, its first claim not sent: a build without the hop-1 check
        // must refuse this wallet.
        assert!(
            wallet_requires(dir.path()).contains(&"ln-funding-resume".to_string()),
            "{:?}",
            wallet_requires(dir.path())
        );
        // Hop 1 has 6 of its 78 blocks: our refund is refused.
        assert!(
            outcome(&outcomes, &in_key)
                .contains(&format!("refund not yet mature (locktime {in_locktime})")),
            "{:?}",
            outcomes
        );

        // A deeper reorg returns hop 2's funding to the mempool. The block
        // before our refund can be mined arrives: the refund is accepted, and
        // hop 2's funding has no confirmations, so it is not claimed.
        chain.lock().unwrap().set(&second.funding, Some(0));
        at_tip(&taker, &server, &chain, refund_valid_from - 1);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert_eq!(spends(&chain, second.outpoint), 0, "{:?}", outcomes);
        assert!(
            outcome(&outcomes, &out_key).contains("claim withheld: funding has 0 of the 3"),
            "{:?}",
            outcomes
        );
        assert!(
            outcome(&outcomes, &in_key).contains("broadcast, awaiting confirmation"),
            "{:?}",
            outcomes
        );
        let refund = chain
            .lock()
            .unwrap()
            .txs
            .iter()
            .find(|(tx, height)| *height == 0 && tx.input[0].previous_output == first)
            .map(|(tx, _)| tx.clone())
            .expect("refund accepted");

        // The refund spends hop 1 through our timelock branch: an empty
        // preimage selects it, its sequence satisfies the script's CSV, and
        // it is signed by the refund key the script names, not maker 1's.
        assert_eq!(refund.version, Version::TWO);
        assert_eq!(refund.input.len(), 1);
        assert_eq!(refund.input[0].previous_output, first);
        let script = htlc1.redeemscript();
        assert_eq!(
            crate::protocol::contract::read_contract_locktime(script).unwrap(),
            in_locktime
        );
        assert_eq!(refund.input[0].sequence, Sequence::from_height(in_locktime));
        let witness: Vec<&[u8]> = refund.input[0].witness.iter().collect();
        assert_eq!(witness.len(), 3);
        assert!(witness[1].is_empty());
        assert_eq!(witness[2], script.as_bytes());
        let signature = bitcoin::ecdsa::Signature::from_slice(witness[0]).unwrap();
        assert_eq!(signature.sighash_type, EcdsaSighashType::All);
        let sighash = SighashCache::new(&refund)
            .p2wsh_signature_hash(0, script, AMOUNT, EcdsaSighashType::All)
            .unwrap();
        let message = Message::from_digest(sighash.to_byte_array());
        let secp = Secp256k1::verification_only();
        assert!(secp
            .verify_ecdsa(&message, &signature.signature, &refund_pubkey.inner)
            .is_ok());
        assert!(secp
            .verify_ecdsa(&message, &signature.signature, &maker1_hashlock.inner)
            .is_err());

        // The next block mines the refund, the first it can be in, and hop
        // 2's funding again; two blocks later hop 2 has the 3 confirmations
        // agreed, inside its claim window (3 + 12 of its 30 blocks).
        let mined = refund_valid_from;
        assert!(mined >= FIRST_FUNDED + in_locktime as u64);
        chain.lock().unwrap().set(&refund, Some(mined));
        chain.lock().unwrap().set(&second.funding, Some(mined));
        at_tip(&taker, &server, &chain, mined + 2);
        let index = external_index(&taker);
        // Hop 1's record stays while the refund is 3 deep, goes in the pass
        // that finds it 6 deep, and is gone in the next.
        for (pass, tip) in [
            ("hop 1 kept, its refund 3 deep", mined + 2),
            ("hop 1 recorded at the start", mined + 5),
            ("hop 1 record gone", mined + 5),
        ] {
            at_tip(&taker, &server, &chain, tip);
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert_eq!(
                spends(&chain, second.outpoint),
                0,
                "{}: {:?}",
                pass,
                outcomes
            );
            // Withheld only after hop 2's own checks passed.
            assert!(
                outcome(&outcomes, &out_key).contains("claim withheld: first hop already resolved"),
                "{}: {:?}",
                pass,
                outcomes
            );
            assert_eq!(
                record(&taker, &in_key).is_some(),
                tip == mined + 2,
                "{}",
                pass
            );
            assert_eq!(record(&taker, &out_key), Some(funded(&second)), "{}", pass);
            assert_eq!(
                on_disk(dir.path(), &out_key),
                Some(funded(&second)),
                "{}",
                pass
            );
            assert_eq!(external_index(&taker), index, "{}", pass);
        }

        // Restart from the wallet on disk.
        drop(taker);
        let wallet = Wallet::load_or_init(
            &dir.path().join("wallet"),
            AnyBlockchain::Electrum(
                Electrum::new(&ElectrumConfig {
                    url: server.url.clone(),
                    max_retries: 0,
                    ..Default::default()
                })
                .unwrap(),
            ),
            Some("test-password".into()),
        )
        .unwrap();
        let mut taker = Taker::for_test(wallet, dir.path());
        assert_eq!(record(&taker, &out_key), Some(funded(&second)));
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert_eq!(spends(&chain, second.outpoint), 0, "{:?}", outcomes);
        assert!(
            outcome(&outcomes, &out_key).contains("claim withheld: first hop already resolved"),
            "{:?}",
            outcomes
        );
        assert_eq!(on_disk(dir.path(), &out_key), Some(funded(&second)));
        assert_eq!(external_index(&taker), index);
    }

    /// Hop 2's funding is recorded and its first claim never sent, and hop
    /// 1's record is gone. That record goes once a spend of hop 1 is 6 deep,
    /// and while no claim has revealed the preimage, that spend is our
    /// refund. The claim is withheld on every pass, with no new address,
    /// and the funded record and its key are kept.
    #[test]
    fn unsent_second_hop_claim_without_its_first_hop_record_is_withheld() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let (mut taker, _server) = taker_with(dir.path(), &chain);
        let (_, second, _, out_key) = unsent_route(&taker, &chain, false, 100);
        let index = external_index(&taker);
        for _ in 0..2 {
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert_eq!(spends(&chain, second.outpoint), 0, "{:?}", outcomes);
            assert!(
                outcome(&outcomes, &out_key).contains("claim withheld: first hop already resolved"),
                "{:?}",
                outcomes
            );
            assert_eq!(on_disk(dir.path(), &out_key), Some(funded(&second)));
            assert_eq!(external_index(&taker), index);
        }
    }

    /// One block before our refund of hop 1 can be mined, with hop 1 funded
    /// and unspent, and hop 2's funding at the last block of its safety
    /// margin: hop 2's first claim goes out. The mock applies BIP68, so our
    /// refund of hop 1, broadcast in the same pass, is refused as immature.
    #[test]
    fn unsent_second_hop_is_claimed_while_first_hop_refund_is_immature() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        let (_, second, in_key, out_key) = unsent_route(&taker, &chain, true, 111);
        // Hop 1 has 29 of its 30 confirmations; hop 2 has 18.
        connect(&taker, &server, 128);
        chain.lock().unwrap().csv_tip = Some(128);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert_eq!(spends(&chain, second.outpoint), 1, "{:?}", outcomes);
        assert!(
            outcome(&outcomes, &out_key).contains("awaiting confirmation"),
            "{:?}",
            outcomes
        );
        assert!(
            outcome(&outcomes, &in_key).contains("refund not yet mature (locktime 30)"),
            "{:?}",
            outcomes
        );
    }

    /// Once our refund of hop 1 can be mined, recovery broadcasts it, and it
    /// can confirm at any block. Hop 2's first claim would reveal the
    /// preimage maker 1 needs too late for it to be repaid: it is withheld,
    /// and the funded record kept.
    #[test]
    fn unsent_second_hop_claim_is_withheld_once_first_hop_refund_is_mature() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        let (_, second, _, out_key) = unsent_route(&taker, &chain, true, 112);
        // Hop 1 has its 30 confirmations; hop 2 has 18.
        connect(&taker, &server, 129);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert_eq!(spends(&chain, second.outpoint), 0, "{:?}", outcomes);
        assert!(
            outcome(&outcomes, &out_key).contains("claim withheld: first hop refund mature"),
            "{:?}",
            outcomes
        );
        assert_eq!(on_disk(dir.path(), &out_key), Some(funded(&second)));
    }

    /// A hop-2 claim saved before the pass may already have been sent, and
    /// the preimage with it. It goes out again whatever hop 1's state, so a
    /// claim of hop 1 by maker 1 cannot leave us without hop 2.
    #[test]
    fn possibly_sent_second_hop_claim_is_rebroadcast_whatever_first_hop_state() {
        for case in ["no hop 1 record", "hop 1 refunded", "hop 1 refund mature"] {
            let dir = tempfile::tempdir().unwrap();
            let chain = Arc::new(Mutex::new(Chain::default()));
            let (mut taker, server) = taker_with(dir.path(), &chain);
            let (first, second, _, out_key) =
                unsent_route(&taker, &chain, case != "no hop 1 record", 100);
            let sent = LnPendingSwap {
                payout_script: Some(ScriptBuf::from_bytes(vec![0x51])),
                ..funded(&second)
            };
            taker.save_pending_swap(&out_key, sent).unwrap();
            match case {
                "hop 1 refunded" => chain
                    .lock()
                    .unwrap()
                    .set(&spending(first.outpoint), Some(101)),
                "hop 1 refund mature" => connect(&taker, &server, 129),
                _ => {}
            }
            taker.recover_lightning_swaps().unwrap();
            assert_eq!(spends(&chain, second.outpoint), 1, "{}", case);
        }
    }

    /// A reorg returns hop 1's funding to the mempool, after maker 1 paid,
    /// while hop 2 stays confirmed and otherwise claimable. Maker 1 then has
    /// no confirmed HTLC to take with the preimage, so hop 2's first claim is
    /// withheld and its funded record kept, also after a restart, and no
    /// address is taken. Once hop 1 is mined again the existing checks
    /// decide: with hop 2 still in its window the claim goes out; with hop
    /// 2 past it, the claim stays withheld. Before, hop 1 at zero
    /// confirmations read as unspent and the claim went out at once.
    #[test]
    fn unsent_second_hop_claim_is_withheld_while_first_hop_is_unconfirmed() {
        // (tip when hop 1 is mined again, what the existing checks then do)
        for (remined_at, expected) in [
            (102, "awaiting confirmation"),
            (119, "before the maker can refund"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let chain = Arc::new(Mutex::new(Chain::default()));
            let (mut taker, server) = taker_with(dir.path(), &chain);
            let (first, second, in_key, out_key) = unsent_route(&taker, &chain, true, 100);
            // Hop 1 back in the mempool; hop 2 has 2 of its 30 at tip 101.
            chain.lock().unwrap().set(&first.funding, Some(0));
            chain.lock().unwrap().csv_tip = Some(101);
            let index = external_index(&taker);

            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert_eq!(spends(&chain, second.outpoint), 0, "{:?}", outcomes);
            assert!(
                outcome(&outcomes, &out_key).contains("claim withheld: first hop unconfirmed"),
                "{:?}",
                outcomes
            );
            assert_eq!(on_disk(dir.path(), &out_key), Some(funded(&second)));
            assert!(on_disk(dir.path(), &in_key).is_some());
            // One address, for our refund of hop 1, saved with its record;
            // none for hop 2.
            assert_eq!(external_index(&taker), index + 1);

            // Restart from the wallet on disk.
            drop(taker);
            let wallet = Wallet::load_or_init(
                &dir.path().join("wallet"),
                AnyBlockchain::Electrum(
                    Electrum::new(&ElectrumConfig {
                        url: server.url.clone(),
                        max_retries: 0,
                        ..Default::default()
                    })
                    .unwrap(),
                ),
                Some("test-password".into()),
            )
            .unwrap();
            let mut taker = Taker::for_test(wallet, dir.path());
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert_eq!(spends(&chain, second.outpoint), 0, "{:?}", outcomes);
            assert!(
                outcome(&outcomes, &out_key).contains("claim withheld: first hop unconfirmed"),
                "{:?}",
                outcomes
            );
            assert_eq!(on_disk(dir.path(), &out_key), Some(funded(&second)));
            assert_eq!(external_index(&taker), index + 1);

            // Hop 1 is mined again, 1 confirmation at `remined_at`.
            chain.lock().unwrap().set(&first.funding, Some(remined_at));
            chain.lock().unwrap().csv_tip = Some(remined_at);
            connect(&taker, &server, remined_at);
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert!(
                outcome(&outcomes, &out_key).contains(expected),
                "{}: {:?}",
                remined_at,
                outcomes
            );
            let claimed = expected == "awaiting confirmation";
            assert_eq!(
                spends(&chain, second.outpoint),
                claimed as usize,
                "{}: {:?}",
                remined_at,
                outcomes
            );
            if !claimed {
                assert_eq!(on_disk(dir.path(), &out_key), Some(funded(&second)));
            }
        }
    }

    /// A routed second hop with no outpoint, whose first hop's funding is
    /// back in the mempool: the record is kept and maker 2 is not asked.
    /// Once hop 1 is mined again, maker 2 is asked as before. Before, hop 1
    /// at zero confirmations read as unspent and maker 2 was asked at once.
    #[test]
    fn second_hop_is_not_resumed_while_first_hop_is_unconfirmed() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let first = swap_out("unused:1");
        let mut second = swap_out("unused:1");
        let unknown = LightningMakerMessage::Reject(LnReject {
            swap_id: second.id.clone(),
            reason: "unknown swap".into(),
        });
        let (maker, asked) = counting_maker(&second.id, unknown);
        second.record.resume.as_mut().unwrap().maker = maker;
        let (in_key, out_key) = (format!("{}-in", first.id), format!("{}-out", first.id));
        chain.lock().unwrap().set(&first.funding, Some(0));
        chain.lock().unwrap().csv_tip = Some(101);
        let (mut taker, server) = taker_with(dir.path(), &chain);
        taker
            .save_pending_swap(&in_key, first_hop_record(&first))
            .unwrap();
        taker
            .save_pending_swap(&out_key, second.record.clone())
            .unwrap();

        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcome(&outcomes, &out_key).ends_with(": first hop unconfirmed; kept"),
            "{:?}",
            outcomes
        );
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        assert_eq!(on_disk(dir.path(), &out_key), Some(second.record.clone()));

        // Hop 1 is mined again.
        chain.lock().unwrap().set(&first.funding, Some(102));
        chain.lock().unwrap().csv_tip = Some(102);
        connect(&taker, &server, 102);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcome(&outcomes, &out_key).contains("funding not recovered yet"),
            "{:?}",
            outcomes
        );
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(on_disk(dir.path(), &out_key), Some(second.record.clone()));
    }

    /// The route agreed 3 confirmations per HTLC. A reorg leaves hop 1 mined
    /// again with 1 while hop 2 has its 3 and is otherwise claimable. The
    /// live swap claims hop 2 only once hop 1 has the agreed 3, and maker 1
    /// pays only then, so hop 2's first claim is withheld and its funded
    /// record kept. Once hop 1 has 3 again, the claim goes out. Before, any
    /// mined hop 1 read as unspent and the claim went out at once.
    #[test]
    fn unsent_second_hop_claim_is_withheld_while_first_hop_is_short_of_agreed_confirmations() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        let (first, mut second, in_key, out_key) = unsent_route(&taker, &chain, true, 100);
        second.record.resume.as_mut().unwrap().min_confirmations = 3;
        taker.save_pending_swap(&out_key, funded(&second)).unwrap();
        // Hop 1 mined again at 102: 1 of 3 at tip 102; hop 2 has 3.
        chain.lock().unwrap().set(&first.funding, Some(102));
        chain.lock().unwrap().csv_tip = Some(102);
        connect(&taker, &server, 102);
        let index = external_index(&taker);

        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert_eq!(spends(&chain, second.outpoint), 0, "{:?}", outcomes);
        assert!(
            outcome(&outcomes, &out_key)
                .contains("claim withheld: first hop short of the agreed confirmations"),
            "{:?}",
            outcomes
        );
        assert_eq!(on_disk(dir.path(), &out_key), Some(funded(&second)));
        assert!(on_disk(dir.path(), &in_key).is_some());
        // One address, for our refund of hop 1; none for hop 2.
        assert_eq!(external_index(&taker), index + 1);

        // Hop 1 has its 3 at tip 104.
        chain.lock().unwrap().csv_tip = Some(104);
        connect(&taker, &server, 104);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcome(&outcomes, &out_key).contains("awaiting confirmation"),
            "{:?}",
            outcomes
        );
        assert_eq!(spends(&chain, second.outpoint), 1, "{:?}", outcomes);
    }

    /// A routed second hop with no outpoint, on a route that agreed 3
    /// confirmations, whose first hop has 1: the record is kept and maker 2
    /// is not asked. Once hop 1 has 3, maker 2 is asked as before.
    #[test]
    fn second_hop_is_not_resumed_while_first_hop_is_short_of_agreed_confirmations() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let first = swap_out("unused:1");
        let mut second = swap_out("unused:1");
        let unknown = LightningMakerMessage::Reject(LnReject {
            swap_id: second.id.clone(),
            reason: "unknown swap".into(),
        });
        let (maker, asked) = counting_maker(&second.id, unknown);
        let resume = second.record.resume.as_mut().unwrap();
        resume.maker = maker;
        resume.min_confirmations = 3;
        let (in_key, out_key) = (format!("{}-in", first.id), format!("{}-out", first.id));
        chain.lock().unwrap().set(&first.funding, Some(102));
        chain.lock().unwrap().csv_tip = Some(102);
        let (mut taker, server) = taker_with(dir.path(), &chain);
        connect(&taker, &server, 102);
        taker
            .save_pending_swap(&in_key, first_hop_record(&first))
            .unwrap();
        taker
            .save_pending_swap(&out_key, second.record.clone())
            .unwrap();

        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcome(&outcomes, &out_key)
                .ends_with(": first hop short of the agreed confirmations; kept"),
            "{:?}",
            outcomes
        );
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        assert_eq!(on_disk(dir.path(), &out_key), Some(second.record.clone()));

        // Hop 1 has its 3 at tip 104.
        chain.lock().unwrap().csv_tip = Some(104);
        connect(&taker, &server, 104);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcome(&outcomes, &out_key).contains("funding not recovered yet"),
            "{:?}",
            outcomes
        );
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(on_disk(dir.path(), &out_key), Some(second.record.clone()));
    }

    /// A record goes only once its spend is 6 deep: our swap-out claim, or
    /// our swap-in refund, is mined, and the record is kept at 1 and, after
    /// a restart, at 5 confirmations. At 6 a failed lookup still keeps it,
    /// and it goes once the lookup works. Before, it went at the first
    /// confirmation.
    #[test]
    fn record_is_kept_until_its_spend_is_deep_enough() {
        for swap_in in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let chain = Arc::new(Mutex::new(Chain::default()));
            let swap = swap_out("unused:1");
            // A swap-out claims within its window; a swap-in refunds once
            // its CSV allows.
            let (saved, funded_at) = if swap_in {
                (first_hop_record(&swap), 70)
            } else {
                (funded(&swap), 100)
            };
            chain.lock().unwrap().set(&swap.funding, Some(funded_at));
            chain.lock().unwrap().csv_tip = Some(101);
            let (mut taker, server) = taker_with(dir.path(), &chain);
            taker.save_pending_swap(&swap.id, saved.clone()).unwrap();
            taker.recover_lightning_swaps().unwrap();
            assert_eq!(spends(&chain, swap.outpoint), 1, "swap-in {}", swap_in);
            let spend = chain.lock().unwrap().broadcasts[0].clone();

            // Mined at 102: 1 of 6.
            chain.lock().unwrap().set(&spend, Some(102));
            connect(&taker, &server, 102);
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert!(
                outcome(&outcomes, &swap.id).contains("spend has 1 of the 6 confirmations"),
                "swap-in {}: {:?}",
                swap_in,
                outcomes
            );
            assert!(
                on_disk(dir.path(), &swap.id).is_some(),
                "swap-in {}",
                swap_in
            );

            // Restarted at 106: 5 of 6.
            drop(taker);
            let mut taker = restarted(dir.path(), &server);
            connect(&taker, &server, 106);
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert!(
                outcome(&outcomes, &swap.id).contains("spend has 5 of the 6 confirmations"),
                "swap-in {}: {:?}",
                swap_in,
                outcomes
            );
            assert!(
                on_disk(dir.path(), &swap.id).is_some(),
                "swap-in {}",
                swap_in
            );

            // At 107, 6 of 6, but the spend cannot be read: kept.
            connect(&taker, &server, 107);
            chain.lock().unwrap().failing = vec![spend.compute_txid().to_string()];
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert!(
                outcome(&outcomes, &swap.id).contains("spend status unknown"),
                "swap-in {}: {:?}",
                swap_in,
                outcomes
            );
            assert!(
                on_disk(dir.path(), &swap.id).is_some(),
                "swap-in {}",
                swap_in
            );

            // Read again: it goes.
            chain.lock().unwrap().failing.clear();
            connect(&taker, &server, 107);
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert_eq!(
                outcomes,
                [format!("{}: already resolved on-chain", swap.id)],
                "swap-in {}",
                swap_in
            );
            assert!(
                on_disk(dir.path(), &swap.id).is_none(),
                "swap-in {}",
                swap_in
            );
        }
    }

    /// Our claim is mined, then reorged out at 3 confirmations and evicted,
    /// before the record goes. The kept record sends the same claim again,
    /// also after a restart, and goes once that claim is 6 deep. Before, the
    /// record went at the first confirmation, and after the reorg nothing
    /// held the key that claims the funding.
    #[test]
    fn claim_reorged_out_before_cleanup_is_sent_again() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        chain.lock().unwrap().set(&swap.funding, Some(100));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        taker.save_pending_swap(&swap.id, funded(&swap)).unwrap();
        taker.recover_lightning_swaps().unwrap();
        let claim = chain.lock().unwrap().broadcasts[0].clone();

        for tip in [102, 104] {
            chain.lock().unwrap().set(&claim, Some(102));
            connect(&taker, &server, tip);
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert!(
                on_disk(dir.path(), &swap.id).is_some(),
                "{}: {:?}",
                tip,
                outcomes
            );
        }

        // Reorged out and evicted: the funding is unspent again.
        chain.lock().unwrap().set(&claim, None);
        drop(taker);
        let mut taker = restarted(dir.path(), &server);
        connect(&taker, &server, 105);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcome(&outcomes, &swap.id).contains("awaiting confirmation"),
            "{:?}",
            outcomes
        );
        assert_eq!(chain.lock().unwrap().broadcasts.last(), Some(&claim));

        // Mined again at 106, and 6 deep at 111.
        chain.lock().unwrap().set(&claim, Some(106));
        connect(&taker, &server, 111);
        taker.recover_lightning_swaps().unwrap();
        assert!(on_disk(dir.path(), &swap.id).is_none());
    }

    /// A kept record needs no save while its spend deepens, so passes with
    /// an unwritable wallet still keep it. The removal at 6 confirmations
    /// fails with the wallet and leaves the record on disk; a restart from
    /// that file removes it.
    #[test]
    fn record_removal_survives_a_failed_save() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let swap = swap_out("unused:1");
        chain.lock().unwrap().set(&swap.funding, Some(100));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        taker.save_pending_swap(&swap.id, funded(&swap)).unwrap();
        taker.recover_lightning_swaps().unwrap();
        let claim = chain.lock().unwrap().broadcasts[0].clone();
        chain.lock().unwrap().set(&claim, Some(102));

        let path = dir.path().join("wallet");
        let aside = dir.path().join("wallet-aside");
        std::fs::rename(&path, &aside).unwrap();
        std::fs::create_dir(&path).unwrap();
        connect(&taker, &server, 104);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(
            outcome(&outcomes, &swap.id).contains("spend has 3 of the 6 confirmations"),
            "{:?}",
            outcomes
        );
        connect(&taker, &server, 107);
        assert!(taker.recover_lightning_swaps().is_err());
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&aside, &path).unwrap();
        assert_eq!(
            on_disk(dir.path(), &swap.id).unwrap().outpoint,
            Some(swap.outpoint)
        );

        // The process stops before any later save, as a crash would leave it.
        let on_failure = std::fs::read(&path).unwrap();
        drop(taker);
        std::fs::write(&path, on_failure).unwrap();
        let mut taker = restarted(dir.path(), &server);
        connect(&taker, &server, 107);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert_eq!(
            outcomes,
            [format!("{}: already resolved on-chain", swap.id)]
        );
        assert!(on_disk(dir.path(), &swap.id).is_none());
    }

    /// Our refund of hop 1 is mined while hop 2 is unclaimed, funded or not.
    /// Hop 1's record is kept until the refund is 6 deep, and hop 2's with
    /// it: a funded hop 2 stays withheld, and one with no outpoint is kept,
    /// not forgotten, and maker 2 is not asked. A reorg drops the refund at
    /// 3 confirmations and it is evicted: the kept record sends it again.
    /// Once it is 6 deep, hop 1's record goes, and on the next pass a hop 2
    /// with no outpoint goes too. Before, both went at the refund's first
    /// confirmation, and after the reorg nothing held our refund key.
    #[test]
    fn first_hop_refund_is_kept_with_hop_two_until_deep_enough() {
        for hop2_funded in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let chain = Arc::new(Mutex::new(Chain::default()));
            let first = swap_out("unused:1");
            let mut second = swap_out("unused:1");
            let (maker, asked) = counting_maker(&second.id, funded_reply(&second));
            second.record.resume.as_mut().unwrap().maker = maker;
            let (in_key, out_key) = (format!("{}-in", first.id), format!("{}-out", first.id));
            let hop2 = if hop2_funded {
                funded(&second)
            } else {
                second.record.clone()
            };
            // Hop 1 is past its CSV of 30 at tip 130.
            chain.lock().unwrap().set(&first.funding, Some(100));
            chain.lock().unwrap().set(&second.funding, Some(100));
            chain.lock().unwrap().csv_tip = Some(130);
            let (mut taker, server) = taker_with(dir.path(), &chain);
            connect(&taker, &server, 130);
            taker
                .save_pending_swap(&in_key, first_hop_record(&first))
                .unwrap();
            taker.save_pending_swap(&out_key, hop2.clone()).unwrap();
            let pass = |taker: &mut Taker, tip: u64, case: &str| {
                connect(taker, &server, tip);
                let outcomes = taker.recover_lightning_swaps().unwrap();
                assert_eq!(spends(&chain, second.outpoint), 0, "{case}: {outcomes:?}");
                assert_eq!(asked.load(Ordering::SeqCst), 0, "{case}: {outcomes:?}");
                outcomes
            };

            let outcomes = pass(&mut taker, 130, "refund sent");
            let refund = chain.lock().unwrap().broadcasts.last().unwrap().clone();
            assert_eq!(
                refund.input[0].previous_output, first.outpoint,
                "{outcomes:?}"
            );

            for (tip, case) in [(131, "1 of the 6"), (133, "3 of the 6")] {
                chain.lock().unwrap().set(&refund, Some(131));
                let outcomes = pass(&mut taker, tip, case);
                assert!(
                    outcome(&outcomes, &in_key).contains(&format!("spend has {case}")),
                    "{:?}",
                    outcomes
                );
                assert!(on_disk(dir.path(), &in_key).is_some(), "{}", case);
                assert_eq!(on_disk(dir.path(), &out_key), Some(hop2.clone()), "{case}");
            }

            // Reorged out and evicted: the kept record refunds again.
            chain.lock().unwrap().set(&refund, None);
            pass(&mut taker, 134, "refund reorged out");
            assert_eq!(chain.lock().unwrap().broadcasts.last(), Some(&refund));
            assert_eq!(on_disk(dir.path(), &out_key), Some(hop2.clone()));

            // Mined again at 135, 6 deep at 140: hop 1's record goes.
            chain.lock().unwrap().set(&refund, Some(135));
            pass(&mut taker, 140, "6 of 6");
            assert!(on_disk(dir.path(), &in_key).is_none());
            let outcomes = pass(&mut taker, 140, "hop 1 gone");
            if hop2_funded {
                assert!(
                    outcome(&outcomes, &out_key).contains("claim withheld"),
                    "{:?}",
                    outcomes
                );
                assert_eq!(on_disk(dir.path(), &out_key), Some(hop2.clone()));
            } else {
                assert!(
                    outcome(&outcomes, &out_key).ends_with("first hop already resolved; forgotten"),
                    "{:?}",
                    outcomes
                );
                assert!(on_disk(dir.path(), &out_key).is_none());
            }
        }
    }

    /// On Bitcoin Core 22 and 23, which lack `gettxspendingprevout`, and on
    /// later versions, our mined refund of hop 1 keeps hop 1's record at 5
    /// confirmations, while a block cannot be read, and while a block lands
    /// mid-scan. At 6 the record goes, and hop 2, kept with no outpoint, goes
    /// on the next pass. No pass asks Core for mempool spends.
    #[test]
    fn confirmed_spend_cleanup_needs_no_mempool_lookup_on_core() {
        use crate::{
            wallet::blockchain::{CoreRPC, CoreRpcConfig},
            watch_tower::watcher::tests::{mock_core_rpc, Node},
        };
        use std::sync::atomic::AtomicBool;

        for core_22 in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (mut taker, _server) =
                taker_with(dir.path(), &Arc::new(Mutex::new(Chain::default())));
            let (first, second) = (swap_out("unused:1"), swap_out("unused:1"));
            let (in_key, out_key) = (format!("{}-in", first.id), format!("{}-out", first.id));
            taker
                .save_pending_swap(&in_key, first_hop_record(&first))
                .unwrap();
            taker
                .save_pending_swap(&out_key, second.record.clone())
                .unwrap();
            // The refund was sent, so its payout script is saved.
            payout_script(&mut taker.write_wallet().unwrap(), &in_key).unwrap();
            let mut refund = funding_paying(ScriptBuf::new(), Amount::from_sat(1_000));
            refund.input[0].previous_output = first.outpoint;

            // Hop 1 funded at 1, refunded at 2; tip 6 gives 5 confirmations.
            let node = Arc::new(Mutex::new(Node::default()));
            {
                let mut node = node.lock().unwrap();
                node.mine(vec![]);
                node.mine(vec![first.funding.clone()]);
                node.mine(vec![refund]);
                for _ in 0..4 {
                    node.mine(vec![]);
                }
            }
            let (fail_blocks, mine_mid_scan) = (
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
            );
            let (url, calls) = {
                let (node, fail_blocks, mine_mid_scan) =
                    (node.clone(), fail_blocks.clone(), mine_mid_scan.clone());
                mock_core_rpc(move |method, params| {
                    let mut node = node.lock().unwrap();
                    match method {
                        // The trailing best-effort wallet sync exits at its
                        // version check.
                        "getnetworkinfo" => Ok(json!({ "version": 210100 })),
                        "gettxspendingprevout" if core_22 => {
                            Err(json!({ "code": -32601, "message": "Method not found" }))
                        }
                        "getblockchaininfo" => {
                            let blocks = node.answer("getblockcount", &json!([]))?;
                            let hash = node.answer("getblockhash", &json!([blocks]))?;
                            Ok(json!({
                                "chain": "regtest", "blocks": blocks, "headers": blocks,
                                "bestblockhash": hash, "difficulty": 1.0, "mediantime": 0,
                                "verificationprogress": 1.0, "initialblockdownload": false,
                                "chainwork": "00", "size_on_disk": 0, "pruned": false,
                                "warnings": ""
                            }))
                        }
                        "getblock" if fail_blocks.load(Ordering::SeqCst) => {
                            Err(json!({ "code": -1, "message": "block unavailable" }))
                        }
                        "getblock" if mine_mid_scan.swap(false, Ordering::SeqCst) => {
                            let block = node.answer(method, params);
                            node.mine(vec![]);
                            block
                        }
                        _ => node.answer(method, params),
                    }
                })
            };
            taker.write_wallet().unwrap().blockchain = AnyBlockchain::CoreRPC(
                CoreRPC::new(&CoreRpcConfig {
                    url,
                    ..Default::default()
                })
                .unwrap(),
            );
            let pass = |taker: &mut Taker, case: &str| {
                let outcomes = taker.recover_lightning_swaps().unwrap();
                assert!(
                    on_disk(dir.path(), &out_key).is_some() || case == "hop 1 gone",
                    "core 22 {}, {}: {:?}",
                    core_22,
                    case,
                    outcomes
                );
                outcomes
            };

            let outcomes = pass(&mut taker, "5 of 6");
            assert!(
                outcome(&outcomes, &in_key).contains("spend has 5 of the 6 confirmations"),
                "core 22 {}: {:?}",
                core_22,
                outcomes
            );
            assert!(
                outcome(&outcomes, &out_key).contains("first hop already resolved"),
                "core 22 {}: {:?}",
                core_22,
                outcomes
            );
            assert!(on_disk(dir.path(), &in_key).is_some());

            // 6 deep, but a block cannot be read, then a block lands while
            // the refund is looked for: kept both times.
            node.lock().unwrap().mine(vec![]);
            for (flag, reason) in [
                (&fail_blocks, "block unavailable"),
                (&mine_mid_scan, "the chain changed"),
            ] {
                flag.store(true, Ordering::SeqCst);
                let outcomes = pass(&mut taker, reason);
                fail_blocks.store(false, Ordering::SeqCst);
                assert!(
                    outcome(&outcomes, &in_key).contains("spend status unknown")
                        && outcome(&outcomes, &in_key).contains(reason),
                    "core 22 {}: {:?}",
                    core_22,
                    outcomes
                );
                assert!(on_disk(dir.path(), &in_key).is_some(), "{}", reason);
            }

            let outcomes = pass(&mut taker, "6 of 6");
            assert!(
                outcome(&outcomes, &in_key).ends_with("already resolved on-chain"),
                "core 22 {}: {:?}",
                core_22,
                outcomes
            );
            assert!(on_disk(dir.path(), &in_key).is_none());
            let outcomes = pass(&mut taker, "hop 1 gone");
            assert!(
                outcome(&outcomes, &out_key).ends_with("first hop already resolved; forgotten"),
                "core 22 {}: {:?}",
                core_22,
                outcomes
            );
            assert!(on_disk(dir.path(), &out_key).is_none());
            let calls = calls.lock().unwrap();
            assert!(calls.iter().any(|call| call == "getblock"), "{:?}", calls);
            assert!(
                !calls.iter().any(|call| call == "gettxspendingprevout"),
                "core 22 {}: {:?}",
                core_22,
                calls
            );
        }
    }

    /// Hop 2's first claim is withheld, and its funded record kept, while
    /// hop 1's state is not settled from one view of the chain: hop 1's
    /// history cannot be read; a block replaces the tip at the same height
    /// while hop 1 is read; or hop 1 cannot be read at the final check, after
    /// the first check passed. Once a stable view shows hop 1 funded, unspent
    /// and its refund not yet valid, the claim goes out.
    #[test]
    fn unsent_second_hop_claim_is_withheld_while_first_hop_is_unknown() {
        for case in [
            "history unreadable",
            "tip replaced",
            "unreadable at the final check",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let chain = Arc::new(Mutex::new(Chain::default()));
            let (mut taker, server) = taker_with(dir.path(), &chain);
            let server = Arc::new(server);
            let (first, second, _, out_key) = unsent_route(&taker, &chain, true, 100);
            let first_txid = first.outpoint.txid;
            let mut replacement =
                bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
            replacement.nonce += 1;
            let hook: AfterHistory = {
                let server = server.clone();
                match case {
                    "tip replaced" => {
                        Box::new(move |_: &mut Chain| server.set_tip(101, &replacement))
                    }
                    _ => Box::new(move |chain: &mut Chain| {
                        chain.failing = vec![first_txid.to_string()]
                    }),
                }
            };
            {
                let mut chain = chain.lock().unwrap();
                match case {
                    "history unreadable" => {
                        chain.failing = vec![scripthash(&first.funding.output[0].script_pubkey)]
                    }
                    // Each check reads hop 2's funding once: the first
                    // passes, the hook runs in the final one.
                    "unreadable at the final check" => chain.after_tx_get.extend([
                        (
                            second.outpoint.txid,
                            Box::new(|_: &mut Chain| {}) as AfterHistory,
                        ),
                        (second.outpoint.txid, hook),
                    ]),
                    _ => chain.after_tx_get.push((first_txid, hook)),
                }
            }

            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert_eq!(
                spends(&chain, second.outpoint),
                0,
                "{}: {:?}",
                case,
                outcomes
            );
            assert!(chain.lock().unwrap().after_tx_get.is_empty(), "{}", case);
            assert!(
                outcome(&outcomes, &out_key).contains("claim withheld"),
                "{}: {:?}",
                case,
                outcomes
            );
            assert_eq!(
                on_disk(dir.path(), &out_key),
                Some(funded(&second)),
                "{}",
                case
            );

            chain.lock().unwrap().failing.clear();
            connect(&taker, &server, 101);
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert_eq!(
                spends(&chain, second.outpoint),
                1,
                "{}: {:?}",
                case,
                outcomes
            );
        }
    }

    /// The tip cannot be read after hop 1 was, so hop 1's state is not known
    /// to come from one chain: the first-claim check withholds hop 2's claim.
    /// Checked at the gate: a recovery pass keeps retrying its closing sync
    /// while the tip stays unreadable.
    #[test]
    fn unsent_second_hop_claim_is_withheld_when_the_tip_is_lost_after_first_hop() {
        const TIP: &str = "blockchain.headers.subscribe";
        for case in ["stable", "tip lost"] {
            let dir = tempfile::tempdir().unwrap();
            let chain = Arc::new(Mutex::new(Chain::default()));
            let (taker, server) = taker_with(dir.path(), &chain);
            let server = Arc::new(server);
            let (first, second, in_key, out_key) = unsent_route(&taker, &chain, true, 100);
            if case == "tip lost" {
                let server = server.clone();
                chain.lock().unwrap().after_tx_get.push((
                    first.outpoint.txid,
                    Box::new(move |_: &mut Chain| server.drop_requests_for(Some(TIP))),
                ));
            }
            let records = [
                (in_key, first_hop_record(&first)),
                (out_key.clone(), funded(&second)),
            ];
            let withheld = first_claim_withheld(
                &taker.read_wallet().unwrap().blockchain,
                second.record.resume.as_ref().unwrap(),
                second.record.locktime,
                &second.outpoint.txid,
                |chain| {
                    let agreed = second.record.resume.as_ref().unwrap().min_confirmations;
                    let first_hop = |hop: &LnPendingSwap| first_hop_state(chain, hop, agreed).ok();
                    first_hop_hold(&out_key, &records, first_hop).map(|(why, _)| why)
                },
            );
            server.drop_requests_for(None);
            // Hop 1 was read in both cases.
            assert!(chain.lock().unwrap().after_tx_get.is_empty(), "{}", case);
            match case {
                "stable" => assert_eq!(withheld, None),
                _ => assert!(
                    withheld
                        .as_deref()
                        .is_some_and(|why| why.starts_with("claim withheld")),
                    "{:?}",
                    withheld
                ),
            }
        }
    }

    /// Records are visited in no fixed order. Our refund of hop 1 is 6 deep
    /// and its record is still here when the pass starts: hop 2's first
    /// claim is withheld whether hop 1 is visited first, and its record
    /// dropped, or after hop 2.
    #[test]
    fn unsent_second_hop_claim_does_not_depend_on_record_order() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let (mut taker, server) = taker_with(dir.path(), &chain);
        let (first, second, in_key, out_key) = unsent_route(&taker, &chain, true, 100);
        chain
            .lock()
            .unwrap()
            .set(&spending(first.outpoint), Some(101));
        connect(&taker, &server, 106);
        let records = [
            (in_key.clone(), first_hop_record(&first)),
            (out_key.clone(), funded(&second)),
        ];
        let (mut hop1_first, mut hop2_first) = (false, false);
        for _ in 0..64 {
            // A new map, with its own iteration order.
            taker.write_wallet().unwrap().store.ln_pending_swaps =
                records.iter().cloned().collect();
            let outcomes = taker.recover_lightning_swaps().unwrap();
            assert_eq!(spends(&chain, second.outpoint), 0, "{:?}", outcomes);
            assert!(
                outcome(&outcomes, &out_key).contains("claim withheld: first hop already resolved"),
                "{:?}",
                outcomes
            );
            assert_eq!(record(&taker, &out_key), Some(funded(&second)));
            assert!(record(&taker, &in_key).is_none());
            if outcomes[0].starts_with(&format!("{in_key}: ")) {
                hop1_first = true;
            } else {
                hop2_first = true;
            }
            if hop1_first && hop2_first {
                break;
            }
        }
        assert!(hop1_first && hop2_first);
    }

    /// A first claim is withheld after this pass saved its payout script,
    /// and the save that takes the script back off the record fails. The
    /// pass fails rather than carrying on, nothing is broadcast, and the
    /// record in memory still has no script, so this process keeps checking
    /// the funding before a first claim. The file keeps the funding and key,
    /// and the script from the last save that succeeded: a process reading
    /// it later takes that claim as possibly sent, which is the separately
    /// deferred ambiguity of a saved script.
    #[test]
    fn failed_save_after_a_withheld_first_claim_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let (mut taker, server, chain, swap, parent) = resumed_swap_out(dir.path(), 3, 99, 101);
        let mut replacement = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
        replacement.nonce += 1;
        let path = dir.path().join("wallet");
        let aside = dir.path().join("wallet-aside");
        // After the funding passed its checks: a reorg to 2 of 3.
        let reorg = {
            let (server, funding) = (server.clone(), swap.funding.clone());
            move |chain: &mut Chain| {
                chain.set(&funding, Some(100));
                server.set_tip(101, &replacement);
            }
        };
        // At the next read of the funding, once its outpoint and payout
        // script are saved: no save succeeds from here.
        let disk_fails = {
            let (path, aside) = (path.clone(), aside.clone());
            move |_: &mut Chain| {
                std::fs::rename(&path, &aside).unwrap();
                std::fs::create_dir(&path).unwrap();
            }
        };
        {
            let mut chain = chain.lock().unwrap();
            chain.after_tx_get.push((parent, Box::new(reorg)));
            chain
                .after_tx_get
                .push((swap.outpoint.txid, Box::new(disk_fails)));
        }

        let result = taker.recover_lightning_swaps();
        assert_eq!(spends(&chain, swap.outpoint), 0, "{:?}", result);
        assert!(result.is_err(), "{:?}", result);
        assert!(chain.lock().unwrap().after_tx_get.is_empty());
        assert_eq!(record(&taker, &swap.id), Some(funded(&swap)));

        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&aside, &path).unwrap();
        let stored = on_disk(dir.path(), &swap.id).unwrap();
        assert!(stored.payout_script.is_some());
        assert_eq!(
            LnPendingSwap {
                payout_script: None,
                ..stored
            },
            funded(&swap)
        );

        // Still 2 of 3: this process withholds the claim again.
        connect(&taker, &server, 101);
        let outcomes = taker.recover_lightning_swaps().unwrap();
        assert!(outcomes[0].contains("claim withheld"), "{:?}", outcomes);
        assert_eq!(spends(&chain, swap.outpoint), 0);
    }
}
