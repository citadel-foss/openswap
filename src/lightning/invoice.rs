//! BOLT11 invoice verification shared by both swap roles.
//!
//! Paying (or accepting) an invoice that does not commit to the swap's own
//! payment hash and amount forfeits atomicity, so both the maker (swap-in:
//! pays the taker's invoice) and the taker (swap-out: pays the maker's
//! invoice) must verify the invoice string itself — never a peer-asserted
//! echo of its fields.
//!
//! An invoice also says how long it stays payable. That matters wherever the
//! swap pays an invoice someone else wrote: an expired one cannot be paid at
//! all, so funding an HTLC against it buys nothing but a refund to wait for.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::{
    hashes::{sha256, Hash},
    Amount, Network,
};

/// Facts extracted from a verified invoice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedInvoice {
    /// The invoice's `min_final_cltv_expiry_delta` — the Lightning claim
    /// window that on-chain locktimes must be measured against.
    pub min_final_cltv_expiry_delta: u64,
    /// When the invoice stops being payable, as a duration since the Unix
    /// epoch. `None` for one whose timestamp plus expiry overflows, which
    /// `lightning-invoice` itself reads as an expiry that never arrives.
    pub expires_at: Option<Duration>,
}

impl VerifiedInvoice {
    /// How much longer the invoice can be paid, measured at `now` (a
    /// duration since the Unix epoch).
    ///
    /// [`Duration::MAX`] for an invoice that never expires, so a caller can
    /// compare this against the window it needs without special-casing one.
    pub fn payable_for(&self, now: Duration) -> Duration {
        match self.expires_at {
            Some(expires_at) => expires_at.saturating_sub(now),
            None => Duration::MAX,
        }
    }
}

/// Now, as the duration since the Unix epoch that [`VerifiedInvoice::payable_for`]
/// measures against.
///
/// A clock set before the epoch answers zero, which reads every invoice as
/// having its whole window left. Nothing here can do better: an invoice
/// carries absolute times, so a wrong clock misreads them whichever way we
/// round.
pub fn unix_now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
}

/// What a block is worth when an invoice's expiry, which is a time, has to be
/// weighed against a confirmation wait, which is a number of blocks.
///
/// Ten minutes is the interval difficulty targets, not one any single block
/// keeps to, so a window sized with it is an estimate — which is why the
/// margin below is added on top rather than relied on to come out of the
/// rounding.
const BLOCK_INTERVAL: Duration = Duration::from_secs(600);

/// Slack added to a funding wait: the negotiation before it, and the
/// payment attempt after it, both take time that the invoice's clock is
/// also running down.
const PAYMENT_MARGIN: Duration = Duration::from_secs(600);

/// The window an invoice must still have left before on-chain funds are
/// committed to paying it: long enough for the funding to reach
/// `min_confirmations`, and for the payment to be attempted after that.
///
/// This is the taker's check rather than the maker's. Both lose something
/// when an invoice expires mid-swap, but only the taker has locked coins
/// behind it, so only the taker needs to refuse before committing them. A
/// maker that has already been handed a funded HTLC refuses on the narrower
/// ground that the invoice cannot be paid at all.
pub fn window_for_confirmations(min_confirmations: u32) -> Duration {
    BLOCK_INTERVAL
        .saturating_mul(min_confirmations.max(1))
        .saturating_add(PAYMENT_MARGIN)
}

/// Whether an invoice written for the `invoice` network can be paid from a
/// wallet on the `wallet` network.
///
/// BOLT11 names a currency rather than a chain, and testnet3 and testnet4
/// share the `tb` prefix: an invoice from a testnet4 node parses as plain
/// testnet, so comparing the two networks outright would refuse every
/// invoice a testnet4 wallet was ever handed. The cost is that the two
/// testnets are not told apart in either direction; on a wrong one the
/// swap funds and then waits out its refund, since no route can be found.
///
/// Mainnet is never conflated with anything, which is what matters for
/// funds. Simnet is a separate matter: `lightning-invoice` maps its `sb`
/// prefix onto regtest before this is ever asked, so a simnet invoice
/// reads as a regtest one whatever this does.
pub fn payable_on(invoice: Network, wallet: Network) -> bool {
    invoice == wallet
        || matches!(
            (invoice, wallet),
            (Network::Testnet, Network::Testnet4) | (Network::Testnet4, Network::Testnet)
        )
}

/// What an invoice asks for, read from the invoice itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvoiceDemands {
    /// The hash the payment, and so the swap, locks on.
    pub payment_hash: sha256::Hash,
    /// The amount the payee asks for.
    pub amount: Amount,
    /// The rest of what [`verify_invoice`] reads.
    pub verified: VerifiedInvoice,
}

/// Reads an invoice the swap did not write.
///
/// [`verify_invoice`] answers "is this the invoice we agreed on?", which
/// needs the hash and amount already in hand. This answers the question that
/// comes before it, for an invoice written by whoever is being paid: what is
/// it asking for? Both read the invoice string itself, never a peer's
/// account of it.
///
/// Refused here rather than later: an invoice for another chain, one naming
/// no amount, which leaves the swap nothing to size itself from, and one
/// naming an amount finer than a satoshi, which an on-chain HTLC cannot pay
/// exactly.
///
/// `network` is the wallet's, and is a parameter rather than a later check
/// so that reading an invoice and establishing it is payable at all are the
/// same step. An invoice for another chain passes every other test a swap
/// makes -- hash, amount, expiry, CLTV -- and fails only when a node is
/// finally asked to pay it, which is after the coins are committed.
pub fn invoice_demands(invoice: &str, network: Network) -> Result<InvoiceDemands, String> {
    let parsed: lightning_invoice::Bolt11Invoice = invoice
        .parse()
        .map_err(|e| format!("invoice does not parse: {e:?}"))?;
    if !payable_on(parsed.network(), network) {
        return Err(format!(
            "invoice is for {}, and this wallet is on {}",
            parsed.network(),
            network
        ));
    }
    let msat = parsed
        .amount_milli_satoshis()
        .ok_or_else(|| "invoice names no amount, so there is nothing to swap for".to_string())?;
    if msat % 1000 != 0 {
        return Err(format!(
            "invoice asks for {msat} msat, which is not a whole number of satoshis; an \
             on-chain swap cannot pay it exactly"
        ));
    }
    let payment_hash = sha256::Hash::from_byte_array(parsed.payment_hash().to_byte_array());
    Ok(InvoiceDemands {
        payment_hash,
        amount: Amount::from_sat(msat / 1000),
        verified: verify_invoice(invoice, &payment_hash, msat)?,
    })
}

/// Parses `invoice` and checks it commits to `payment_hash` and exactly
/// `expected_msat`.
pub fn verify_invoice(
    invoice: &str,
    payment_hash: &sha256::Hash,
    expected_msat: u64,
) -> Result<VerifiedInvoice, String> {
    let parsed: lightning_invoice::Bolt11Invoice = invoice
        .parse()
        .map_err(|e| format!("invoice does not parse: {e:?}"))?;
    if parsed.payment_hash().to_byte_array() != payment_hash.to_byte_array() {
        return Err("invoice payment hash does not match the swap".to_string());
    }
    match parsed.amount_milli_satoshis() {
        Some(msat) if msat == expected_msat => {}
        other => {
            return Err(format!(
                "invoice amount {:?} msat != expected {} msat",
                other, expected_msat
            ))
        }
    }
    Ok(VerifiedInvoice {
        min_final_cltv_expiry_delta: parsed.min_final_cltv_expiry_delta(),
        expires_at: parsed.expires_at(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The window left on an invoice is what callers size their own waits
    /// against, so the two ends of it matter: an invoice already past its
    /// expiry has nothing left, and one whose expiry never arrives must not
    /// read as expired.
    #[test]
    fn the_window_left_on_an_invoice_runs_out_at_its_expiry() {
        let now = Duration::from_secs(1_700_000_000);
        let invoice = |expires_at| VerifiedInvoice {
            min_final_cltv_expiry_delta: 18,
            expires_at,
        };
        assert_eq!(
            invoice(Some(now + Duration::from_secs(600))).payable_for(now),
            Duration::from_secs(600)
        );
        assert_eq!(invoice(Some(now)).payable_for(now), Duration::ZERO);
        assert_eq!(
            invoice(Some(now - Duration::from_secs(1))).payable_for(now),
            Duration::ZERO,
            "an expired invoice has no window left, rather than a huge one"
        );
        assert_eq!(
            invoice(None).payable_for(now),
            Duration::MAX,
            "an expiry that never arrives covers any window a caller asks for"
        );
    }

    /// A real invoice, written by a node, so the reader is tested against
    /// the encoding rather than against a struct literal.
    fn invoice(amount_msat: Option<u64>, expiry_secs: u32) -> String {
        use crate::lightning::{InvoiceParams, LightningBackend, MockLightningBackend};
        MockLightningBackend::new()
            .create_invoice(InvoiceParams {
                amount_msat,
                description: "under test".to_string(),
                expiry_secs,
                min_final_cltv_expiry_delta: None,
            })
            .unwrap()
            .invoice
    }

    /// What `ln-pay` reads off a stranger's invoice before it commits any
    /// coins, and the three shapes it must refuse there rather than later.
    #[test]
    fn an_invoice_is_read_for_what_it_asks_and_whether_it_can_be_paid() {
        let demands = invoice_demands(&invoice(Some(40_000_000), 3600), Network::Regtest)
            .expect("a plain 40,000 sat invoice");
        assert_eq!(demands.amount, Amount::from_sat(40_000));
        assert!(
            demands.verified.expires_at.is_some(),
            "the expiry must come off the invoice, or every window check below reads as infinite"
        );
        let left = demands.verified.payable_for(unix_now());
        assert!(
            left > Duration::from_secs(3000) && left <= Duration::from_secs(3600),
            "an hour's invoice, just written, has about an hour left: {:?}",
            left
        );

        // Another chain's invoice passes every other test a swap makes --
        // hash, amount, expiry, CLTV -- and fails only when a node is
        // finally asked to pay it, which is after the coins are committed.
        let elsewhere = invoice_demands(&invoice(Some(40_000_000), 3600), Network::Bitcoin)
            .expect_err("an invoice for another chain");
        assert!(elsewhere.contains("bitcoin"), "{}", elsewhere);

        // ...but BOLT11 has no testnet4 prefix, so a testnet4 node's invoice
        // parses as plain testnet. Comparing the networks outright would
        // leave a testnet4 wallet unable to pay anything at all.
        assert!(payable_on(Network::Testnet, Network::Testnet4));
        assert!(payable_on(Network::Testnet4, Network::Testnet));
        assert!(payable_on(Network::Regtest, Network::Regtest));
        for (invoice, wallet) in [
            (Network::Signet, Network::Testnet),
            (Network::Regtest, Network::Testnet4),
            (Network::Bitcoin, Network::Testnet),
            (Network::Testnet, Network::Bitcoin),
        ] {
            assert!(
                !payable_on(invoice, wallet),
                "{} must not be payable on {}",
                invoice,
                wallet
            );
        }

        // Nothing to size the swap from.
        let amountless =
            invoice_demands(&invoice(None, 3600), Network::Regtest).expect_err("no amount");
        assert!(amountless.contains("names no amount"), "{}", amountless);

        // An amount an on-chain output cannot pay exactly.
        let fractional = invoice_demands(&invoice(Some(40_000_500), 3600), Network::Regtest)
            .expect_err("half a satoshi");
        assert!(
            fractional.contains("not a whole number of satoshis"),
            "{}",
            fractional
        );

        assert!(invoice_demands("not an invoice", Network::Regtest)
            .expect_err("gibberish")
            .contains("does not parse"));

        // And the expiry the maker refuses on, read from the wire.
        let expired = invoice_demands(&invoice(Some(40_000_000), 0), Network::Regtest)
            .expect("an expired invoice still parses");
        assert!(
            expired.verified.payable_for(unix_now()).is_zero(),
            "an invoice that expired at its own timestamp has no window left"
        );
    }

    /// The window a swap needs from an invoice grows with the
    /// confirmations it waits for, and never collapses to nothing: a
    /// request for zero confirmations still has to pay after the funding
    /// is seen.
    #[test]
    fn the_window_a_swap_needs_covers_its_confirmations_and_the_payment() {
        assert_eq!(window_for_confirmations(1), BLOCK_INTERVAL + PAYMENT_MARGIN);
        assert_eq!(
            window_for_confirmations(0),
            window_for_confirmations(1),
            "a funding still has to be seen before it can be paid against"
        );
        assert_eq!(
            window_for_confirmations(3),
            BLOCK_INTERVAL * 3 + PAYMENT_MARGIN
        );
        assert!(window_for_confirmations(u32::MAX) > window_for_confirmations(6));
    }
}
