//! Smoke test for [`openswap::lightning::LdkServerBackend`] against a live
//! LDK Server instance on regtest.
//!
//! Usage:
//! ```bash
//! cargo run --example ldk_smoke --features lightning -- <ldk-server-data-dir>
//! ```
//!
//! The data dir is the ldk-server `storage.disk.dir_path`; the example reads
//! `tls.crt` and `regtest/api_key` from it. Optionally set `SMOKE_SEND_ADDR`
//! to also exercise `send_onchain` (requires a funded node).

use std::{env, path::PathBuf, time::Duration};

use openswap::lightning::{
    InvoiceParams, LdkServerBackend, LightningBackend, LightningConfig, Preimage,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = PathBuf::from(
        env::args()
            .nth(1)
            .expect("usage: ldk_smoke <ldk-server-data-dir>"),
    );

    // The api_key file holds 32 raw bytes; the server derives the actual key
    // as their lower-hex encoding.
    let api_key = {
        use bitcoin::hashes::hex::DisplayHex;
        std::fs::read(data_dir.join("regtest/api_key"))?.to_lower_hex_string()
    };
    let config = LightningConfig {
        base_url: "127.0.0.1:3536".to_string(),
        api_key,
        tls_cert_path: Some(data_dir.join("tls.crt")),
        timeout_secs: 10,
        network: bitcoin::Network::Regtest,
    };

    println!("== connecting to {} ==", config.base_url);
    let backend = LdkServerBackend::new(&config)?;

    // 1. Node info
    let info = backend.node_info()?;
    println!(
        "node_info: node_id={} height={} hash={}",
        info.node_id, info.block_height, info.block_hash
    );

    // 2. Balances
    let balances = backend.balances()?;
    println!("balances: {balances:?}");

    // 3. Channels (expected empty on a fresh node)
    let channels = backend.list_channels()?;
    println!("list_channels: {} channel(s)", channels.len());
    for ch in &channels {
        println!("  {ch:?}");
    }

    // 4. On-chain deposit address
    let address = backend.new_onchain_address()?;
    println!("new_onchain_address: {address}");

    // 5. Regular BOLT11 invoice
    let invoice = backend.create_invoice(InvoiceParams {
        amount_msat: Some(25_000_000), // 25k sats
        description: "coinswap smoke test".to_string(),
        expiry_secs: 600,
        min_final_cltv_expiry_delta: None,
    })?;
    println!(
        "create_invoice: hash={} invoice={}...",
        invoice.payment_hash,
        &invoice.invoice[..60.min(invoice.invoice.len())]
    );

    // 6. Hold invoice for an externally supplied hash (the Track 2/3 primitive)
    // Unique per run: a node rejects a payment hash it has already seen, so a
    // fixed preimage would make this example work exactly once per data dir.
    let preimage = {
        let mut bytes = [0x42u8; 32];
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after unix epoch")
            .as_nanos();
        bytes[..16].copy_from_slice(&nanos.to_le_bytes());
        Preimage(bytes)
    };
    let payment_hash = preimage.payment_hash();
    // A swap-out maker settles only after reading the preimage off the
    // taker's on-chain claim, so the hold has to outlast the funding
    // confirming and the claim after it. Ask for a window that wide and
    // check the invoice actually commits to it: a backend that silently
    // ignored the request would hand back an invoice whose HTLC fails back
    // long before a swap could complete.
    const HOLD_DELTA: u16 = 43;
    let hold = backend.create_hold_invoice(
        payment_hash,
        InvoiceParams {
            amount_msat: Some(50_000_000),
            description: "coinswap hold invoice".to_string(),
            expiry_secs: 600,
            min_final_cltv_expiry_delta: Some(HOLD_DELTA),
        },
    )?;
    assert_eq!(
        hold.payment_hash, payment_hash,
        "server must commit to our externally supplied hash"
    );
    // Read it back through the same verification the swap code uses, rather
    // than trusting the backend's word.
    let verified =
        openswap::lightning::invoice::verify_invoice(&hold.invoice, &payment_hash, 50_000_000)
            .expect("hold invoice must verify");
    println!(
        "hold invoice min_final_cltv_expiry_delta = {} (asked for {})",
        verified.min_final_cltv_expiry_delta, HOLD_DELTA
    );
    assert!(
        verified.min_final_cltv_expiry_delta >= u64::from(HOLD_DELTA),
        "backend ignored the requested hold window: got {}, need at least {}",
        verified.min_final_cltv_expiry_delta,
        HOLD_DELTA
    );
    println!(
        "create_hold_invoice: hash={} invoice={}...",
        hold.payment_hash,
        &hold.invoice[..60.min(hold.invoice.len())]
    );

    // 7. Cancel the held payment (nothing was paid; exercises Bolt11FailForHash)
    match backend.fail_held_payment(payment_hash) {
        Ok(()) => println!("fail_held_payment: ok"),
        Err(e) => println!("fail_held_payment: {e} (kind={})", e.kind()),
    }

    // 8. Optional: on-chain send if funded and target address provided
    if let Ok(addr) = env::var("SMOKE_SEND_ADDR") {
        let addr = addr
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()?
            .assume_checked();
        let txid = backend.send_onchain(&addr, Some(bitcoin::Amount::from_sat(10_000)), None)?;
        println!("send_onchain: txid={txid}");
    } else {
        println!("send_onchain: skipped (set SMOKE_SEND_ADDR to test)");
    }

    // 9. Drain any events the subscription stream picked up
    std::thread::sleep(Duration::from_secs(2));
    let mut count = 0;
    while let Some(event) = backend.poll_event()? {
        println!("event: {event:?}");
        count += 1;
    }
    println!("poll_event: drained {count} event(s)");

    println!("== smoke test passed ==");
    Ok(())
}
