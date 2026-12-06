//! Nostr integration for Maker announcements and coordination.
//!
//! This module provides a minimal interface for publishing Maker-related
//! events over the Nostr protocol. It is primarily used to broadcast
//! fidelity bond information and other coordination signals required
//! by the OpenSwap protocol.

#[cfg(not(feature = "integration-test"))]
use std::io;
use std::{
    net::TcpStream,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bitcoin::Network;
use nostr::{
    event::{Event, EventBuilder, Kind, Tag, TagKind, TagStandard},
    key::{Keys, SecretKey},
    message::{ClientMessage, RelayMessage},
    nips::nip19::ToBech32,
    types::Timestamp,
    util::JsonUtil,
};
#[cfg(not(feature = "integration-test"))]
use tungstenite::http::Uri;
use tungstenite::{stream::MaybeTlsStream, Message, WebSocket};

#[cfg(not(feature = "integration-test"))]
use crate::utill::socks5_connect;
use crate::{
    maker::{MakerError, MakerServerConfig},
    protocol::common_messages::FidelityProof,
    utill::ConnectionType,
};

/// Tor circuits to a relay can take minutes to build on a slow network; a
/// shorter bound would fail real connects, not just wedged ones.
#[cfg(not(feature = "integration-test"))]
const NOSTR_SOCKS_TIMEOUT: Duration = Duration::from_secs(300);

/// Longest a relay socket read or write may block.
const NOSTR_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// nostr url for openswap
#[cfg(not(feature = "integration-test"))]
pub const NOSTR_RELAYS: &[&str] = &["wss://nos.lol", "wss://relay.damus.io"];
/// nostr url for openswap
#[cfg(feature = "integration-test")]
pub const NOSTR_RELAYS: &[&str] = &["ws://127.0.0.1:8000"];

/// Returns the OpenSwap Nostr event kind for the given Bitcoin network.
/// v0.2.3 used 37778-37782; new kinds keep it from finding makers it can't talk to.
/// Frozen: content only grows by fields after `txid:vout`.
pub fn swap_kind(network: Network) -> u16 {
    match network {
        Network::Bitcoin => 37790,
        Network::Signet => 37791,
        Network::Regtest => 37792,
        Network::Testnet => 37793,
        Network::Testnet4 => 37794,
    }
}

/// Expiration time for noster event (24 hours)
pub(crate) const EXPIRATION_SECS: u64 = 86400;

/// How a node reaches its Nostr relays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NostrRoute {
    /// Straight to the relay, for clearnet nodes.
    Direct,
    /// Through the local Tor SOCKS proxy.
    Tor {
        /// SOCKS port of the local Tor proxy.
        socks_port: u16,
        /// Tor authentication password, empty for none.
        auth_password: String,
    },
}

impl NostrRoute {
    /// The route a node with `connection_type` uses.
    pub fn for_connection(
        connection_type: ConnectionType,
        socks_port: u16,
        auth_password: &str,
    ) -> Self {
        match connection_type {
            ConnectionType::Clearnet => Self::Direct,
            ConnectionType::Tor => Self::Tor {
                socks_port,
                auth_password: auth_password.to_string(),
            },
        }
    }
}

pub(crate) fn connect_nostr_websocket(
    relay_url: &str,
    route: &NostrRoute,
) -> Result<WebSocket<MaybeTlsStream<TcpStream>>, tungstenite::Error> {
    #[cfg(feature = "integration-test")]
    let _ = route;
    #[cfg(not(feature = "integration-test"))]
    if let NostrRoute::Tor {
        socks_port,
        auth_password,
    } = route
    {
        let invalid_relay = || io::Error::new(io::ErrorKind::InvalidInput, "invalid relay url");
        let uri: Uri = relay_url.parse().map_err(|_| invalid_relay())?;
        let scheme = uri.scheme_str().ok_or_else(invalid_relay)?;
        if scheme != "ws" && scheme != "wss" {
            return Err(invalid_relay().into());
        }
        let authority = uri.authority().ok_or_else(invalid_relay)?;
        let host = authority.host();
        let port = authority
            .port_u16()
            .unwrap_or(if scheme == "wss" { 443 } else { 80 });

        let tcp = if auth_password.is_empty() {
            socks5_connect(*socks_port, host, port, None, NOSTR_SOCKS_TIMEOUT)
        } else {
            socks5_connect(
                *socks_port,
                host,
                port,
                Some((host, auth_password)),
                NOSTR_SOCKS_TIMEOUT,
            )
        }?;

        tcp.set_read_timeout(Some(NOSTR_READ_TIMEOUT))?;
        tcp.set_write_timeout(Some(NOSTR_READ_TIMEOUT))?;
        return match tungstenite::client_tls_with_config(relay_url, tcp, None, None) {
            Ok((ws, _)) => Ok(ws),
            Err(tungstenite::HandshakeError::Failure(e)) => Err(e),
            Err(tungstenite::HandshakeError::Interrupted(_)) => {
                Err(io::Error::other("tls handshake interrupted").into())
            }
        };
    }

    let (mut ws, _) = tungstenite::connect(relay_url)?;
    // A silent relay must not hang shutdown joins.
    let tcp = match ws.get_mut() {
        MaybeTlsStream::Plain(tcp) => tcp,
        MaybeTlsStream::Rustls(tls) => &mut tls.sock,
        _ => return Ok(ws),
    };
    tcp.set_read_timeout(Some(NOSTR_READ_TIMEOUT))?;
    tcp.set_write_timeout(Some(NOSTR_READ_TIMEOUT))?;
    Ok(ws)
}

/// Tag carrying the `host:port` where a clearnet maker accepts takers.
pub(crate) const ENDPOINT_TAG: &str = "endpoint";

/// Whether `endpoint` is a `host:port` a taker can dial: a port above zero
/// and a host that is a name, an IPv4 address or a bracketed IPv6 address.
pub(crate) fn is_valid_endpoint(endpoint: &str) -> bool {
    let Some((host, port)) = endpoint.rsplit_once(':') else {
        return false;
    };
    let port_ok = matches!(port.parse::<u16>(), Ok(port) if port > 0);
    let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => v6.parse::<std::net::Ipv6Addr>().is_ok(),
        None => {
            !host.is_empty()
                && host.len() <= 253
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        }
    };
    port_ok && host_ok
}

/// The endpoint a bond announcement names, if it carries a valid one.
pub(crate) fn announced_endpoint(event: &Event) -> Option<&str> {
    event
        .tags
        .find(TagKind::custom(ENDPOINT_TAG))
        .and_then(Tag::content)
        .filter(|endpoint| is_valid_endpoint(endpoint))
}

/// The identity a clearnet maker's bond commits to, and where takers reach it.
/// Bond announcements are signed with these keys and carry the endpoint.
#[derive(Clone)]
pub struct ClearnetIdentity {
    pub(crate) keys: Keys,
    pub(crate) endpoint: String,
}

impl ClearnetIdentity {
    /// The `host:port` takers dial.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The maker address: the identity's `npub`.
    pub fn address(&self) -> String {
        let Ok(address) = self.keys.public_key.to_bech32();
        address
    }
}

impl std::fmt::Debug for ClearnetIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClearnetIdentity")
            .field("address", &self.address())
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

/// The signed event announcing `fidelity`. A clearnet maker signs it with
/// the identity its bond commits to and tags its endpoint.
fn bond_announcement(
    fidelity: &FidelityProof,
    network: Network,
    clearnet: Option<&ClearnetIdentity>,
) -> Result<Event, MakerError> {
    let outpoint = fidelity.bond.outpoint;
    let content = format!("{}:{}", outpoint.txid, outpoint.vout);
    let kind = swap_kind(network);
    // OpenSwap kinds are in the NIP-33 parameterized-replaceable range (30000..39999),
    // so included a stable `d` tag to keep relay handling spec-compliant.
    let d_tag = format!("fidelity:{}", content);

    let keys = match clearnet {
        Some(identity) => identity.keys.clone(),
        None => Keys::new(SecretKey::generate()),
    };

    let expiration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| {
            log::warn!("failed to create expiration time : {}", e);
            MakerError::General("failed to create expiration time")
        })?
        .as_secs()
        + EXPIRATION_SECS;

    log::debug!(
        "Publishing fidelity bond to Nostr | outpoint={} amount_sats={} lock_time={} conf_height={:?} is_spent={} pubkey={} cert_hash={} cert_sig={:?} content={} d_tag={} expiration_unix={}",
        fidelity.bond.outpoint,
        fidelity.bond.amount.to_sat(),
        fidelity.bond.lock_time.to_consensus_u32(),
        fidelity.bond.conf_height,
        fidelity.bond.is_spent,
        fidelity.bond.pubkey,
        fidelity.cert_hash,
        fidelity.cert_sig,
        content,
        d_tag,
        expiration
    );

    let mut builder = EventBuilder::new(Kind::Custom(kind), content)
        .tag(Tag::identifier(d_tag))
        .tag(Tag::from_standardized(TagStandard::Expiration(
            Timestamp::from_secs(expiration),
        )));
    if let Some(identity) = clearnet {
        builder = builder.tag(Tag::custom(
            TagKind::custom(ENDPOINT_TAG),
            [identity.endpoint.as_str()],
        ));
    }
    let event = builder
        .build(keys.public_key)
        .sign_with_keys(&keys)
        .map_err(|_| MakerError::General("failed to sign nostr event"))?;

    log::debug!(
        "Nostr event built | event_id={} pubkey={} kind={} created_at={} tags={:?}",
        event.id,
        event.pubkey,
        kind,
        event.created_at,
        event.tags
    );

    Ok(event)
}

/// Broadcasts a fidelity bond announcement over Nostr. A clearnet maker signs
/// it with the identity its bond commits to and adds its endpoint, so takers
/// can reach it; a Tor maker signs with a throwaway key, as its bond already
/// names its onion.
pub fn broadcast_bond_on_nostr(
    fidelity: FidelityProof,
    relays: &[String],
    config: &MakerServerConfig,
    clearnet: Option<&ClearnetIdentity>,
    shutdown: &std::sync::atomic::AtomicBool,
) -> Result<(), MakerError> {
    if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(());
    }
    let event = bond_announcement(&fidelity, config.network, clearnet)?;
    let msg = ClientMessage::Event(std::borrow::Cow::Owned(event));

    log::debug!("Nostr wire message built | payload={}", msg.as_json());

    const RELAY_DELAY: Duration = Duration::from_secs(2);
    const MAX_RETRIES: usize = 3;

    let route = NostrRoute::for_connection(
        config.connection_type,
        config.socks_port,
        &config.tor_auth_password,
    );
    let mut success = false;

    for relay in relays {
        if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        for attempt in 1..=MAX_RETRIES {
            if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                return Ok(());
            }
            log::info!(
                "Publishing Nostr event | relay={} | attempt={}/{} | payload={}",
                relay,
                attempt,
                MAX_RETRIES,
                msg.as_json()
            );
            match broadcast_to_relay(relay, &msg, &route) {
                Ok(()) => {
                    success = true;
                    break;
                }
                Err(e) => {
                    log::warn!(
                        "Nostr event publish failed | relay={} | attempt={}/{} | error={:?}",
                        relay,
                        attempt,
                        MAX_RETRIES,
                        e
                    );
                    if attempt < MAX_RETRIES {
                        let mut remaining = RELAY_DELAY;
                        while !remaining.is_zero() {
                            if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                                return Ok(());
                            }
                            let slice = remaining.min(Duration::from_secs(1));
                            std::thread::sleep(slice);
                            remaining -= slice;
                        }
                    }
                }
            }
        }
    }

    if !success {
        log::warn!("nostr event was not accepted by any relay");
    }

    Ok(())
}

/// Sends a Nostr event to a single relay and waits for confirmation.
fn broadcast_to_relay(
    relay: &str,
    msg: &ClientMessage,
    route: &NostrRoute,
) -> Result<(), MakerError> {
    let mut socket = connect_nostr_websocket(relay, route).map_err(|e| {
        log::warn!("Nostr relay connect failed | relay={} | error={}", relay, e);
        MakerError::General("failed to connect to nostr relay")
    })?;

    socket
        .write(Message::Text(msg.as_json().into()))
        .map_err(|e| {
            log::warn!("Nostr relay write failed | relay={} | error={}", relay, e);
            MakerError::General("failed to write to nostr relay")
        })?;
    socket.flush().ok();

    match socket.read() {
        Ok(Message::Text(text)) => {
            if let Ok(relay_msg) = RelayMessage::from_json(&text) {
                match relay_msg {
                    RelayMessage::Ok {
                        event_id,
                        status: true,
                        ..
                    } => {
                        log::info!(
                            "Nostr relay accepted event | relay={} | event_id={}",
                            relay,
                            event_id
                        );
                        return Ok(());
                    }
                    RelayMessage::Ok {
                        event_id,
                        status: false,
                        message,
                    } => {
                        log::warn!(
                            "Nostr relay rejected event | relay={} | event_id={} | message={}",
                            relay,
                            event_id,
                            message
                        );
                    }
                    _ => {}
                }
            }
        }
        Ok(_) => {}
        Err(e) => {
            log::warn!("Nostr relay read failed | relay={} | error={}", relay, e);
        }
    }
    log::warn!("Nostr relay did not confirm event | relay={}", relay);
    Err(MakerError::General("nostr relay did not confirm event"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{wallet::FidelityBond, watch_tower::utils::parse_fidelity_event};
    use bitcoin::{
        absolute::LockTime,
        hashes::Hash,
        secp256k1::{Message, Secp256k1},
        Amount, OutPoint, Txid,
    };

    fn proof() -> FidelityProof {
        let secp = Secp256k1::new();
        let secret = bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap();
        let pubkey = bitcoin::PublicKey::new(secret.public_key(&secp));
        let bond = FidelityBond {
            outpoint: OutPoint::new(Txid::from_byte_array([9; 32]), 0),
            amount: Amount::from_sat(50_000),
            lock_time: LockTime::from_height(900_000).unwrap(),
            pubkey,
            conf_height: Some(1),
            is_spent: false,
            bond_index: 0,
            tx: None,
            extra: Default::default(),
        };
        let cert_hash = bond.generate_cert_hash("maker", &pubkey);
        let cert_sig = secp.sign_ecdsa(&Message::from_digest(cert_hash.to_byte_array()), &secret);
        FidelityProof {
            bond,
            cert_hash,
            cert_sig,
        }
    }

    fn identity() -> ClearnetIdentity {
        ClearnetIdentity {
            keys: Keys::new(SecretKey::from_slice(&[5; 32]).unwrap()),
            endpoint: "203.0.113.5:6102".to_string(),
        }
    }

    #[test]
    fn endpoint_needs_a_dialable_host_and_a_port() {
        for valid in [
            "203.0.113.5:6102",
            "maker.example.com:6102",
            "[2001:db8::1]:6102",
            "localhost:1",
        ] {
            assert!(is_valid_endpoint(valid), "{}", valid);
        }
        for invalid in [
            "203.0.113.5",
            "203.0.113.5:0",
            "203.0.113.5:65536",
            ":6102",
            "2001:db8::1:6102",
            "[not-v6]:6102",
            "maker example.com:6102",
            "maker.example.com:port",
            "",
        ] {
            assert!(!is_valid_endpoint(invalid), "{}", invalid);
        }
    }

    #[test]
    fn clearnet_announcement_is_signed_by_the_bond_identity_and_names_the_endpoint() {
        let identity = identity();
        let proof = proof();
        let event = bond_announcement(&proof, Network::Regtest, Some(&identity)).unwrap();

        event.verify().unwrap();
        assert_eq!(event.pubkey, identity.keys.public_key);
        let Ok(npub) = event.pubkey.to_bech32();
        assert_eq!(npub, identity.address());
        assert_eq!(announced_endpoint(&event), Some("203.0.113.5:6102"));
        assert_eq!(
            parse_fidelity_event(&event),
            Some((proof.bond.outpoint.txid, 0))
        );
    }

    #[test]
    fn tor_announcement_names_no_endpoint_and_uses_a_throwaway_key() {
        let proof = proof();
        let first = bond_announcement(&proof, Network::Regtest, None).unwrap();
        let second = bond_announcement(&proof, Network::Regtest, None).unwrap();

        assert_eq!(announced_endpoint(&first), None);
        assert_ne!(first.pubkey, second.pubkey);
        assert_ne!(first.pubkey, identity().keys.public_key);
    }

    #[test]
    fn an_unusable_endpoint_tag_is_ignored() {
        let keys = identity().keys;
        let event = EventBuilder::new(Kind::Custom(37792), "00:0")
            .tag(Tag::custom(TagKind::custom(ENDPOINT_TAG), ["no-port"]))
            .build(keys.public_key)
            .sign_with_keys(&keys)
            .unwrap();
        assert_eq!(announced_endpoint(&event), None);
    }

    #[test]
    fn compat_nostr_kinds_are_frozen_and_separate_from_v023() {
        for (network, kind) in [
            (Network::Bitcoin, 37790),
            (Network::Signet, 37791),
            (Network::Regtest, 37792),
            (Network::Testnet, 37793),
            (Network::Testnet4, 37794),
        ] {
            assert_eq!(swap_kind(network), kind);
            assert!(!(37778..=37782).contains(&kind));
        }
    }
}
