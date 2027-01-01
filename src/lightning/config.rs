//! Configuration for connecting to a Lightning backend.

use std::path::PathBuf;

/// Default gRPC address of an `ldk-server` instance.
pub const DEFAULT_LDK_SERVER_URL: &str = "127.0.0.1:3536";

/// Default request timeout in seconds for unary backend calls.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Connection parameters for an LDK Server sidecar.
///
/// LDK Server authenticates requests with an HMAC over an API key and serves
/// gRPC exclusively over TLS with a self-signed certificate it generates on
/// first startup. Both credentials live in the server's data directory:
/// the certificate at `<data_dir>/tls.crt` and the API key at
/// `<data_dir>/<network>/api_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightningConfig {
    /// Address of the ldk-server gRPC endpoint as `host:port`, without a
    /// scheme (TLS is implied).
    pub base_url: String,
    /// Hex-encoded API key used for HMAC request authentication.
    pub api_key: String,
    /// Path to the server's TLS certificate (PEM). If `None`, the certificate
    /// is looked up at `tls.crt` inside the OS-specific default ldk-server
    /// data directory (see [`default_cert_path`]).
    pub tls_cert_path: Option<PathBuf>,
    /// Timeout in seconds applied to each unary backend call.
    pub timeout_secs: u64,
    /// Network the sidecar is expected to be running on. Addresses it
    /// returns are checked against this rather than trusted.
    pub network: bitcoin::Network,
}

impl Default for LightningConfig {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_LDK_SERVER_URL.to_string(),
            api_key: String::new(),
            tls_cert_path: None,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            network: bitcoin::Network::Regtest,
        }
    }
}

/// Returns the default path of the ldk-server TLS certificate
/// (`<default data dir>/tls.crt`), mirroring ldk-server's own OS-specific
/// data directory convention.
pub fn default_cert_path() -> Option<PathBuf> {
    default_data_dir().map(|dir| dir.join("tls.crt"))
}

/// Returns the OS-specific default data directory used by ldk-server.
fn default_data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        dirs::home_dir().map(|home| home.join("Library/Application Support/ldk-server"))
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var("APPDATA")
            .ok()
            .map(|appdata| PathBuf::from(appdata).join("ldk-server"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        dirs::home_dir().map(|home| home.join(".ldk-server"))
    }
}

#[cfg(feature = "lightning")]
/// Builds a backend from an operator's three config values, or `None` when
/// Lightning is not configured or cannot be reached.
///
/// Both roles take this path, so a misconfiguration behaves the same for
/// each: it disables Lightning and says why, rather than failing startup.
/// On-chain swaps must not be held hostage by the sidecar.
pub fn backend_from_settings(
    server_url: Option<&String>,
    api_key_path: Option<&String>,
    tls_cert_path: Option<&String>,
    network: bitcoin::Network,
) -> Option<std::sync::Arc<dyn super::LightningBackend>> {
    try_backend_from_settings(server_url, api_key_path, tls_cert_path, network).unwrap_or_else(
        |reason| {
            log::error!("{reason}; Lightning disabled");
            None
        },
    )
}

#[cfg(feature = "lightning")]
/// [`backend_from_settings`], but returns why a configured backend is
/// unusable instead of logging it, for a caller that must decide whether it
/// can run without one. `Ok(None)` means `ldk_server_url` is not set. The
/// reason names the missing setting, unreadable file or unreachable sidecar,
/// and never carries the API key.
pub fn try_backend_from_settings(
    server_url: Option<&String>,
    api_key_path: Option<&String>,
    tls_cert_path: Option<&String>,
    network: bitcoin::Network,
) -> Result<Option<std::sync::Arc<dyn super::LightningBackend>>, String> {
    use bitcoin::hashes::hex::DisplayHex;
    let Some(url) = server_url else {
        return Ok(None);
    };
    let Some(api_key_path) = api_key_path else {
        return Err("ldk_server_url set but ldk_api_key_path missing".to_string());
    };
    let api_key = std::fs::read(api_key_path)
        .map(|bytes| bytes.to_lower_hex_string())
        .map_err(|e| format!("cannot read LDK api key {api_key_path}: {e}"))?;
    let config = LightningConfig {
        base_url: url.clone(),
        api_key,
        tls_cert_path: tls_cert_path.map(PathBuf::from),
        timeout_secs: DEFAULT_TIMEOUT_SECS,
        network,
    };
    let backend = super::LdkServerBackend::new(&config)
        .map_err(|e| format!("Lightning backend init failed: {e:?}"))?;
    // Constructing the client only builds HTTP machinery; it never touches
    // the sidecar. One real call decides whether this node is actually
    // usable, so a maker does not advertise Lightning terms it cannot serve.
    if let Err(e) = super::LightningBackend::node_info(&backend) {
        return Err(format!("Lightning backend at {url} is unreachable: {e:?}"));
    }
    log::info!("Lightning backend connected: {url}");
    Ok(Some(std::sync::Arc::new(backend)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults() {
        let config = LightningConfig::default();
        assert_eq!(config.base_url, DEFAULT_LDK_SERVER_URL);
        assert!(config.api_key.is_empty());
        assert_eq!(config.tls_cert_path, None);
        assert_eq!(config.timeout_secs, DEFAULT_TIMEOUT_SECS);
    }

    #[test]
    fn default_cert_path_ends_with_tls_crt() {
        // An environment with no home directory is valid, and returns None.
        if let Some(path) = default_cert_path() {
            assert!(path.ends_with("tls.crt"));
        }
    }
}
