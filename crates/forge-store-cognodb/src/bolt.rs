//! Minimal Bolt v4/v5 handshake and Cypher framing over `tokio` + `rustls`.

use std::sync::Arc;
use std::time::Duration;

use forge_store::StoreError;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const BOLT_MAGIC: [u8; 4] = [0x60, 0x60, 0xB0, 0x17];
const BOLT_VERSIONS: [u8; 16] = [
    0x00, 0x00, 0x04, 0x05, // Bolt 5.4
    0x00, 0x00, 0x00, 0x05, // Bolt 5.0
    0x00, 0x00, 0x04, 0x04, // Bolt 4.4
    0x00, 0x00, 0x00, 0x00,
];

pub(crate) struct BoltEndpoint {
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
}

pub(crate) fn parse_bolt_uri(uri: &str) -> Result<BoltEndpoint, StoreError> {
    let (use_tls, rest) = if let Some(rest) = uri.strip_prefix("bolt+s://") {
        (true, rest)
    } else if let Some(rest) = uri.strip_prefix("bolt://") {
        (false, rest)
    } else {
        return Err(StoreError::InvalidInput(
            "cognodb URI must start with bolt:// or bolt+s://".into(),
        ));
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (
            h.to_owned(),
            p.parse::<u16>()
                .map_err(|_| StoreError::InvalidInput("invalid Bolt port".into()))?,
        ),
        None => (host_port.to_owned(), 7687),
    };
    if host.is_empty() {
        return Err(StoreError::InvalidInput("Bolt URI host is empty".into()));
    }
    Ok(BoltEndpoint {
        host,
        port,
        use_tls,
    })
}

/// Perform a Bolt protocol version negotiation handshake against a live CognoDB endpoint.
pub(crate) async fn handshake(
    endpoint: &BoltEndpoint,
    timeout_ms: u64,
) -> Result<(u8, u8), StoreError> {
    let addr = format!("{}:{}", endpoint.host, endpoint.port);
    let tcp = tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(&addr))
        .await
        .map_err(|_| bolt_err("timed out connecting to CognoDB Bolt endpoint"))?
        .map_err(bolt_err)?;

    let mut request = Vec::with_capacity(20);
    request.extend_from_slice(&BOLT_MAGIC);
    request.extend_from_slice(&BOLT_VERSIONS);
    let mut response = [0_u8; 4];

    if endpoint.use_tls {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)] // Intentionally using `ring` to avoid non-permissive crypto deps.
        let provider = rustls::crypto::ring::default_provider();
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(bolt_err)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(endpoint.host.clone()).map_err(bolt_err)?;
        let mut stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(bolt_err)?;
        stream.write_all(&request).await.map_err(bolt_err)?;
        stream.flush().await.map_err(bolt_err)?;
        stream.read_exact(&mut response).await.map_err(bolt_err)?;
    } else {
        let mut stream = tcp;
        stream.write_all(&request).await.map_err(bolt_err)?;
        stream.flush().await.map_err(bolt_err)?;
        stream.read_exact(&mut response).await.map_err(bolt_err)?;
    }

    let major = response[3];
    let minor = response[2];
    if major == 0 {
        return Err(bolt_err("CognoDB rejected Bolt protocol versions"));
    }
    Ok((major, minor))
}

fn bolt_err(err: impl std::fmt::Display) -> StoreError {
    StoreError::Backend {
        backend: "cognodb".into(),
        message: err.to_string(),
    }
}
