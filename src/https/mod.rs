use cidr::IpCidr;
use min_http11_parser::parser::Parser;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufStream};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use webpki_roots::TLS_SERVER_ROOTS;

/// Maximum time to fetch everything, including the connection.
const TIMEOUT: Duration = Duration::from_secs(10);
const BODY_MAX_SIZE: u32 = 4_194_304;

/// Fetches all the paths with a single connection, and returns the response bodies.
///
/// The error is the reason of the failure.
pub(crate) async fn fetch(
    host: &'static str,
    paths: &[&str],
    accept: &str,
) -> Result<Vec<Vec<u8>>, String> {
    timeout(TIMEOUT, async {
        let config = ClientConfig::builder_with_provider(crypto_provider()?)
            .with_safe_default_protocol_versions()
            .map_err(|err| format!("invalid tls configuration: {err}"))?
            .with_root_certificates(RootCertStore::from_iter(TLS_SERVER_ROOTS.iter().cloned()))
            .with_no_client_auth();
        let stream = TcpStream::connect((host, 443))
            .await
            .map_err(|err| format!("connection to {host} failed: {err}"))?;
        let stream = TlsConnector::from(Arc::new(config))
            .connect(
                ServerName::try_from(host).map_err(|err| format!("{host}: {err}"))?,
                stream,
            )
            .await
            .map_err(|err| format!("tls handshake with {host} failed: {err}"))?;
        let mut stream = BufStream::new(stream);
        let mut bodies = Vec::with_capacity(paths.len());
        for path in paths {
            bodies.push(
                get(&mut stream, host, path, accept)
                    .await
                    .map_err(|reason| format!("https://{host}{path}: {reason}"))?,
            );
        }
        Ok(bodies)
    })
    .await
    .map_err(|_| format!("{host}: timeout after {} seconds", TIMEOUT.as_secs()))?
}

/// The one installed by the application, which is the one choosing the backend.
fn crypto_provider() -> Result<Arc<CryptoProvider>, String> {
    CryptoProvider::get_default().cloned().ok_or_else(|| {
        "no rustls crypto provider, call CryptoProvider::install_default() first".to_string()
    })
}

/// Does nothing if another test already installed it.
#[cfg(test)]
pub(crate) fn install_crypto_provider() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

async fn get(
    stream: &mut (impl AsyncBufRead + AsyncWrite + Unpin),
    host: &str,
    path: &str,
    accept: &str,
) -> Result<Vec<u8>, String> {
    let request = format!(
        "\
        GET {path} HTTP/1.1\r\n\
        Host: {host}\r\n\
        Accept-Encoding: identity\r\n\
        Accept: {accept}\r\n\
        Cache-Control: no-cache\r\n\
        User-Agent: firewall\r\n\
        \r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|err| format!("failed to send the request: {err}"))?;
    stream
        .flush()
        .await
        .map_err(|err| format!("failed to send the request: {err}"))?;
    let mut status = String::new();
    stream
        .read_line(&mut status)
        .await
        .map_err(|err| format!("failed to read the response: {err}"))?;
    if !status.starts_with("HTTP/1.1 200 ") {
        return Err(if status.is_empty() {
            "connection closed without a response".to_string()
        } else {
            format!("unexpected response: {}", status.trim_end())
        });
    }
    let parser = Parser::default()
        .with_headers_read_timeout(TIMEOUT)
        .with_body_read_timeout(TIMEOUT)
        .with_body_max_size(BODY_MAX_SIZE);
    let mut buffer = vec![];
    let encoding = parser
        .parse_headers(stream, &mut buffer)
        .await
        .and_then(|(headers, _)| parser.body_encoding(&headers))
        .map_err(|err| format!("invalid response headers: {err}"))?;
    let mut body = vec![];
    parser
        .parse_body(stream, &mut body, encoding)
        .await
        .map_err(|err| format!("failed to read the response body: {err}"))?;
    Ok(body)
}

/// An empty list is an error, because using it as the allow list would block everything.
pub(crate) fn parse_ip_ranges<'a>(
    ranges: impl Iterator<Item = &'a str>,
) -> Result<Vec<IpCidr>, String> {
    let ranges = ranges
        .map(|it| IpCidr::from_str(it).map_err(|err| format!("invalid ip range {it:?}: {err}")))
        .collect::<Result<Vec<_>, _>>()?;
    if ranges.is_empty() {
        Err("the list of ip ranges is empty".to_string())
    } else {
        Ok(ranges)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{join, sink};

    fn get_all(responses: &[u8], count: usize) -> Result<Vec<Vec<u8>>, String> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let mut stream = BufStream::new(join(responses, sink()));
                let mut bodies = vec![];
                for _ in 0..count {
                    bodies.push(get(&mut stream, "example.com", "/", "text/plain").await?);
                }
                Ok(bodies)
            })
    }

    #[test]
    fn keep_alive() {
        assert_eq!(
            get_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc\
                HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nde\r\n1\r\nf\r\n0\r\n\r\n\
                HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\ng",
                3
            )
            .unwrap(),
            [b"abc".as_slice(), b"def", b"g"]
        );
    }

    #[test]
    fn failures() {
        for (response, reason) in [
            (b"".as_slice(), "connection closed without a response"),
            (
                b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n",
                "unexpected response: HTTP/1.1 429 Too Many Requests",
            ),
            (
                b"HTTP/1.1 301 Moved Permanently\r\nLocation: /\r\n\r\n",
                "unexpected response: HTTP/1.1 301 Moved Permanently",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Le",
                "invalid response headers: Unexpected eof",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc",
                "failed to read the response body: Unexpected eof",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
                "failed to read the response body: Unexpected eof",
            ),
        ] {
            assert_eq!(get_all(response, 1).unwrap_err(), reason);
        }
    }

    #[test]
    fn ip_ranges() {
        assert_eq!(
            parse_ip_ranges(["1.2.3.0/24", "2400:cb00::/32"].into_iter())
                .unwrap()
                .len(),
            2
        );
        assert!(parse_ip_ranges([].into_iter()).is_err());
        assert!(
            parse_ip_ranges(["1.2.3.0/24", "<html>"].into_iter())
                .unwrap_err()
                .contains("<html>")
        );
    }
}
