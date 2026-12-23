use crate::builder::Firewall;
use crate::cloudflare::errors::Error;
use crate::https::{fetch, parse_ip_ranges};
use cidr::IpCidr;

pub mod errors;

type Result<T> = core::result::Result<T, Error>;

impl Firewall {
    pub async fn try_allow_cloudflare_ips(self) -> Result<Self> {
        let ranges = fetch_cloudflare_ip_ranges().await?;
        Ok(self.allow_ip_ranges(ranges.into_iter()))
    }
}

/// Fetches the current ip ranges of Cloudflare.
///
/// This fails if it takes more than 10 seconds, or if no rustls `CryptoProvider` has been installed
/// with `install_default()`. The tokio runtime needs its io and time drivers.
pub async fn fetch_cloudflare_ip_ranges() -> Result<Vec<IpCidr>> {
    let mut ranges = vec![];
    for body in fetch(
        "www.cloudflare.com",
        &["/ips-v4/", "/ips-v6/"],
        "text/plain",
    )
    .await
    .map_err(Error::new_ip_range_fetch_error)?
    {
        ranges.extend(
            parse_ip_ranges(
                String::from_utf8_lossy(&body)
                    .lines()
                    .filter(|it| !it.is_empty()),
            )
            .map_err(Error::new_ip_range_fetch_error)?,
        );
    }
    Ok(ranges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Accept, NoClientHello};
    use std::net::IpAddr;
    use std::str::FromStr;

    #[test]
    fn cloudflare_firewall() {
        crate::https::install_crypto_provider();
        let firewall = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                Firewall::default()
                    .try_allow_cloudflare_ips()
                    .await
                    .unwrap()
            });
        assert!(!firewall.accept(
            IpAddr::from_str("127.0.0.1").unwrap(),
            None::<NoClientHello>
        ));
        assert!(firewall.accept(
            IpAddr::from_str("108.162.192.0").unwrap(),
            None::<NoClientHello>,
        ));
        assert!(firewall.accept(
            IpAddr::from_str("172.71.134.65").unwrap(),
            None::<NoClientHello>
        ));
        assert!(firewall.accept(
            IpAddr::from_str("::ffff:108.162.192.0").unwrap(),
            None::<NoClientHello>,
        ));
        assert!(firewall.accept(
            IpAddr::from_str("::ffff:172.71.134.65").unwrap(),
            None::<NoClientHello>
        ));
        assert!(firewall.accept(
            IpAddr::from_str("2a06:98c0:1::").unwrap(),
            None::<NoClientHello>
        ));
    }
}
