use crate::builder::Firewall;
use crate::github::errors::Error;
use crate::https::{fetch, parse_ip_ranges};
use cidr::IpCidr;
use serde::Deserialize;

pub mod errors;

type Result<T> = core::result::Result<T, Error>;

impl Firewall {
    pub async fn try_allow_github_webhook_ips(self) -> Result<Self> {
        let ranges = fetch_github_webhook_ip_ranges().await?;
        Ok(self.allow_ip_ranges(ranges.into_iter()))
    }
}

/// Fetches the current ip ranges of the GitHub webhooks.
///
/// This fails if it takes more than 10 seconds, or if no rustls `CryptoProvider` has been installed
/// with `install_default()`. The tokio runtime needs its io and time drivers.
pub async fn fetch_github_webhook_ip_ranges() -> Result<Vec<IpCidr>> {
    let bodies = fetch("api.github.com", &["/meta"], "application/json")
        .await
        .map_err(Error::new_ip_range_fetch_error)?;
    let meta: Meta = serde_json::from_slice(&bodies.concat())
        .map_err(|err| Error::new_ip_range_fetch_error(err.to_string()))?;
    parse_ip_ranges(meta.hooks.iter().map(|it| it.as_str()))
        .map_err(Error::new_ip_range_fetch_error)
}

#[derive(Deserialize)]
struct Meta {
    hooks: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Accept, NoClientHello};
    use std::net::IpAddr;
    use std::str::FromStr;

    #[test]
    fn github_webhook_firewall() {
        crate::https::install_crypto_provider();
        let firewall = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                Firewall::default()
                    .try_allow_github_webhook_ips()
                    .await
                    .unwrap()
            });
        assert!(!firewall.accept(
            IpAddr::from_str("127.0.0.1").unwrap(),
            None::<NoClientHello>
        ));
        assert!(firewall.accept(
            IpAddr::from_str("185.199.108.3").unwrap(),
            None::<NoClientHello>,
        ));
        assert!(firewall.accept(
            IpAddr::from_str("::ffff:185.199.108.12").unwrap(),
            None::<NoClientHello>,
        ));
        assert!(firewall.accept(
            IpAddr::from_str("2a0a:a440::9").unwrap(),
            None::<NoClientHello>
        ));
    }
}
