use firewall::builder::*;

#[tokio::main]
async fn main() -> tokio::io::Result<()> {
    // Any other backend works too.
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
        .install_default()
        .unwrap();
    let _ = Firewall::default()
        .try_allow_github_webhook_ips()
        .await
        .unwrap();

    Ok(())
}
