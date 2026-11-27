mod agent;
mod store;

use std::path::PathBuf;
use std::time::Duration;

use tokio::time::{sleep, timeout};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    // The daemon's bus name can be ready before its default collection is.
    let keyring = timeout(Duration::from_secs(30), async {
        loop {
            match oo7::Keyring::new().await {
                Ok(keyring) => break keyring,
                Err(err) => {
                    tracing::warn!(error = %err, "waiting for Secret Service default collection");
                    sleep(Duration::from_secs(1)).await;
                }
            }
        }
    })
    .await
    .map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "Secret Service is not ready")
    })?;
    match timeout(Duration::from_secs(30), keyring.unlock()).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => tracing::warn!(error = %err, "could not unlock default collection"),
        Err(_) => tracing::warn!("timed out unlocking default collection"),
    }
    let dialog = std::env::var_os("OO7_NM_OPENVPN_AUTH_DIALOG").map(PathBuf::from);
    agent::serve(agent::Agent::new(keyring, dialog)).await?;
    Ok(())
}
