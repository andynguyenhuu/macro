//! `teammates_admin images`: Firecracker guest image upgrades, through
//! agent_harness_service's internal `/internal/image-upgrades` routes. The
//! service records the upgrade in its database and its image upgrade pass
//! stages the image and its goldens on the hosts, then moves the named
//! computers; the operator needs only the environment's internal API key.
//!
//! The manifest holds presigned URLs: it is read, never printed.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use hosted_runtimes::domain::ids::ComputerId;
use hosted_runtimes::domain::image_upgrade::{
    ComputerUpgradeState, ImageSource, ImageVersion, UpgradeState,
};
use hosted_runtimes::inbound::operator_router::{
    ComputerUpgradeView, ImageUpgradeRequest, ImageUpgradeStarted, ImageUpgradeView,
};
use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::confirm;
use crate::environment;
use crate::harness::Harness;

#[cfg(test)]
mod test;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// How often `--wait` reads the upgrade.
const WAIT_INTERVAL: Duration = Duration::from_secs(15);
/// Reads in a row that may fail while waiting (a harness deploy, say)
/// before `--wait` gives up; the upgrade carries on either way.
const FAILED_READS: u32 = 8;

const ROUTES: &str = "/internal/image-upgrades";

#[derive(Debug, clap::Subcommand)]
pub enum ImageCommand {
    /// Roll an image version onto computers, or with no computers only
    /// stage it and build its goldens on every admitting host.
    Upgrade {
        /// The immutable image version, e.g. `macro-box/2026-11-24a`; the
        /// manifest must be of it.
        #[arg(long, value_parser = |version: &str| ImageVersion::try_new(version))]
        version: ImageVersion,
        /// JSON `{image, sources: [{file: {name, sha256, bytes}, url}]}`:
        /// the three files with presigned download URLs.
        #[arg(long)]
        manifest: PathBuf,
        /// Computer ids, comma-separated, in the order they move.
        #[arg(long, value_delimiter = ',')]
        computers: Vec<ComputerId>,
        #[arg(long, default_value_t = 1)]
        batch_size: u8,
        /// How long a computer may stay in use before it is skipped.
        #[arg(long, default_value_t = 30)]
        idle_wait_minutes: u32,
        /// How long macrod has after a boot before a rollback.
        #[arg(long, default_value_t = 10)]
        reconnect_timeout_minutes: u32,
        /// Who asks: a workflow run's URL, say.
        #[arg(long, default_value = "teammates_admin")]
        created_by: String,
        /// Go ahead without typing the environment's name, for CI, whose
        /// rollout environment approves the run instead.
        #[arg(long)]
        yes: bool,
        /// Wait until it finishes, printing every change, and fail unless
        /// every computer was upgraded or skipped.
        #[arg(long)]
        wait: bool,
        /// How long `--wait` waits; the upgrade carries on after.
        #[arg(long, default_value_t = 180)]
        timeout_minutes: u64,
    },
    /// Where an upgrade and its computers stand.
    Status { id: Uuid },
}

/// The build's manifest. No `Debug`: its URLs are presigned.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    image: ImageVersion,
    sources: Vec<ImageSource>,
}

/// Run one `images` subcommand.
pub async fn run(command: ImageCommand) -> Result<(), rootcause::Report> {
    let harness = Harness::new(REQUEST_TIMEOUT)?;
    match command {
        ImageCommand::Upgrade {
            version,
            manifest,
            computers,
            batch_size,
            idle_wait_minutes,
            reconnect_timeout_minutes,
            created_by,
            yes,
            wait,
            timeout_minutes,
        } => {
            let manifest: Manifest =
                serde_json::from_slice(&Zeroizing::new(std::fs::read(manifest)?))
                    .map_err(|_| rootcause::report!("the manifest is not an image manifest"))?;
            if manifest.image != version {
                return Err(rootcause::report!(
                    "the manifest is of {}, not {version}",
                    manifest.image
                ));
            }
            let environment = environment::current()?.to_string();
            let what = if computers.is_empty() {
                format!("Stage {version} and its goldens on every admitting host in {environment}")
            } else {
                format!(
                    "Roll {version} onto {} computer(s) in {environment}, {batch_size} at a time",
                    computers.len()
                )
            };
            if !yes {
                confirm::typed(&what, &environment)?;
            }
            let started: ImageUpgradeStarted = harness
                .post(
                    ROUTES,
                    Some(&ImageUpgradeRequest {
                        image: manifest.image,
                        sources: manifest.sources,
                        computers,
                        batch_size,
                        idle_wait_minutes,
                        reconnect_timeout_minutes,
                        created_by,
                    }),
                )
                .await?;
            println!("image upgrade {} of {version} started", started.id);
            if wait {
                return wait_for(&harness, started.id, timeout_minutes).await;
            }
        }
        ImageCommand::Status { id } => {
            summary(&harness.get(&format!("{ROUTES}/{id}")).await?);
        }
    }
    Ok(())
}

/// Read `id` until it finishes, printing every change.
async fn wait_for(
    harness: &Harness,
    id: Uuid,
    timeout_minutes: u64,
) -> Result<(), rootcause::Report> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_minutes * 60);
    let mut seen = HashMap::new();
    let mut failed_reads = 0;
    loop {
        match harness
            .get::<ImageUpgradeView>(&format!("{ROUTES}/{id}"))
            .await
        {
            Ok(upgrade) => {
                failed_reads = 0;
                for line in changes(&upgrade, &mut seen) {
                    eprintln!("{} {line}", chrono::Utc::now().format("%H:%M:%SZ"));
                }
                if upgrade.finished {
                    summary(&upgrade);
                    return if succeeded(&upgrade) {
                        Ok(())
                    } else {
                        Err(rootcause::report!("image upgrade {id} did not succeed"))
                    };
                }
                if tokio::time::Instant::now() >= deadline {
                    summary(&upgrade);
                    return Err(rootcause::report!(
                        "image upgrade {id} is still {} after {timeout_minutes} minutes; the harness carries on",
                        upgrade.state
                    ));
                }
            }
            Err(report) => {
                failed_reads += 1;
                eprintln!("reading image upgrade {id} failed: {report}");
                if failed_reads >= FAILED_READS || tokio::time::Instant::now() >= deadline {
                    return Err(rootcause::report!(
                        "image upgrade {id} could not be read; the harness carries on"
                    ));
                }
            }
        }
        tokio::time::sleep(WAIT_INTERVAL).await;
    }
}

/// Done, with every computer upgraded or skipped.
fn succeeded(upgrade: &ImageUpgradeView) -> bool {
    upgrade.state == UpgradeState::Done
        && upgrade.computers.iter().all(|computer| {
            matches!(
                computer.state,
                ComputerUpgradeState::Upgraded | ComputerUpgradeState::Skipped
            )
        })
}

/// The upgrade's and its computers' lines that changed since `seen`.
fn changes(upgrade: &ImageUpgradeView, seen: &mut HashMap<String, String>) -> Vec<String> {
    let mut lines = vec![("upgrade".to_owned(), upgrade_line(upgrade))];
    for computer in &upgrade.computers {
        lines.push((computer.computer.to_string(), computer_line(computer)));
    }
    lines
        .into_iter()
        .filter_map(|(key, line)| {
            if seen.get(&key) == Some(&line) {
                return None;
            }
            seen.insert(key, line.clone());
            Some(line)
        })
        .collect()
}

fn upgrade_line(upgrade: &ImageUpgradeView) -> String {
    format!(
        "upgrade {} {}{}",
        upgrade.image,
        upgrade.state,
        upgrade
            .error
            .as_deref()
            .map(|error| format!(": {error}"))
            .unwrap_or_default()
    )
}

fn computer_line(computer: &ComputerUpgradeView) -> String {
    format!(
        "computer {} {}: {} -> {}{}",
        computer.computer,
        computer.state,
        computer.old_image.as_deref().unwrap_or("?"),
        computer.new_image,
        computer
            .error
            .as_deref()
            .map(|error| format!(" ({error})"))
            .unwrap_or_default()
    )
}

fn summary(upgrade: &ImageUpgradeView) {
    println!(
        "image upgrade {} of {}: {}",
        upgrade.id, upgrade.image, upgrade.state
    );
    if let Some(error) = &upgrade.error {
        println!("  {error}");
    }
    for computer in &upgrade.computers {
        println!("  {}", computer_line(computer));
    }
}
