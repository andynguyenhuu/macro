//! How `images upgrade --wait` reads an upgrade: the lines it prints as the
//! upgrade moves, and when it counts as a success.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use hosted_runtimes::domain::ids::ComputerId;
use hosted_runtimes::domain::image_upgrade::{ComputerUpgradeState, UpgradeState};
use hosted_runtimes::inbound::operator_router::{ComputerUpgradeView, ImageUpgradeView};
use uuid::Uuid;

use super::{changes, succeeded};

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text).unwrap().to_utc()
}

fn upgrade(state: UpgradeState, computers: Vec<ComputerUpgradeView>) -> ImageUpgradeView {
    ImageUpgradeView {
        id: Uuid::from_u128(9),
        image: "macro-box/2026-12-03a".to_owned(),
        state,
        error: None,
        finished: matches!(state, UpgradeState::Done | UpgradeState::Failed),
        batch_size: 1,
        idle_deadline_at: at("2026-12-03T10:30:00Z"),
        deadline_at: at("2026-12-03T12:30:00Z"),
        created_at: at("2026-12-03T10:00:00Z"),
        computers,
    }
}

fn computer(state: ComputerUpgradeState) -> ComputerUpgradeView {
    ComputerUpgradeView {
        computer: ComputerId::new_from_uuid(Uuid::from_u128(1)),
        position: 0,
        state,
        old_image: Some("macro-box/2026-11-24a".to_owned()),
        new_image: "macro-box/2026-12-03a".to_owned(),
        error: None,
    }
}

#[test]
fn waiting_prints_each_line_once_as_the_upgrade_moves() {
    let mut seen = HashMap::new();
    let staging = upgrade(
        UpgradeState::Staging,
        vec![computer(ComputerUpgradeState::Waiting)],
    );
    assert_eq!(
        changes(&staging, &mut seen),
        [
            "upgrade macro-box/2026-12-03a staging",
            "computer 00000000-0000-0000-0000-000000000001 waiting: macro-box/2026-11-24a -> macro-box/2026-12-03a",
        ]
    );
    assert!(changes(&staging, &mut seen).is_empty());

    let rolling = upgrade(
        UpgradeState::Rolling,
        vec![computer(ComputerUpgradeState::Waiting)],
    );
    assert_eq!(
        changes(&rolling, &mut seen),
        ["upgrade macro-box/2026-12-03a rolling"]
    );

    let mut failed = upgrade(UpgradeState::Failed, vec![]);
    failed.error = Some("staging on host h failed: no space".to_owned());
    assert_eq!(
        changes(&failed, &mut seen),
        ["upgrade macro-box/2026-12-03a failed: staging on host h failed: no space"]
    );
}

#[test]
fn only_a_done_upgrade_with_every_computer_upgraded_or_skipped_succeeds() {
    assert!(succeeded(&upgrade(UpgradeState::Done, vec![])));
    assert!(succeeded(&upgrade(
        UpgradeState::Done,
        vec![
            computer(ComputerUpgradeState::Upgraded),
            computer(ComputerUpgradeState::Skipped),
        ],
    )));
    assert!(!succeeded(&upgrade(UpgradeState::Failed, vec![])));
    assert!(!succeeded(&upgrade(
        UpgradeState::Paused,
        vec![computer(ComputerUpgradeState::RolledBack)],
    )));
    assert!(!succeeded(&upgrade(
        UpgradeState::Done,
        vec![computer(ComputerUpgradeState::RollbackFailed)],
    )));
}
