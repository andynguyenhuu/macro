//! The operator routes over in-memory channels, catalog and updates: only an
//! internal caller is served, and answers carry ids, versions and counts.

use std::sync::Mutex;

use axum::body::Body;
use axum::http::{Request, header};
use macro_authorization::{InternalIdentityClaims, MacroAuthorizationError, ValidatedCredential};
use model_user::UserContext;
use rootcause::Report;
use tower::ServiceExt;

use super::*;
use crate::domain::fakes::{FakeReleaseCatalog, FakeReleaseChannels, FixedClock};
use crate::domain::image::GuestImage;
use crate::domain::runtime_release::release_key;

const INTERNAL_KEY: &str = "internal-key";
const PRESIGNED: &str = "https://fixture.s3.amazonaws.com/agent-runtime-bundles/cccccccccccccccccccccccccccccccccccccccc/runtime.tar.zst?X-Amz-Signature=secret-signature";

/// Admits the internal key, and a session that is no internal caller.
#[derive(Clone, Default)]
struct FakeAuthorization;

impl MacroAuthorizationService for FakeAuthorization {
    async fn authorize(&self, jwt: &str) -> Result<UserContext, Report<MacroAuthorizationError>> {
        if jwt == "person" {
            return Ok(UserContext {
                user_id: "macro|person@example.com".to_owned(),
                fusion_user_id: "fusion-person".to_owned(),
                organization_id: None,
                permissions: None,
            });
        }
        Err(Report::new(MacroAuthorizationError::InvalidCredentials))
    }

    async fn authorize_identity(
        &self,
        jwt: &str,
    ) -> Result<ValidatedCredential, Report<MacroAuthorizationError>> {
        self.authorize(jwt).await.map(ValidatedCredential::session)
    }

    async fn authorize_internal(
        &self,
        key: &str,
        _: InternalIdentityClaims,
    ) -> Result<Option<UserContext>, Report<MacroAuthorizationError>> {
        if key == INTERNAL_KEY {
            return Ok(None);
        }
        Err(Report::new(MacroAuthorizationError::InvalidCredentials))
    }
}

fn channels() -> Router {
    let catalog = FakeReleaseCatalog::default();
    for released in ["1.1.0", "1.2.0"] {
        let version = Version::parse(released).unwrap();
        catalog.put(
            &release_key(&version),
            serde_json::json!({
                "version": released,
                "sourceSha": "1111111111111111111111111111111111111111",
                "digest": "0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c",
                "muppetApi": 5,
                "major": 1,
                "drvPath": "/nix/store/aaaaaaaa-macro-agent-runtime.drv",
            })
            .to_string(),
        );
    }
    release_channels_router(ReleaseChannelsRouterState {
        admin: Arc::new(ChannelAdmin::new(
            FakeReleaseChannels::default(),
            catalog,
            FixedClock,
        )),
        authorization_state: MacroAuthorizationState::new(Arc::new(FakeAuthorization)),
    })
}

fn internal(method: &str, uri: &str, body: Option<serde_json::Value>) -> Request<Body> {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(macro_authorization::INTERNAL_API_KEY_HEADER, INTERNAL_KEY)
        .header(header::CONTENT_TYPE, "application/json");
    request
        .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
        .unwrap()
}

async fn send(router: &Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, body)
}

fn settings(batches: &[u8], is_default: bool) -> serde_json::Value {
    serde_json::json!({ "batches": batches, "pauseOnRollback": true, "isDefault": is_default })
}

#[tokio::test]
async fn only_an_internal_caller_reaches_the_channels() {
    let router = channels();
    for (name, value) in [
        (header::AUTHORIZATION.as_str(), "Bearer person"),
        (macro_authorization::INTERNAL_API_KEY_HEADER, "wrong-key"),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::get("/internal/release-channels")
                    .header(name, value)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(response.status().is_client_error(), "{name}");
    }
    let (status, body) = send(&router, internal("GET", "/internal/release-channels", None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, serde_json::json!([]));
}

#[tokio::test]
async fn an_operator_creates_rolls_promotes_and_pauses_a_channel() {
    let router = channels();
    let (status, created) = send(
        &router,
        internal(
            "POST",
            "/internal/release-channels",
            Some(serde_json::json!({ "name": "stable", "major": 1, "settings": settings(&[10, 100], true) })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["settings"], settings(&[10, 100], true));
    assert_eq!(created["target"], serde_json::Value::Null);

    // Only a released version of the channel's major is rolled.
    let (status, _) = send(
        &router,
        internal(
            "PUT",
            "/internal/release-channels/stable/candidate",
            Some(serde_json::json!({ "version": "1.3.0" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, rolling) = send(
        &router,
        internal(
            "PUT",
            "/internal/release-channels/stable/candidate",
            Some(serde_json::json!({ "version": "1.2.0" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rolling["candidate"], "1.2.0");

    let (_, promoted) = send(
        &router,
        internal(
            "POST",
            "/internal/release-channels/stable/promote",
            Some(serde_json::json!({ "version": "1.2.0" })),
        ),
    )
    .await;
    assert_eq!(promoted, serde_json::json!({ "changed": true }));
    let (_, shown) = send(
        &router,
        internal("GET", "/internal/release-channels/stable", None),
    )
    .await;
    assert_eq!(shown["target"], "1.2.0");
    assert_eq!(shown["candidate"], serde_json::Value::Null);

    // A direct target, then a pause and a resume.
    let (_, rolled_back) = send(
        &router,
        internal(
            "PUT",
            "/internal/release-channels/stable/target",
            Some(serde_json::json!({ "version": "1.1.0" })),
        ),
    )
    .await;
    assert_eq!(rolled_back["target"], "1.1.0");
    let (_, paused) = send(
        &router,
        internal(
            "POST",
            "/internal/release-channels/stable/pause",
            Some(serde_json::json!({ "reason": "checking a canary" })),
        ),
    )
    .await;
    assert_eq!(paused, serde_json::json!({ "changed": true }));
    let (_, shown) = send(
        &router,
        internal("GET", "/internal/release-channels/stable", None),
    )
    .await;
    assert_eq!(shown["pause"]["reason"], "checking a canary");
    let (_, resumed) = send(
        &router,
        internal("POST", "/internal/release-channels/stable/resume", None),
    )
    .await;
    assert_eq!(resumed, serde_json::json!({ "changed": true }));

    let (status, _) = send(
        &router,
        internal("GET", "/internal/release-channels/missing", None),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_edit_from_settings_that_changed_since_is_refused() {
    let router = channels();
    send(
        &router,
        internal(
            "POST",
            "/internal/release-channels",
            Some(serde_json::json!({ "name": "stable", "major": 1, "settings": settings(&[100], false) })),
        ),
    )
    .await;
    let edit = |read: serde_json::Value, write: serde_json::Value| {
        internal(
            "PUT",
            "/internal/release-channels/stable/settings",
            Some(serde_json::json!({ "read": read, "settings": write })),
        )
    };
    let (status, edited) = send(
        &router,
        edit(settings(&[100], false), settings(&[10, 100], false)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(edited["settings"], settings(&[10, 100], false));

    // Made from the view before that edit: refused, not undone.
    let (status, _) = send(
        &router,
        edit(settings(&[100], false), settings(&[100], true)),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    // Settings that are no batch plan are a bad request.
    let (status, _) = send(
        &router,
        edit(settings(&[10, 100], false), settings(&[50], false)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Runtime update requests, recorded.
#[derive(Default)]
struct Updates {
    requested: Mutex<Vec<(ComputerId, String)>>,
}

impl RuntimeUpdateAdmin for Updates {
    async fn request(
        &self,
        computer: ComputerId,
        bundle: &RuntimeBundle,
    ) -> Result<RuntimeUpdateRequested, ComputerError> {
        self.requested
            .lock()
            .unwrap()
            .push((computer, bundle.version.clone()));
        Ok(RuntimeUpdateRequested::Recorded(Uuid::from_u128(7)))
    }

    async fn outcome(&self, id: Uuid) -> Result<Option<RuntimeUpdateOutcome>, ComputerError> {
        Ok((id == Uuid::from_u128(7)).then_some(RuntimeUpdateOutcome::Applied))
    }
}

#[tokio::test]
async fn a_runtime_update_is_requested_and_its_outcome_read_without_echoing_its_url() {
    let updates = Arc::new(Updates::default());
    let router = runtime_updates_router(RuntimeUpdatesRouterState {
        updates: Arc::clone(&updates),
        authorization_state: MacroAuthorizationState::new(Arc::new(FakeAuthorization)),
    });
    let computer = ComputerId::new_from_uuid(Uuid::from_u128(1));
    let request = |bundle: serde_json::Value| {
        internal(
            "POST",
            "/internal/runtime-updates",
            Some(serde_json::json!({ "computer": computer, "bundle": bundle })),
        )
    };
    let bundle = serde_json::json!({
        "version": "c".repeat(40),
        "digest": "d".repeat(64),
        "url": PRESIGNED,
    });

    let (status, recorded) = send(&router, request(bundle.clone())).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(recorded, serde_json::json!({ "id": Uuid::from_u128(7) }));
    assert!(!recorded.to_string().contains("secret-signature"));
    assert_eq!(
        *updates.requested.lock().unwrap(),
        vec![(computer, "c".repeat(40))]
    );

    // A malformed bundle is refused before anything is recorded.
    let (status, refused) = send(
        &router,
        request(
            serde_json::json!({ "version": "c".repeat(40), "digest": "short", "url": PRESIGNED }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!refused.to_string().contains("secret-signature"));
    assert_eq!(updates.requested.lock().unwrap().len(), 1);

    let (_, outcome) = send(
        &router,
        internal(
            "GET",
            &format!("/internal/runtime-updates/{}", Uuid::from_u128(7)),
            None,
        ),
    )
    .await;
    assert_eq!(outcome, serde_json::json!({ "outcome": "applied" }));
    let (_, pending) = send(
        &router,
        internal(
            "GET",
            &format!("/internal/runtime-updates/{}", Uuid::from_u128(8)),
            None,
        ),
    )
    .await;
    assert_eq!(pending, serde_json::json!({ "outcome": null }));
}

const IMAGE: &str = "macro-box/2026-12-03a";
const IMAGE_URL: &str = "https://fixture.s3.amazonaws.com/firecracker-images/macro-box/2026-12-03a/rootfs.ext4.zst?X-Amz-Signature=secret-signature";

fn created_at() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-03T10:00:00Z")
        .unwrap()
        .to_utc()
}

/// Image upgrades: a start is validated as the domain does and recorded
/// unless one is already recorded. Upgrade 9 reads back paused, with a
/// computer rolled back.
#[derive(Default)]
struct Upgrades {
    started: Mutex<Vec<NewImageUpgrade>>,
}

impl ImageUpgradeAdmin for Upgrades {
    async fn start_image_upgrade(
        &self,
        request: &NewImageUpgrade,
    ) -> Result<Result<ImageUpgrade, StartUpgradeError>, ComputerError> {
        let files = match request.validate() {
            Ok(files) => files,
            Err(refused) => return Ok(Err(refused)),
        };
        let mut started = self.started.lock().unwrap();
        if !started.is_empty() {
            return Ok(Err(StartUpgradeError::AnotherUnderWay));
        }
        started.push(request.clone());
        Ok(Ok(ImageUpgrade {
            id: UpgradeId::new(Uuid::from_u128(9)),
            image: request.image.clone(),
            files,
            sources: Some(request.sources.clone()),
            batch_size: request.batch_size,
            idle_deadline_at: created_at() + request.idle_wait,
            reconnect_timeout: request.reconnect_timeout,
            state: UpgradeState::Staging,
            error: None,
            created_by: request.created_by.clone(),
            created_at: created_at(),
        }))
    }

    async fn image_upgrade(
        &self,
        id: UpgradeId,
    ) -> Result<Option<(ImageUpgrade, Vec<ComputerUpgrade>)>, ComputerError> {
        if id != UpgradeId::new(Uuid::from_u128(9)) {
            return Ok(None);
        }
        let started = self.started.lock().unwrap()[0].clone();
        let upgrade = ImageUpgrade {
            id,
            image: started.image.clone(),
            files: started.validate().unwrap(),
            sources: None,
            batch_size: started.batch_size,
            idle_deadline_at: created_at() + started.idle_wait,
            reconnect_timeout: started.reconnect_timeout,
            state: UpgradeState::Paused,
            error: Some("paused: a computer rolled back".to_owned()),
            created_by: started.created_by,
            created_at: created_at(),
        };
        let computer = |n: u128, position: u16, state: ComputerUpgradeState| ComputerUpgrade {
            upgrade_id: id,
            computer_id: ComputerId::new_from_uuid(Uuid::from_u128(n)),
            position,
            state,
            old_image: Some(GuestImage::try_new("macro-box/2026-11-24a").unwrap()),
            new_image: GuestImage::try_new(IMAGE).unwrap(),
            phase_started_at: None,
            reconnected_at: None,
            error: None,
        };
        Ok(Some((
            upgrade,
            vec![
                computer(2, 1, ComputerUpgradeState::RolledBack),
                computer(1, 0, ComputerUpgradeState::Upgraded),
            ],
        )))
    }
}

fn image_upgrades(upgrades: &Arc<Upgrades>) -> Router {
    image_upgrades_router(ImageUpgradesRouterState {
        upgrades: Arc::clone(upgrades),
        authorization_state: MacroAuthorizationState::new(Arc::new(FakeAuthorization)),
    })
}

fn image_sources(names: &[&str]) -> serde_json::Value {
    names
        .iter()
        .map(|name| {
            serde_json::json!({
                "file": { "name": name, "sha256": "e".repeat(64), "bytes": 1 },
                "url": IMAGE_URL,
            })
        })
        .collect()
}

#[tokio::test]
async fn only_an_internal_caller_starts_or_reads_an_image_upgrade() {
    let upgrades = Arc::new(Upgrades::default());
    let router = image_upgrades(&upgrades);
    let body = serde_json::json!({
        "image": IMAGE,
        "sources": image_sources(&["vmlinux", "rootfs.ext4", "boot_args"]),
        "batchSize": 1,
        "idleWaitMinutes": 30,
        "reconnectTimeoutMinutes": 10,
        "createdBy": "https://example.invalid/run/1",
    });
    for (name, value) in [
        (header::AUTHORIZATION.as_str(), "Bearer person"),
        (macro_authorization::INTERNAL_API_KEY_HEADER, "wrong-key"),
    ] {
        for request in [
            Request::post("/internal/image-upgrades")
                .header(name, value)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
            Request::get(format!("/internal/image-upgrades/{}", Uuid::from_u128(9)))
                .header(name, value)
                .body(Body::empty())
                .unwrap(),
        ] {
            let response = router.clone().oneshot(request).await.unwrap();
            assert!(response.status().is_client_error(), "{name}");
        }
    }
    assert!(upgrades.started.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_image_upgrade_starts_and_reads_back_without_echoing_its_urls() {
    let upgrades = Arc::new(Upgrades::default());
    let router = image_upgrades(&upgrades);
    let start = |sources: serde_json::Value| {
        internal(
            "POST",
            "/internal/image-upgrades",
            Some(serde_json::json!({
                "image": IMAGE,
                "sources": sources,
                "computers": [Uuid::from_u128(1), Uuid::from_u128(2)],
                "batchSize": 2,
                "idleWaitMinutes": 45,
                "reconnectTimeoutMinutes": 12,
                "createdBy": "https://example.invalid/run/1",
            })),
        )
    };

    // A source that is not https: refused before anything is recorded.
    let mut plain = image_sources(&["vmlinux", "rootfs.ext4", "boot_args"]);
    plain[0]["url"] = serde_json::json!("http://fixture.invalid/vmlinux.zst");
    let (status, _) = send(&router, start(plain)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(upgrades.started.lock().unwrap().is_empty());

    // Not the three files: refused before anything is recorded.
    let (status, refused) = send(&router, start(image_sources(&["vmlinux", "boot_args"]))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!refused.to_string().contains("secret-signature"));
    assert!(upgrades.started.lock().unwrap().is_empty());

    let (status, started) = send(
        &router,
        start(image_sources(&["vmlinux", "rootfs.ext4", "boot_args"])),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(started, serde_json::json!({ "id": Uuid::from_u128(9) }));
    {
        let recorded = upgrades.started.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].image.as_str(), IMAGE);
        assert_eq!(
            recorded[0].computers,
            vec![
                ComputerId::new_from_uuid(Uuid::from_u128(1)),
                ComputerId::new_from_uuid(Uuid::from_u128(2)),
            ]
        );
        assert_eq!(recorded[0].batch_size, 2);
        assert_eq!(recorded[0].idle_wait, chrono::Duration::minutes(45));
        assert_eq!(recorded[0].reconnect_timeout, chrono::Duration::minutes(12));
        assert_eq!(recorded[0].sources[1].url.expose(), IMAGE_URL);
    }

    // Another while that one is unfinished conflicts.
    let (status, conflict) = send(
        &router,
        start(image_sources(&["vmlinux", "rootfs.ext4", "boot_args"])),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(!conflict.to_string().contains("secret-signature"));

    let (status, shown) = send(
        &router,
        internal(
            "GET",
            &format!("/internal/image-upgrades/{}", Uuid::from_u128(9)),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!shown.to_string().contains("secret-signature"));
    assert_eq!(
        shown,
        serde_json::json!({
            "id": Uuid::from_u128(9),
            "image": IMAGE,
            "state": "paused",
            "error": "paused: a computer rolled back",
            "finished": true,
            "batchSize": 2,
            "idleDeadlineAt": "2026-12-03T10:45:00Z",
            "deadlineAt": "2026-12-03T12:45:00Z",
            "createdAt": "2026-12-03T10:00:00Z",
            "computers": [
                {
                    "computer": Uuid::from_u128(1),
                    "position": 0,
                    "state": "upgraded",
                    "oldImage": "macro-box/2026-11-24a",
                    "newImage": IMAGE,
                    "error": null,
                },
                {
                    "computer": Uuid::from_u128(2),
                    "position": 1,
                    "state": "rolled_back",
                    "oldImage": "macro-box/2026-11-24a",
                    "newImage": IMAGE,
                    "error": null,
                },
            ],
        })
    );

    let (status, _) = send(
        &router,
        internal(
            "GET",
            &format!("/internal/image-upgrades/{}", Uuid::from_u128(8)),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_image_upgrade_of_no_computers_only_stages() {
    let upgrades = Arc::new(Upgrades::default());
    let (status, _) = send(
        &image_upgrades(&upgrades),
        internal(
            "POST",
            "/internal/image-upgrades",
            Some(serde_json::json!({
                "image": IMAGE,
                "sources": image_sources(&["vmlinux", "rootfs.ext4", "boot_args"]),
                "batchSize": 1,
                "idleWaitMinutes": 30,
                "reconnectTimeoutMinutes": 10,
                "createdBy": "https://example.invalid/run/1",
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(upgrades.started.lock().unwrap()[0].computers.is_empty());
}
