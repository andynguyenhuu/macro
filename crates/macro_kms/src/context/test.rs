//! Golden vectors: each expected map and byte string is copied from the
//! hand-written cipher that wrote the purpose's existing rows. A failure here
//! means those rows no longer decrypt.

use std::collections::HashMap;

use crate::error::ContextError;
use crate::purpose::{AadLayout, ContextKey, Purpose};

use super::EncryptionContext;

#[test]
fn cursor_api_key_context_matches_cursor_api_key_cipher() {
    // crates/cursor_api_key/src/cipher.rs, KeyOwner::encryption_context.
    let context = EncryptionContext::new(
        Purpose::CursorApiKey,
        &[(ContextKey::UserId, "macro|alice@example.com")],
    )
    .unwrap();

    assert_eq!(
        context.kms_map(),
        HashMap::from([
            ("macro:purpose".to_owned(), "cursor-api-key".to_owned()),
            ("macro:encryption-version".to_owned(), "1".to_owned()),
            (
                "macro:user-id".to_owned(),
                "macro|alice@example.com".to_owned()
            ),
        ])
    );
}

#[test]
fn agent_api_key_context_matches_agent_api_keys_cipher() {
    // crates/agent_api_keys/src/outbound/kms.rs, encryption_context.
    let context = EncryptionContext::new(
        Purpose::AgentApiKey,
        &[
            (ContextKey::BotId, "0194b2a6-7c1e-7d3f-9a8b-1c2d3e4f5a6b"),
            (ContextKey::Provider, "anthropic"),
        ],
    )
    .unwrap();

    assert_eq!(
        context.kms_map(),
        HashMap::from([
            ("macro:purpose".to_owned(), "agent-api-key".to_owned()),
            ("macro:encryption-version".to_owned(), "1".to_owned()),
            (
                "macro:bot-id".to_owned(),
                "0194b2a6-7c1e-7d3f-9a8b-1c2d3e4f5a6b".to_owned()
            ),
            ("macro:provider".to_owned(), "anthropic".to_owned()),
        ])
    );
}

#[test]
fn mcp_authorization_code_context_matches_mcp_auth_proxy() {
    // services/mcp_auth_proxy/src/outbound/postgres.rs, encryption_context.
    let context = EncryptionContext::new(
        Purpose::McpOauthAuthorizationCode,
        &[
            (
                ContextKey::CodeDigest,
                "n4bQgYhMfWWaL-qgxVrQFaO_TxsrC4Is0V1sFbDwCgg",
            ),
            (ContextKey::ClientId, "mcp-client-1"),
        ],
    )
    .unwrap();

    assert_eq!(
        context.kms_map(),
        HashMap::from([
            (
                "macro:purpose".to_owned(),
                "mcp-oauth-authorization-code".to_owned()
            ),
            ("macro:encryption-version".to_owned(), "1".to_owned()),
            (
                "macro:code-digest".to_owned(),
                "n4bQgYhMfWWaL-qgxVrQFaO_TxsrC4Is0V1sFbDwCgg".to_owned()
            ),
            ("macro:client-id".to_owned(), "mcp-client-1".to_owned()),
        ])
    );
}

#[test]
fn microsoft_refresh_token_context_matches_microsoft_token_cipher() {
    // services/authentication_service/src/microsoft_token_cipher.rs,
    // EncryptionIdentity::kms_encryption_context.
    let context = EncryptionContext::new(
        Purpose::MicrosoftRefreshToken,
        &[
            (
                ContextKey::FusionauthUserId,
                "6f1c1a52-2b0e-4d8a-9c3f-0a1b2c3d4e5f",
            ),
            (ContextKey::MicrosoftMailbox, "alice@example.com"),
        ],
    )
    .unwrap();

    assert_eq!(
        context.kms_map(),
        HashMap::from([
            (
                "macro:purpose".to_owned(),
                "microsoft-refresh-token".to_owned()
            ),
            ("macro:encryption-version".to_owned(), "1".to_owned()),
            (
                "macro:fusionauth-user-id".to_owned(),
                "6f1c1a52-2b0e-4d8a-9c3f-0a1b2c3d4e5f".to_owned()
            ),
            (
                "macro:microsoft-mailbox".to_owned(),
                "alice@example.com".to_owned()
            ),
        ])
    );
}

#[test]
fn codex_context_is_unprefixed_as_codex_connection_wrote_it() {
    // crates/codex_connection/src/outbound/cipher.rs, context.
    let context = EncryptionContext::new(
        Purpose::CodexOauthConnection,
        &[(ContextKey::Owner, "macro|alice@example.com")],
    )
    .unwrap();

    assert_eq!(
        context.kms_map(),
        HashMap::from([
            ("purpose".to_owned(), "codex-oauth-connection".to_owned()),
            ("owner".to_owned(), "macro|alice@example.com".to_owned()),
            ("version".to_owned(), "1".to_owned()),
        ])
    );
}

#[test]
fn whatsapp_session_context_matches_whatsapp_store_pg() {
    // crates/whatsapp_store_pg/src/kms.rs, encryption_context.
    let context = EncryptionContext::new(
        Purpose::WhatsAppSession,
        &[
            (ContextKey::UserId, "macro|alice@example.com"),
            (
                ContextKey::AccountId,
                "0194b2a6-7c1e-7d3f-9a8b-1c2d3e4f5a6b",
            ),
        ],
    )
    .unwrap();

    assert_eq!(
        context.kms_map(),
        HashMap::from([
            ("macro:purpose".to_owned(), "whatsapp-session".to_owned()),
            (
                "macro:user-id".to_owned(),
                "macro|alice@example.com".to_owned()
            ),
            (
                "macro:account-id".to_owned(),
                "0194b2a6-7c1e-7d3f-9a8b-1c2d3e4f5a6b".to_owned()
            ),
            ("macro:encryption-version".to_owned(), "1".to_owned()),
        ])
    );
}

#[test]
fn agent_browser_proxy_context_has_no_version_and_an_underscored_key() {
    // PR #12800, crates/team_agents/src/outbound/kms_proxy_credentials.rs,
    // encryption_context. Pending decision D1.
    let context = EncryptionContext::new(
        Purpose::AgentBrowserProxy,
        &[(ContextKey::ProxyId, "0194b2a6-7c1e-7d3f-9a8b-1c2d3e4f5a6b")],
    )
    .unwrap();

    assert_eq!(
        context.kms_map(),
        HashMap::from([
            ("macro:purpose".to_owned(), "agent-browser-proxy".to_owned()),
            (
                "macro:proxy_id".to_owned(),
                "0194b2a6-7c1e-7d3f-9a8b-1c2d3e4f5a6b".to_owned()
            ),
        ])
    );
}

#[test]
fn connectors_grant_context_matches_grant_cipher() {
    // PR #12033, crates/connectors/src/outbound/native_api/cipher.rs, context.
    let context = EncryptionContext::new(
        Purpose::ConnectorsApiAppGrant,
        &[
            (ContextKey::UserId, "macro|alice@example.com"),
            (ContextKey::App, "linear"),
        ],
    )
    .unwrap();

    assert_eq!(
        context.kms_map(),
        HashMap::from([
            (
                "macro:purpose".to_owned(),
                "connectors-api-app-grant".to_owned()
            ),
            ("macro:encryption-version".to_owned(), "1".to_owned()),
            (
                "macro:user-id".to_owned(),
                "macro|alice@example.com".to_owned()
            ),
            ("macro:app".to_owned(), "linear".to_owned()),
        ])
    );
}

#[test]
fn microsoft_aad_matches_microsoft_token_cipher() {
    // EncryptionIdentity::aad: the purpose unprefixed, then the i16 version,
    // user id and mailbox, each after a big-endian u64 length.
    let context = EncryptionContext::new(
        Purpose::MicrosoftRefreshToken,
        &[
            (ContextKey::FusionauthUserId, "user-1"),
            (ContextKey::MicrosoftMailbox, "a@example.com"),
        ],
    )
    .unwrap();

    let expected: Vec<u8> = [
        b"microsoft-refresh-token".as_slice(),
        &[0, 0, 0, 0, 0, 0, 0, 2],
        &[0, 1],
        &[0, 0, 0, 0, 0, 0, 0, 6],
        b"user-1",
        &[0, 0, 0, 0, 0, 0, 0, 13],
        b"a@example.com",
    ]
    .concat();
    assert_eq!(context.associated_data(AadLayout::MicrosoftV1), expected);
}

#[test]
fn codex_aad_matches_codex_connection_cipher() {
    // aad: serde_json::to_vec(&(PURPOSE, VERSION, owner)) with VERSION: u8.
    let context = EncryptionContext::new(
        Purpose::CodexOauthConnection,
        &[(ContextKey::Owner, "macro|a\"b@example.com")],
    )
    .unwrap();

    assert_eq!(
        context.associated_data(AadLayout::JsonArrayV1),
        br#"["codex-oauth-connection",1,"macro|a\"b@example.com"]"#.to_vec()
    );
}

#[test]
fn connectors_aad_matches_grant_cipher() {
    // aad: serde_json::json!([PURPOSE, VERSION, user, app]).to_string().
    let context = EncryptionContext::new(
        Purpose::ConnectorsApiAppGrant,
        &[
            (ContextKey::App, "linear"),
            (ContextKey::UserId, "macro|alice@example.com"),
        ],
    )
    .unwrap();

    assert_eq!(
        context.associated_data(AadLayout::JsonArrayV1),
        br#"["connectors-api-app-grant",1,"macro|alice@example.com","linear"]"#.to_vec()
    );
}

#[test]
fn canonical_aad_length_prefixes_every_part() {
    let context = EncryptionContext::new(
        Purpose::ConnectorsApiAppGrant,
        &[(ContextKey::UserId, "u"), (ContextKey::App, "linear")],
    )
    .unwrap();

    let expected: Vec<u8> = [
        [0, 0, 0, 24].as_slice(),
        b"connectors-api-app-grant",
        &[0, 0, 0, 2],
        &[0, 1],
        &[0, 0, 0, 1],
        b"u",
        &[0, 0, 0, 6],
        b"linear",
    ]
    .concat();
    assert_eq!(context.associated_data(AadLayout::Canonical), expected);
}

#[test]
fn a_key_the_purpose_does_not_bind_is_refused() {
    let result = EncryptionContext::new(
        Purpose::CursorApiKey,
        &[
            (ContextKey::UserId, "macro|alice@example.com"),
            (ContextKey::App, "linear"),
        ],
    );

    assert_eq!(
        result,
        Err(ContextError::UnexpectedKey {
            purpose: Purpose::CursorApiKey,
            key: ContextKey::App,
        })
    );
}

#[test]
fn a_missing_binding_is_refused() {
    let result = EncryptionContext::new(
        Purpose::ConnectorsApiAppGrant,
        &[(ContextKey::UserId, "macro|alice@example.com")],
    );

    assert_eq!(result, Err(ContextError::MissingKey(ContextKey::App)));
}

#[test]
fn a_key_bound_twice_is_refused() {
    let result = EncryptionContext::new(
        Purpose::CursorApiKey,
        &[
            (ContextKey::UserId, "macro|alice@example.com"),
            (ContextKey::UserId, "macro|bob@example.com"),
        ],
    );

    assert_eq!(result, Err(ContextError::DuplicateKey(ContextKey::UserId)));
}

#[test]
fn empty_and_nul_values_are_refused() {
    let empty = EncryptionContext::new(Purpose::CursorApiKey, &[(ContextKey::UserId, "")]);
    let nul = EncryptionContext::new(Purpose::CursorApiKey, &[(ContextKey::UserId, "macro|a\0b")]);

    assert_eq!(empty, Err(ContextError::MalformedValue(ContextKey::UserId)));
    assert_eq!(nul, Err(ContextError::MalformedValue(ContextKey::UserId)));
}
