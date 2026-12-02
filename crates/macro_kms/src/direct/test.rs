use std::collections::HashMap;
use std::sync::Arc;

use crate::context::EncryptionContext;
use crate::error::{CipherError, KmsError};
use crate::fake::{FakeKms, KmsCall, KmsOperation};
use crate::purpose::{ContextKey, Purpose};
use crate::secret::Plaintext;
use crate::types::{KmsKeyId, SchemeVersion};

use super::{DirectCipher, SealedDirect};

#[tokio::test]
async fn a_secret_round_trips_with_the_exact_kms_parameters() {
    let kms = Arc::new(FakeKms::new());
    let writer = DirectCipher::writer(
        kms.clone(),
        KmsKeyId::new("alias/cursor".to_owned()).unwrap(),
    );
    let reader = DirectCipher::reader(kms.clone());
    let context = EncryptionContext::new(
        Purpose::CursorApiKey,
        &[(ContextKey::UserId, "macro|alice@example.com")],
    )
    .unwrap();

    let sealed = writer
        .seal(&context, &Plaintext::new(b"crsr_secret".to_vec()))
        .await
        .unwrap();
    let opened = reader.open(&context, &sealed).await.unwrap();

    assert_eq!(opened.expose(), b"crsr_secret");
    assert_eq!(sealed.version, SchemeVersion::new(1));
    let cursor_context = HashMap::from([
        ("macro:purpose".to_owned(), "cursor-api-key".to_owned()),
        ("macro:encryption-version".to_owned(), "1".to_owned()),
        (
            "macro:user-id".to_owned(),
            "macro|alice@example.com".to_owned(),
        ),
    ]);
    assert_eq!(
        kms.calls(),
        vec![
            KmsCall {
                operation: KmsOperation::Encrypt,
                key_id: "alias/cursor".to_owned(),
                encryption_context: cursor_context.clone(),
            },
            // The reader names the key the row recorded.
            KmsCall {
                operation: KmsOperation::Decrypt,
                key_id: "alias/cursor".to_owned(),
                encryption_context: cursor_context,
            },
        ]
    );
}

#[tokio::test]
async fn a_secret_moved_to_another_user_does_not_decrypt() {
    let kms = Arc::new(FakeKms::new());
    let cipher = DirectCipher::writer(kms, KmsKeyId::new("alias/cursor".to_owned()).unwrap());
    let alice = EncryptionContext::new(
        Purpose::CursorApiKey,
        &[(ContextKey::UserId, "macro|alice@example.com")],
    )
    .unwrap();
    let bob = EncryptionContext::new(
        Purpose::CursorApiKey,
        &[(ContextKey::UserId, "macro|bob@example.com")],
    )
    .unwrap();

    let sealed = cipher
        .seal(&alice, &Plaintext::new(b"crsr_secret".to_vec()))
        .await
        .unwrap();
    let result = cipher.open(&bob, &sealed).await;

    assert!(matches!(result, Err(CipherError::Kms(error)) if !error.is_retryable()));
}

#[tokio::test]
async fn a_secret_of_another_purpose_does_not_decrypt() {
    let kms = Arc::new(FakeKms::new());
    let cipher = DirectCipher::writer(kms, KmsKeyId::new("alias/cursor".to_owned()).unwrap());
    let agent = EncryptionContext::new(
        Purpose::AgentApiKey,
        &[
            (ContextKey::BotId, "0194b2a6-7c1e-7d3f-9a8b-1c2d3e4f5a6b"),
            (ContextKey::Provider, "anthropic"),
        ],
    )
    .unwrap();
    let cursor = EncryptionContext::new(
        Purpose::CursorApiKey,
        &[(ContextKey::UserId, "0194b2a6-7c1e-7d3f-9a8b-1c2d3e4f5a6b")],
    )
    .unwrap();

    let sealed = cipher
        .seal(&agent, &Plaintext::new(b"sk-ant".to_vec()))
        .await
        .unwrap();
    let result = cipher.open(&cursor, &sealed).await;

    assert!(matches!(result, Err(CipherError::Kms(_))));
}

#[tokio::test]
async fn plaintext_over_the_kms_limit_is_refused_before_calling_kms() {
    let kms = Arc::new(FakeKms::new());
    let cipher = DirectCipher::writer(kms.clone(), KmsKeyId::new("alias/mcp".to_owned()).unwrap());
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

    let at_limit = cipher
        .seal(&context, &Plaintext::new(vec![b'x'; 4096]))
        .await;
    let over_limit = cipher
        .seal(&context, &Plaintext::new(vec![b'x'; 4097]))
        .await;

    assert!(at_limit.is_ok());
    assert!(matches!(over_limit, Err(CipherError::PlaintextTooLarge)));
    assert_eq!(kms.calls().len(), 1);
}

#[tokio::test]
async fn a_pinned_cipher_decrypts_with_its_own_key_not_the_rows() {
    let kms = Arc::new(FakeKms::new());
    let cipher = DirectCipher::pinned(
        kms.clone(),
        KmsKeyId::new("alias/proxy".to_owned()).unwrap(),
    );
    let context = EncryptionContext::new(
        Purpose::AgentBrowserProxy,
        &[(ContextKey::ProxyId, "0194b2a6-7c1e-7d3f-9a8b-1c2d3e4f5a6b")],
    )
    .unwrap();
    let sealed = cipher
        .seal(&context, &Plaintext::new(b"\x00\x04userpass".to_vec()))
        .await
        .unwrap();
    let relabelled = SealedDirect {
        kms_key_id: crate::types::KmsKeyArn::new("alias/elsewhere".to_owned()).unwrap(),
        ..sealed
    };

    let opened = cipher.open(&context, &relabelled).await.unwrap();

    assert_eq!(opened.expose(), b"\x00\x04userpass");
    assert_eq!(kms.calls()[1].key_id, "alias/proxy");
}

#[tokio::test]
async fn an_unknown_version_is_refused_before_calling_kms() {
    let kms = Arc::new(FakeKms::new());
    let cipher = DirectCipher::writer(
        kms.clone(),
        KmsKeyId::new("alias/cursor".to_owned()).unwrap(),
    );
    let context = EncryptionContext::new(
        Purpose::CursorApiKey,
        &[(ContextKey::UserId, "macro|alice@example.com")],
    )
    .unwrap();
    let sealed = cipher
        .seal(&context, &Plaintext::new(b"crsr_secret".to_vec()))
        .await
        .unwrap();

    let result = cipher
        .open(
            &context,
            &SealedDirect {
                version: SchemeVersion::new(2),
                ..sealed
            },
        )
        .await;

    assert!(matches!(result, Err(CipherError::UnsupportedVersion(2))));
    assert_eq!(kms.calls().len(), 1);
}

#[tokio::test]
async fn a_reader_cannot_seal_and_an_envelope_purpose_is_refused() {
    let reader = DirectCipher::reader(Arc::new(FakeKms::new()));
    let writer = DirectCipher::writer(
        Arc::new(FakeKms::new()),
        KmsKeyId::new("alias/codex".to_owned()).unwrap(),
    );
    let cursor = EncryptionContext::new(
        Purpose::CursorApiKey,
        &[(ContextKey::UserId, "macro|alice@example.com")],
    )
    .unwrap();
    let codex = EncryptionContext::new(
        Purpose::CodexOauthConnection,
        &[(ContextKey::Owner, "macro|alice@example.com")],
    )
    .unwrap();

    let read_only = reader
        .seal(&cursor, &Plaintext::new(b"crsr_secret".to_vec()))
        .await;
    let wrong_scheme = writer.seal(&codex, &Plaintext::new(b"{}".to_vec())).await;

    assert!(matches!(read_only, Err(CipherError::ReadOnly)));
    assert!(matches!(
        wrong_scheme,
        Err(CipherError::WrongScheme(Purpose::CodexOauthConnection))
    ));
}

#[tokio::test]
async fn a_refused_call_is_not_retryable_and_an_unavailable_one_is() {
    let kms = Arc::new(FakeKms::new());
    kms.fail_next(KmsError::refused());
    kms.fail_next(KmsError::unavailable());
    let cipher = DirectCipher::writer(kms, KmsKeyId::new("alias/cursor".to_owned()).unwrap());
    let context = EncryptionContext::new(
        Purpose::CursorApiKey,
        &[(ContextKey::UserId, "macro|alice@example.com")],
    )
    .unwrap();

    let refused = cipher
        .seal(&context, &Plaintext::new(b"crsr_secret".to_vec()))
        .await;
    let unavailable = cipher
        .seal(&context, &Plaintext::new(b"crsr_secret".to_vec()))
        .await;

    assert!(refused.is_err_and(|error| !error.is_retryable()));
    assert!(unavailable.is_err_and(|error| error.is_retryable()));
}
