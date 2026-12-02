use std::collections::HashMap;
use std::sync::Arc;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce as AesNonce};

use crate::context::EncryptionContext;
use crate::error::{CipherError, KmsError};
use crate::fake::{FakeKms, KmsCall, KmsOperation};
use crate::kms::Kms;
use crate::purpose::{ContextKey, Purpose};
use crate::secret::Plaintext;
use crate::types::{AeadCiphertext, KmsKeyId, Nonce, SchemeVersion};

use super::{EnvelopeCipher, SealedEnvelope};

#[tokio::test]
async fn an_envelope_opens_under_the_context_it_was_sealed_with() {
    let kms = Arc::new(FakeKms::new());
    let cipher = EnvelopeCipher::writer(
        kms.clone(),
        KmsKeyId::new("alias/microsoft".to_owned()).unwrap(),
    );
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

    let sealed = cipher
        .seal(&context, &Plaintext::new(b"refresh-token".to_vec()))
        .await
        .unwrap();
    let opened = cipher.open(&context, &sealed).await.unwrap();

    assert_eq!(opened.expose(), b"refresh-token");
    assert_eq!(sealed.version, SchemeVersion::new(1));
    assert_eq!(sealed.kms_key_id.as_str(), "alias/microsoft");
    let microsoft_context = HashMap::from([
        (
            "macro:purpose".to_owned(),
            "microsoft-refresh-token".to_owned(),
        ),
        ("macro:encryption-version".to_owned(), "1".to_owned()),
        (
            "macro:fusionauth-user-id".to_owned(),
            "6f1c1a52-2b0e-4d8a-9c3f-0a1b2c3d4e5f".to_owned(),
        ),
        (
            "macro:microsoft-mailbox".to_owned(),
            "alice@example.com".to_owned(),
        ),
    ]);
    assert_eq!(
        kms.calls(),
        vec![
            KmsCall {
                operation: KmsOperation::GenerateDataKey,
                key_id: "alias/microsoft".to_owned(),
                encryption_context: microsoft_context.clone(),
            },
            KmsCall {
                operation: KmsOperation::Decrypt,
                key_id: "alias/microsoft".to_owned(),
                encryption_context: microsoft_context,
            },
        ]
    );
}

#[tokio::test]
async fn an_envelope_moved_to_another_owner_does_not_open() {
    let kms = Arc::new(FakeKms::new());
    let cipher = EnvelopeCipher::writer(kms, KmsKeyId::new("alias/codex".to_owned()).unwrap());
    let alice = EncryptionContext::new(
        Purpose::CodexOauthConnection,
        &[(ContextKey::Owner, "macro|alice@example.com")],
    )
    .unwrap();
    let bob = EncryptionContext::new(
        Purpose::CodexOauthConnection,
        &[(ContextKey::Owner, "macro|bob@example.com")],
    )
    .unwrap();

    let sealed = cipher
        .seal(&alice, &Plaintext::new(b"{}".to_vec()))
        .await
        .unwrap();
    let result = cipher.open(&bob, &sealed).await;

    assert!(matches!(result, Err(CipherError::Kms(error)) if !error.is_retryable()));
}

#[tokio::test]
async fn a_tampered_ciphertext_does_not_open() {
    let kms = Arc::new(FakeKms::new());
    let cipher = EnvelopeCipher::writer(kms, KmsKeyId::new("alias/codex".to_owned()).unwrap());
    let context = EncryptionContext::new(
        Purpose::CodexOauthConnection,
        &[(ContextKey::Owner, "macro|alice@example.com")],
    )
    .unwrap();
    let sealed = cipher
        .seal(&context, &Plaintext::new(b"{}".to_vec()))
        .await
        .unwrap();

    let mut flipped = sealed.ciphertext.as_bytes().to_vec();
    flipped[0] ^= 1;
    let tampered = SealedEnvelope {
        ciphertext: AeadCiphertext::new(flipped),
        ..sealed
    };
    let result = cipher.open(&context, &tampered).await;

    assert!(matches!(result, Err(CipherError::Open)));
}

#[tokio::test]
async fn a_microsoft_envelope_written_by_the_old_cipher_opens() {
    // Sealed exactly as EnvelopeMicrosoftTokenCipher::encrypt sealed it, under
    // a data key the fake wraps.
    let data_key: [u8; 32] = [7; 32];
    let nonce: [u8; 12] = [9; 12];
    let mut old_aad = b"microsoft-refresh-token".to_vec();
    for part in [
        1_i16.to_be_bytes().as_slice(),
        b"6f1c1a52-2b0e-4d8a-9c3f-0a1b2c3d4e5f",
        b"alice@example.com",
    ] {
        old_aad.extend_from_slice(&(part.len() as u64).to_be_bytes());
        old_aad.extend_from_slice(part);
    }
    let old_ciphertext = Aes256Gcm::new_from_slice(&data_key)
        .unwrap()
        .encrypt(
            &AesNonce::from(nonce),
            Payload {
                msg: b"refresh-token",
                aad: &old_aad,
            },
        )
        .unwrap();

    let kms = Arc::new(FakeKms::new());
    let key = KmsKeyId::new("arn:aws:kms:us-east-1:000000000000:key/microsoft".to_owned()).unwrap();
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
    let (encrypted_data_key, kms_key_id) = kms
        .encrypt(&key, &context, &Plaintext::new(data_key.to_vec()))
        .await
        .unwrap();
    let envelope = SealedEnvelope {
        version: SchemeVersion::new(1),
        ciphertext: AeadCiphertext::new(old_ciphertext),
        encrypted_data_key,
        nonce: Nonce::from_bytes(nonce),
        kms_key_id,
    };

    let opened = EnvelopeCipher::reader(kms)
        .open(&context, &envelope)
        .await
        .unwrap();

    assert_eq!(opened.expose(), b"refresh-token");
}

#[tokio::test]
async fn a_codex_envelope_written_by_the_old_cipher_opens_from_its_jsonb() {
    // Sealed exactly as codex_connection's EnvelopeCipher::encrypt sealed it,
    // then stored as its EncryptedState JSON: byte vectors as number arrays.
    let data_key: [u8; 32] = [7; 32];
    let nonce: [u8; 12] = [9; 12];
    let old_aad =
        serde_json::to_vec(&("codex-oauth-connection", 1_u8, "macro|alice@example.com")).unwrap();
    let old_ciphertext = Aes256Gcm::new_from_slice(&data_key)
        .unwrap()
        .encrypt(
            &AesNonce::from(nonce),
            Payload {
                msg: br#"{"access_token":"at"}"#,
                aad: &old_aad,
            },
        )
        .unwrap();

    let kms = Arc::new(FakeKms::new());
    let key = KmsKeyId::new("arn:aws:kms:us-east-1:000000000000:key/codex".to_owned()).unwrap();
    let context = EncryptionContext::new(
        Purpose::CodexOauthConnection,
        &[(ContextKey::Owner, "macro|alice@example.com")],
    )
    .unwrap();
    let (encrypted_data_key, _) = kms
        .encrypt(&key, &context, &Plaintext::new(data_key.to_vec()))
        .await
        .unwrap();
    let jsonb = serde_json::json!({
        "version": 1,
        "ciphertext": old_ciphertext,
        "encrypted_data_key": encrypted_data_key.as_bytes(),
        "nonce": nonce,
        "kms_key_id": "arn:aws:kms:us-east-1:000000000000:key/codex",
    });

    let envelope: SealedEnvelope = serde_json::from_value(jsonb.clone()).unwrap();
    let opened = EnvelopeCipher::reader(kms)
        .open(&context, &envelope)
        .await
        .unwrap();

    assert_eq!(opened.expose(), br#"{"access_token":"at"}"#);
    assert_eq!(serde_json::to_value(&envelope).unwrap(), jsonb);
}

#[tokio::test]
async fn a_pinned_cipher_unwraps_with_its_own_key_not_the_rows() {
    let kms = Arc::new(FakeKms::new());
    let writer = EnvelopeCipher::writer(
        kms.clone(),
        KmsKeyId::new("alias/other".to_owned()).unwrap(),
    );
    let pinned = EnvelopeCipher::pinned(
        kms.clone(),
        KmsKeyId::new("alias/configured".to_owned()).unwrap(),
    );
    let context = EncryptionContext::new(
        Purpose::CodexOauthConnection,
        &[(ContextKey::Owner, "macro|alice@example.com")],
    )
    .unwrap();
    let sealed = writer
        .seal(&context, &Plaintext::new(b"{}".to_vec()))
        .await
        .unwrap();

    let result = pinned.open(&context, &sealed).await;

    assert!(matches!(result, Err(CipherError::Kms(_))));
    assert_eq!(kms.calls()[1].key_id, "alias/configured");
}

#[tokio::test]
async fn a_reader_cannot_seal() {
    let cipher = EnvelopeCipher::reader(Arc::new(FakeKms::new()));
    let context = EncryptionContext::new(
        Purpose::CodexOauthConnection,
        &[(ContextKey::Owner, "macro|alice@example.com")],
    )
    .unwrap();

    let result = cipher.seal(&context, &Plaintext::new(b"{}".to_vec())).await;

    assert!(matches!(result, Err(CipherError::ReadOnly)));
}

#[tokio::test]
async fn a_direct_purpose_is_not_sealed_as_an_envelope() {
    let cipher = EnvelopeCipher::writer(
        Arc::new(FakeKms::new()),
        KmsKeyId::new("alias/cursor".to_owned()).unwrap(),
    );
    let context = EncryptionContext::new(
        Purpose::CursorApiKey,
        &[(ContextKey::UserId, "macro|alice@example.com")],
    )
    .unwrap();

    let result = cipher
        .seal(&context, &Plaintext::new(b"crsr_key".to_vec()))
        .await;

    assert!(matches!(
        result,
        Err(CipherError::WrongScheme(Purpose::CursorApiKey))
    ));
}

#[tokio::test]
async fn malformed_envelopes_are_refused_before_calling_kms() {
    let kms = Arc::new(FakeKms::new());
    let cipher = EnvelopeCipher::writer(
        kms.clone(),
        KmsKeyId::new("alias/codex".to_owned()).unwrap(),
    );
    let context = EncryptionContext::new(
        Purpose::CodexOauthConnection,
        &[(ContextKey::Owner, "macro|alice@example.com")],
    )
    .unwrap();
    let sealed = cipher
        .seal(&context, &Plaintext::new(b"{}".to_vec()))
        .await
        .unwrap();

    let future_version = SealedEnvelope {
        version: SchemeVersion::new(2),
        ..sealed.clone()
    };
    let short_ciphertext = SealedEnvelope {
        ciphertext: AeadCiphertext::new(vec![0; 15]),
        ..sealed.clone()
    };
    let empty_data_key = SealedEnvelope {
        encrypted_data_key: crate::types::KmsCiphertext::new(Vec::new()),
        ..sealed
    };

    assert!(matches!(
        cipher.open(&context, &future_version).await,
        Err(CipherError::UnsupportedVersion(2))
    ));
    assert!(matches!(
        cipher.open(&context, &short_ciphertext).await,
        Err(CipherError::MalformedEnvelope)
    ));
    assert!(matches!(
        cipher.open(&context, &empty_data_key).await,
        Err(CipherError::MalformedEnvelope)
    ));
    assert_eq!(kms.calls().len(), 1);
}

#[tokio::test]
async fn an_unavailable_kms_is_retryable() {
    let kms = Arc::new(FakeKms::new());
    kms.fail_next(KmsError::unavailable());
    let cipher = EnvelopeCipher::writer(kms, KmsKeyId::new("alias/codex".to_owned()).unwrap());
    let context = EncryptionContext::new(
        Purpose::CodexOauthConnection,
        &[(ContextKey::Owner, "macro|alice@example.com")],
    )
    .unwrap();

    let result = cipher.seal(&context, &Plaintext::new(b"{}".to_vec())).await;

    assert!(result.is_err_and(|error| error.is_retryable()));
}
