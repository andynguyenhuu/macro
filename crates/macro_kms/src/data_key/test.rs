//! With a fixed key and nonce, sealing produces exactly the bytes the
//! hand-written ciphers produced, computed here with `aes_gcm` the way each of
//! them called it.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce as AesNonce};

use crate::context::EncryptionContext;
use crate::error::CipherError;
use crate::purpose::{AadLayout, ContextKey, Purpose};
use crate::types::Nonce;

use super::DataKey;

const KEY: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
const NONCE: [u8; 12] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab,
];

#[test]
fn microsoft_envelope_bytes_match_microsoft_token_cipher() {
    // EnvelopeMicrosoftTokenCipher::encrypt, with its AAD built as
    // EncryptionIdentity::aad builds it.
    let mut old_aad = b"microsoft-refresh-token".to_vec();
    for part in [
        1_i16.to_be_bytes().as_slice(),
        b"6f1c1a52-2b0e-4d8a-9c3f-0a1b2c3d4e5f",
        b"alice@example.com",
    ] {
        old_aad.extend_from_slice(&(part.len() as u64).to_be_bytes());
        old_aad.extend_from_slice(part);
    }
    let expected = Aes256Gcm::new_from_slice(&KEY)
        .unwrap()
        .encrypt(
            &AesNonce::from(NONCE),
            Payload {
                msg: b"M.C507_BAY.0.U.-refresh-token",
                aad: &old_aad,
            },
        )
        .unwrap();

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
    let sealed = DataKey::from_bytes(&KEY)
        .unwrap()
        .seal_with_nonce(
            Nonce::from_bytes(NONCE),
            &context.associated_data(AadLayout::MicrosoftV1),
            b"M.C507_BAY.0.U.-refresh-token",
        )
        .unwrap();

    assert_eq!(sealed.ciphertext.as_bytes(), expected.as_slice());
}

#[test]
fn codex_envelope_bytes_match_codex_connection_cipher() {
    // EnvelopeCipher::encrypt in codex_connection, with
    // aad = serde_json::to_vec(&(PURPOSE, VERSION, owner)).
    let old_aad =
        serde_json::to_vec(&("codex-oauth-connection", 1_u8, "macro|alice@example.com")).unwrap();
    let expected = Aes256Gcm::new_from_slice(&KEY)
        .unwrap()
        .encrypt(
            &AesNonce::from(NONCE),
            Payload {
                msg: br#"{"access_token":"at","refresh_token":"rt"}"#,
                aad: &old_aad,
            },
        )
        .unwrap();

    let context = EncryptionContext::new(
        Purpose::CodexOauthConnection,
        &[(ContextKey::Owner, "macro|alice@example.com")],
    )
    .unwrap();
    let sealed = DataKey::from_bytes(&KEY)
        .unwrap()
        .seal_with_nonce(
            Nonce::from_bytes(NONCE),
            &context.associated_data(AadLayout::JsonArrayV1),
            br#"{"access_token":"at","refresh_token":"rt"}"#,
        )
        .unwrap();

    assert_eq!(sealed.ciphertext.as_bytes(), expected.as_slice());
}

#[test]
fn whatsapp_value_bytes_match_value_cipher() {
    // ValueCipher::seal: the account's 16 bytes, then the store name and each
    // key part after a big-endian u32 length. The caller builds this AAD.
    let account_id: [u8; 16] = [
        0x01, 0x94, 0xb2, 0xa6, 0x7c, 0x1e, 0x7d, 0x3f, 0x9a, 0x8b, 0x1c, 0x2d, 0x3e, 0x4f, 0x5a,
        0x6b,
    ];
    let aad: Vec<u8> = [
        account_id.as_slice(),
        &[0, 0, 0, 7],
        b"session",
        &[0, 0, 0, 5],
        b"peer1",
    ]
    .concat();
    let expected = Aes256Gcm::new(&KEY.into())
        .encrypt(
            &AesNonce::from(NONCE),
            Payload {
                msg: b"signal session record",
                aad: &aad,
            },
        )
        .unwrap();

    let sealed = DataKey::from_bytes(&KEY)
        .unwrap()
        .seal_with_nonce(Nonce::from_bytes(NONCE), &aad, b"signal session record")
        .unwrap();

    assert_eq!(sealed.ciphertext.as_bytes(), expected.as_slice());
}

#[test]
fn a_value_opens_only_under_its_associated_data() {
    let key = DataKey::from_bytes(&KEY).unwrap();
    let sealed = key.seal(b"account-1/session/peer1", b"value").unwrap();

    let opened = key
        .open(
            b"account-1/session/peer1",
            &sealed.nonce,
            &sealed.ciphertext,
        )
        .unwrap();
    let moved = key.open(
        b"account-1/session/peer2",
        &sealed.nonce,
        &sealed.ciphertext,
    );

    assert_eq!(opened.expose(), b"value");
    assert!(matches!(moved, Err(CipherError::Open)));
}

#[test]
fn a_data_key_of_any_other_length_is_refused() {
    let result = DataKey::from_bytes(&[0_u8; 16]);

    assert!(matches!(result, Err(CipherError::InvalidDataKey)));
}
