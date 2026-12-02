use std::sync::Arc;

use crate::context::EncryptionContext;
use crate::error::CipherError;
use crate::fake::{FakeKms, KmsOperation};
use crate::purpose::{ContextKey, Purpose};
use crate::types::{KmsKeyArn, KmsKeyId};

use super::{DataKeyWrapper, WrappedDataKey};

#[tokio::test]
async fn an_unwrapped_key_opens_what_the_generated_key_sealed() {
    let kms = Arc::new(FakeKms::new());
    let wrapper = DataKeyWrapper::pinned(
        kms.clone(),
        KmsKeyId::new("alias/whatsapp".to_owned()).unwrap(),
    );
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

    let (generated, wrapped) = wrapper.generate(&context).await.unwrap();
    let sealed = generated.seal(b"session/peer1", b"record").unwrap();
    let unwrapped = wrapper.unwrap(&context, &wrapped).await.unwrap();
    let opened = unwrapped
        .open(b"session/peer1", &sealed.nonce, &sealed.ciphertext)
        .unwrap();

    assert_eq!(opened.expose(), b"record");
    let operations: Vec<KmsOperation> = kms.calls().iter().map(|call| call.operation).collect();
    assert_eq!(
        operations,
        vec![KmsOperation::GenerateDataKey, KmsOperation::Decrypt]
    );
}

#[tokio::test]
async fn a_key_moved_to_another_account_does_not_unwrap() {
    let kms = Arc::new(FakeKms::new());
    let wrapper = DataKeyWrapper::pinned(kms, KmsKeyId::new("alias/whatsapp".to_owned()).unwrap());
    let first = EncryptionContext::new(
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
    let second = EncryptionContext::new(
        Purpose::WhatsAppSession,
        &[
            (ContextKey::UserId, "macro|alice@example.com"),
            (
                ContextKey::AccountId,
                "0194b2a6-7c1e-7d3f-9a8b-1c2d3e4f5a6c",
            ),
        ],
    )
    .unwrap();

    let (_, wrapped) = wrapper.generate(&first).await.unwrap();
    let result = wrapper.unwrap(&second, &wrapped).await;

    assert!(matches!(result, Err(CipherError::Kms(_))));
}

#[tokio::test]
async fn a_pinned_wrapper_ignores_the_recorded_key() {
    let kms = Arc::new(FakeKms::new());
    let wrapper = DataKeyWrapper::pinned(
        kms.clone(),
        KmsKeyId::new("alias/whatsapp".to_owned()).unwrap(),
    );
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
    let (_, wrapped) = wrapper.generate(&context).await.unwrap();

    let relabelled = WrappedDataKey {
        kms_key_id: KmsKeyArn::new("alias/elsewhere".to_owned()).unwrap(),
        ..wrapped
    };
    let unwrapped = wrapper.unwrap(&context, &relabelled).await;

    assert!(unwrapped.is_ok());
    assert_eq!(kms.calls()[1].key_id, "alias/whatsapp");
}

#[tokio::test]
async fn only_wrapped_data_key_purposes_are_wrapped() {
    let wrapper = DataKeyWrapper::writer(
        Arc::new(FakeKms::new()),
        KmsKeyId::new("alias/cursor".to_owned()).unwrap(),
    );
    let context = EncryptionContext::new(
        Purpose::CursorApiKey,
        &[(ContextKey::UserId, "macro|alice@example.com")],
    )
    .unwrap();

    let result = wrapper.generate(&context).await;

    assert!(matches!(
        result,
        Err(CipherError::WrongScheme(Purpose::CursorApiKey))
    ));
}
