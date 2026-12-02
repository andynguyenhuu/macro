//! Errors. All opaque about secrets and about why KMS refused: the AWS error
//! can tell "wrong encryption context" from "no permission", and a caller
//! that can tell them apart can probe. The detail belongs in CloudTrail.

use crate::purpose::{ContextKey, Purpose};

/// A KMS call failed. Says only whether trying again can help.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("kms operation failed")]
pub struct KmsError {
    retryable: bool,
}

impl KmsError {
    /// KMS answered and refused (wrong key or context, key gone or disabled,
    /// no permission, malformed answer): the same call fails again.
    #[must_use]
    pub const fn refused() -> Self {
        Self { retryable: false }
    }

    /// KMS could not be reached or asked to slow down: the call can succeed
    /// later.
    #[must_use]
    pub const fn unavailable() -> Self {
        Self { retryable: true }
    }

    /// Whether the same call can succeed later.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        self.retryable
    }
}

/// An encryption context could not be built. Names the key, never the value:
/// values are owner identities such as mailbox addresses.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ContextError {
    /// The purpose does not bind this key.
    #[error("{purpose} does not bind {key:?}")]
    UnexpectedKey {
        /// The purpose being bound.
        purpose: Purpose,
        /// The key it does not bind.
        key: ContextKey,
    },
    /// The key was bound twice.
    #[error("{0:?} is bound twice")]
    DuplicateKey(ContextKey),
    /// The purpose binds this key, and it was not given.
    #[error("{0:?} is not bound")]
    MissingKey(ContextKey),
    /// The value is empty, contains NUL, or is longer than KMS allows.
    #[error("{0:?} has a malformed value")]
    MalformedValue(ContextKey),
}

/// A secret could not be sealed or opened.
#[derive(Debug, thiserror::Error)]
pub enum CipherError {
    /// The KMS call failed, including because the context did not match,
    /// which is what a row moved to another owner looks like.
    #[error(transparent)]
    Kms(#[from] KmsError),
    /// The purpose is sealed by a different cipher.
    #[error("{0} is not sealed with this cipher")]
    WrongScheme(Purpose),
    /// A decrypt-only cipher was asked to seal: a wiring mistake.
    #[error("cipher has no key to seal with")]
    ReadOnly,
    /// The row was written by a scheme version this build cannot read.
    #[error("unsupported encryption version {0}")]
    UnsupportedVersion(i16),
    /// The stored envelope has an impossible shape.
    #[error("stored envelope is malformed")]
    MalformedEnvelope,
    /// The plaintext exceeds the scheme's limit.
    #[error("plaintext is too large for this cipher")]
    PlaintextTooLarge,
    /// The data key is not 32 bytes.
    #[error("data key is malformed")]
    InvalidDataKey,
    /// AES-GCM refused to seal.
    #[error("sealing failed")]
    Seal,
    /// AES-GCM refused to open: the ciphertext, nonce, key or associated data
    /// differ from what was sealed.
    #[error("opening failed")]
    Open,
}

impl CipherError {
    /// Whether the same call can succeed later.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        match self {
            Self::Kms(error) => error.is_retryable(),
            Self::WrongScheme(_)
            | Self::ReadOnly
            | Self::UnsupportedVersion(_)
            | Self::MalformedEnvelope
            | Self::PlaintextTooLarge
            | Self::InvalidDataKey
            | Self::Seal
            | Self::Open => false,
        }
    }
}
