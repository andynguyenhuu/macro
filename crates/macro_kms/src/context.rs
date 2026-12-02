//! What a ciphertext is bound to, and its two encodings: the KMS encryption
//! context map and an envelope's AES-GCM associated data.

#[cfg(test)]
mod test;

use std::collections::HashMap;

use crate::error::ContextError;
use crate::purpose::{AadLayout, ContextKey, ContextLayout, Purpose};

/// KMS caps a whole encryption context at 8,192 bytes, so no row was ever
/// written with a longer value.
const MAX_CONTEXT_VALUE_BYTES: usize = 8192;

/// A purpose and the owner identities a ciphertext is bound to.
///
/// KMS requires the same context on decrypt as on encrypt, so a row copied to
/// another owner does not decrypt. Values are taken as given: normalize them
/// (trim, lowercase) before binding, the same way on every write and read.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptionContext {
    purpose: Purpose,
    /// One per [`Purpose::bindings`] key, in that order.
    values: Vec<String>,
}

impl EncryptionContext {
    /// Binds exactly the keys `purpose` declares, in any order. Values must
    /// be non-empty and NUL-free.
    pub fn new(purpose: Purpose, bindings: &[(ContextKey, &str)]) -> Result<Self, ContextError> {
        let keys = purpose.bindings();
        let mut values: Vec<Option<String>> = vec![None; keys.len()];

        for &(key, value) in bindings {
            let position = keys
                .iter()
                .position(|declared| *declared == key)
                .ok_or(ContextError::UnexpectedKey { purpose, key })?;

            let malformed =
                value.is_empty() || value.contains('\0') || value.len() > MAX_CONTEXT_VALUE_BYTES;
            if malformed {
                return Err(ContextError::MalformedValue(key));
            }

            let slot = values
                .get_mut(position)
                .ok_or(ContextError::UnexpectedKey { purpose, key })?;
            if slot.is_some() {
                return Err(ContextError::DuplicateKey(key));
            }
            *slot = Some(value.to_owned());
        }

        let values = keys
            .iter()
            .zip(values)
            .map(|(key, value)| value.ok_or(ContextError::MissingKey(*key)))
            .collect::<Result<_, _>>()?;
        Ok(Self { purpose, values })
    }

    /// The purpose this context binds.
    #[must_use]
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    /// The exact encryption context sent to KMS. Public for callers' golden
    /// tests; ciphers build it themselves.
    #[must_use]
    pub fn kms_map(&self) -> HashMap<String, String> {
        let version = self.purpose.version().get().to_string();
        let mut map = HashMap::with_capacity(self.values.len() + 2);

        match self.purpose.context_layout() {
            ContextLayout::Standard => {
                map.insert("macro:purpose".to_owned(), self.purpose.as_str().to_owned());
                map.insert("macro:encryption-version".to_owned(), version);
            }
            ContextLayout::CodexV1 => {
                map.insert("purpose".to_owned(), self.purpose.as_str().to_owned());
                map.insert("version".to_owned(), version);
            }
            ContextLayout::NoVersionV1 => {
                map.insert("macro:purpose".to_owned(), self.purpose.as_str().to_owned());
            }
        }

        for (key, value) in self.purpose.bindings().iter().zip(&self.values) {
            map.insert(key.as_str().to_owned(), value.clone());
        }
        map
    }

    /// The AES-GCM associated data for `layout`.
    pub(crate) fn associated_data(&self, layout: AadLayout) -> Vec<u8> {
        let purpose = self.purpose.as_str();
        let version = self.purpose.version().get();
        let version_bytes = version.to_be_bytes();

        match layout {
            AadLayout::Canonical => {
                let parts = [purpose.as_bytes(), version_bytes.as_slice()]
                    .into_iter()
                    .chain(self.values.iter().map(String::as_bytes));
                let mut aad = Vec::new();
                for part in parts {
                    // Context values are capped far below 4 GiB.
                    let length = u32::try_from(part.len()).unwrap_or(u32::MAX);
                    aad.extend_from_slice(&length.to_be_bytes());
                    aad.extend_from_slice(part);
                }
                aad
            }
            AadLayout::MicrosoftV1 => {
                // The purpose is not length-prefixed; everything after it is.
                let mut aad = purpose.as_bytes().to_vec();
                let parts = std::iter::once(version_bytes.as_slice())
                    .chain(self.values.iter().map(String::as_bytes));
                for part in parts {
                    aad.extend_from_slice(&(part.len() as u64).to_be_bytes());
                    aad.extend_from_slice(part);
                }
                aad
            }
            AadLayout::JsonArrayV1 => {
                let mut array = vec![
                    serde_json::Value::from(purpose),
                    serde_json::Value::from(version),
                ];
                array.extend(
                    self.values
                        .iter()
                        .map(|value| serde_json::Value::from(value.as_str())),
                );
                serde_json::Value::Array(array).to_string().into_bytes()
            }
        }
    }
}

impl std::fmt::Debug for EncryptionContext {
    /// The purpose only: values are owner identities, such as mailbox
    /// addresses, that do not belong in logs.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EncryptionContext")
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}
