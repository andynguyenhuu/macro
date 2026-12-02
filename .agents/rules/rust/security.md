---
description: "Authorization and permission checks in backend code."
paths:
  - "crates/**/*.rs"
  - "services/**/*.rs"
  - "tooling/**/*.rs"
globs: "crates/**/*.rs,services/**/*.rs,tooling/**/*.rs"
alwaysApply: false
---

# Rust security and permissions

Authorization and permission checks in backend code.

- **CS-36** Permission grants are stateless HTTP endpoints, not channel messages
  — in-memory channel flows don't survive reconnects.
- **CS-37** Mint narrowly-scoped tokens instead of forwarding the user's full
  JWT downstream — least privilege by construction.
- **CS-38** Tool responses must be valid members of the message chain — include
  `tool_call_id` and required chain metadata.
- **CS-39** Pin third-party GitHub Actions to a commit SHA, not a movable tag.
- **CS-72** Store user or third-party secrets only through `crates/macro_kms`,
  modelled on `crates/agent_api_keys` (`outbound/kms.rs`, `outbound/pg.rs`):
  add a `Purpose` variant, bind the owner in its `EncryptionContext`, and store
  `KmsCiphertext`/`SealedEnvelope` columns with `kms_key_id` and
  `encryption_version`. Use `DirectCipher` for secrets under 4 KB and
  `EnvelopeCipher` above that. Never call `aws_sdk_kms` or `aes_gcm` directly
  (ast-grep `kms-only-through-macro-kms`), never use a static AES key, and never
  change an existing purpose's context or AAD (rows written under it become
  unreadable). Hold plaintext in `SecretString`/`Plaintext`, use it
  immediately, never log or cache it. Deleting the row doesn't revoke the
  secret upstream; say so in any disconnect UI.
