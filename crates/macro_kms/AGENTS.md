# macro_kms

## What it is

The one way to store a user or third-party secret in Postgres (CS-72): AWS KMS
plus AES-256-GCM, bound to a `Purpose` and an owner. Callers keep their
plaintext type, normalization, storage struct and SQL; KMS calls, AES-GCM,
nonces, envelope validation and the encryption context live here.

## Start here

- `src/purpose.rs`: the registry. Each `Purpose` pins its context keys, context
  layout, AAD layout and cipher.
- `src/context.rs`: `EncryptionContext`, `kms_map()` and the AAD encodings.
- `src/direct.rs`, `src/envelope.rs`, `src/wrapper.rs`: the three schemes.

## Scope

- Owns: the `Kms` port, `AwsKms`, `FakeKms` (`fake` feature), `DirectCipher`
  (≤ 4 KiB), `EnvelopeCipher` (≤ 512 KiB), `DataKeyWrapper` + `DataKey`, and the
  sqlx/serde column types (`KmsCiphertext`, `AeadCiphertext`, `Nonce`,
  `KmsKeyArn`, `SchemeVersion`).
- Not here: value normalization (trim, lowercase, `normalize_email`) and
  plaintext encodings; each caller does those the same way on every write and
  read.

## Recipes

- Add a secret: add a `Purpose` variant with `ContextLayout::Standard`, its
  bindings, and `Scheme::Direct` or `Scheme::Envelope(AadLayout::Canonical)`;
  add a golden `kms_map` test in `src/context/test.rs`; store
  `KmsCiphertext`/`SealedEnvelope` columns with `kms_key_id` and
  `encryption_version`.
- Migrate a hand-written cipher: golden context test, golden AAD test, and an
  old-writes/new-reads fixture (see `src/envelope/test.rs`), then delete its
  line from `rules/ast-grep/kms-only-through-macro-kms.yml`.

## Checks

- `cargo test -p macro_kms --all-features`

## Gotchas

- Never change an existing purpose's spelling, layout or bindings order: rows
  written under it stop decrypting. The legacy layouts (`CodexV1`,
  `NoVersionV1`, `MicrosoftV1`, `macro:proxy_id`) are deliberate.
- Decrypt names either the row's `kms_key_id` (`writer`/`reader`) or the
  configured key (`pinned`, WhatsApp); keep each caller's current choice.
- `KmsError` is opaque on purpose; never log the AWS error detail.

## Related

- Rules: `.agents/rules/rust/security.md` (CS-72),
  `rules/ast-grep/kms-only-through-macro-kms.yml`
