//! The purpose registry: what each kind of secret is bound to, and how.

use crate::types::SchemeVersion;

/// What a ciphertext is for.
///
/// Exhaustive, so two features cannot share a purpose by accident. Each
/// variant pins the spelling its rows were written with: its context keys,
/// its context layout and, for envelopes, its associated data. Adding a
/// secret means adding a variant; changing an existing variant's spelling or
/// layout makes every row written under it unreadable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, strum::IntoStaticStr, strum::EnumIter)]
pub enum Purpose {
    /// A user's Cursor API key (`cursor_configs`).
    #[strum(serialize = "cursor-api-key")]
    CursorApiKey,
    /// An agent's model provider API key (`agent_api_keys`).
    #[strum(serialize = "agent-api-key")]
    AgentApiKey,
    /// The tokens behind an MCP OAuth authorization code
    /// (`mcp_oauth_authorization_codes`).
    #[strum(serialize = "mcp-oauth-authorization-code")]
    McpOauthAuthorizationCode,
    /// A Microsoft refresh token (`microsoft_oauth_grants`).
    #[strum(serialize = "microsoft-refresh-token")]
    MicrosoftRefreshToken,
    /// A Codex OAuth connection's state (`codex_connections.encrypted_state`).
    #[strum(serialize = "codex-oauth-connection")]
    CodexOauthConnection,
    /// A WhatsApp account's device-store data key (`whatsapp_device`).
    #[strum(serialize = "whatsapp-session")]
    WhatsAppSession,
    /// A teammate's browser proxy credentials.
    #[strum(serialize = "agent-browser-proxy")]
    AgentBrowserProxy,
    /// A user's grant to a connector's API app.
    #[strum(serialize = "connectors-api-app-grant")]
    ConnectorsApiAppGrant,
}

impl Purpose {
    /// The purpose as it appears in the encryption context.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }

    /// The scheme version this purpose writes and reads.
    #[must_use]
    pub const fn version(self) -> SchemeVersion {
        SchemeVersion::new(1)
    }

    /// The owner identities a ciphertext of this purpose is bound to, in the
    /// order its associated data encodes them.
    #[must_use]
    pub const fn bindings(self) -> &'static [ContextKey] {
        match self {
            Self::CursorApiKey => &[ContextKey::UserId],
            Self::AgentApiKey => &[ContextKey::BotId, ContextKey::Provider],
            Self::McpOauthAuthorizationCode => &[ContextKey::CodeDigest, ContextKey::ClientId],
            Self::MicrosoftRefreshToken => {
                &[ContextKey::FusionauthUserId, ContextKey::MicrosoftMailbox]
            }
            Self::CodexOauthConnection => &[ContextKey::Owner],
            Self::WhatsAppSession => &[ContextKey::UserId, ContextKey::AccountId],
            Self::AgentBrowserProxy => &[ContextKey::ProxyId],
            Self::ConnectorsApiAppGrant => &[ContextKey::UserId, ContextKey::App],
        }
    }

    /// Which cipher may seal this purpose.
    pub(crate) const fn scheme(self) -> Scheme {
        match self {
            Self::CursorApiKey
            | Self::AgentApiKey
            | Self::McpOauthAuthorizationCode
            | Self::AgentBrowserProxy => Scheme::Direct,
            Self::MicrosoftRefreshToken => Scheme::Envelope(AadLayout::MicrosoftV1),
            Self::CodexOauthConnection | Self::ConnectorsApiAppGrant => {
                Scheme::Envelope(AadLayout::JsonArrayV1)
            }
            Self::WhatsAppSession => Scheme::WrappedDataKey,
        }
    }

    /// How this purpose's KMS encryption context is spelled.
    pub(crate) const fn context_layout(self) -> ContextLayout {
        match self {
            Self::CodexOauthConnection => ContextLayout::CodexV1,
            Self::AgentBrowserProxy => ContextLayout::NoVersionV1,
            Self::CursorApiKey
            | Self::AgentApiKey
            | Self::McpOauthAuthorizationCode
            | Self::MicrosoftRefreshToken
            | Self::WhatsAppSession
            | Self::ConnectorsApiAppGrant => ContextLayout::Standard,
        }
    }
}

impl std::fmt::Display for Purpose {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// An owner identity in an encryption context, spelled exactly as existing
/// rows were written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, strum::IntoStaticStr)]
pub enum ContextKey {
    /// A Macro user id.
    #[strum(serialize = "macro:user-id")]
    UserId,
    /// An agent's bot id.
    #[strum(serialize = "macro:bot-id")]
    BotId,
    /// A model provider (`anthropic`, `openai`).
    #[strum(serialize = "macro:provider")]
    Provider,
    /// The unpadded base64url SHA-256 of an authorization code.
    #[strum(serialize = "macro:code-digest")]
    CodeDigest,
    /// An OAuth client id.
    #[strum(serialize = "macro:client-id")]
    ClientId,
    /// A FusionAuth user id.
    #[strum(serialize = "macro:fusionauth-user-id")]
    FusionauthUserId,
    /// A Microsoft mailbox address.
    #[strum(serialize = "macro:microsoft-mailbox")]
    MicrosoftMailbox,
    /// A WhatsApp account id.
    #[strum(serialize = "macro:account-id")]
    AccountId,
    /// A connector app id.
    #[strum(serialize = "macro:app")]
    App,
    /// A browser proxy id. Spelled with an underscore, unlike every other key,
    /// because that is how PR #12800 writes it. Pending decision D1: if #12800
    /// changes to `macro:proxy-id` before it merges, respell this.
    #[strum(serialize = "macro:proxy_id")]
    ProxyId,
    /// The Codex connection owner. Unprefixed, as Codex rows were written.
    #[strum(serialize = "owner")]
    Owner,
}

impl ContextKey {
    /// The key as it appears in the encryption context.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Which cipher a purpose is sealed with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scheme {
    /// [`crate::DirectCipher`].
    Direct,
    /// [`crate::EnvelopeCipher`], with this associated data.
    Envelope(AadLayout),
    /// [`crate::DataKeyWrapper`]; the caller supplies per-value associated
    /// data to [`crate::DataKey`].
    WrappedDataKey,
}

/// How the KMS encryption context map is spelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ContextLayout {
    /// `macro:purpose`, `macro:encryption-version`, then the bindings.
    Standard,
    /// `purpose`, `version`, then the bindings, unprefixed.
    CodexV1,
    /// `macro:purpose`, then the bindings; no version key.
    NoVersionV1,
}

/// How an envelope's AES-GCM associated data is encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AadLayout {
    /// Each of purpose, version (`i16` big-endian), then binding values, as a
    /// big-endian `u32` length followed by the bytes. For new purposes.
    #[cfg_attr(not(test), expect(dead_code, reason = "for the next new purpose"))]
    Canonical,
    /// The purpose's bytes unprefixed, then the version (`i16` big-endian) and
    /// each binding value, as a big-endian `u64` length followed by the bytes.
    MicrosoftV1,
    /// The compact JSON array `[purpose, version, binding values…]`, as Codex
    /// and connector grants write it.
    JsonArrayV1,
}
