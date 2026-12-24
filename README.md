# oms-auth

Encrypted persistent credential store (`agent.db`), OAuth 2.0 login & auto-refresh engine, and
multi-account routing pool for [OMS](https://github.com/Oh-My-Soup/oms-next).

## Features

- **Encrypted Persistent Credential Store (`agent.db`)** (`[P0-02]`):
  - Pure-Rust (`#![forbid(unsafe_code)]`) SQLite store (`rusqlite` bundled, WAL + `secure_delete`)
    with AES-256-GCM + HKDF-SHA256 per-row sealing and row-bound AAD (`row_uuid`, `provider`,
    `credential_kind`).
  - Master keys stored via `oms_platform_user::vault::MasterKeyStore` (`DefaultMasterKeyStore`,
    `OsKeychainKeyStore`, `PrivateFileKeyStore`).
  - Supports API keys, OAuth tokens (access + refresh + expiry + scopes + account/org identity),
    and custom HTTP header credentials.
  - Authenticated encrypted export/import bundles (`export_bundle` / `import_bundle`) and atomic
    master-key rotation (`rotate_master_key` / `rotate_master_key_to`) with vault rollback safety.
  - Direct registration into `oms_security_runtime::ScopedHttpCredentialBroker` returning only
    opaque `SecretHandleId` handles (`R19`, `CS-54`, `CS-56`).
  - All secret types redact to `"<redacted>"` in `Debug` and zeroize memory on `Drop`.
- **OAuth 2.0 Login & Auto-Refresh Engine** (`[P0-03]`):
  - Authorization Code + PKCE (`S256`) with `127.0.0.1` ephemeral loopback callback listener,
    constant-time CSRF `state` verification, bounded timeouts, and manual pasted callback URL/code
    fallback.
  - RFC 8628 Device Authorization Grant with bounded polling intervals, `slow_down` handling, and
    expiry enforcement.
  - Automatic refresh-token exchange with per-account single-flight locking (`OAuthRefreshCoordinator`)
    and persisted token updates.
  - Built-in provider descriptors for `anthropic`, `openai-codex`, `github-copilot`, `google`,
    `openrouter`, and `xai` over an injectable `OAuthHttpTransport`.
- **Multi-Account Pool, Ranking, 401/403/429 Cascade & Session Affinity** (`[P0-04]`):
  - Multiple accounts per provider with persisted `ProviderAccountAffinity` (`/session pin|unpin`
    and explicit `/rotateaccount`).
  - Usage-aware candidate ranking (`usage_pct`, `reserve_pct`, hot-window guard, `health_score`,
    `priority`).
  - Cross-process safe SQLite rate-limit cooldown blocks (`MAX` longest-wins upsert) reusing
    `oms_provider_support::retry::parse_retry_after`.
  - Automatic 401 same-account force-refresh followed by 403/429 sibling rotation cascade
    (`execute_with_cascade` and `execute_brokered_with_cascade`).
  - Side-effect-free `dry_balance` routing preview and strictly attenuating subagent account-pool
    filters (`AgentAccountPools` / `AccountPoolFilter::attenuate`).

## Development

Requires Rust `1.100.1`. Clone `oms-contracts`, `oms-engine`, and `oms-platform` alongside this
repository.

```bash
cargo test --all-features
```

## License

[MIT](LICENSE)
