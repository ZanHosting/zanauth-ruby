# Changelog

Versions follow [Calendar Versioning](https://calver.org): year, month, and a number that counts up within the month.

## 2026.12.0

Initial release.

- OAuth 2.0 sign-in that always uses PKCE (`S256`), `state`, and `nonce`, with RFC 9207 `iss` callback validation and ZanAuth-initiated sign-in (`initiate_login_uri`).
- Stores sessions in AES-256-GCM sealed cookies compatible with ZanAuth's other SDKs, with key rotation, session refresh, and sign-out.
- Verifies access tokens (RFC 9068) and ID tokens locally using EdDSA, ES256, ES384, RS256, and (with OpenSSL 3.5 or newer) ML-DSA-44, ML-DSA-65, and ML-DSA-87, along with token introspection and machine tokens using a client secret or `private_key_jwt`.
- Provides `client.api` for the management API and `client.account` for a program's own account.
- Supports Ruby 3.3 or newer using only the standard library, with no external gems.
- Public app sessions now retain the latest ID token so the sign-out URL can send `id_token_hint` automatically, letting mobile and desktop apps sign users out without a confirmation prompt. Sealed session cookies still omit the ID token so cookie sizes do not grow.
