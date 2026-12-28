# Security

## Reporting a vulnerability

Please report security vulnerabilities privately. On GitHub, open this repository's **Security** tab and choose **Report a vulnerability**. Don't open a public issue. (ZanAuth's general security contact is published in [security.txt](https://zanauth.com/.well-known/security.txt).)

Include the SDK version you used, the steps to reproduce the issue, and what happened. We prioritize reports of token forgery or improper token acceptance, token or secret leaks, and ways to read or tamper with a sealed session. While the version is below 1.0, only the latest release is supported.

## What this SDK checks

- Access tokens and ID tokens are verified locally for signature validity, an exact `iss` match, `aud`, `exp`, and 30 seconds of leeway on `nbf` and `iat`. Access tokens must have the `at+jwt` type, and ID tokens are checked against the sign-in flow's `nonce`. The `alg: none` algorithm and RSA keys shorter than 2048 bits are always rejected.
- Every sign-in uses PKCE (`S256`), `state`, and `nonce`, and verifies the `iss` parameter returned on the callback (RFC 9207).
- The issuer and discovery document endpoints must use `https` URLs (plain `http` is allowed only for `localhost`).
- Sessions are sealed with AES-256-GCM using the cookie name as additional authenticated data, with support for rotating through a list of keys. A refresh response that names a different subject or issuer is rejected.
- Errors include a stable `code` and never include a token, secret, or authorization code.

## Your responsibilities

- Keep client secrets, private keys, and session keys out of source control and logs.
- Serve your application over HTTPS and set session cookies with `HttpOnly`, `Secure`, and `SameSite`.
- Protect your own application forms against cross-site request forgery; the SDK protects only the sign-in flow.
- Choose the audience passed to `verify_access_token` carefully. Passing the wrong audience will accept tokens issued for another API.
- Treat refresh tokens as long-lived secrets and protect them as carefully as your client secret.
- Keep Ruby and the OpenSSL library it is linked against up to date.
