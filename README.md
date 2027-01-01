# ZanAuth SDK for Ruby

This gem is the official Ruby SDK for [ZanAuth](https://zanauth.com). Because ZanAuth implements standard OpenID Connect, you can connect with any OpenID Connect library and don't need to use this SDK. It is an optional, open-source shortcut that helps you sign users in, store sessions in sealed cookies, verify access tokens on your API, call machine-to-machine endpoints, and use the ZanAuth management API. It supports **Ruby 3.3 and newer** and relies only on Ruby's standard library, with **no other gems**.

```sh
gem install zanauth        # or: gem "zanauth" in your Gemfile
```

## Before you start

Before you run the examples or integrate the SDK, register an app in your ZanAuth account (see [the documentation](https://zanauth.com/docs)) and collect four values:

- Your **issuer**: the base URL for your ZanAuth organization, such as `https://auth.example.com`. The SDK discovers the remaining endpoints automatically from `<issuer>/.well-known/openid-configuration`.
- Your **client ID**, plus a **client secret** if your app runs on a server. Public apps (such as command-line tools) don't use a secret and rely on PKCE alone.
- Your app's **redirect URI**, registered with ZanAuth as the URL users return to after signing in. The web example uses `http://localhost:8000/callback`.
- Your app's **sign-out redirect URI**, registered the same way as the URL users return to after signing out. The examples use `http://localhost:8000/`. ZanAuth requires an exact match, including the trailing slash.

The runnable examples read these settings from the `ZANAUTH_ISSUER`, `ZANAUTH_CLIENT_ID`, and `ZANAUTH_CLIENT_SECRET` environment variables, along with `ZANAUTH_SESSION_KEY` for the web example.

```ruby
require "zanauth"

client = ZanAuth::Client.new(ENV.fetch("ZANAUTH_ISSUER"), ENV.fetch("ZANAUTH_CLIENT_ID"), ENV["ZANAUTH_CLIENT_SECRET"])
```

The public-app example needs a second app, a public one without a secret, with `http://localhost:8765/callback` as its redirect URI. Its client ID goes in `ZANAUTH_PUBLIC_CLIENT_ID`.

## Quickstart

[QUICKSTART.md](QUICKSTART.md) walks through the sign-in calls in order. The examples are in the repository, not in the installed package: get it with `git clone https://github.com/zanhosting/zanauth-ruby`. To try a complete working example right away, [examples/1_web_sign_in.rb](examples/1_web_sign_in.rb) runs a local web sign-in server using only Ruby's standard library:

```sh
export ZANAUTH_ISSUER=https://auth.example.com
export ZANAUTH_CLIENT_ID=...
export ZANAUTH_CLIENT_SECRET=...
export ZANAUTH_SESSION_KEY=$(ruby -rsecurerandom -e 'puts SecureRandom.base64(32)')
ruby examples/1_web_sign_in.rb   # then open http://localhost:8000
```

On your first visit, choose **Create an account** on the sign-in page, pick **Email code** (or set a password), and choose **Continue without one** when ZanAuth offers a backup sign-in method. Users of your app are stored separately from your ZanAuth dashboard account. If port 8000 is already in use, update the port in `examples/1_web_sign_in.rb` and update the redirect URI registered for your app in ZanAuth.

Each client instance serves one issuer. Pass a client secret, a `ZanAuth::PrivateKey`, or nothing at all (for a public app) as the third argument. It caches the issuer's signing keys and reads them again after 10 minutes; if that fails, the copy from the last good read serves for at most 24 hours after it.

Anything marked as internal may change at any time.

## Sign in

```ruby
start = client.sign_in.start("https://app.example/callback")
sealed = client.session.seal(start.pending, key)        # set sealed.cookies, then redirect to start.url

pending = client.session.open_pending(request_cookies, key)
session = client.sign_in.finish(callback_url, pending)  # session.claims holds the ID token's claims
sealed = client.session.seal(session, key)              # set sealed.cookies, clear sealed.clear
```

`key` is a 32-byte random key created with `ZanAuth::SessionClient.generate_session_key`, or an array of keys if you are rotating keys. `session.open` accepts the request's cookies keyed by name. An expired session cookie is refused with `token_expired`, and `open_pending` refuses an expired pending sign-in with `pending_expired`, the same code `sign_in.finish` gives. Use `session.refresh` to renew tokens and `client.sign_out.url(session, return_to)` to build the URL where users sign out. Large sessions are split across `za_session` and `za_session.1`; if a session is too large for two cookies, sealing raises `invalid_config`, and you should store the session in your own backend instead.

### ZanAuth-initiated sign-in

If your app registers an `initiate_login_uri`, ZanAuth can initiate sign-in by redirecting the user to that URL with `iss` and `login_hint` query parameters. An invite link also leads there and carries `za_invite_key`. Pass it on, or the invited user can't sign up.

```ruby
clients = [first, second].to_h { |client| [client.issuer, client] }  # one client per issuer
start = ZanAuth.start_from_initiate_login(params["iss"], params["login_hint"], redirect_uri,
                                          invite_key: params["za_invite_key"]) { |issuer| clients[issuer] }
# Seal start.pending and redirect to start.url, just like after client.sign_in.start.
```

The method accepts the same keyword options as `sign_in.start`. If no client matches the issuer, the method raises a `ZanAuth::CallbackError` with `code` set to `unknown_issuer` without sending any network request. Issuer URLs are compared verbatim, except that a single trailing slash is ignored.

## Signing out without a confirmation prompt

Web apps sign users out immediately because the browser's `Referer` header identifies the calling app. If your pages omit `Referer` (for example, with `Referrer-Policy: no-referrer`), or if your app runs on mobile or desktop with no `Referer` at all, ZanAuth asks the user to confirm before signing them out unless the request includes `id_token_hint`. For public apps (clients with no client credential), the session keeps the latest ID token and `sign_out.url(session, return_to)` passes it as `id_token_hint` automatically. Store the returned session as-is (for example, in your own session store) and sign-out skips the confirmation prompt. `session.seal` never writes the ID token into the cookie, so cookie-backed sessions keep their existing behavior and size. Apps with a client credential do not retain the ID token, and a token from another issuer is never sent.

## Protecting an API

```ruby
result = client.request.authenticate(env, "urn:your-api")  # a Rack env, a request, or a Hash of headers
halt 401 unless result.signed_in?
result.claims.subject
```

`client.sign_in.finish`, `client.session.refresh`, `client.tokens.introspect` and `client.request.authenticate` take an optional `client_ip:`, which goes to ZanAuth as `za_client_ip`. You need it when the organization or the app has the IP address check on, or a static key is limited to address ranges: without it ZanAuth sees your server's address, not the visitor's. ZanAuth uses it only when your app has a client secret. Pass it when you finish the sign-in and at every refresh: an app that passes it only at the refresh can still sign out a user who has both an IPv4 and an IPv6 address. Pass the address your server saw the request come from. If your app is behind a proxy or load balancer, use the address your own proxy recorded, and never a header that a visitor can set.

## Machine-to-machine tokens

```ruby
client.machine.token(resource: "urn:your-api").token      # cached until shortly before expiration
client.tokens.introspect(static_key).active?
```

Set `ZANAUTH_AUDIENCE` to your API's audience value, which is shown on that app's page in ZanAuth. To call the API as a machine, create a **service** and assign it a role in that API. [The Machines guide](https://zanauth.com/docs/guides/machines) explains how to configure both. Note that an access token carrying roles has an empty `scope`.

To see an API accept a machine's token, start example 2 and run the machine token example with `EXAMPLE_API_URL=http://localhost:8001/`; it sends the token there and prints the answer.

The machine-token example signs with a key instead of the secret when `ZANAUTH_KEY_FILE` names one: an unencrypted PEM private key (Ed25519 by default). This makes the key and prints the public half, which you add to the machine in ZanAuth (adding a secret or a key to a machine takes the Credentials manager role):

```sh
openssl genpkey -algorithm ed25519 -out machine-key.pem && openssl pkey -in machine-key.pem -pubout
```

## Management API (`client.api`)

The `client.api` namespace exposes ZanAuth's customer-area management API and is generated from ZanAuth's OpenAPI document. Each method mirrors its HTTP route: fixed path segments become method names, and path IDs become method arguments. For searchable collections, `list` iterates through all pages automatically, `list_page` fetches a single page, and `overview` returns the summary data shown alongside the list. Create methods return the new resource's `id` and `location`. Responses are returned as Ruby Hashes with String keys.

Requests go to `https://zanauth.com` by default. Unless you pass a key, the client authenticates with its own machine token, which works only when the client's issuer is ZanAuth's own organization. For any other client, pass an `api_token` proc that returns a static key from your ZanAuth account.

```ruby
client = ZanAuth::Client.new("https://auth.zanauth.com", "manage", api_token: -> { ENV.fetch("ZANAUTH_KEY") })
client.api.galaxies.solar_systems.planets.list(galaxy_id, solar_system_id).each { |planet| puts planet["display_name"] }
client.api.galaxies.solar_systems.planets.update(galaxy_id, solar_system_id, planet_id, { display_name: "Shop" })
```

## Errors

Every error is a `ZanAuth::Error` with a `code` matching the other ZanAuth SDKs, along with `status`, `request_id`, `oauth_error`, and `problem` when ZanAuth returned a response. `request.authenticate` returns `SignedOut` with the error code instead of raising.

A refused input (HTTP 422) names each field in the error's message. The message contains the API's own explanation, which can repeat a value you sent, such as a redirect URI. A program reads the fields from `problem["errors"]`:

```ruby
begin
  client.api.galaxies.update(galaxy_id, { display_name: "" })
rescue ZanAuth::HttpError => e
  raise unless e.status == 422

  puts e.problem["errors"]["body"]["children"]["display_name"]["messages"]
end
```

## Algorithms

This SDK supports `EdDSA`, `ES256`, `ES384`, `RS256` (2048 bits or more), and `ML-DSA-44/65/87`. ML-DSA requires OpenSSL 3.5; on older OpenSSL releases, the SDK raises `unsupported_algorithm`, and you should select another signing algorithm in your ZanAuth app's settings. The `none` algorithm is always rejected.

Token expiration (`exp`) is enforced strictly, while `iat` and `nbf` allow a 30-second clock leeway.

## Running tests

Run the offline test suite with:

```sh
./test.sh
```

The tests don't require network access or a ZanAuth account.

## Examples

Runnable examples are included in the repository: `examples/1_web_sign_in.rb`, `2_protect_api.rb`, `3_machine_token.rb`, `4_manage_api.rb`, `5_public_pkce.rb`, and `6_account.rb` (which takes a service's client ID and secret, not a web app's).

To run the example, create a static key under **Advanced** on your ZanAuth account page (it is shown only once), copy your organization's two IDs from its dashboard URL (`/galaxies/GALAXY_ID/solar_systems/SOLAR_SYSTEM_ID/…`), and run `ruby examples/4_manage_api.rb` with `ZANAUTH_KEY`, `ZANAUTH_GALAXY_ID`, and `ZANAUTH_SOLAR_SYSTEM_ID` set (plus `ZANAUTH_API_URL` if you aren't targeting `zanauth.com`). The program lists your apps and reads the first one.

## Account API (`client.account`)

With `client.account`, a service can manage its own account just as a user does on the account page. Every call requires an account token obtained for the service's own account (don't use an organization API key or a user's sign-in token). Request one from the token endpoint using the service's own credentials, passing the account page URL as the resource:

```ruby
account_token = client.machine.token(resource: client.account.url).token
```

| Call | Description |
|---|---|
| `get(token)` | Read the program's account details. |
| `credentials.create(token, body)` | Create a new credential. |
| `credentials.list(token, body)` | Search credentials, one kind at a time. |
| `credentials.delete(token, id)` | Revoke a credential. |
| `role_invites.accept(token, id)` | Accept a pending role invite. |
| `role_invites.decline(token, id)` | Decline a pending role invite. |
| `delete_satellite(token, id)` | Revoke an authorized app and end all of its active sessions. |
| `end_sign_in(token, id)` | Sign the account out of one browser and the apps signed in through it. |

`client.account.userinfo(access_token)` returns the claims for the user associated with an app's access token. See `examples/6_account.rb` for a full example.

## Contributing, security, license

See [CONTRIBUTING.md](CONTRIBUTING.md) for test instructions and how to submit changes. To report a security vulnerability, follow the process in [SECURITY.md](SECURITY.md) instead of opening a public issue. For release notes, see [CHANGELOG.md](CHANGELOG.md). This SDK is licensed under the [Apache License 2.0](LICENSE).
