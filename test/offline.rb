# frozen_string_literal: true

# Every check that needs no ZanAuth and no network: ruby test/offline.rb

require_relative "harness"

def check(...) = Checks.check(...)
def refused(...) = Checks.refused(...)

MLDSA = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"].freeze
# ML-DSA needs OpenSSL 3.5 or newer; where it is older, those checks are skipped and the refusal is checked instead.
HAS_MLDSA = begin
  OpenSSL::PKey.generate_key("ML-DSA-44")
  true
rescue StandardError
  false
end
puts "skipped: the ML-DSA checks need OpenSSL 3.5 or newer (this one is #{OpenSSL::OPENSSL_LIBRARY_VERSION[/\d+\.\d+\.\d+/]}); checking that ML-DSA is refused instead" unless HAS_MLDSA
ALGS = (["EdDSA", "ES256", "ES384", "RS256"] + (HAS_MLDSA ? MLDSA : [])).freeze
SIGNERS = ALGS.to_h { |a| [a, signing_key(a)] }
NOW = Time.now.to_i
KEYS = ZanAuth.const_get(:Keys) # private to the SDK

state = { token: nil }
server = nil
server = FakeServer.new do |request|
  base = server.url
  case request[:path]
  when "/.well-known/openid-configuration"
    [200, { "issuer" => base, "jwks_uri" => "#{base}/jwks", "token_endpoint" => "#{base}/token",
            "authorization_endpoint" => "#{base}/authorize", "end_session_endpoint" => "#{base}/logout",
            "introspection_endpoint" => "#{base}/introspect", "za_account_endpoint" => "#{base}/account",
            "authorization_response_iss_parameter_supported" => true, "id_token_signing_alg_values_supported" => ALGS }]
  when "/jwks" then [200, { "keys" => SIGNERS.values.map { |s| s[:jwk] } }]
  when "/token" then state[:token].call(request)
  when "/introspect" then [200, { "active" => true, "aud" => "api", "sub" => "machine" }]
  else [404, { "error" => "not_found" }]
  end
end

issuer = server.url
client = ZanAuth::Client.new(issuer, "app", "secret+/=", api_url: issuer, api_token: -> { "key" })
claims = { "iss" => issuer, "aud" => "api", "sub" => "u-1", "iat" => NOW, "exp" => NOW + 60 }

# Every algorithm, and a changed signature.
SIGNERS.each_value do |signer|
  token = jwt(signer, claims)
  check("#{signer[:alg]} verifies") { client.tokens.verify_access_token(token, "api").subject == "u-1" }
  head, body, signature = token.split(".")
  bytes = signature.tr("-_", "+/").then { |s| (s + "=" * (-s.length % 4)).unpack1("m0") }
  bytes.setbyte(5, bytes.getbyte(5) ^ 1)
  refused("#{signer[:alg]} refuses a changed signature", "invalid_signature") do
    client.tokens.verify_access_token("#{head}.#{body}.#{b64(bytes)}", "api")
  end
  refused("#{signer[:alg]} refuses an empty-bytes signature", "invalid_signature") do
    client.tokens.verify_access_token("#{head}.#{body}.#{b64("\0".b * 8)}", "api")
  end
end

# Ed25519's S must be below the group order (RFC 8032).
ed = SIGNERS["EdDSA"]
input = jwt(ed, claims).split(".").first(2).join(".")
signature = ed[:sign].call(input)
order = (2**252) + 27742317777372353535851937790883648493
s = signature[32, 32].bytes.reverse.reduce(0) { |a, b| (a << 8) | b } + order
forged = signature[0, 32] + Array.new(32) { |i| (s >> (8 * i)) & 0xff }.pack("C*")
refused("Ed25519 refuses S past the order", "invalid_signature") { client.tokens.verify_access_token("#{input}.#{b64(forged)}", "api") }

es = SIGNERS["ES384"]
good = { "iss" => issuer, "aud" => "api", "sub" => "u-1", "iat" => NOW, "exp" => NOW + 60 }
{
  "another issuer" => [good.merge("iss" => "#{issuer}/"), {}, "invalid_issuer"],
  "another audience" => [good.merge("aud" => "other"), {}, "invalid_audience"],
  "an ended token" => [good.merge("exp" => NOW - 1), {}, "token_expired"],
  "a token from the future" => [good.merge("iat" => NOW + 90), {}, "token_not_yet_valid"],
  "no subject" => [good.except("sub"), {}, "invalid_token"],
  "exp as text" => [good.merge("exp" => "later"), {}, "invalid_token"],
  "an unknown kid" => [good, { "kid" => "nope" }, "unknown_key_id"],
  "alg none" => [good, { "alg" => "none" }, "algorithm_not_allowed"],
  "an unlisted alg" => [good, { "alg" => "HS256" }, "algorithm_not_allowed"],
  "an ID token as an access token" => [good, { "typ" => "JWT" }, "invalid_token_type"],
  "another key's alg" => [good, { "alg" => "RS256" }, "invalid_key"],
}.each do |name, (body, header, code)|
  refused(name, code) { client.tokens.verify_access_token(jwt(es, body, header), "api") }
end
# A header with "crit" is refused, whatever it holds.
[["x-unknown"], []].each do |crit|
  refused("an access token with crit #{crit}", "invalid_token") { client.tokens.verify_access_token(jwt(es, good, { "crit" => crit }), "api") }
  refused("an ID token with crit #{crit}", "invalid_token") do
    client.tokens.verify_id_token(jwt(es, good.merge("aud" => "app", "nonce" => "n"), { "typ" => "JWT", "crit" => crit }), "n")
  end
end
# Keys that can't be read again serve for 24 hours after the last good read, then the read's error comes.
clock = 0.0
served = { "k1" => {} }
kept = ZanAuth.const_get(:Discovery)::Cached.new(-> { clock }) { served or raise ZanAuth::HttpError.new("network_error", "down") }
check("keys are read", kept.get == { "k1" => {} })
served = nil
clock = 86_399.0
check("kept keys serve within a day", kept.get == { "k1" => {} })
[86_400.0, 86_401.0, 200_000.0].each do |at|
  clock = at
  refused("kept keys end at #{at}", "network_error") { kept.get }
end
served = { "k2" => {} }
clock = 200_060.0
check("the next good read brings them back", kept.get == { "k2" => {} })
# A value no header carries is not repeated.
begin
  ZanAuth::Client.new(issuer, "app", api_url: "http://localhost:1", api_token: -> { "zk_SECRET\nX" }).api.galaxies.list.to_a
  check("a line break in a token is refused", false)
rescue ZanAuth::ConfigError => e
  check("the refusal does not repeat the token", !e.full_message.include?("SECRET"))
end
# pp prints no more than inspect does.
require "pp"
{ "a private key" => ZanAuth::PrivateKey.new(key: "SECRET"), "a machine token" => ZanAuth::AccessToken.new(token: "SECRET", expires_at: 1, token_type: "Bearer", scope: nil),
  "a session" => ZanAuth::Session.new(access_token: "SECRET", access_token_expires_at: 1, expires_at: 1, refresh_token: "SECRET") }.each do |what, object|
  check("pp of #{what} leaves the secret out", !PP.pp(object, +"").include?("SECRET"))
end
# Without sub or iat, neither an access token nor an ID token is taken.
{ "no sub" => good.except("sub"), "an empty sub" => good.merge("sub" => ""), "no iat" => good.except("iat") }.each do |name, body|
  refused("an access token with #{name}", "invalid_token") { client.tokens.verify_access_token(jwt(es, body), "api") }
  refused("an ID token with #{name}", "invalid_token") do
    client.tokens.verify_id_token(jwt(es, body.merge("aud" => "app", "nonce" => "n"), { "typ" => "JWT" }), "n")
  end
end
# A key OpenSSL cannot build is the key's fault, not the signature's.
{
  "EdDSA" => { "x" => b64("\0".b * 31) },
  "ES384" => { "x" => b64("\1".b * 48), "y" => b64("\1".b * 48) },
}.merge(HAS_MLDSA ? { "ML-DSA-44" => { "pub" => b64("\0".b * 100) } } : {}).each do |alg, broken|
  refused("#{alg}: an unreadable key", "invalid_key") do
    KEYS.verify(alg, SIGNERS[alg][:jwk].merge(broken), "a.b", "\0".b * 64)
  end
end
unless HAS_MLDSA
  MLDSA.each do |alg|
    refused("#{alg} is refused without OpenSSL 3.5", "unsupported_algorithm") do
      KEYS.verify(alg, { "kty" => "AKP", "pub" => b64("\0".b * 1312), "alg" => alg }, "a.b", "\0".b * 2420)
    end
  end
end
refused("two parts", "token_malformed") { client.tokens.verify_access_token("a.b", "api") }
refused("an empty audience", "invalid_config") { client.tokens.verify_access_token(jwt(es, good), "") }
refused("an http issuer", "invalid_config") { ZanAuth::Client.new("http://auth.example.test", "a") }
refused("an http api URL", "invalid_config") { ZanAuth::Client.new(issuer, "a", api_url: "http://example.test") }
check("inspect shows no secret") { !client.inspect.include?("secret") && !client.machine.inspect.include?("secret") }

# Sign-in, refresh, sign-out.
id = ->(extra = {}) { jwt(es, good.merge("aud" => "app").merge(extra), { "typ" => "JWT" }) }
answer = lambda do |extra|
  [200, { "access_token" => "at", "expires_in" => 60, "refresh_token" => "rt", "scope" => "openid",
          "za_session_exp" => NOW + 600 }.merge(extra)]
end
started = client.sign_in.start("https://app.test/cb", scopes: ["openid", "email"])
pending = started.pending
query = URI.decode_www_form(URI.parse(started.url).query).to_h
check("PKCE S256") { query["code_challenge"] == b64(Digest::SHA256.digest(pending.code_verifier)) && query["code_challenge_method"] == "S256" }
check("the scopes are asked") { query["scope"] == "openid email" }
by_default = URI.decode_www_form(URI.parse(client.sign_in.start("https://app.test/cb", extra_parameters: { max_age: 0 }).url).query).to_h
check("the default scopes") { by_default["scope"] == "openid profile email" }
check("extra parameters are sent") { by_default["max_age"] == "0" }
for_api = URI.decode_www_form(URI.parse(client.sign_in.start("https://app.test/cb", resource: "urn:api").url).query).to_h
check("an API is asked for as its resource") { for_api["resource"] == "urn:api" && !for_api.key?("audience") }
# Extra parameters may name nothing the SDK puts on the address itself, on either way to start.
every = client.sign_in.start("https://app.test/cb", prompt: "login", login_hint: "a", ui_locales: "sv", resource: "urn:api")
own = URI.decode_www_form(URI.parse(every.url).query).map(&:first)
check("the SDK sets twelve parameters") { own.size == 12 }
own.flat_map { |name| [name, name.to_sym] }.each do |name|
  [-> { client.sign_in.start("https://app.test/cb", extra_parameters: { name => "x" }) },
   -> { ZanAuth.start_from_initiate_login(issuer, "a", "https://app.test/cb", extra_parameters: { name => "x" }) { client } }].each do |start|
    check("extra_parameters may not name #{name.inspect}") do
      start.call
      false
    rescue ZanAuth::ConfigError => e
      e.code == "invalid_config" && e.message.include?("'#{name}'")
    end
  end
end

state[:token] = ->(_) { answer.call("id_token" => id.call("nonce" => pending.nonce)) }
callback = "https://app.test/cb?code=c&state=#{pending.state}&iss=#{URI.encode_www_form_component(issuer)}"
session = client.sign_in.finish(callback, pending)
check("finish gives the session") { session.subject == "u-1" && session.issuer == issuer && session.expires_at == NOW + 600 }
check("finish gives the claims") { session.claims.subject == "u-1" }
basic = server.seen.reverse.find { |r| r[:path] == "/token" }[:headers]["authorization"]
check("the secret is form-encoded in Basic") { basic == "Basic #{['app:secret%2B%2F%3D'].pack('m0')}" }
refused("another state", "invalid_state") { client.sign_in.finish(callback.sub("state=", "state=x"), pending) }
refused("no iss", "invalid_issuer") { client.sign_in.finish(callback.sub(/&iss=.*/, ""), pending) }
refused("an error answer", "invalid_callback") { client.sign_in.finish(callback.sub("code=c", "error=access_denied"), pending) }
refused("a late callback", "pending_expired") { client.sign_in.finish(callback, pending.with(expires_at: NOW - 1)) }
state[:token] = ->(_) { answer.call("id_token" => id.call("nonce" => "other")) }
refused("another nonce", "invalid_nonce") { client.sign_in.finish(callback, pending) }
state[:token] = ->(_) { [400, { "error" => "invalid_grant", "error_description" => "Used." }] }
refused("an OAuth error", "oauth_error") { client.session.refresh(session) }
state[:token] = ->(_) { answer.call("id_token" => id.call("sub" => "u-2")) }
refused("a refresh for another subject", "subject_mismatch") { client.session.refresh(session) }
refused("a refresh with no subject to compare", "subject_mismatch") { client.session.refresh(session.with(subject: "")) }
state[:token] = ->(_) { [200, { "access_token" => "at2", "expires_in" => 60 }] }
check("a refresh keeps what it does not bring") do
  again = client.session.refresh(session)
  again.access_token == "at2" && again.refresh_token == "rt" && again.subject == "u-1" && again.expires_at == session.expires_at
end
out = URI.decode_www_form(URI.parse(client.sign_out.url(session, "https://app.test/")).query).to_h
check("sign-out sends client_id and no hint") { out == { "client_id" => "app", "post_logout_redirect_uri" => "https://app.test/" } }
check("a confidential app keeps no ID token") { session.id_token.nil? }

# A public app keeps the ID token for sign-out, replaces it at refresh, and never seals it.
public_app = ZanAuth::Client.new(issuer, "app")
public_start = public_app.sign_in.start("https://app.test/cb")
public_id = id.call("nonce" => public_start.pending.nonce)
state[:token] = ->(_) { answer.call("id_token" => public_id) }
public_callback = "https://app.test/cb?code=c&state=#{public_start.pending.state}&iss=#{URI.encode_www_form_component(issuer)}"
public_session = public_app.sign_in.finish(public_callback, public_start.pending)
check("a public app keeps the ID token") { public_session.id_token == public_id }
hinted = URI.decode_www_form(URI.parse(public_app.sign_out.url(public_session, "https://app.test/")).query).to_h
check("sign-out sends it as id_token_hint") do
  hinted == { "client_id" => "app", "post_logout_redirect_uri" => "https://app.test/", "id_token_hint" => public_id }
end
newer_id = id.call("jti" => "newer")
state[:token] = ->(_) { answer.call("id_token" => newer_id) }
check("a refresh replaces it") { public_app.session.refresh(public_session).id_token == newer_id }
state[:token] = ->(_) { [200, { "access_token" => "at3", "expires_in" => 60 }] }
check("a refresh without one keeps it") { public_app.session.refresh(public_session).id_token == public_id }
seal_key = ZanAuth::SessionClient.generate_session_key
reopened = public_app.session.open(public_app.session.seal(public_session, seal_key).cookies, seal_key)
check("the seal leaves it out") { reopened.id_token.nil? && reopened.refresh_token == "rt" }
check("and the sign-out then sends none") { !public_app.sign_out.url(reopened).include?("id_token_hint") }
check("another issuer's token is not sent") do
  !public_app.sign_out.url(public_session.with(issuer: "https://auth.other.test")).include?("id_token_hint")
end
check("account url") { client.account.url == "#{issuer}/account" }

# Machine tokens and private_key_jwt.
state[:token] = ->(_) { [200, { "access_token" => jwt(es, good), "expires_in" => 600 }] }
before = server.seen.count { |r| r[:path] == "/token" }
2.times { client.machine.token(["b", "a"], resource: "api") }
check("the machine token is cached") { server.seen.count { |r| r[:path] == "/token" } == before + 1 }
check("scopes and resource are sent") do
  URI.decode_www_form(server.seen.last[:body]).to_h.slice("scope", "resource") == { "scope" => "a b", "resource" => "api" }
end
refused("a public app has no machine token", "missing_credential") { ZanAuth::Client.new(issuer, "p").machine.token }
(["EdDSA", "ES384", "RS256"] + (HAS_MLDSA ? ["ML-DSA-44"] : [])).each do |alg|
  signer = SIGNERS[alg]
  pem = signer[:key].private_to_pem
  signed = ZanAuth::Client.new(issuer, "app", ZanAuth::PrivateKey.new(key: pem, alg: alg, kid: "k"))
  signed.machine.token
  form = URI.decode_www_form(server.seen.last[:body]).to_h
  head, body, sig = form["client_assertion"].split(".")
  raw = sig.tr("-_", "+/").then { |v| (v + "=" * (-v.length % 4)).unpack1("m0") }
  check("#{alg} signs the client statement") do
    JSON.parse((body.tr("-_", "+/") + "=" * (-body.length % 4)).unpack1("m0"))["aud"] == "#{issuer}/token" &&
      KEYS.verify(alg, signer[:jwk], "#{head}.#{body}", raw)
  end
end
refused("a key that does not fit", "invalid_key") do
  ZanAuth::Client.new(issuer, "app", ZanAuth::PrivateKey.new(key: es[:key].private_to_pem, alg: "EdDSA"))
end

# Authenticate.
access = jwt(es, good)
check("a Bearer token in headers") { client.request.authenticate({ "Authorization" => "Bearer #{access}" }, "api").signed_in? }
check("a Bearer token in a Rack env") do
  client.request.authenticate({ "REQUEST_METHOD" => "GET", "HTTP_AUTHORIZATION" => "Bearer #{access}" }, "api").signed_in?
end
check("a static key is introspected") { client.request.authenticate({ "authorization" => "Bearer za_key" }, "api").claims.subject == "machine" }
check("nothing sent") { client.request.authenticate({}, "api").code == "missing_credential" }
check("a refused token") { client.request.authenticate({ "Authorization" => "Bearer #{access}" }, "other").code == "invalid_audience" }

# The session cookie.
key = ZanAuth::SessionClient.generate_session_key
old = ZanAuth::SessionClient.generate_session_key
base = ZanAuth::Session.new(access_token: access, access_token_expires_at: NOW + 60, refresh_token: "rt <&>", subject: "u-1",
                            issuer: issuer, expires_at: NOW + 600)
one = client.session.seal(base.with(claims: client.tokens.verify_access_token(access, "api")), [key, old])
check("one cookie, the second cleared") { one.cookies.keys == ["za_session"] && one.clear == ["za_session.1"] }
check("it opens, without claims") { client.session.open(one.cookies, key) == base }
check("an older key still opens") { client.session.open(client.session.seal(base, old).cookies, [key, old]) == base }
check("a session in a Cookie header") do
  client.request.authenticate({ "Cookie" => "x=1; za_session=#{one.cookies['za_session']}" }, "api", session_keys: key).signed_in?
end
large = base.with(access_token: "a" * 4200)
two = client.session.seal(large, key)
check("two cookies") { two.cookies.keys == ["za_session", "za_session.1"] && two.cookies["za_session"].length == 3800 && two.clear.empty? }
check("two cookies open") { client.session.open(two.cookies, key) == large }
refused("half a session", "invalid_session") { client.session.open(two.cookies.slice("za_session"), key) }
refused("too large for two cookies", "invalid_config") { client.session.seal(base.with(access_token: "a" * 6000), key) }
refused("another cookie's name", "invalid_session") { client.session.open(one.cookies["za_session"], key, cookie_name: "za_pending") }
refused("another key", "invalid_session") { client.session.open(one.cookies, old) }
refused("a short key", "invalid_config") { client.session.seal(base, "short") }
refused("an ended session", "token_expired") { client.session.open(client.session.seal(base.with(expires_at: NOW - 1), key).cookies, key) }
sealed_pending = client.session.seal(pending, key)
refused("an ended pending sign-in", "pending_expired") do
  client.session.open_pending(client.session.seal(pending.with(expires_at: NOW - 1), key).cookies, key)
end
check("the pending sign-in opens") { client.session.open_pending(sealed_pending.cookies, key) == pending }
# The stored names are shared by all the SDKs, whatever the public fields are called.
stored = ->(value, name) { client.session.send(:unseal, value.cookies, key, name).keys.sort }
check("the stored session names") { stored.call(one, "za_session") == %w[access_token access_token_ends ends iss refresh_token sub] }
check("the stored pending names") { stored.call(sealed_pending, "za_pending") == %w[code_verifier ends nonce redirect_uri state] }

# Public data is made by field names, so a type can take a new field later.
[ZanAuth::PendingSignIn, ZanAuth::SignInStart, ZanAuth::Session, ZanAuth::SealedCookies, ZanAuth::AccessToken,
 ZanAuth::Claims, ZanAuth::Introspection, ZanAuth::SignedIn, ZanAuth::SignedOut, ZanAuth::PrivateKey].each do |type|
  [-> { type.new(*type.members) }, -> { type[*type.members] }].each do |by_position|
    check("#{type} is not made by position") do
      by_position.call
      false
    rescue ArgumentError
      true
    end
  end
end

# The api part.
refused_input = JSON.parse(File.read(File.join(__dir__, "refused-input.json")))
api_server = FakeServer.new do |request|
  body = request[:body].empty? ? nil : JSON.parse(request[:body])
  case request[:path]
  when %r{/roles/search} then [200, { "rows" => [body["page"]], "pagination" => { "next_page" => (body["page"] + 1 if body["page"] < 3) } }]
  when "/galaxies/refused" then [422, refused_input["answer"]]
  when "/galaxies/gone" then [204, nil]
  when "/galaxies/moved" then [307, nil, { "Location" => "http://elsewhere.invalid/x" }]
  when "/galaxies" then body["display_name"] ? [201, nil, { "Location" => "/galaxies/77" }] : [422, { "detail" => "Fix this." }]
  else [200, {}]
  end
end
api = ZanAuth::Client.new(issuer, "app", api_url: api_server.url, api_token: -> { "key" }).api
api.galaxies.solar_systems.planets.update("g/1", "s", "p", { display_name: "x" })
api.galaxies.solar_systems.planets.get("g", "s", "p")
first, second = api_server.seen
check("the path and method") { [first[:method], first[:path]] == ["PATCH", "/galaxies/g%2F1/solar_systems/s/planets/p"] }
check("the bearer") { first[:headers]["authorization"] == "Bearer key" }
check("a write has an idempotency key, a read none") { first[:headers]["idempotency-key"] && !second[:headers]["idempotency-key"] }
refused("an id that names another route", "invalid_config") { api.galaxies.get("..") }
check("list pages by itself") { api.galaxies.solar_systems.roles.list("g", "s").to_a == [1, 2, 3] }
check("list_page reads one") { api.galaxies.solar_systems.roles.list_page("g", "s", { page: 2 })["rows"] == [2] }
check("204 is nil") { api.galaxies.delete("gone").nil? }
check("a create gives the new id") { api.galaxies.create({ display_name: "x" })["id"] == "77" }
begin
  api.galaxies.create({})
  check("a refused call", false)
rescue ZanAuth::HttpError => e
  check("a refused call carries the problem") { e.code == "http_error" && e.status == 422 && e.problem["detail"] == "Fix this." }
end
begin
  api.galaxies.update("refused", { client_secret: "a-secret-nobody-repeats" })
  check("a refused input", false)
rescue ZanAuth::HttpError => e
  check("a refused input names each field") { e.message == refused_input["message"] && !e.message.include?("a-secret-nobody-repeats") }
end
refused("a redirect elsewhere", "http_error") { api.galaxies.get("moved") }

# The account calls: below the account page, with the account token and never the api key.
account_server = nil
account_server = FakeServer.new do |request|
  url = account_server.url
  case request[:path]
  when "/.well-known/openid-configuration"
    [200, { "issuer" => url, "userinfo_endpoint" => "#{url}/userinfo", "za_account_endpoint" => "#{url}/account" }]
  else [200, { "rows" => [], "pagination" => { "next_page" => nil }, "sub" => "7" }]
  end
end
account = ZanAuth::Client.new(account_server.url, "app", api_token: -> { "api-key" }).account
sent = lambda do
  account_server.seen.reject { |r| r[:path].start_with?("/.well-known/") }
                .map { |r| [r[:method], r[:path], r[:headers]["authorization"], r[:headers].key?("idempotency-key")] }
end
account.get("person")
account.credentials.create("person", { kind: "client_secret", name: "x" })
account.credentials.list_page("person")
check("the account list") { account.credentials.list("person").to_a.empty? }
account.credentials.delete("person", "c/1")
account.role_invites.accept("person", "r")
account.role_invites.decline("person", "r")
account.delete_satellite("person", "s")
check("each account call") do
  sent.call == [
    ["GET", "/account", "Bearer person", false],
    ["POST", "/account/credentials", "Bearer person", true],
    ["POST", "/account/credentials/search", "Bearer person", false],
    ["POST", "/account/credentials/search", "Bearer person", false],
    ["DELETE", "/account/credentials/c%2F1", "Bearer person", true],
    ["POST", "/account/role_invites/r/accept", "Bearer person", true],
    ["POST", "/account/role_invites/r/decline", "Bearer person", true],
    ["DELETE", "/account/satellites/s", "Bearer person", true],
  ]
end
before = sent.call.size
check("userinfo answers the claims") { account.userinfo("access")["sub"] == "7" }
check("userinfo sends the access token") { sent.call.last == ["GET", "/userinfo", "Bearer access", false] }
refused("an account call without a token", "missing_credential") { account.get("") }
refused("userinfo without a token", "missing_credential") { account.userinfo(nil) }
check("nothing sent without a token") { sent.call.size == before + 1 }

# Third-party initiated login. Its own client, so its discovery reads can be counted.
initiated = ZanAuth::Client.new(issuer, "app")
clients = { issuer => initiated }
reads = -> { server.seen.count { |one| one[:path] == "/.well-known/openid-configuration" } }
seen = reads.call
[nil, "", "/", "#{issuer}//", "#{issuer}/x", issuer.upcase, issuer[0...-1], "__send__", [issuer]].each do |iss|
  [->(i) { clients[i] }, ->(_) { initiated }].each do |lookup|
    refused("initiate login from #{iss.inspect}", "unknown_issuer") do
      ZanAuth.start_from_initiate_login(iss, "a", "https://app.test/cb", &lookup)
    end
  end
end
check("an unknown issuer is not asked anything") { reads.call == seen }
[issuer, "#{issuer}/"].each do |iss|
  begun = ZanAuth.start_from_initiate_login(iss, "a@b.test", "https://app.test/cb", scopes: ["openid"]) { |i| clients[i] }
  asked = URI.decode_www_form(URI.parse(begun.url).query).to_h
  check("initiate login from #{iss} starts the sign-in") do
    asked.values_at("login_hint", "scope", "state", "nonce", "code_challenge_method") ==
      ["a@b.test", "openid", begun.pending.state, begun.pending.nonce, "S256"]
  end
end
check("a map keyed with the slash, and no hint") do
  !ZanAuth.start_from_initiate_login(issuer, nil, "https://app.test/cb", &{ "#{issuer}/" => initiated }).url.include?("login_hint")
end

# broken-tokens.json, the list all seven SDKs refuse with the same codes.
def code_of
  yield
  "accepted"
rescue ZanAuth::Error => e
  e.code
end
# The same bytes, with a bit set in the last character that no byte takes.
def another_spelling(part)
  alphabet = [*"A".."Z", *"a".."z", *"0".."9", "-", "_"].join
  part[0...-1] + alphabet[alphabet.index(part[-1]) ^ 1]
end
signer = SIGNERS["EdDSA"]
access = jwt(signer, claims)
identity = jwt(signer, claims.merge("aud" => "app", "nonce" => "nonce"), { "typ" => nil })
cookie_key = ZanAuth::SessionClient.generate_session_key
JSON.parse(File.read(File.join(__dir__, "broken-tokens.json"))).each do |entry|
  filled = lambda do |source|
    real = %w[H P S].zip(source.split(".")).to_h
    header = b64(entry.fetch("header", "").sub("{alg}", "EdDSA"))
    template = entry["token"].sub("{header}", header)
    template = template.sub("{header!}", another_spelling(header)) unless header.empty?
    template.gsub(/\{A\}|\{([HPS])(-\d+|~\d+|8|!)?\}/) do |found|
      next "a" * 20_000 if found == "{A}"

      value, cut = real[Regexp.last_match(1)], Regexp.last_match(2)
      next value unless cut

      case cut
      when "!" then another_spelling(value)
      when /\A~/ then value[-cut[1..].to_i..]
      when "8" then value[0, 8]
      else value[0...cut.to_i]
      end
    end
  end
  name = entry["name"]
  token = filled.(access)
  result = client.request.authenticate({ "Authorization" => "Bearer #{token}" }, "api")
  check("broken, #{name}: bearer") { !result.signed_in? && entry["code"].include?(result.code) }
  check("broken, #{name}: ID token") do
    entry.fetch("id_code", entry["code"]).include?(code_of { client.tokens.verify_id_token(filled.(identity), "nonce") })
  end
  half = token.length / 2
  %w[za_session za_pending].each do |cookie|
    [{ cookie => token }, { cookie => token[0, half], "#{cookie}.1" => token[half..] }].each_with_index do |jar, i|
      check("broken, #{name}: #{cookie} #{i}") do
        code_of { cookie == "za_session" ? client.session.open(jar, cookie_key) : client.session.open_pending(jar, cookie_key) } == "invalid_session"
      end
    end
  end
end

Checks.done
