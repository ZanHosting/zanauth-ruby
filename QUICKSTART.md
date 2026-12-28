# Quickstart (Ruby 3.3+)

```sh
gem install zanauth
```

You'll need the issuer URL, client ID, and client secret from your ZanAuth app, along with your redirect URI registered in ZanAuth (see [README, "Before you start"](README.md#before-you-start)).

```ruby
require "zanauth"

client = ZanAuth::Client.new(
  ENV.fetch("ZANAUTH_ISSUER"),
  ENV.fetch("ZANAUTH_CLIENT_ID"),
  ENV["ZANAUTH_CLIENT_SECRET"], # omit for a public app
)
key = ZanAuth::SessionClient.generate_session_key # 32 random bytes; store with your secrets (changing it signs everyone out)

# 1. Start sign-in: redirect to start.url and store start.pending in a cookie.
start = client.sign_in.start("http://localhost:8000/callback")
sealed = client.session.seal(start.pending, key)
# Set every cookie in sealed.cookies (name => value) and clear every name in sealed.clear.

# 2. Handle the callback: read the pending cookie with open_pending(), finish sign-in,
#    then set the cookies returned by client.session.seal(session, key).
#    session.claims contains the ID token's claims.
pending = client.session.open_pending(request_cookies, key)
session = client.sign_in.finish(callback_url, pending)

# 3. Who is signed in, on later requests
signed_in = client.session.open(request_cookies, key)
puts "Signed in as: #{signed_in.subject}"

# In an API of your own: check the caller's access token. To get a signed-in user a token for it,
# start the sign-in with resource: "urn:your-api", your API's audience.
result = client.request.authenticate(env, "urn:your-api")  # a Rack env, a request, or a Hash of headers

# 4. Machine token (client secret or PrivateKey)
token = client.machine.token(resource: "urn:your-api").token

# 5. Sign-out URL
logout_url = client.sign_out.url(session, "http://localhost:8000/")
```

[examples/1_web_sign_in.rb](examples/1_web_sign_in.rb) combines these steps into a single runnable server on localhost; see the README for the run command. On your first visit, choose **Create an account** on the sign-in page, pick **Email code** (or set a password), and choose **Continue without one** when ZanAuth offers a backup sign-in method. Users of your app are stored separately from your ZanAuth dashboard account. If port 8000 is already in use, update the port in `examples/1_web_sign_in.rb` and update the redirect URI registered for your app in ZanAuth.
