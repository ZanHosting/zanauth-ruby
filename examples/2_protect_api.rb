# frozen_string_literal: true

# Example 2: protect an API. ZANAUTH_AUDIENCE is your API's audience URN. A client secret is
# needed only to accept static API keys as well as access tokens.

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "zanauth"
require_relative "tiny_server"

CLIENT = ZanAuth::Client.new(ENV.fetch("ZANAUTH_ISSUER"),
                             ENV.fetch("ZANAUTH_CLIENT_ID"), ENV["ZANAUTH_CLIENT_SECRET"])
AUDIENCE = ENV.fetch("ZANAUTH_AUDIENCE")

serve(8001) do |env|
  result = CLIENT.request.authenticate(env, AUDIENCE)
  next [401, [["WWW-Authenticate", "Bearer"]], "#{result.code}\n"] unless result.signed_in?

  [200, [], "Hello #{result.claims.subject}\n"]
end
