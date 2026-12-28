# frozen_string_literal: true

# Example 5: Public app / CLI tool sign-in with PKCE and no client secret.
# Register http://localhost:8765/callback on the app.

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "zanauth"
require_relative "tiny_server"

client = ZanAuth::Client.new(ENV.fetch("ZANAUTH_ISSUER"), ENV.fetch("ZANAUTH_PUBLIC_CLIENT_ID"))
$stdout.sync = true # flush the sign-in URL immediately even when output is piped
redirect_uri = "http://localhost:8765/callback"
start = client.sign_in.start(redirect_uri)
puts "Open in your browser:\n#{start.url}"

callback = nil
listener = Thread.new do
  serve(8765) do |env|
    next [404, [], ""] unless env["PATH_INFO"] == "/callback"

    callback = "#{redirect_uri}?#{env['QUERY_STRING']}"
    [200, [], "Signed in. You can close this window."]
  end
end
sleep 0.2 until callback || !listener.alive?
listener.join unless listener.alive? # shows why it could not listen
sleep 0.5 # give the browser time to render the response page
session = client.sign_in.finish(callback, start.pending)
puts "Signed in as #{session.claims&.subject}"
