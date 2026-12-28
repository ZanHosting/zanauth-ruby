# frozen_string_literal: true

# Example 3: Request a machine-to-machine access token for an API. Use a client secret
# (ZANAUTH_CLIENT_SECRET), or better, a key pair with ZANAUTH_KEY_FILE pointing to the private key.

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "zanauth"
require "net/http"

credential = if ENV["ZANAUTH_KEY_FILE"]
               ZanAuth::PrivateKey.new(key: File.read(ENV["ZANAUTH_KEY_FILE"]))
             else
               ENV.fetch("ZANAUTH_CLIENT_SECRET")
             end
client = ZanAuth::Client.new(ENV.fetch("ZANAUTH_ISSUER"),
                             ENV.fetch("ZANAUTH_CLIENT_ID"), credential)
token = client.machine.token(resource: ENV.fetch("ZANAUTH_AUDIENCE"))
puts "A token for #{ENV['ZANAUTH_AUDIENCE']}, good until #{Time.at(token.expires_at)}"
# Set EXAMPLE_API_URL to the address of an API, such as example 2's http://localhost:8001/, to send it the token.
# Never log or print the token.
if (api = ENV["EXAMPLE_API_URL"])
  answer = Net::HTTP.get_response(URI(api), { "Authorization" => "Bearer #{token.token}" })
  puts "#{api} answered #{answer.code}: #{answer.body}"
end
