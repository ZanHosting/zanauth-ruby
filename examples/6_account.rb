# frozen_string_literal: true

# Example 6: Read a service's own account and list its client secrets using an account token.

# ZANAUTH_CLIENT_ID and ZANAUTH_CLIENT_SECRET are a service's here: a web app's do not open the account.

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "zanauth"

client = ZanAuth::Client.new(ENV.fetch("ZANAUTH_ISSUER"), ENV.fetch("ZANAUTH_CLIENT_ID"), ENV.fetch("ZANAUTH_CLIENT_SECRET"))

# Obtain an account token (a machine token targeting the account page audience). Never pass the organization's API key here.
account_token = client.machine.token(resource: client.account.url).token

account = client.account.get(account_token)
puts "Account #{account['username']} in #{account['solar_system_name']}"
client.account.credentials.list(account_token, { kind: "client_secret" }).each do |credential|
  puts "#{credential['credential_id']} #{credential['name']}"
end
