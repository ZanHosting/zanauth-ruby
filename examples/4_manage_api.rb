# frozen_string_literal: true

# Example 4: Customer-area API — list an organization's apps and fetch the first one.
# ZANAUTH_KEY is a static API key from your ZanAuth account, not an app secret.

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "zanauth"

client = ZanAuth::Client.new("https://auth.zanauth.com", "manage",
                             api_url: ENV.fetch("ZANAUTH_API_URL", "https://zanauth.com"),
                             api_token: -> { ENV.fetch("ZANAUTH_KEY") })
galaxy_id = ENV.fetch("ZANAUTH_GALAXY_ID")
solar_system_id = ENV.fetch("ZANAUTH_SOLAR_SYSTEM_ID")
planets = client.api.galaxies.solar_systems.planets

planets.list(galaxy_id, solar_system_id).each do |planet|
  puts "#{planet['planet_id']} #{planet['display_name']}"
  puts planets.get(galaxy_id, solar_system_id, planet["planet_id"])
  break
end
