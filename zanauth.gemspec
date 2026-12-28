# frozen_string_literal: true

require_relative "lib/zanauth/version"

Gem::Specification.new do |spec|
  spec.name = "zanauth"
  spec.version = ZanAuth::VERSION
  spec.summary = "Official ZanAuth SDK for Ruby: sign-in, sealed sessions, token verification, and the management API."
  spec.description = "Sign users in with ZanAuth using OAuth 2.0 and PKCE, store sessions in sealed cookies, " \
                     "verify access tokens locally, obtain machine tokens, and call the ZanAuth management API " \
                     "using only Ruby's standard library."
  spec.authors = ["ZanHosting Corporation"]
  spec.license = "Apache-2.0"
  spec.homepage = "https://github.com/zanhosting/zanauth-ruby"
  spec.metadata = {
    "homepage_uri" => spec.homepage,
    "documentation_uri" => "https://zanauth.com/docs",
    "source_code_uri" => spec.homepage,
    "changelog_uri" => "#{spec.homepage}/blob/main/CHANGELOG.md",
    "bug_tracker_uri" => "#{spec.homepage}/issues",
    "rubygems_mfa_required" => "true"
  }
  spec.required_ruby_version = ">= 3.3"
  spec.files = Dir["lib/**/*.rb"] + %w[README.md QUICKSTART.md CHANGELOG.md LICENSE]
  spec.require_paths = ["lib"]
end
