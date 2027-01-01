# frozen_string_literal: true

# Example 1: Server-side web app sign-in, sealed cookie session, refresh, and sign-out.
# ZANAUTH_SESSION_KEY is 32 random bytes in base64:
#   ruby -rsecurerandom -e 'puts SecureRandom.base64(32)'
# Register http://localhost:8000/callback on the app.

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "zanauth"
require "erb"
require_relative "tiny_server"

BASE = "http://localhost:8000"
CLIENT = ZanAuth::Client.new(ENV.fetch("ZANAUTH_ISSUER"),
                             ENV.fetch("ZANAUTH_CLIENT_ID"), ENV["ZANAUTH_CLIENT_SECRET"])
# Cookie encryption key loaded from the environment so restarts preserve active sessions. Keep it secret.
KEY = ENV.fetch("ZANAUTH_SESSION_KEY").unpack1("m0")
# Set Secure everywhere except plain http://localhost, where Safari drops Secure cookies.
# On any other plain HTTP address sign-in will fail, which is intentional: serve your app over HTTPS.
FLAGS = "HttpOnly; SameSite=Lax; Path=/#{BASE.start_with?("http://localhost") ? "" : "; Secure"}"

# A part without "=" is no cookie of ours and is passed over.
def cookies(env) = env["HTTP_COOKIE"].to_s.split(";").map { |part| part.strip.split("=", 2) }.select { |pair| pair.size == 2 }.to_h

def cleared(names) = names.map { |name| ["Set-Cookie", "#{name}=; Max-Age=0; #{FLAGS}"] }

def set_cookies(sealed, extra = "")
  sealed.cookies.map { |name, value| ["Set-Cookie", "#{name}=#{value}; #{FLAGS}#{extra}"] } + cleared(sealed.clear)
end

def session(env)
  CLIENT.session.open(cookies(env), KEY)
rescue ZanAuth::Error
  nil
end

# The user's IP address, as this server saw the request come from. Behind a proxy or load balancer, use the address your own proxy recorded, and never a header that a visitor can set.
def client_ip(env) = env["REMOTE_ADDR"]

HTML = [["Content-Type", "text/html; charset=utf-8"]].freeze

def redirect(to, headers) = [302, headers + [["Location", to]], ""]

serve(8000) do |env|
  case env["PATH_INFO"]
  when "/login"
    start = CLIENT.sign_in.start("#{BASE}/callback")
    redirect(start.url, set_cookies(CLIENT.session.seal(start.pending, KEY), "; Max-Age=#{start.pending.expires_at - Time.now.to_i}"))
  when "/callback"
    begin
      pending = CLIENT.session.open_pending(cookies(env), KEY)
      signed_in = CLIENT.sign_in.finish("#{BASE}/callback?#{env['QUERY_STRING']}", pending, client_ip: client_ip(env))
      redirect("/", set_cookies(CLIENT.session.seal(signed_in, KEY)) + cleared(["za_pending"]))
    rescue ZanAuth::Error => e
      [400, [], "Sign-in failed: #{e.code}"]
    end
  when "/logout"
    # Only this app's own form signs out: another site's link is a GET, and its POST brings no SameSite=Lax cookie.
    next redirect("/", []) unless env["REQUEST_METHOD"] == "POST" && cookies(env)["za_session"]

    redirect(CLIENT.sign_out.url(session(env), "#{BASE}/"), cleared(%w[za_session za_session.1]))
  else
    current = session(env)
    next [200, HTML, '<a href="/login">Sign in</a>'] unless current

    headers = []
    if current.refresh_token && Time.now.to_i >= current.access_token_expires_at - 30
      begin
        current = CLIENT.session.refresh(current, client_ip: client_ip(env))
      rescue ZanAuth::Error => e
        # Only invalid_grant ends the session. After anything else, such as an outage, it stays and the next request tries again.
        warn "Refresh failed: #{e.code} #{e.oauth_error}: #{e.message}" unless e.oauth_error == "invalid_grant"
        next [503, [], "We couldn't refresh your session right now. Reload the page to try again."] unless e.oauth_error == "invalid_grant"

        next [200, cleared(%w[za_session za_session.1]) + HTML, '<a href="/login">Sign in again</a>']
      end
      headers = set_cookies(CLIENT.session.seal(current, KEY))
    end
    # The browser sends this app's address along, so ZanAuth signs the user out without asking.
    [200, headers + HTML, "Signed in as #{ERB::Util.html_escape(current.subject)}. " \
                         "<a href=\"#{ERB::Util.html_escape(CLIENT.account.url)}\">Account</a> <form method=\"post\" action=\"/logout\"><button>Sign out</button></form>"]
  end
end
