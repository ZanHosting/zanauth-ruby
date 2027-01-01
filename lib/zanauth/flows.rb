# frozen_string_literal: true

module ZanAuth
  # Authorization code flow with PKCE (S256), state, nonce, and the RFC 9207 +iss+ check.
  class SignInClient
    # A sign-in at ZanAuth can take up to two hours, so the pending sign-in has to outlast that.
    PENDING_SECONDS = 7500
    # What +start+ itself puts on the authorize address; +extra_parameters+ may name none of these.
    OWN_PARAMETERS = %w[response_type client_id redirect_uri scope state nonce code_challenge code_challenge_method
                        prompt login_hint ui_locales resource].freeze
    private_constant :OWN_PARAMETERS

    def initialize(issuer, auth, discovery, tokens, session, clock)
      @issuer = issuer
      @auth = auth
      @discovery = discovery
      @tokens = tokens
      @session = session
      @clock = clock
    end

    # Builds the hosted sign-in URL and returns the PendingSignIn state to seal until +finish+.
    def start(redirect_uri, scopes: ["openid", "profile", "email"], prompt: nil, login_hint: nil, ui_locales: nil,
              resource: nil, extra_parameters: {}, invite_key: nil)
      extra = extra_parameters.transform_keys(&:to_s)
      if (own = extra.keys.find { |name| OWN_PARAMETERS.include?(name) })
        raise ConfigError.new("invalid_config", "extra_parameters may not name '#{own}': the SDK sets it itself.")
      end

      endpoint = @discovery.endpoint("authorization_endpoint")
      pending = PendingSignIn.new(state: random(32), nonce: random(32), code_verifier: random(48), redirect_uri: redirect_uri,
                                  expires_at: @clock.call.to_i + PENDING_SECONDS)
      params = { "response_type" => "code", "client_id" => @auth.client_id, "redirect_uri" => redirect_uri,
                 "scope" => scopes.join(" "), "state" => pending.state, "nonce" => pending.nonce,
                 "code_challenge" => Internal.b64url(Digest::SHA256.digest(pending.code_verifier)),
                 "code_challenge_method" => "S256" }
      { "prompt" => prompt, "login_hint" => login_hint, "ui_locales" => ui_locales, "resource" => resource }
        .each { |name, value| params[name] = value if value }
      params.merge!(extra)
      # After the extra parameters, so that the option counts when both name the key.
      params["za_invite_key"] = invite_key.to_s unless invite_key.to_s.empty?
      SignInStart.new(url: "#{endpoint}#{endpoint.include?('?') ? '&' : '?'}#{URI.encode_www_form(params)}", pending: pending)
    end

    # Validates the callback URL, exchanges the authorization code, and verifies the ID token.
    def finish(callback_url, pending, client_ip: nil)
      address = Internal.client_ip_fields(client_ip)
      refuse("pending_expired", "The sign-in took too long. Start it again.") if @clock.call >= pending.expires_at
      query = read_query(callback_url)
      unless Internal.same?(query["state"], pending.state)
        refuse("invalid_state", "Callback 'state' does not match the pending sign-in.")
      end

      iss = query["iss"]
      required = @discovery.document["authorization_response_iss_parameter_supported"]
      if (required || iss) && iss != @issuer
        refuse("invalid_issuer", "Callback 'iss' does not match the configured issuer.")
      end
      if (error = query["error"])
        raise CallbackError.new("invalid_callback", "#{error}: #{query['error_description']}", oauth_error: error)
      end
      code = query["code"]
      refuse("invalid_callback", "Callback URL is missing 'code'.") if code.to_s.empty?

      data = @auth.tokens({ "grant_type" => "authorization_code", "code" => code, "redirect_uri" => pending.redirect_uri,
                            "code_verifier" => pending.code_verifier }.merge(address))
      id_token = Internal.text(data["id_token"])
      claims = nil
      if id_token && !id_token.empty?
        claims = @tokens.verify_id_token(id_token, pending.nonce)
      elsif data["scope"].to_s.split.include?("openid")
        raise TokenError.new("invalid_token", "The token answer is missing id_token.")
      end
      @session.send(:from_answer, data, claims)
    end

    private

    def random(bytes) = Internal.b64url(SecureRandom.bytes(bytes))

    def refuse(code, message) = raise(CallbackError.new(code, message))

    # Keeps only the first value for each query parameter name.
    def read_query(url)
      URI.decode_www_form(URI.parse(url.to_s).query.to_s).reverse.to_h
    rescue URI::Error, ArgumentError
      refuse("invalid_callback", "The callback URL cannot be read.")
    end
  end

  # Starts a sign-in triggered by a request to the app's +initiate_login_uri+ (OpenID Connect Core
  # section 4). +iss+ and +login_hint+ are the raw request parameters; the block returns the Client
  # for an issuer, or nil. The returned client's issuer must match +iss+ (ignoring a single trailing
  # slash); otherwise CallbackError +unknown_issuer+ is raised and nothing is started. +options+ are
  # forwarded to SignInClient#start.
  def self.start_from_initiate_login(iss, login_hint, redirect_uri, **options)
    if iss.is_a?(String) && !iss.empty?
      slashed = iss.end_with?("/")
      bare = slashed ? iss[0...-1] : iss
      [iss, slashed ? bare : "#{iss}/"].each do |candidate|
        client = yield(candidate)
        next unless client && client.issuer == bare

        options[:login_hint] = login_hint if login_hint.is_a?(String) && !login_hint.empty?
        return client.sign_in.start(redirect_uri, **options)
      end
    end
    raise CallbackError.new("unknown_issuer", "No sign-in client is configured for this issuer.")
  end

  # Builds ZanAuth's hosted sign-out URL.
  class SignOutClient
    def initialize(issuer, client_id, discovery)
      @issuer = issuer
      @client_id = client_id
      @discovery = discovery
    end

    # Builds ZanAuth's end-session URL with +client_id+, plus +id_token_hint+ when the session includes an ID token
    # (public apps) to skip the confirmation prompt.
    def url(session = nil, return_to = nil)
      endpoint = @discovery.endpoint("end_session_endpoint")
      params = { "client_id" => @client_id }
      params["post_logout_redirect_uri"] = return_to if return_to
      params["id_token_hint"] = session.id_token if session&.id_token && session.issuer == @issuer
      "#{endpoint}#{endpoint.include?('?') ? '&' : '?'}#{URI.encode_www_form(params)}"
    end
  end

  # Hosted account page, userinfo endpoint, and account API calls.
  #
  # Account API calls require an account token: a machine token obtained with this app's own
  # credential for the account endpoint audience (<tt>client.machine.token([], resource: client.account.url)</tt>).
  # Do not pass an organization's API key or a user's sign-in token.
  class AccountClient < Generated::AccountApi
    def initialize(discovery, timeout)
      @discovery = discovery
      @timeout = timeout
      super(method(:transport_for))
    end

    def url = @discovery.endpoint("za_account_endpoint")

    # Fetches userinfo claims for the user represented by an access token.
    def userinfo(access_token)
      headers = { "Authorization" => "Bearer #{given(access_token)}" }
      Http.json("GET", @discovery.endpoint("userinfo_endpoint"), headers: headers, timeout: @timeout)
    end

    def inspect = "#<ZanAuth::AccountClient>"

    private

    def transport_for(account_token)
      token = given(account_token)
      ApiTransport.new(url, -> { token }, @timeout)
    end

    def given(token)
      return token if token.is_a?(String) && !token.empty?

      raise ConfigError.new("missing_credential", "This call needs a token.")
    end
  end

  # Machine-to-machine +client_credentials+ tokens, cached until shortly before expiry.
  class MachineClient
    BUFFER = 30

    def initialize(auth, clock)
      @auth = auth
      @clock = clock
      @lock = Thread::Mutex.new
      @cache = {}
    end

    # Requests a token for +resource+ (RFC 8707: the API's audience URN or resource URL).
    def token(scopes = [], resource: nil)
      raise ConfigError.new("missing_credential", "A machine token needs a client secret or a private key.") unless @auth.confidential?

      wanted = scopes.reject { |s| s.to_s.empty? }.uniq.sort
      key = [wanted, resource]
      cached = @lock.synchronize { @cache[key] }
      return cached if cached && cached.expires_at - BUFFER > @clock.call

      form = { "grant_type" => "client_credentials" }
      form["scope"] = wanted.join(" ") unless wanted.empty?
      form["resource"] = resource if resource
      data = @auth.tokens(form)
      token = AccessToken.new(token: data["access_token"], expires_at: @clock.call.to_i + data["expires_in"],
                              token_type: data["token_type"] || "Bearer", scope: data["scope"])
      @lock.synchronize { @cache[key] = token }
    end

    def inspect = "#<ZanAuth::MachineClient>"
  end

  # Helper that inspects an incoming request and determines who is signed in.
  class RequestClient
    def initialize(tokens, session, auth)
      @tokens = tokens
      @session = session
      @auth = auth
    end

    # Returns a SignedIn or SignedOut result. +request+ may be a Rack env, a request object with
    # +env+ or +headers+ (Rails, Sinatra), a subscriptable object (WEBrick, net/http), or a Hash
    # of headers. Authenticates a Bearer token, or falls back to the session cookie when
    # +session_keys+ is provided. JWTs are verified locally; any other Bearer value is treated as
    # a static API key and introspected with ZanAuth.
    def authenticate(request, audience, session_keys: nil, cookie_name: SessionClient::SESSION_COOKIE, client_ip: nil)
      return SignedOut.new(code: "invalid_config", reason: "The expected audience is empty.") if audience.to_s.empty?

      Internal.client_ip_fields(client_ip)

      authorization = header(request, "Authorization")
      if authorization && !authorization.empty?
        scheme, token = authorization.strip.split(" ", 2)
        token = token.to_s.strip
        unless scheme.to_s.casecmp?("bearer") && !token.empty?
          return SignedOut.new(code: "invalid_token", reason: "The Authorization header holds no Bearer token.")
        end
        return SignedIn.new(claims: @tokens.verify_access_token(token, audience), token: token) if token.count(".") == 2 || !@auth.confidential?

        return static_key(token, audience, client_ip)
      end
      if session_keys
        cookies = read_cookies(header(request, "Cookie"))
        if cookies[cookie_name]
          session = @session.open(cookies, session_keys, cookie_name: cookie_name)
          return SignedIn.new(claims: @tokens.verify_access_token(session.access_token, audience), token: session.access_token)
        end
      end
      SignedOut.new(code: "missing_credential", reason: "The request carries no credential.")
    rescue Error => e
      SignedOut.new(code: e.code, reason: e.message, request_id: e.request_id)
    end

    private

    def static_key(token, audience, client_ip)
      found = @tokens.introspect(token, client_ip: client_ip)
      raise TokenError.new("invalid_token", "The key is not active.") unless found.active?
      unless @tokens.send(:audience?, found.raw["aud"], audience)
        raise TokenError.new("invalid_audience", "The key is not meant for this audience.")
      end

      SignedIn.new(claims: @tokens.send(:claims, found.raw), token: token)
    end

    def header(request, name)
      env = request.respond_to?(:env) ? request.env : request
      if env.is_a?(Hash)
        return env["HTTP_#{name.upcase}"] if env.key?("REQUEST_METHOD")

        return env.find { |key, _| key.to_s.casecmp?(name) }&.last
      end
      source = request.respond_to?(:headers) ? request.headers : request
      source[name] if source.respond_to?(:[])
    end

    def read_cookies(line)
      line.to_s.split(";").each_with_object({}) do |part, found|
        name, value = part.strip.split("=", 2)
        found[name] ||= value if value
      end
    end
  end
end
