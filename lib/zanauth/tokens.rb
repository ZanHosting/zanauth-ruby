# frozen_string_literal: true

module ZanAuth
  # Authenticates the client at the token and introspection endpoints and sends form POST requests.
  class ClientAuth
    ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

    attr_reader :client_id

    def initialize(client_id, credential, discovery, timeout, clock)
      @client_id = client_id
      @credential = credential
      @discovery = discovery
      @timeout = timeout
      @clock = clock
      @key = Keys.load_private(credential.key, credential.alg) if credential.is_a?(PrivateKey)
    end

    def confidential? = !@credential.to_s.empty?

    def inspect = "#<ZanAuth::ClientAuth #{@client_id}>"

    # Sends a form POST with client authentication. RFC 7523 client assertions always set +aud+ to
    # the token endpoint, regardless of which endpoint is called.
    def post(endpoint_name, form)
      headers = {}
      case @credential
      when PrivateKey
        form = form.merge("client_id" => @client_id, "client_assertion_type" => ASSERTION_TYPE,
                          "client_assertion" => statement(@discovery.endpoint("token_endpoint")))
      when String
        pair = [@client_id, @credential].map { |part| URI.encode_www_form_component(part) }.join(":")
        headers["Authorization"] = "Basic #{[pair].pack('m0')}"
      else
        form = form.merge("client_id" => @client_id)
      end
      Http.json("POST", @discovery.endpoint(endpoint_name), headers: headers, form: form, timeout: @timeout)
    end

    def tokens(form)
      data = post("token_endpoint", form)
      token = data["access_token"]
      lasts = data["expires_in"]
      unless token.is_a?(String) && !token.empty? && lasts.is_a?(Integer) && lasts.positive?
        raise TokenError.new("invalid_token", "The token answer is missing access_token or expires_in.")
      end

      data
    end

    private

    def statement(audience)
      now = @clock.call.to_i
      header = { "alg" => @credential.alg, "typ" => "JWT" }
      header["kid"] = @credential.kid if @credential.kid
      claims = { "iss" => @client_id, "sub" => @client_id, "aud" => audience, "jti" => SecureRandom.urlsafe_base64(24),
                 "iat" => now, "exp" => now + 60 }
      input = [header, claims].map { |part| Internal.b64url(JSON.generate(part)) }.join(".")
      "#{input}.#{Internal.b64url(Keys.sign(@credential.alg, @key, input))}"
    end
  end
  private_constant :ClientAuth

  # Verifies access tokens and ID tokens locally, or introspects static API keys with ZanAuth.
  class TokensClient
    LEEWAY = 30
    ACCESS_TYPES = ["at+jwt", "application/at+jwt"].freeze

    def initialize(issuer, auth, discovery, clock)
      @issuer = issuer
      @auth = auth
      @discovery = discovery
      @clock = clock
    end

    # Verifies an RFC 9068 +at+jwt+ access token locally once discovery and keys are cached.
    def verify_access_token(token, audience)
      raise ConfigError.new("invalid_config", "The expected audience is empty.") if audience.to_s.empty?

      claims(verify(token, audience, access: true))
    end

    # Verifies an OpenID Connect ID token from an initial sign-in.
    def verify_id_token(token, nonce)
      raise ConfigError.new("invalid_config", "The expected nonce is empty.") if nonce.to_s.empty?

      found = verify_refreshed_id_token(token)
      raise TokenError.new("invalid_nonce", "The ID token's nonce does not match.") unless Internal.same?(found.raw["nonce"], nonce)

      found
    end

    # Introspects a static API key with ZanAuth (RFC 7662). Makes a network request.
    def introspect(static_key, client_ip: nil)
      address = Internal.client_ip_fields(client_ip)
      raise ConfigError.new("missing_credential", "Introspection needs the app's credential.") unless @auth.confidential?

      data = @auth.post("introspection_endpoint", { "token" => static_key }.merge(address))
      Introspection.new(active: data["active"] == true, raw: data)
    end

    private

    # Verifies an ID token returned by a token refresh, which omits +nonce+ (OpenID Connect Core §12.2).
    def verify_refreshed_id_token(token)
      payload = verify(token, @auth.client_id, access: false)
      if payload["aud"].is_a?(Array) && payload["aud"].size > 1 && payload["azp"] != @auth.client_id
        raise TokenError.new("invalid_audience", "An ID token for several audiences must name this client as 'azp'.")
      end

      claims(payload)
    end

    def audience?(claim, expected) = (claim.is_a?(Array) ? claim : [claim]).include?(expected)

    def claims(payload)
      number = ->(name) { payload[name].is_a?(Integer) ? payload[name] : nil }
      Claims.new(subject: Internal.text(payload["sub"]).to_s, issuer: Internal.text(payload["iss"]).to_s,
                 audience: payload["aud"], issued_at: number.call("iat").to_i, expires_at: number.call("exp").to_i,
                 not_before: number.call("nbf"), scope: Internal.text(payload["scope"]),
                 client_id: Internal.text(payload["client_id"]), token_id: Internal.text(payload["jti"]), raw: payload)
    end

    def parse(token)
      parts = token.is_a?(String) && token.valid_encoding? ? token.split(".", -1) : []
      if parts.size == 3 && parts.none?(&:empty?)
        begin
          header, payload = parts.first(2).map { |part| Internal.json_object(Internal.b64url_decode(part)) }
          signature = Internal.b64url_decode(parts[2])
          return [header, payload, "#{parts[0]}.#{parts[1]}", signature] if header && payload
        rescue ArgumentError
          # Refused below.
        end
      end
      raise TokenError.new("token_malformed", "A JWT is three base64url parts, the first two JSON objects.")
    end

    def refuse(code, message) = raise(TokenError.new(code, message))

    def verify(token, audience, access:)
      header, payload, input, signature = parse(token)

      alg = header["alg"]
      refuse("token_malformed", "The JWT header is missing 'alg'.") unless alg.is_a?(String) && !alg.empty?
      listed = @discovery.document["id_token_signing_alg_values_supported"]
      if alg.casecmp?("none") || !listed.is_a?(Array) || !listed.include?(alg)
        refuse("algorithm_not_allowed", "The issuer does not sign with this algorithm.")
      end
      refuse("invalid_token", "JWT header has critical extensions (crit), and this SDK supports none.") if header.key?("crit")

      typ = header["typ"]
      if access
        refuse("invalid_token_type", "This is not an access token.") unless typ.is_a?(String) && ACCESS_TYPES.include?(typ.downcase)
      elsif !typ.nil? && !(typ.is_a?(String) && typ.casecmp?("JWT"))
        # Reject access tokens presented in place of an ID token.
        refuse("invalid_token_type", "This is not an ID token.")
      end

      # Check claims before verifying the signature so clearly invalid tokens do not trigger a JWKS fetch.
      refuse("invalid_issuer", "The token's issuer is not the configured issuer.") unless payload["iss"] == @issuer
      refuse("invalid_audience", "The token is not meant for this audience.") unless audience?(payload["aud"], audience)
      now = @clock.call
      exp, iat, nbf = payload.values_at("exp", "iat", "nbf")
      refuse("invalid_token", "The token has no 'exp'.") unless exp.is_a?(Integer)
      refuse("token_expired", "The token has expired.") if now >= exp
      refuse("invalid_token", "The token has no 'iat'.") unless iat.is_a?(Integer)
      refuse("invalid_token", "The token's 'nbf' is not a number.") unless nbf.nil? || nbf.is_a?(Integer)
      refuse("token_not_yet_valid", "The token is not valid yet.") if [iat, nbf].compact.any? { |t| t > now + LEEWAY }
      refuse("invalid_token", "The token has no 'sub'.") unless payload["sub"].is_a?(String) && !payload["sub"].empty?

      kid = header["kid"]
      refuse("token_malformed", "The JWT header is missing 'kid'.") unless kid.is_a?(String) && !kid.empty?
      jwk = @discovery.key(kid)
      unless jwk.fetch("alg", alg) == alg && jwk.fetch("use", "sig") == "sig"
        refuse("invalid_key", "The signing key does not fit the token's algorithm.")
      end
      refuse("invalid_signature", "The signature is not valid.") unless Keys.verify(alg, jwk, input, signature)

      payload
    end
  end
end
