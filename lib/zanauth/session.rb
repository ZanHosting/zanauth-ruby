# frozen_string_literal: true

module ZanAuth
  # Sealed session cookies (format shared across all ZanAuth SDKs) and token refresh. Each cookie
  # value is unpadded base64url containing: version byte 0x01, a 12-byte random nonce, and the
  # AES-256-GCM ciphertext with its 16-byte authentication tag. The cookie name is used as
  # additional authenticated data (AAD) so a value cannot be swapped into another cookie. Values
  # longer than 3,800 bytes are split across +name+ and +name.1+.
  class SessionClient
    SESSION_COOKIE = "za_session"
    PENDING_COOKIE = "za_pending"
    PART = 3800
    VERSION_BYTE = "\x01".b
    PENDING_FIELDS = %w[state nonce code_verifier redirect_uri].freeze

    # Generates a new 32-byte random session encryption key.
    def self.generate_session_key = SecureRandom.bytes(32)

    def initialize(auth, tokens, clock)
      @auth = auth
      @tokens = tokens
      @clock = clock
    end

    # Seals a Session or PendingSignIn into cookies. +keys+ is a 32-byte key or a list of keys; the
    # first key encrypts. Raises +invalid_config+ if the session does not fit in two cookies; store
    # it server-side instead.
    def seal(value, keys, cookie_name: nil)
      if value.is_a?(PendingSignIn)
        name = cookie_name || PENDING_COOKIE
        body = { "state" => value.state, "nonce" => value.nonce, "code_verifier" => value.code_verifier,
                 "redirect_uri" => value.redirect_uri, "ends" => value.expires_at }
      else
        name = cookie_name || SESSION_COOKIE
        body = { "access_token" => value.access_token, "access_token_ends" => value.access_token_expires_at,
                 "refresh_token" => value.refresh_token.to_s }
        # Omit when sign-in returned no ID token.
        body["sub"] = value.subject unless value.subject.to_s.empty?
        body["iss"] = value.issuer unless value.issuer.to_s.empty?
        body["ends"] = value.expires_at
      end
      nonce = SecureRandom.bytes(12)
      cipher = gcm(:encrypt, key_list(keys).first, nonce, name)
      sealed = cipher.update(JSON.generate(body)) + cipher.final
      text = Internal.b64url(VERSION_BYTE + nonce + sealed + cipher.auth_tag)
      second = "#{name}.1"
      return SealedCookies.new(cookies: { name => text }, clear: [second]) if text.length <= PART

      if text.length > 2 * PART
        raise SessionError.new("invalid_config", "The organization's signing algorithm makes the session too large " \
                                                 "for cookies; keep it in your own store.")
      end
      SealedCookies.new(cookies: { name => text[0, PART], second => text[PART..] }, clear: [])
    end

    # Decrypts and verifies a session cookie from a cookie Hash or a single raw value. Tries each
    # supplied key in order to support key rotation.
    def open(cookies, keys, cookie_name: SESSION_COOKIE)
      body = unseal(cookies, keys, cookie_name)
      unless body["access_token"].is_a?(String) && body["access_token_ends"].is_a?(Integer)
        refuse("This cookie does not hold a session.")
      end
      refresh_token = Internal.text(body["refresh_token"])
      Session.new(access_token: body["access_token"], access_token_expires_at: body["access_token_ends"],
                  refresh_token: refresh_token.to_s.empty? ? nil : refresh_token,
                  subject: Internal.text(body["sub"]).to_s, issuer: Internal.text(body["iss"]).to_s, expires_at: body["ends"])
    end

    # Decrypts and verifies a pending sign-in cookie from a cookie Hash or a single raw value.
    def open_pending(cookies, keys, cookie_name: PENDING_COOKIE)
      body = unseal(cookies, keys, cookie_name, expired: "pending_expired")
      refuse("This cookie does not hold a pending sign-in.") unless PENDING_FIELDS.all? { |f| body[f].is_a?(String) }

      PendingSignIn.new(**PENDING_FIELDS.to_h { |f| [f.to_sym, body[f]] }, expires_at: body["ends"])
    end

    # Exchanges the session's refresh token for new tokens (refresh tokens rotate on use).
    def refresh(session, client_ip: nil)
      address = Internal.client_ip_fields(client_ip)
      refuse("The session has no refresh token.") if session.refresh_token.to_s.empty?

      data = @auth.tokens({ "grant_type" => "refresh_token", "refresh_token" => session.refresh_token }.merge(address))
      claims = nil
      if data["id_token"].is_a?(String)
        claims = @tokens.send(:verify_refreshed_id_token, data["id_token"])
        # OpenID Connect Core §12.2: require the same subject and issuer on refresh. Reject
        # sessions with no stored subject since identity continuity cannot be verified.
        if session.subject.to_s.empty? || [claims.subject, claims.issuer] != [session.subject, session.issuer]
          raise SessionError.new("subject_mismatch", "The refreshed ID token names another subject or issuer.")
        end
      end
      from_answer(data, claims, session)
    end

    private

    # The Session in a token answer.
    def from_answer(data, claims, previous = nil)
      # Keep the previous session expiry if the refresh response omits za_session_exp.
      ends = data["za_session_exp"] || previous&.expires_at
      unless ends.is_a?(Integer) && ends.positive?
        raise SessionError.new("invalid_token", "The token answer is missing za_session_exp.")
      end

      new_refresh = Internal.text(data["refresh_token"])
      Session.new(access_token: data["access_token"], access_token_expires_at: @clock.call.to_i + data["expires_in"],
                  refresh_token: new_refresh.to_s.empty? ? previous&.refresh_token : new_refresh,
                  subject: claims ? claims.subject : previous&.subject.to_s,
                  issuer: claims ? claims.issuer : previous&.issuer.to_s,
                  expires_at: ends, claims: claims, id_token: id_token_for(data, previous))
    end

    # Public apps retain the latest ID token for sign-out; clients with credentials do not.
    def id_token_for(data, previous)
      return nil if @auth.confidential?

      Internal.text(data["id_token"]) || previous&.id_token
    end

    def refuse(message) = raise(SessionError.new("invalid_session", message))

    def key_list(given)
      found = given.is_a?(Array) ? given : [given]
      if found.empty? || !found.all? { |k| k.is_a?(String) && k.bytesize == 32 }
        raise SessionError.new("invalid_config", "A session key is 32 random bytes; give one or a list of them.")
      end

      found
    end

    def gcm(direction, key, nonce, name)
      cipher = OpenSSL::Cipher.new("aes-256-gcm")
      cipher.public_send(direction)
      cipher.key = key
      cipher.iv = nonce
      cipher.auth_data = name
      cipher
    end

    def unseal(cookies, keys, cookie_name, expired: "token_expired")
      candidates = key_list(keys)
      value = if cookies.is_a?(String)
                cookies
              elsif cookies[cookie_name]
                cookies[cookie_name] + cookies["#{cookie_name}.1"].to_s
              end
      refuse("The request has no such cookie.") unless value
      refuse("The cookie is too large.") if value.bytesize > 2 * PART
      begin
        raw = Internal.b64url_decode(value)
      rescue ArgumentError
        refuse("The cookie is not base64url.")
      end
      refuse("The cookie is too short or of an unknown version.") if raw.bytesize < 30 || raw.byteslice(0, 1) != VERSION_BYTE

      plain = candidates.lazy.filter_map { |k| decrypt(raw, k, cookie_name) }.first
      refuse("The cookie could not be opened.") unless plain
      body = Internal.json_object(plain)
      refuse("The cookie does not say when it ends.") unless body && body["ends"].is_a?(Integer)
      raise SessionError.new(expired, "The cookie has ended.") if @clock.call >= body["ends"]

      body
    end

    def decrypt(raw, key, name)
      cipher = gcm(:decrypt, key, raw.byteslice(1, 12), name)
      # Require a full 16-byte tag; OpenSSL would otherwise accept a truncated tag.
      cipher.auth_tag = raw.byteslice(-16, 16)
      cipher.update(raw.byteslice(13, raw.bytesize - 29)) + cipher.final
    rescue OpenSSL::Cipher::CipherError
      nil
    end
  end
end
