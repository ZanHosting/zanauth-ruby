# frozen_string_literal: true

module ZanAuth
  # Caches the discovery document and signing keys (JWKS) for up to 10 minutes so removed keys
  # stop being trusted promptly. On a failed refresh, the cached copy is kept and retries wait
  # 1 minute, until 24 hours after the last successful read: from then on there is no copy and
  # the read's error is raised. An unknown +kid+ triggers an early JWKS refresh, also rate-limited to
  # once per minute.
  class Discovery
    MAX_AGE = 600.0
    RETRY = 60.0
    MAX_KEPT = 86_400.0

    # Cached document wrapper. Only one thread fetches at a time; other threads use the cached
    # copy and wait only when nothing is cached yet or when +early+ is requested.
    class Cached
      def initialize(now, &read)
        @now = now
        @read = read
        @reading = Thread::Mutex.new
        @value = nil
        @error = nil
        @read_at = @tried_at = -Float::INFINITY
      end

      def get(early: false)
        value = @value if @now.call - @read_at < MAX_KEPT
        return value if value && !early && @now.call - @read_at < MAX_AGE

        unless @reading.try_lock
          return value if value && !early

          @reading.lock
        end
        begin
          refresh(early)
        ensure
          @reading.unlock
        end
      end

      private

      def refresh(early)
        now = @now.call
        wanted = early || @value.nil? || now - @read_at >= MAX_AGE
        if wanted && now - @tried_at >= RETRY
          @tried_at = now
          begin
            @value = @read.call
            @read_at = now
            @error = nil
          rescue Error => e
            @error = e
          end
        end
        raise @error if @value.nil? || now - @read_at >= MAX_KEPT

        @value
      end
    end

    def initialize(issuer, timeout: 15.0, now: -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) })
      @issuer = issuer
      @timeout = timeout
      @document = Cached.new(now) { read_document }
      @keys = Cached.new(now) { read_keys }
    end

    def document = @document.get

    def endpoint(name)
      Internal.text(document[name]) or raise TokenError.new("discovery_failed", "The discovery document is missing #{name}.")
    end

    def key(kid)
      @keys.get[kid] || @keys.get(early: true)[kid] or raise TokenError.new("unknown_key_id", "No signing key has this kid.")
    end

    private

    def read_document
      doc = Http.json("GET", "#{@issuer}/.well-known/openid-configuration", timeout: @timeout)
      raise TokenError.new("discovery_failed", "The discovery document names another issuer.") unless doc["issuer"] == @issuer

      doc.each do |name, value|
        next unless name.end_with?("_endpoint") || name == "jwks_uri"
        # Allow plain http only when the issuer itself is a local http URL.
        next if Internal.safe_url?(value) && (@issuer.start_with?("http://") || value.start_with?("https:"))

        raise TokenError.new("discovery_failed", "The discovery document's #{name} is not an https address.")
      end
      doc
    end

    def read_keys
      keys = Http.json("GET", endpoint("jwks_uri"), timeout: @timeout)["keys"]
      raise TokenError.new("jwks_failed", "The JWKS has no list of keys.") unless keys.is_a?(Array)

      keys.grep(Hash).select { |k| k["kid"].is_a?(String) }.to_h { |k| [k["kid"], k] }
    end
  end
  private_constant :Discovery
end
