# frozen_string_literal: true

module ZanAuth
  # Small internal helpers shared across the SDK. Not part of the public interface.
  module Internal
    # The form field that tells ZanAuth the visitor's address for its IP address check, or none.
    def self.client_ip_fields(client_ip)
      return {} if client_ip.nil?

      # IPAddr also takes a range, a zone and brackets, which make it more or other than one address.
      raise ArgumentError unless client_ip.is_a?(String) && client_ip.valid_encoding? && !client_ip.match?(%r{[/%\[\]]})

      IPAddr.new(client_ip)
      { "za_client_ip" => client_ip }
    rescue ArgumentError
      raise ConfigError.new("invalid_config", "client_ip is one IP address, such as 203.0.113.7 or 2001:db8::1.")
    end

    LOCAL_HOSTS = ["localhost", "127.0.0.1", "::1"].freeze

    module_function

    # Returns true for https URLs, or plain http URLs on localhost.
    def safe_url?(value)
      uri = URI.parse(value.to_s)
      !uri.hostname.to_s.empty? && (uri.scheme == "https" || (uri.scheme == "http" && LOCAL_HOSTS.include?(uri.hostname)))
    rescue URI::Error
      false
    end

    def b64url(bytes) = [bytes].pack("m0").tr("+/", "-_").delete("=")

    # Strict unpadded base64url decoding (RFC 4648 §5); raises ArgumentError otherwise.
    def b64url_decode(text)
      raise ArgumentError, "not base64url" unless text.is_a?(String) && text.valid_encoding? && text.match?(/\A[A-Za-z0-9_-]*\z/)

      bytes = (text.tr("-_", "+/") + ("=" * (-text.length % 4))).unpack1("m0")
      raise ArgumentError, "not canonical base64url" unless b64url(bytes) == text

      bytes
    end

    # Parses bytes as a JSON object (Hash), or returns nil.
    def json_object(bytes)
      text = bytes.to_s.dup.force_encoding(Encoding::UTF_8)
      return nil unless text.valid_encoding?

      value = JSON.parse(text)
      value.is_a?(Hash) ? value : nil
    rescue JSON::ParserError, JSON::NestingError
      nil
    end

    def same?(one, other)
      one.is_a?(String) && other.is_a?(String) && one.bytesize == other.bytesize &&
        OpenSSL.fixed_length_secure_compare(one, other)
    end

    def text(value) = value.is_a?(String) ? value : nil
  end
  private_constant :Internal
end
