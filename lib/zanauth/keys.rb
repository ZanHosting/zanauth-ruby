# frozen_string_literal: true

# Signature verification and signing using Ruby's openssl.
module ZanAuth
  # Private key for signed client assertions (+private_key_jwt+, RFC 7523). +key+ is an
  # unencrypted PEM string or an OpenSSL::PKey object.
  PrivateKey = Data.define(:key, :alg, :kid) do
    def initialize(key:, alg: "EdDSA", kid: nil) = super
    def inspect = "#<ZanAuth::PrivateKey alg=#{alg} kid=#{kid.inspect}>"
    alias_method :to_s, :inspect
  end
  PrivateKey.singleton_class.prepend(ByName)
  PrivateKey.include(PrintedAsInspected)

  module Keys
    MIN_RSA_BITS = 2048
    EC = { "ES256" => ["P-256", "prime256v1", "SHA256", 32], "ES384" => ["P-384", "secp384r1", "SHA384", 48] }.freeze
    ML_DSA = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"].freeze
    HINT = "Choose another algorithm, such as ES384, in the organization's settings."

    module_function

    # Raises +invalid_key+ if the key cannot be loaded; returns false for an invalid signature.
    def verify(alg, jwk, signing_input, signature)
      key, digest, signature = public_key(alg, jwk, signature)
      return false unless key

      begin
        key.verify(digest, signature, signing_input)
      rescue OpenSSL::PKey::PKeyError
        false
      end
    end

    # Returns [key, digest, signature] formatted for OpenSSL, or nil if the signature or key
    # size cannot possibly verify.
    def public_key(alg, jwk, signature)
      case alg
      when "EdDSA"
        expect(jwk, "OKP", "Ed25519")
        [raw_key("ED25519", member(jwk, "x")), nil, signature]
      when *EC.keys
        curve, group, digest, size = EC.fetch(alg)
        expect(jwk, "EC", curve)
        x = member(jwk, "x")
        y = member(jwk, "y")
        refuse("The signing key's coordinates have the wrong size.") unless x.bytesize == size && y.bytesize == size
        key = ec_key(group, x, y)
        signature.bytesize == 2 * size ? [key, digest, der_signature(signature, size)] : nil
      when "RS256"
        expect(jwk, "RSA")
        n = OpenSSL::BN.new(member(jwk, "n"), 2)
        e = OpenSSL::BN.new(member(jwk, "e"), 2)
        return nil if n.num_bits < MIN_RSA_BITS
        refuse("The signing key is not a valid public key.") unless e > 1 && e.odd?

        [rsa_key(n, e), "SHA256", signature]
      when *ML_DSA
        expect(jwk, "AKP")
        unsupported(alg, "verify") unless ml_dsa?(alg)
        [raw_key(alg, member(jwk, "pub")), nil, signature]
      else
        unsupported(alg, "verify")
      end
    rescue OpenSSL::OpenSSLError
      refuse("The signing key is not a valid public key.")
    end

    # Loads a private key ready to sign with +alg+.
    def load_private(key, alg)
      key = OpenSSL::PKey.read(key, "") if key.is_a?(String) # empty password prevents OpenSSL from prompting on stdin
      fits = case alg
             when "EdDSA" then type_of(key) == "ED25519"
             when *EC.keys then key.is_a?(OpenSSL::PKey::EC) && key.group.curve_name == EC.fetch(alg)[1]
             when "RS256" then key.is_a?(OpenSSL::PKey::RSA) && key.n.num_bits >= MIN_RSA_BITS
             when *ML_DSA then type_of(key) == "id-#{alg.downcase}"
             end
      raise ConfigError.new("invalid_key", "The private key does not fit the signing algorithm '#{alg}'.") unless fits

      key
    rescue OpenSSL::PKey::PKeyError
      raise ConfigError.new("invalid_key", "The private key is not an unencrypted PEM key this system reads.")
    end

    # Returns the algorithm name from the key's public DER header (+oid+ does not recognize ML-DSA).
    def type_of(key) = OpenSSL::ASN1.decode(key.public_to_der).value[0].value[0].sn

    def sign(alg, key, data)
      case alg
      when *EC.keys
        _, _, digest, size = EC.fetch(alg)
        OpenSSL::ASN1.decode(key.sign(digest, data)).value.map { |part| part.value.to_s(2).rjust(size, "\0".b) }.join
      when "RS256" then key.sign("SHA256", data)
      else key.sign(nil, data)
      end
    rescue OpenSSL::PKey::PKeyError
      raise ConfigError.new("invalid_key", "This private key cannot sign.")
    end

    def ml_dsa?(name)
      @ml_dsa ||= {}
      @ml_dsa.fetch(name) do
        @ml_dsa[name] = begin
          OpenSSL::PKey.generate_key(name)
          true
        rescue OpenSSL::PKey::PKeyError
          false
        end
      end
    end

    def unsupported(alg, what)
      raise UnsupportedAlgorithmError.new("unsupported_algorithm", "This system cannot #{what} '#{alg}'. #{HINT}")
    end

    def refuse(message) = raise(TokenError.new("invalid_key", message))

    def expect(jwk, kty, crv = nil)
      refuse("The signing key does not fit the token's algorithm.") unless jwk["kty"] == kty && (crv.nil? || jwk["crv"] == crv)
    end

    def member(jwk, name)
      Internal.b64url_decode(jwk[name])
    rescue ArgumentError
      refuse("The signing key's '#{name}' is missing or not base64url.")
    end

    def raw_key(type, bytes)
      OpenSSL::PKey.new_raw_public_key(type, bytes)
    rescue OpenSSL::PKey::PKeyError
      refuse("The signing key is not a valid public key.")
    end

    def ec_key(group, x, y)
      point = "\x04".b + x + y
      # Reject points that are not on the curve.
      OpenSSL::PKey::EC::Point.new(OpenSSL::PKey::EC::Group.new(group), OpenSSL::BN.new(point, 2))
      algorithm = sequence(OpenSSL::ASN1::ObjectId.new("id-ecPublicKey"), OpenSSL::ASN1::ObjectId.new(group))
      OpenSSL::PKey.read(sequence(algorithm, OpenSSL::ASN1::BitString.new(point)).to_der)
    rescue OpenSSL::PKey::PKeyError, OpenSSL::PKey::EC::Point::Error
      refuse("The signing key is not a valid public key.")
    end

    def rsa_key(n, e)
      numbers = sequence(OpenSSL::ASN1::Integer.new(n), OpenSSL::ASN1::Integer.new(e))
      algorithm = sequence(OpenSSL::ASN1::ObjectId.new("rsaEncryption"), OpenSSL::ASN1::Null.new(nil))
      OpenSSL::PKey.read(sequence(algorithm, OpenSSL::ASN1::BitString.new(numbers.to_der)).to_der)
    rescue OpenSSL::PKey::PKeyError
      refuse("The signing key is not a valid public key.")
    end

    def der_signature(raw, size)
      sequence(*[raw.byteslice(0, size), raw.byteslice(size, size)].map { |p| OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(p, 2)) }).to_der
    end

    def sequence(*items) = OpenSSL::ASN1::Sequence.new(items)
  end
  private_constant :Keys
end
