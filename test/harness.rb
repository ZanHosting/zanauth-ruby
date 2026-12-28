# frozen_string_literal: true

# A small check runner and a fake ZanAuth on this machine, with the standard library only.

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "zanauth"
require "socket"

module Checks
  @passed = 0
  @failed = []

  class << self
    attr_reader :passed, :failed

    def check(name, truth = nil)
      truth = yield if block_given?
      truth ? @passed += 1 : @failed << name
    rescue StandardError => e
      @failed << "#{name}: #{e.class} #{e.message}"
    end

    # The block raises a ZanAuth error with +code+.
    def refused(name, code)
      yield
      @failed << "#{name}: not refused"
    rescue ZanAuth::Error => e
      e.code == code ? @passed += 1 : @failed << "#{name}: #{e.code} instead of #{code}"
    rescue StandardError => e
      @failed << "#{name}: #{e.class} #{e.message}"
    end

    def done
      @failed.each { |f| puts "FAIL #{f}" }
      puts "#{@passed} passed, #{@failed.size} failed"
      exit(@failed.empty? ? 0 : 1)
    end
  end
end

# One request a connection; +handler+ answers [status, body, headers] for a request hash.
class FakeServer
  attr_reader :url, :seen

  def initialize(&handler)
    @handler = handler
    @seen = []
    @server = TCPServer.new("127.0.0.1", 0)
    @url = "http://127.0.0.1:#{@server.addr[1]}"
    @thread = Thread.new { loop { serve(@server.accept) } }
  end

  private

  def serve(socket)
    method, path = socket.gets.to_s.split
    headers = {}
    while (line = socket.gets) && line != "\r\n"
      name, value = line.split(":", 2)
      headers[name.downcase] = value.strip
    end
    body = socket.read(headers["content-length"].to_i)
    request = { method: method, path: path, headers: headers, body: body }
    @seen << request
    status, answer, extra = @handler.call(request)
    text = answer.nil? ? "" : JSON.generate(answer)
    socket.write("HTTP/1.1 #{status} X\r\nContent-Length: #{text.bytesize}\r\nConnection: close\r\n" \
                 "#{(extra || {}).map { |k, v| "#{k}: #{v}\r\n" }.join}\r\n#{text}")
  ensure
    socket&.close
  end
end

def b64(bytes) = [bytes].pack("m0").tr("+/", "-_").delete("=")

# A signing key, its JWK and a signer, made by openssl.
def signing_key(alg, kid = "kid-#{alg}")
  case alg
  when "EdDSA"
    key = OpenSSL::PKey.generate_key("ED25519")
    jwk = { "kty" => "OKP", "crv" => "Ed25519", "x" => b64(key.raw_public_key) }
    sign = ->(input) { key.sign(nil, input) }
  when "ES256", "ES384"
    group, crv, digest, size = alg == "ES256" ? ["prime256v1", "P-256", "SHA256", 32] : ["secp384r1", "P-384", "SHA384", 48]
    key = OpenSSL::PKey::EC.generate(group)
    point = key.public_key.to_octet_string(:uncompressed)
    jwk = { "kty" => "EC", "crv" => crv, "x" => b64(point[1, size]), "y" => b64(point[1 + size, size]) }
    sign = ->(input) { OpenSSL::ASN1.decode(key.sign(digest, input)).value.map { |v| v.value.to_s(2).rjust(size, "\0".b) }.join }
  when "RS256"
    key = OpenSSL::PKey::RSA.new(2048)
    jwk = { "kty" => "RSA", "n" => b64(key.n.to_s(2)), "e" => b64(key.e.to_s(2)) }
    sign = ->(input) { key.sign("SHA256", input) }
  else
    key = OpenSSL::PKey.generate_key(alg)
    jwk = { "kty" => "AKP", "pub" => b64(key.raw_public_key) }
    sign = ->(input) { key.sign(nil, input) }
  end
  { alg: alg, kid: kid, key: key, jwk: jwk.merge("kid" => kid, "alg" => alg, "use" => "sig"), sign: sign }
end

def jwt(signer, claims, header = {})
  head = { "alg" => signer[:alg], "kid" => signer[:kid], "typ" => "at+jwt" }.merge(header).compact
  input = [head, claims].map { |part| b64(JSON.generate(part)) }.join(".")
  "#{input}.#{b64(signer[:sign].call(input))}"
end
