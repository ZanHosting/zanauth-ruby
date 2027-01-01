# frozen_string_literal: true

# Value objects returned by the SDK. +inspect+ never exposes tokens, secrets, or keys.
module ZanAuth
  # Public data is made by field names only, so that a type can take a new field, with a default,
  # without breaking a caller.
  module ByName
    def new(**fields) = super
    def [](**fields) = new(**fields)
  end
  private_constant :ByName

  # +pp+ and IRB print a Data by its members and pass over +inspect+: these print the same as +inspect+.
  module PrintedAsInspected
    def pretty_print(printer) = printer.text(inspect)
  end
  private_constant :PrintedAsInspected

  # State produced by +sign_in.start+ and required by +sign_in.finish+.
  PendingSignIn = Data.define(:state, :nonce, :code_verifier, :redirect_uri, :expires_at) do
    def inspect = "#<ZanAuth::PendingSignIn expires_at=#{expires_at}>"
    alias_method :to_s, :inspect
  end

  # +url+ carries +state+, +nonce+ and the login hint, so printing leaves it out.
  SignInStart = Data.define(:url, :pending) do
    def inspect = "#<ZanAuth::SignInStart pending=#{pending.inspect}>"
    alias_method :to_s, :inspect
  end

  # Tokens for a signed-in user. Timestamps are Unix seconds; +expires_at+ is ZanAuth's +za_session_exp+.
  # +subject+ and +issuer+ come from the verified ID token (empty strings if none was returned). +claims+
  # holds the full ID token claims right after +finish+ or a +refresh+ that returned an ID token;
  # it is not stored in the cookie. +id_token+ is the latest ID token, retained only for public apps (clients with
  # no client credential) so sign-out can pass +id_token_hint+ and skip the confirmation prompt. Omitted from sealed
  # session cookies.
  Session = Data.define(:access_token, :access_token_expires_at, :refresh_token, :subject, :issuer, :expires_at, :claims,
                        :id_token) do
    def initialize(access_token:, access_token_expires_at:, expires_at:, refresh_token: nil, subject: "", issuer: "",
                   claims: nil, id_token: nil) = super
    def inspect = "#<ZanAuth::Session subject=#{subject.inspect} expires_at=#{expires_at}>"
    alias_method :to_s, :inspect
  end

  # Return value of +session.seal+: set each cookie in +cookies+ and clear each name in +clear+.
  SealedCookies = Data.define(:cookies, :clear) do
    def inspect = "#<ZanAuth::SealedCookies names=#{cookies.keys} clear=#{clear}>"
    alias_method :to_s, :inspect
  end

  AccessToken = Data.define(:token, :expires_at, :token_type, :scope) do
    def inspect = "#<ZanAuth::AccessToken expires_at=#{expires_at}>"
    alias_method :to_s, :inspect
  end

  # Verified JWT claims; +raw+ holds the full decoded payload keyed by claim name.
  Claims = Data.define(:subject, :issuer, :audience, :issued_at, :expires_at, :not_before, :scope, :client_id,
                       :token_id, :raw) do
    def scope?(name) = scope.to_s.split.include?(name)
  end

  # Result of RFC 7662 token introspection.
  Introspection = Data.define(:active, :raw) do
    def active? = active
    def subject = raw["sub"]
    def client_id = raw["client_id"]
    def scope = raw["scope"]
    def expires_at = raw["exp"]
  end

  SignedIn = Data.define(:claims, :token) do
    def signed_in? = true
    def inspect = "#<ZanAuth::SignedIn subject=#{claims.subject.inspect}>"
    alias_method :to_s, :inspect
  end

  SignedOut = Data.define(:code, :reason, :request_id) do
    def initialize(code:, reason:, request_id: nil) = super
    def signed_in? = false
  end

  [PendingSignIn, SignInStart, Session, SealedCookies, AccessToken, Claims, Introspection, SignedIn, SignedOut]
    .each { |type| type.singleton_class.prepend(ByName) }
  [PendingSignIn, SignInStart, Session, SealedCookies, AccessToken, SignedIn].each { |type| type.include(PrintedAsInspected) }
end
