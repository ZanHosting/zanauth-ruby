# frozen_string_literal: true

module ZanAuth
  # Every error carries a stable +code+ shared across all ZanAuth SDKs. No error includes tokens,
  # client secrets, authorization codes, or keys.
  class Error < StandardError
    attr_reader :code, :status, :request_id
    # ZanAuth's OAuth +error+ value, such as "invalid_grant".
    attr_reader :oauth_error
    # Problem-details response from an +api+ call, including any rejected fields.
    attr_reader :problem

    def initialize(code, message, status: nil, request_id: nil, oauth_error: nil, problem: nil)
      super(message)
      @code = code
      @status = status
      @request_id = request_id
      @oauth_error = oauth_error
      @problem = problem
    end
  end

  # Raised when the client is misconfigured or lacks a credential required by the call.
  class ConfigError < Error; end
  # Raised when ZanAuth cannot be reached or returns an error response.
  class HttpError < Error; end
  # Raised when a token, discovery document, or JWKS fails validation.
  class TokenError < Error; end
  # Raised when this system cannot verify or sign with the requested algorithm.
  class UnsupportedAlgorithmError < TokenError; end
  # Raised when the sign-in callback fails validation.
  class CallbackError < Error; end
  # Raised when a session cookie or token refresh fails validation.
  class SessionError < Error; end
end
