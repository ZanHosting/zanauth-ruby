# frozen_string_literal: true

module ZanAuth
  # Client for a single ZanAuth issuer. +credential+ is a client secret String, a PrivateKey
  # for +private_key_jwt+ assertions, or nil for public apps using PKCE without a secret.
  class Client
    attr_reader :issuer, :client_id, :tokens, :sign_in, :session, :sign_out, :request, :machine, :account, :api

    # +api_url+ is the base URL for +api+ calls. +api_token+ returns the bearer token to send
    # (a static API key or an access token for +api_url+); defaults to this client's own machine token.
    def initialize(issuer, client_id, credential = nil, timeout: 15.0, clock: -> { Time.now.to_f },
                   api_url: "https://zanauth.com", api_token: nil)
      raise ConfigError.new("invalid_config", "The issuer is an https URL (http only on this machine).") unless Internal.safe_url?(issuer)
      raise ConfigError.new("invalid_config", "client_id is empty.") if client_id.to_s.empty?

      @issuer = issuer.chomp("/")
      @client_id = client_id
      discovery = Discovery.new(@issuer, timeout: timeout)
      auth = ClientAuth.new(client_id, credential, discovery, timeout, clock)
      @tokens = TokensClient.new(@issuer, auth, discovery, clock)
      @session = SessionClient.new(auth, @tokens, clock)
      @sign_in = SignInClient.new(@issuer, auth, discovery, @tokens, @session, clock)
      @sign_out = SignOutClient.new(@issuer, client_id, discovery)
      @request = RequestClient.new(@tokens, @session, auth)
      @machine = MachineClient.new(auth, clock)
      @account = AccountClient.new(discovery, timeout)
      machine = @machine
      @api = Api.new(ApiTransport.new(api_url, api_token || -> { machine.token([], resource: api_url).token }, timeout))
    end

    def inspect = "#<ZanAuth::Client #{@issuer} #{@client_id}>"
  end
end
