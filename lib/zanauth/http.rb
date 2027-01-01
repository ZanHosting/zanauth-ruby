# frozen_string_literal: true

module ZanAuth
  # Minimal HTTP client built on net/http. Never follows redirects, enforces a deadline
  # and response size limit, and never logs request or response contents.
  module Http
    USER_AGENT = "zanauth-ruby/#{VERSION}".freeze
    MAX_BYTES = 1 << 20
    Answer = Data.define(:status, :body, :location, :request_id)

    module_function

    def send_request(method, url, headers: {}, body: nil, timeout: 15.0, limit: MAX_BYTES)
      check_header_values(headers)
      uri = URI.parse(url)
      request = Net::HTTPGenericRequest.new(method, !body.nil?, true, uri,
                                            { "User-Agent" => USER_AGENT, "Accept" => "application/json" }.merge(headers))
      request.body = body
      deadline = monotonic + timeout
      http = Net::HTTP.new(uri.hostname, uri.port)
      http.use_ssl = uri.scheme == "https"
      http.open_timeout = http.read_timeout = http.write_timeout = timeout
      http.max_retries = 0
      http.start do
        http.request(request) do |response|
          read = +"".b
          response.read_body do |chunk|
            raise Timeout::Error if monotonic >= deadline

            read << chunk
            if read.bytesize > limit
              raise HttpError.new("http_error", "ZanAuth's answer is too large.", status: response.code.to_i)
            end
          end
          return Answer.new(response.code.to_i, read, response["location"],
                            response["x-request-id"] || response["x-zan-request-id"] || response["request-id"])
        end
      end
    rescue Error
      raise
    rescue StandardError => e
      raise HttpError.new("network_error", "Could not reach ZanAuth: #{e.class.name}")
    end

    # Net::HTTP's own error for a line break repeats the whole value, a token or key with it.
    # It strips the ends itself, so those stay allowed.
    def check_header_values(headers)
      headers.each do |name, value|
        next unless value.to_s.b.strip.match?(/[\r\n]/)

        raise ConfigError.new("invalid_config", "The #{name} header holds a line break. Look at the token or key you passed.")
      end
    end

    # Fetches a JSON object from ZanAuth's endpoints; raises HttpError on OAuth or HTTP errors.
    def json(method, url, headers: {}, form: nil, timeout: 15.0)
      headers = headers.merge("Content-Type" => "application/x-www-form-urlencoded") if form
      answer = send_request(method, url, headers: headers, body: form && URI.encode_www_form(form), timeout: timeout)
      data = Internal.json_object(answer.body)
      details = { status: answer.status, request_id: answer.request_id }
      if (200..299).cover?(answer.status)
        raise HttpError.new("http_error", "ZanAuth returned an unexpected answer.", **details) unless data

        return data
      end

      error = data && Internal.text(data["error"])
      message = (data && (Internal.text(data["error_description"]) || Internal.text(data["message"]))) ||
                "HTTP #{answer.status} from ZanAuth."
      raise HttpError.new(error ? "oauth_error" : "http_error", message, oauth_error: error, **details)
    end

    def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
  private_constant :Http
end
