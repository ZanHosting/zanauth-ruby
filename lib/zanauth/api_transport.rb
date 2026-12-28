# frozen_string_literal: true

module ZanAuth
  # Hand-written transport layer for +client.api+, sending generated API calls to ZanAuth.
  class ApiTransport
    MAX_BYTES = 8 << 20

    def initialize(api_url, token, timeout)
      unless Internal.safe_url?(api_url)
        raise ConfigError.new("invalid_config", "The api URL is an https URL (http only on this machine).")
      end

      @base = api_url.chomp("/")
      @token = token
      @timeout = timeout
    end

    def inspect = "#<ZanAuth::ApiTransport #{@base}>"

    # Encodes a single path segment and rejects values that could traverse to another route.
    def self.segment(value)
      text = value.to_s
      raise ConfigError.new("invalid_config", "An id in the path is empty or not an id.") if ["", ".", ".."].include?(text)

      URI.encode_uri_component(text)
    end

    def request(method, path, body: nil, query: nil, idempotency_key: nil, read: false)
      url = @base + path
      asked = (query || {}).compact
      url = "#{url}?#{URI.encode_www_form(asked)}" unless asked.empty?
      headers = { "Authorization" => "Bearer #{@token.call}" }
      headers["Content-Type"] = "application/json" if body
      headers["Idempotency-Key"] = idempotency_key || SecureRandom.uuid unless method == "GET" || read
      send_to(method, url, headers, body && JSON.generate(body), true)
    end

    # Yields every row from a paginated search endpoint, fetching one page at a time.
    def pages(path, body, query: nil)
      Enumerator.new do |rows|
        wanted = (body || {}).transform_keys(&:to_s)
        page = wanted.fetch("page", 1)
        while page.is_a?(Integer)
          answer = request("POST", path, body: wanted.merge("page" => page), query: query, read: true)
          answer.fetch("rows").each { |row| rows << row }
          after = answer.fetch("pagination")["next_page"]
          page = after.is_a?(Integer) && after > page ? after : nil
        end
      end
    end

    private

    def send_to(method, url, headers, body, follow)
      answer = Http.send_request(method, url, headers: headers, body: body, timeout: @timeout, limit: MAX_BYTES)
      status = answer.status
      moved = answer.location && URI.join(url, answer.location)
      return { "location" => moved.to_s } if status == 303 && moved
      # Follow a 307 redirect only on the same origin so the Bearer token never leaves ZanAuth.
      return send_to(method, moved.to_s, headers, body, false) if status == 307 && moved && follow && same_origin?(moved)
      return success(answer, moved) if (200..299).cover?(status)

      refuse(answer)
    end

    def success(answer, moved)
      return nil if answer.status == 204
      if answer.body.empty?
        # Create responses return no body, only the new resource's Location URL.
        return moved && { "id" => moved.path.split("/").last, "location" => moved.to_s }
      end

      JSON.parse(answer.body.force_encoding(Encoding::UTF_8))
    rescue JSON::ParserError
      raise HttpError.new("http_error", "ZanAuth returned a non-JSON response.", status: answer.status,
                                                                                request_id: answer.request_id)
    end

    def refuse(answer)
      problem = Internal.json_object(answer.body)
      message = problem && (problem["detail"] || problem["error_description"] || problem["title"])
      message = with_fields(message, problem["errors"]) if message && answer.status == 422
      raise HttpError.new("http_error", (message || "HTTP #{answer.status} from ZanAuth.").to_s,
                          status: answer.status, request_id: answer.request_id, problem: problem)
    end

    # A refused input's message goes on to name each field and say what is wrong with it, the first ten of them.
    def with_fields(message, errors)
      fields = []
      (errors.is_a?(Hash) ? errors : {}).each do |part, value|
        if part == "body"
          body_fields(value, nil, fields)
        elsif part == "parameters" && value.is_a?(Array)
          value.grep(Hash).each { |one| add_field(fields, one["name"], one["messages"]) }
        end
      end
      return message if fields.empty?

      more = fields.length > 10 ? "; and #{fields.length - 10} more." : ""
      "#{message} #{fields.first(10).join('; ')}#{more}"
    end

    def body_fields(node, path, fields)
      return unless node.is_a?(Hash)

      add_field(fields, path, node["messages"])
      return unless node["children"].is_a?(Hash)

      node["children"].each { |key, child| body_fields(child, path ? "#{path}.#{key}" : key, fields) }
    end

    def add_field(fields, name, messages)
      return unless messages.is_a?(Array) && !messages.empty?

      fields << [name, messages.join(" ")].compact.join(": ")
    end

    def same_origin?(target)
      base = URI.parse(@base)
      [target.scheme, target.host, target.port] == [base.scheme, base.host, base.port]
    end
  end
  private_constant :ApiTransport
end
