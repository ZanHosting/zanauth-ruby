# frozen_string_literal: true

# Minimal stdlib HTTP server used only by the examples. In production, use your own server
# (Rails, Sinatra, or any Rack server); the SDK calls remain the same.

require "socket"

# Passes a Rack-like env to the block and expects [status, headers, body], where headers is an array of [name, value] pairs.
def serve(port)
  server = TCPServer.new("127.0.0.1", port)
  loop do
    socket = server.accept
    begin
      method, target = socket.gets.to_s.split
      next unless target

      env = { "REQUEST_METHOD" => method, "REMOTE_ADDR" => socket.peeraddr(false)[3] }
      while (line = socket.gets) && line != "\r\n"
        name, value = line.split(":", 2)
        env["HTTP_#{name.upcase.tr('-', '_')}"] = value.to_s.strip
      end
      env["PATH_INFO"], env["QUERY_STRING"] = target.split("?", 2)
      write_response(socket, *yield(env))
    rescue StandardError => e
      # One failed request must not end the server. The message stays out of the log: it can hold the request's address.
      warn "Request failed: #{e.class} at #{e.backtrace&.first}"
      begin
        write_response(socket, 500, [], "")
      rescue IOError, SystemCallError
        # The other end is gone, so there is nobody to answer.
      end
    ensure
      socket.close
    end
  end
end

def write_response(socket, status, headers, body)
  head = (headers + [["Content-Length", body.bytesize], ["Connection", "close"]]).map { |n, v| "#{n}: #{v}\r\n" }.join
  socket.write("HTTP/1.1 #{status} -\r\n#{head}\r\n#{body}")
end
