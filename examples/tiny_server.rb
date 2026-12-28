# frozen_string_literal: true

# Minimal stdlib HTTP server used only by the examples. In production, use your own server
# (Rails, Sinatra, or any Rack server); the SDK calls remain the same.

require "socket"

# Passes a Rack-like env to the block and expects [status, headers, body], where headers is an array of [name, value] pairs.
def serve(port)
  server = TCPServer.new("127.0.0.1", port)
  loop do
    socket = server.accept
    method, target = socket.gets.to_s.split
    next socket.close unless target

    env = { "REQUEST_METHOD" => method }
    while (line = socket.gets) && line != "\r\n"
      name, value = line.split(":", 2)
      env["HTTP_#{name.upcase.tr('-', '_')}"] = value.to_s.strip
    end
    env["PATH_INFO"], env["QUERY_STRING"] = target.split("?", 2)
    status, headers, body = yield(env)
    head = (headers + [["Content-Length", body.bytesize], ["Connection", "close"]]).map { |n, v| "#{n}: #{v}\r\n" }.join
    socket.write("HTTP/1.1 #{status} -\r\n#{head}\r\n#{body}")
    socket.close
  end
end
