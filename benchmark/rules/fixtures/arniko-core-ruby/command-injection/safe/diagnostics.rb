require "sinatra"

HOST = /\A[a-z0-9.-]{1,253}\z/

# Pings the host from the form, as a single argument with no shell.
get "/ping" do
  host = params[:host]
  halt 400, "invalid host" unless HOST.match?(host.to_s)
  output = IO.popen(["ping", "-c", "1", host], &:read)
  output
end
