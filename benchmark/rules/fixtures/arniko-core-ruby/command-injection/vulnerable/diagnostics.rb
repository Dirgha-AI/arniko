require "sinatra"

# Pings the host the caller named and returns what ping printed.
get "/ping" do
  host = params[:host]
  output = `ping -c 1 #{host}`
  status output.empty? ? 502 : 200
  output
end
