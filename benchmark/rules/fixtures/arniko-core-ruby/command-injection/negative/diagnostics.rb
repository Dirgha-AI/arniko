require "sinatra"

# The diagnostics an operator may run. The caller picks one by name.
DIAGNOSTICS = {
  "uptime" => "uptime",
  "disk" => "df -h",
  "memory" => "free -m"
}.freeze

get "/diagnose" do
  kind = params[:kind]
  command = DIAGNOSTICS[kind]
  halt 404, "unknown diagnostic" if command.nil?
  system(command)
  "ran #{kind}"
end
