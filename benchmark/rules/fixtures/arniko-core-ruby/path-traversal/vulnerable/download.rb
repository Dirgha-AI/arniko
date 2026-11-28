require "sinatra"

REPORTS = "/srv/reports"

# Sends the report the caller asked for.
get "/download" do
  name = params[:file]
  send_file File.join(REPORTS, name)
end
