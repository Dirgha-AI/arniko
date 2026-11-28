require "sinatra"

REPORTS = "/srv/reports"

# Sends the report the caller asked for, from the reports directory only.
get "/download" do
  name = File.basename(params[:file].to_s)
  send_file File.join(REPORTS, name)
end
