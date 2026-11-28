require "sinatra"

REPORTS = "/srv/reports"

# The reports this service publishes, by name. A name that is not in the map is
# refused before any path is built.
PUBLISHED = {
  "daily" => "daily-summary.csv",
  "weekly" => "weekly-summary.csv"
}.freeze

get "/download" do
  key = params[:report]
  file = PUBLISHED[key]
  halt 404, "no such report" if file.nil?
  send_file File.join(REPORTS, file)
end
