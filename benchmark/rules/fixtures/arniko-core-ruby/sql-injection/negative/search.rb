require "sinatra"
require "active_record"

# The report filters the page offers. The caller picks one; none of them takes
# a value from the request.
FILTERS = {
  "active" => "active = true",
  "disabled" => "active = false",
  "recent" => "created_at > current_date - 30"
}.freeze

get "/report" do
  kind = params[:kind]
  clause = FILTERS.fetch(kind) { halt 404, "unknown filter" }
  User.where(clause).count.to_s
end
