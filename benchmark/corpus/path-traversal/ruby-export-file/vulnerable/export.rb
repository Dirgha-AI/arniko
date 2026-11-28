require "sinatra"

# Sends the export the caller named.
get "/exports" do
  name = params[:file]
  content_type "text/csv"
  File.read(File.join("/srv/exports", name))
end
