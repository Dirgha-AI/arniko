require "sinatra"

# Sends the export the caller named, from the exports directory.
get "/exports" do
  name = File.basename(params[:file].to_s)
  content_type "text/csv"
  File.read(File.join("/srv/exports", name))
end
