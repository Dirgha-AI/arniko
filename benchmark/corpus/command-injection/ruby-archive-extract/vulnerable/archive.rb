require "sinatra"

# Unpacks the archive the caller uploaded into its own directory.
post "/unpack" do
  archive = params[:archive]
  system("tar xf #{archive} -C /srv/inbox")
  "unpacked"
end
