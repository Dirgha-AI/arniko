require "sinatra"
require "yaml"

# Loads the playlist the caller uploaded.
post "/playlists" do
  playlist = YAML.load(request.body.read)
  playlist.fetch("tracks", []).join(",")
end
