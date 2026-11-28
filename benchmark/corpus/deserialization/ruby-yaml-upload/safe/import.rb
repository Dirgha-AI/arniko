require "sinatra"
require "yaml"

PERMITTED = [Symbol].freeze

# Loads the playlist the caller uploaded, with only the classes it may hold.
post "/playlists" do
  playlist = YAML.safe_load(request.body.read, permitted_classes: PERMITTED, aliases: false)
  playlist.fetch("tracks", []).join(",")
end
