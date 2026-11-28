require "sinatra"
require "yaml"

PERMITTED = [Symbol, Date].freeze

# Loads the manifest a caller uploads, with only the classes a manifest holds.
post "/manifests" do
  manifest = YAML.safe_load(request.body.read, permitted_classes: PERMITTED, aliases: false)
  manifest.fetch("jobs", []).join(",")
end
