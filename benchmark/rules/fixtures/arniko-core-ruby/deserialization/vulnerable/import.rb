require "sinatra"
require "yaml"

# Loads the manifest a caller uploads and reports the job names it holds.
post "/manifests" do
  manifest = YAML.load(request.body.read)
  manifest.fetch("jobs", []).join(",")
end
