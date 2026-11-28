require "json"

CACHE = File.join(__dir__, "..", "cache", "manifest.json")

# Reads the manifest this service wrote at the end of the previous run. The file
# is not reachable from a request.
def load_manifest
  JSON.parse(File.read(CACHE)).fetch("jobs", [])
end
