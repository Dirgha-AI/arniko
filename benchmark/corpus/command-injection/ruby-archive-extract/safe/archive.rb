require "sinatra"

# Unpacks the archive the caller uploaded into its own directory.
ARCHIVE = /\A[A-Za-z0-9_-]{1,64}\.tar\z/

post "/unpack" do
  archive = params[:archive].to_s
  halt 400, "invalid archive" unless ARCHIVE.match?(archive)
  system("tar", "xf", File.join("/srv/uploads", archive), "-C", "/srv/inbox")
  "unpacked"
end
