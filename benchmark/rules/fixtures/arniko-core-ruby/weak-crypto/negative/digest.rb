require "openssl"
require "digest"

# Maps the digest name an old client sends onto the only one this build accepts.
def digest_for(name)
  case name
  when "MD5", "SHA1"
    raise ArgumentError, "withdrawn digest: use SHA-256"
  when "SHA256"
    Digest::SHA256.new
  else
    raise ArgumentError, "unsupported digest"
  end
end
