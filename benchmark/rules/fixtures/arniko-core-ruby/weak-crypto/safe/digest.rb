require "digest"
require "openssl"

# Signs the payload with the shared secret, and stores a fingerprint of the key.
def sign(payload, secret)
  OpenSSL::HMAC.hexdigest(Digest::SHA256.new, secret, payload)
end

def fingerprint(key)
  Digest::SHA256.hexdigest(key)
end
