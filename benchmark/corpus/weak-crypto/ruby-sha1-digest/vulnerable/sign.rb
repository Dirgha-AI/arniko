require "digest"
require "openssl"

# Signs the payload with the secret this service shares with the relay.
def sign(payload, secret)
  OpenSSL::HMAC.hexdigest(Digest::SHA1.new, secret, payload)
end
