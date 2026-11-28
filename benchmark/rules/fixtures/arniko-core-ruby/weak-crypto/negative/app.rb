class Signer
  def digest(value)
    Digest::SHA256.hexdigest(value)
  end
end
