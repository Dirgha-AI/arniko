class Signer
  def digest(value)
    Digest::MD5.hexdigest(value)
  end
end
