class Cache
  def run
    raw = request.body
    decode(raw)
  end

  def decode(raw)
    Marshal.load(raw)
  end
end
