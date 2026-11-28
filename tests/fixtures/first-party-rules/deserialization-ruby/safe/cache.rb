class Cache
  def run
    raw = request.body
    decode(raw)
  end

  def decode(raw)
    JSON.parse(raw)
  end
end
