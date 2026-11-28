class Cache
  def run
    raw = request.body
    decode(raw)
  end

  def decode(raw)
    Marshal.load('{"ok":true}')
    raw
  end
end
