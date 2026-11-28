class Cache
  def load
    data = request.body
    Marshal.load('{"ok":true}')
    data
  end
end
