class Cache
  def load
    data = request.body
    Marshal.load(data)
  end
end
