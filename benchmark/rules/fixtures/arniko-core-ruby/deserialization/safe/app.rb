class Cache
  def load
    data = request.body
    JSON.parse(data)
  end
end
