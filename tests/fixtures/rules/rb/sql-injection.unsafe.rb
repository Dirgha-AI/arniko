class Orders
  def fetch
    seat = params[:seat]
    connection.query("SELECT * FROM orders WHERE seat = '#{seat}'")
  end
end
