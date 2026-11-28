class Orders
  def fetch
    seat = params[:seat]
    connection.query('SELECT * FROM orders WHERE active = true')
    seat
  end
end
