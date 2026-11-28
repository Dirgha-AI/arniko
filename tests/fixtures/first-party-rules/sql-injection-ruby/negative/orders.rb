class Orders
  def run
    seat = params[:seat]
    fetch(seat)
  end

  def fetch(seat)
    connection.query('SELECT * FROM orders WHERE active = true')
    seat
  end
end
