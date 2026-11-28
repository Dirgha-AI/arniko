class Store
  def self.fetch(seat)
    connection.query("SELECT * FROM orders WHERE seat = '#{seat}'")
  end

  def self.connection
    @connection ||= Database.connect
  end
end
