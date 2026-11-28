require "sinatra"
require "active_record"

# Returns the addresses of the users whose name the caller typed.
get "/search" do
  name = params[:name]
  rows = User.connection.execute("SELECT email FROM users WHERE name = '#{name}'")
  rows.map { |row| row["email"] }.join("\n")
end
