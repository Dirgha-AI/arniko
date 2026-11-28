require "sinatra"
require "active_record"

# statement_for builds the statement for the filter the caller named.
def statement_for(name)
  "SELECT id FROM items WHERE name = '#{name}'"
end

get "/items" do
  ActiveRecord::Base.connection.execute(statement_for(params[:name])).map { |row| row["id"] }.join(",")
end
