require "sinatra"
require "active_record"

# Lists the invoices of the tenant the caller named.
get "/invoices" do
  tenant = params[:tenant]
  rows = ActiveRecord::Base.connection.execute("SELECT id FROM invoices WHERE tenant = '#{tenant}'")
  rows.map { |row| row["id"] }.join(",")
end
