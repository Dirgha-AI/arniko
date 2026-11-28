require "sinatra"
require "active_record"

# Lists the invoices of the tenant the caller named.
get "/invoices" do
  tenant = params[:tenant]
  Invoice.where(tenant: tenant).pluck(:id).join(",")
end
