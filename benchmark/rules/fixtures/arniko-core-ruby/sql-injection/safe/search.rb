require "sinatra"
require "active_record"

# Returns the addresses of the users whose name the caller typed.
get "/search" do
  name = params[:name]
  User.where("name = ?", name).pluck(:email).join("\n")
end
