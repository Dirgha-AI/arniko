require "sinatra"
require "active_record"

# Creates an account from the form the client submitted.
post "/users" do
  user = User.new(params[:user])
  user.save!
  user.id.to_s
end
