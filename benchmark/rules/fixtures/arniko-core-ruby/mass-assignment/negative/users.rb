require "sinatra"
require "active_record"

# Creates an account from the two fields this endpoint owns.
post "/users" do
  user = User.new(name: params[:name], email: params[:email])
  user.save!
  user.id.to_s
end
