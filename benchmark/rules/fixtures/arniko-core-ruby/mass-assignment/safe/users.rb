require "sinatra"
require "active_record"

# Creates an account from the fields a client is allowed to set.
post "/users" do
  fields = params.require(:user).permit(:name, :email)
  user = User.new(fields)
  user.save!
  user.id.to_s
end
