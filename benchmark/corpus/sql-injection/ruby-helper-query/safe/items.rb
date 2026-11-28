require "sinatra"
require "active_record"

get "/items" do
  Item.where(name: params[:name]).pluck(:id).join(",")
end
