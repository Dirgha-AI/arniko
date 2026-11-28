require "sinatra"
require "active_record"

# Updates the profile from the form the client submitted.
post "/profiles" do
  profile = Profile.find(params[:id])
  profile.update(params[:profile])
  profile.id.to_s
end
