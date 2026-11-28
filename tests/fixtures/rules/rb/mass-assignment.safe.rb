require "sinatra"
require "active_record"

# Updates the profile from the fields a client is allowed to set.
post "/profiles" do
  profile = Profile.find(params[:id])
  profile.update(params.require(:profile).permit(:name, :avatar_url))
  profile.id.to_s
end
