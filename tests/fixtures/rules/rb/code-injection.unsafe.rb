require "sinatra"

# Evaluates the rule the caller typed.
post "/rules" do
  expression = params[:expression]
  instance_eval(expression).to_s
end
