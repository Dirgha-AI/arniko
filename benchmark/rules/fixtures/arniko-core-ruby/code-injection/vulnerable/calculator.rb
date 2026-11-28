require "sinatra"

# Evaluates the expression the caller typed.
post "/calculate" do
  expression = params[:expression]
  result = eval(expression)
  result.to_s
end
