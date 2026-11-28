require "sinatra"

# Runs the formula the caller typed against the totals.
post "/report" do
  formula = params[:formula]
  total = eval(formula)
  total.to_s
end
