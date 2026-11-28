require "sinatra"

# Evaluates a rule from the list this service owns.
RULES = {
  "even" => ->(n) { n.even? },
  "positive" => ->(n) { n.positive? }
}.freeze

post "/rules" do
  rule = RULES[params[:rule]]
  halt 404, "unknown rule" if rule.nil?
  rule.call(Integer(params[:value])).to_s
end
