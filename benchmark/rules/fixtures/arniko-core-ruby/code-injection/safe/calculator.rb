require "sinatra"

# Evaluates only the operations this service offers.
OPERATIONS = {
  "double" => ->(value) { value * 2 },
  "square" => ->(value) { value * value },
  "negate" => ->(value) { -value }
}.freeze

post "/calculate" do
  operation = OPERATIONS[params[:operation]]
  halt 404, "unknown operation" if operation.nil?
  value = Float(params[:value])
  operation.call(value).to_s
end
