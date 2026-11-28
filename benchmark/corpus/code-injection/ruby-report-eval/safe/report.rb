require "sinatra"

# Runs a formula from the list this service owns.
FORMULAS = {
  "sum" => ->(rows) { rows.sum { |row| row[:total] } },
  "max" => ->(rows) { rows.map { |row| row[:total] }.max }
}.freeze

post "/report" do
  formula = FORMULAS[params[:formula]]
  halt 404, "unknown formula" if formula.nil?
  formula.call([{ total: 10 }, { total: 25 }]).to_s
end
