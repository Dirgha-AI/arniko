class Report
  # Runs the block the caller supplied against this report's rows.
  def each_row(&block)
    rows.each(&block)
  end

  def rows
    [1, 2, 3]
  end
end

# The method a client may call is chosen from a list this service owns.
ALLOWED = %i[summary totals].freeze

def run(name)
  raise ArgumentError, "method not allowed" unless ALLOWED.include?(name.to_sym)
  Report.new.public_send(name)
end
