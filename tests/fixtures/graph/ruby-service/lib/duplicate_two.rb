class Duplicate
  def self.run(value)
    `ls #{value}`
  end
end
