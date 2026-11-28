class Config
  def initialize
    password = ENV.fetch('APP_PASSWORD')
  end
end
