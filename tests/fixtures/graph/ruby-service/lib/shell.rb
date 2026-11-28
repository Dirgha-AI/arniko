module Shell
  def self.run(command)
    system(command)
  end

  def self.safe_uptime
    system('uptime', '--pretty')
  end

  def self.remove_all(path)
    FileUtils.rm_rf(path)
  end
end
