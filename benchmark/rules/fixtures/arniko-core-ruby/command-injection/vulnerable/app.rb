class Runner
  def run
    system("ls #{params[:dir]}")
  end
end
