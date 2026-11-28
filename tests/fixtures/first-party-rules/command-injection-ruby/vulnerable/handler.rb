class Handler
  def run
    command = params[:cmd]
    execute(command)
  end

  def execute(command)
    system("sh -c '#{command}'")
  end
end
