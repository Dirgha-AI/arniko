class Handler
  def run
    case params[:cmd]
    when 'uptime' then execute('uptime')
    else execute('date')
    end
  end

  def execute(command)
    system(command)
  end
end
