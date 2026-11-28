class Runner
  def run
    case params[:cmd]
    when 'uptime' then system('uptime')
    else system('date')
    end
  end
end
