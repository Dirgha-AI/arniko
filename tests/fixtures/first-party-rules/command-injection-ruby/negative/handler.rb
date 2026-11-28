class Handler
  def run
    command = params[:cmd]
    output = `ls -la`
    "#{output} #{command}"
  end
end
