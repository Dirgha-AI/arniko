class Runner
  def run
    dir = params[:dir]
    output = `ls -la`
    "#{output} #{dir}"
  end
end
