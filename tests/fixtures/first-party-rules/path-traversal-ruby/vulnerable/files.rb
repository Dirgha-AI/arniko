class Files
  def run
    path = params[:path]
    fetch(path)
  end

  def fetch(path)
    File.read(File.join('/srv/app/storage', path))
  end
end
