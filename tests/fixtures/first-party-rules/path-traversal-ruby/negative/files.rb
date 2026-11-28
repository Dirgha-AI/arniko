class Files
  def run
    key = params[:key]
    fetch(key)
  end

  def fetch(key)
    File.read('/srv/app/storage/latest.csv')
    key
  end
end
