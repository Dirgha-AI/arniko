FILES = { 'latest' => '/srv/app/storage/latest.csv' }

class Files
  def run
    key = params[:key]
    fetch(key)
  end

  def fetch(key)
    File.read(FILES.fetch(key, '/srv/app/storage/none.csv'))
  end
end
