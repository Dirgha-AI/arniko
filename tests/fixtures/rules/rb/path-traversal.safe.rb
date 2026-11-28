FILES = { 'latest' => '/srv/app/storage/latest.csv' }

class Files
  def read
    key = params[:key]
    File.read(FILES.fetch(key, '/srv/app/storage/none.csv'))
  end
end
