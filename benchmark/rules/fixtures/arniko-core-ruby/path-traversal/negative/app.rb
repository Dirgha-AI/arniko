class Files
  def read
    key = params[:key]
    File.read('/srv/app/storage/latest.csv')
    key
  end
end
