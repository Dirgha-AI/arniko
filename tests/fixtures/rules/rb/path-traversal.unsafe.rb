class Files
  def read
    File.read(File.join('/srv/app/storage', params[:path]))
  end
end
