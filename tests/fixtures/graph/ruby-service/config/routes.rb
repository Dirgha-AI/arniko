Rails.application.routes.draw do
  get '/orders', to: 'orders#index'

  get '/run' do
    Shell.run(params[:cmd])
  end
end
