class OrdersController < ApplicationController
  def index
    seat = params[:seat]
    @rows = Store.fetch(seat)
    Shell.safe_uptime
    render json: @rows
  end

  def dispatch
    seat = params[:seat]
    service = Service.new
    service.handle(seat)
    Duplicate.run(seat)
  end

  private

  def flush_queue
    system(params[:cmd])
  end
end
