class DispatcherController < ApplicationController
  def run
    action = params[:action_name]
    send(action, params[:value])
  end
end

class Worker
  def perform(value)
    `tar -xf #{value}`
  end
end
