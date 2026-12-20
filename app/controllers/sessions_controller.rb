# Simple token-based session controller activated when RUBY_DOG_AUTH_TOKEN is
# set (mandatory in production unless RUBY_DOG_ALLOW_UNAUTHENTICATED=true).
class SessionsController < ApplicationController
  skip_before_action :require_authentication!, only: [ :new, :create ]
  rate_limit to: 10, within: 1.minute, only: :create, with: -> { redirect_to new_session_path, alert: "Too many sign-in attempts. Please wait a minute." }

  def new
    redirect_to root_path if authenticated?
  end

  def create
    if valid_token?(params[:token])
      reset_session
      session[:ruby_dog_auth_digest] = token_digest(configured_auth_token)
      redirect_to root_path, notice: "Signed in to Ruby Dog."
    else
      flash.now[:alert] = "Invalid access token."
      render :new, status: :unprocessable_entity
    end
  end

  def destroy
    reset_session
    redirect_to new_session_path, notice: "Signed out."
  end
end
