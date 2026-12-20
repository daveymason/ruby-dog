# Simple token-based session controller activated when GUARDRAIL_AUTH_TOKEN is
# set (mandatory in production unless GUARDRAIL_ALLOW_UNAUTHENTICATED=true).
class SessionsController < ApplicationController
  skip_before_action :require_authentication!, only: [ :new, :create ]
  rate_limit to: 10, within: 1.minute, only: :create, with: -> { redirect_to new_session_path, alert: "Too many sign-in attempts. Please wait a minute." }

  def new
    redirect_to root_path if authenticated?
  end

  def create
    if valid_token?(params[:token])
      reset_session
      session[:guardrail_auth_digest] = token_digest(configured_auth_token)
      redirect_to root_path, notice: "Signed in to Guardrail."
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
