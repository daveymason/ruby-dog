# Supports both per-user email/password RBAC login (when User records exist)
# and shared GUARDIAN_AUTH_TOKEN login.
class SessionsController < ApplicationController
  skip_before_action :require_authentication!, only: [ :new, :create ]
  rate_limit to: 10, within: 1.minute, only: :create, with: -> { redirect_to new_session_path, alert: "Too many sign-in attempts. Please wait a minute." }

  def new
    redirect_to root_path if authenticated?
  end

  def create
    if params[:email].present?
      user = User.find_by(email: params[:email].to_s.strip.downcase)
      if user&.authenticate(params[:password])
        reset_session
        session[:guardian_user_id] = user.id
        AuditEvent.record!(action: "session.login", actor: user.email, actor_role: user.role, summary: "User signed in")
        redirect_to root_path, notice: "Signed in as #{user.name} (#{user.role})."
      else
        flash.now[:alert] = "Invalid email or password."
        render :new, status: :unprocessable_entity
      end
    elsif valid_token?(params[:token])
      reset_session
      session[:guardian_auth_digest] = token_digest(configured_auth_token)
      redirect_to root_path, notice: "Signed in to The Guardian."
    else
      flash.now[:alert] = "Invalid credentials."
      render :new, status: :unprocessable_entity
    end
  end

  def destroy
    reset_session
    redirect_to new_session_path, notice: "Signed out."
  end
end
