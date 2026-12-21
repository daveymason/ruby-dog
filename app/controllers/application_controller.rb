class ApplicationController < ActionController::Base
  # Changes to the importmap will invalidate the etag for HTML responses
  stale_when_importmap_changes

  before_action :require_authentication!
  helper_method :authentication_enabled?, :authenticated?, :configured_auth_token, :current_user, :current_actor, :current_role, :can_write?

  private

  def authentication_enabled?
    configured_auth_token.present? || User.exists? || production_auth_required?
  end

  def production_auth_required?
    Rails.env.production? && (ENV["GUARDIAN_ALLOW_UNAUTHENTICATED"] || ENV["RUBY_DOG_ALLOW_UNAUTHENTICATED"] || ENV["GUARDRAIL_ALLOW_UNAUTHENTICATED"]) != "true"
  end

  def configured_auth_token
    ENV["GUARDIAN_AUTH_TOKEN"].to_s.presence || ENV["RUBY_DOG_AUTH_TOKEN"].to_s.presence || ENV["GUARDRAIL_AUTH_TOKEN"].to_s.presence
  end

  def current_user
    return @current_user if defined?(@current_user)

    @current_user =
      if session[:guardian_user_id].present?
        User.find_by(id: session[:guardian_user_id])
      elsif bearer_token.present?
        User.authenticate_by_api_token(bearer_token)
      end
  end

  def current_actor
    return current_user.email if current_user
    return "shared-token" if configured_auth_token.present?

    "local-operator"
  end

  def current_role
    current_user ? current_user.role : "admin"
  end

  def can_write?
    current_user.nil? || current_user.can_write?
  end

  def authenticated?
    return true unless authentication_enabled?
    return true if current_user.present?
    return false if configured_auth_token.blank?

    valid_token?(bearer_token) || valid_token?(session[:guardian_auth_digest], prehashed: true)
  end

  def require_authentication!
    return unless authentication_enabled?

    if configured_auth_token.blank? && !User.exists?
      render plain: "GUARDIAN_AUTH_TOKEN or a User account must be configured in production (or set GUARDIAN_ALLOW_UNAUTHENTICATED=true).",
             status: :service_unavailable
      return
    end

    return if authenticated?

    respond_to do |format|
      format.html { redirect_to new_session_path, alert: "Please sign in to access The Guardian." }
      format.any  { render json: { error: "Unauthorized" }, status: :unauthorized }
    end
  end

  def require_write_access!
    return if can_write?

    respond_to do |format|
      format.html { redirect_back fallback_location: root_path, alert: "Read-only auditor role cannot perform this action." }
      format.any  { render json: { error: "Forbidden: read-only auditor role" }, status: :forbidden }
    end
  end

  def bearer_token
    header = request.authorization.to_s
    header.start_with?("Bearer ") ? header.delete_prefix("Bearer ").strip : nil
  end

  def valid_token?(candidate, prehashed: false)
    return false if candidate.blank? || configured_auth_token.blank?

    expected = prehashed ? token_digest(configured_auth_token) : configured_auth_token
    candidate_str = candidate.to_s
    return false unless candidate_str.bytesize == expected.bytesize

    ActiveSupport::SecurityUtils.secure_compare(candidate_str, expected)
  end

  def token_digest(token)
    OpenSSL::HMAC.hexdigest("SHA256", Rails.application.secret_key_base, token.to_s)
  end
end
