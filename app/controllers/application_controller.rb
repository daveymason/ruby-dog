class ApplicationController < ActionController::Base
  # Changes to the importmap will invalidate the etag for HTML responses
  stale_when_importmap_changes

  before_action :require_authentication!
  helper_method :authentication_enabled?, :authenticated?

  private

  def authentication_enabled?
    configured_auth_token.present? || production_auth_required?
  end

  def production_auth_required?
    Rails.env.production? && (ENV["RUBY_DOG_ALLOW_UNAUTHENTICATED"] || ENV["GUARDRAIL_ALLOW_UNAUTHENTICATED"]) != "true"
  end

  def configured_auth_token
    ENV["RUBY_DOG_AUTH_TOKEN"].to_s.presence || ENV["GUARDRAIL_AUTH_TOKEN"].to_s.presence
  end

  def authenticated?
    return true unless authentication_enabled?
    return false if configured_auth_token.blank?

    valid_token?(bearer_token) || valid_token?(session[:ruby_dog_auth_digest], prehashed: true)
  end

  def require_authentication!
    return unless authentication_enabled?

    if configured_auth_token.blank?
      render plain: "RUBY_DOG_AUTH_TOKEN must be configured in production (or set RUBY_DOG_ALLOW_UNAUTHENTICATED=true).",
             status: :service_unavailable
      return
    end

    return if authenticated?

    respond_to do |format|
      format.html { redirect_to new_session_path, alert: "Please sign in to access Ruby Dog." }
      format.any  { render json: { error: "Unauthorized" }, status: :unauthorized }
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
