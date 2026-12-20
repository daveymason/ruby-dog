require "openssl"
require "securerandom"

# User
# ----
# Per-user identity & RBAC (`admin`, `engineer`, `auditor`) with stdlib
# PBKDF2-HMAC-SHA256 password hashing (zero extra native gem dependencies) and
# optional OIDC subject binding for Okta / Entra ID / Google Workspace SSO.
class User < ApplicationRecord
  ROLES = %w[admin engineer auditor].freeze
  PBKDF2_ITERATIONS = 120_000

  validates :email, presence: true, uniqueness: { case_sensitive: false },
                    format: { with: URI::MailTo::EMAIL_REGEXP }
  validates :name, presence: true, length: { maximum: 120 }
  validates :role, inclusion: { in: ROLES }
  validates :password_digest, presence: true

  before_validation { self.email = email.to_s.strip.downcase }

  def password=(raw)
    return if raw.blank?

    salt = SecureRandom.hex(16)
    hash = pbkdf2_hex(raw.to_s, salt)
    self.password_digest = "pbkdf2$#{PBKDF2_ITERATIONS}$#{salt}$#{hash}"
  end

  def authenticate(raw)
    return false if raw.blank? || password_digest.blank?

    scheme, iter_s, salt, stored = password_digest.split("$", 4)
    return false unless scheme == "pbkdf2" && salt.present? && stored.present?

    candidate = pbkdf2_hex(raw.to_s, salt, iterations: iter_s.to_i)
    return false unless candidate.bytesize == stored.bytesize

    ActiveSupport::SecurityUtils.secure_compare(candidate, stored) ? self : false
  end

  def generate_api_token!
    raw = "rd_#{SecureRandom.hex(24)}"
    update!(api_token_digest: self.class.digest_token(raw))
    raw
  end

  def self.authenticate_by_api_token(raw)
    return nil if raw.blank?

    find_by(api_token_digest: digest_token(raw))
  end

  def self.digest_token(raw)
    OpenSSL::HMAC.hexdigest("SHA256", Rails.application.secret_key_base, raw.to_s)
  end

  def admin?    = role == "admin"
  def engineer? = role == "engineer"
  def auditor?  = role == "auditor"
  def can_write? = admin? || engineer?

  private

  def pbkdf2_hex(secret, salt, iterations: PBKDF2_ITERATIONS)
    OpenSSL::KDF.pbkdf2_hmac(secret, salt: salt, iterations: iterations, length: 32, hash: "sha256").unpack1("H*")
  end
end
