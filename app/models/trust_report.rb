require "securerandom"

# TrustReport
# -----------
# Shareable, revocable, read-only Supply-Chain Trust Report token allowing EU
# software vendors to share compliance readiness, SBOM freshness, and zero-KEV
# attestation with procurement teams without exposing internal package names.
class TrustReport < ApplicationRecord
  belongs_to :project, optional: true

  before_validation :assign_token, on: :create

  validates :title, presence: true, length: { maximum: 140 }
  validates :token, presence: true, uniqueness: true

  scope :recent, -> { order(created_at: :desc) }

  def active?
    revoked_at.nil? && (expires_at.nil? || expires_at.future?)
  end

  def revoke!
    update!(revoked_at: Time.current)
  end

  private

  def assign_token
    self.token ||= SecureRandom.urlsafe_base64(24)
  end
end
