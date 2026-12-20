require "json"

# AuditEvent
# ----------
# Immutable compliance audit trail ("who did what, when, and why?") supporting
# EU NIS2 & CRA non-repudiation requirements.
class AuditEvent < ApplicationRecord
  validates :actor, :action, :summary, presence: true

  before_update  { raise ActiveRecord::ReadOnlyRecord, "AuditEvent records are immutable" }
  before_destroy { raise ActiveRecord::ReadOnlyRecord, "AuditEvent records are immutable" }

  scope :recent, -> { order(created_at: :desc, id: :desc) }

  def self.record!(action:, summary:, actor: "system", actor_role: "system", target: nil, metadata: nil)
    create!(
      actor:       actor.presence || "system",
      actor_role:  actor_role.presence || "system",
      action:      action.to_s,
      target_type: target&.class&.name,
      target_id:   target&.id,
      summary:     summary.to_s.truncate(255),
      metadata:    metadata.present? ? JSON.generate(metadata) : nil,
      created_at:  Time.current
    )
  end

  def parsed_metadata
    return {} if metadata.blank?

    JSON.parse(metadata)
  rescue JSON::ParserError
    {}
  end
end
