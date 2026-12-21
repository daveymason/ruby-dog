# CompliancePolicy
# ----------------
# Configurable SLA thresholds governing The Guardian's automated compliance
# compliance controls (EU NIS2 & EU Cyber Resilience Act).
class CompliancePolicy < ApplicationRecord
  validates :name, presence: true
  validates :sbom_max_age_days, numericality: { only_integer: true, greater_than: 0, less_than_or_equal_to: 365 }
  validates :kev_sla_hours, numericality: { only_integer: true, greater_than: 0, less_than_or_equal_to: 720 }
  validates :critical_sla_days, numericality: { only_integer: true, greater_than: 0, less_than_or_equal_to: 365 }
  validates :rescan_max_age_days, numericality: { only_integer: true, greater_than: 0, less_than_or_equal_to: 365 }

  def self.current
    order(:id).first || create!(name: "Default EU NIS2 & CRA Policy")
  end
end
