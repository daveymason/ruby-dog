class Scan < ApplicationRecord
  STATUSES         = %w[pending processing completed failed].freeze
  FILE_TYPES       = %w[gemfile package_json].freeze
  ADVISORY_SOURCES = %w[osv offline_fallback partial_fallback].freeze

  has_many :vulnerabilities, dependent: :destroy

  validates :status, inclusion: { in: STATUSES }
  validates :file_type, inclusion: { in: FILE_TYPES }, allow_nil: true
  validates :advisory_source, inclusion: { in: ADVISORY_SOURCES }

  scope :recent, -> { order(created_at: :desc) }

  STATUSES.each do |state|
    define_method("#{state}?") { status == state }
  end

  def offline_fallback?
    advisory_source != "osv"
  end

  # True while the report should keep auto-refreshing in the browser.
  def in_progress?
    pending? || processing?
  end

  def total_vulnerabilities
    vulnerabilities.size
  end

  # { "critical" => 2, "high" => 1, ... } honouring a fixed severity order.
  def severity_counts
    counts = vulnerabilities.group(:severity).count
    Vulnerability::SEVERITIES.index_with { |sev| counts[sev].to_i }
  end

  def human_file_type
    { "gemfile" => "Gemfile.lock (RubyGems)", "package_json" => "package.json (npm)" }[file_type]
  end

  # True while any vulnerability is still having its AI remediation generated.
  def remediation_in_progress?
    vulnerabilities.where(remediation_status: %w[pending processing]).exists?
  end
end
