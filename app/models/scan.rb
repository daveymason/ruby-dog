class Scan < ApplicationRecord
  STATUSES         = %w[pending processing completed failed].freeze
  FILE_TYPES       = ManifestParser::ECOSYSTEM_FOR.keys.freeze
  ADVISORY_SOURCES = %w[osv local_osv_mirror offline_fallback partial_fallback].freeze
  HUMAN_FILE_TYPES = {
    "gemfile"          => "Gemfile.lock (RubyGems)",
    "package_json"     => "package.json (npm)",
    "package_lock"     => "package-lock.json (npm)",
    "yarn_lock"        => "yarn.lock (npm)",
    "pnpm_lock"        => "pnpm-lock.yaml (npm)",
    "requirements_txt" => "requirements.txt (PyPI)",
    "go_mod"           => "go.mod (Go)",
    "cargo_lock"       => "Cargo.lock (crates.io)"
  }.freeze

  belongs_to :project, optional: true
  has_many :dependencies, dependent: :destroy
  has_many :vulnerabilities, dependent: :destroy

  validates :status, inclusion: { in: STATUSES }
  validates :file_type, inclusion: { in: FILE_TYPES }, allow_nil: true
  validates :advisory_source, inclusion: { in: ADVISORY_SOURCES }

  scope :recent, -> { order(created_at: :desc) }

  STATUSES.each do |state|
    define_method("#{state}?") { status == state }
  end

  def offline_fallback?
    %w[offline_fallback partial_fallback].include?(advisory_source)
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
    HUMAN_FILE_TYPES[file_type]
  end

  # True while any vulnerability is still having its AI remediation generated.
  def remediation_in_progress?
    vulnerabilities.where(remediation_status: %w[pending processing]).exists?
  end

  # Immediately preceding completed scan for the same project (or same filename
  # if ungrouped), powering ScanDiff and NIS2 Art. 21(2)(f) effectiveness proof.
  def previous_completed_scan
    scope = Scan.where(status: "completed").where("id < ?", id)
    scope = project_id.present? ? scope.where(project_id: project_id) : scope.where(project_id: nil, filename: filename)
    scope.order(id: :desc).first
  end
end
