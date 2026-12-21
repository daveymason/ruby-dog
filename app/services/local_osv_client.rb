require "json"
require "pathname"

# LocalOsvClient
# --------------
# Air-gapped advisory lookup backed by locally mirrored OSV index files under
# `storage/osv_mirror/<ecosystem>.json` (populated via `bin/rails guardian:sync_osv`).
#
# Index file format (JSON):
#   {
#     "ecosystem": "rubygems",
#     "synced_at": "2026-12-20T00:00:00Z",
#     "packages": {
#       "rails": [
#         { "cve_id": "CVE-...", "severity": "high", "introduced": "7.0.0", "fixed": "7.1.3.2", "description": "..." }
#       ]
#     }
#   }
class LocalOsvClient
  DEFAULT_DIR = Rails.root.join("storage", "osv_mirror").freeze

  def self.mirror_dir
    custom = ENV["GUARDIAN_OSV_MIRROR_DIR"].presence || ENV["RUBY_DOG_OSV_MIRROR_DIR"].presence
    custom ? Pathname.new(custom) : DEFAULT_DIR
  end

  def self.available?(ecosystem)
    index_path(ecosystem).exist?
  end

  def self.index_path(ecosystem)
    safe_eco = ecosystem.to_s.downcase.gsub(/[^a-z0-9_-]/, "")
    mirror_dir.join("#{safe_eco}.json")
  end

  def initialize(ecosystem)
    @ecosystem = ecosystem.to_s.downcase
    @packages  = load_index
  end

  def available?
    @packages.present?
  end

  def advisories_for(package_name, installed_version)
    return [] if @packages.blank?

    entries = @packages[package_name.to_s] || @packages[package_name.to_s.downcase]
    return [] if entries.blank?

    installed = parse_version(installed_version)

    entries.filter_map do |entry|
      next unless version_affected?(installed, entry["introduced"], entry["fixed"])

      {
        cve_id:          entry["cve_id"].to_s,
        severity:        normalize_severity(entry["severity"]),
        patched_version: entry["fixed"].presence,
        description:     entry["description"].to_s
      }
    end
  end

  private

  def load_index
    path = self.class.index_path(@ecosystem)
    return {} unless path.exist?

    data = JSON.parse(path.read)
    data.is_a?(Hash) ? (data["packages"] || {}) : {}
  rescue StandardError => e
    Rails.logger.warn("[LocalOsvClient] Could not read #{path}: #{e.message}")
    {}
  end

  def version_affected?(installed, introduced, fixed)
    return true if installed.nil?

    if introduced.present? && introduced != "0"
      intro_v = parse_version(introduced)
      return false if intro_v && installed < intro_v
    end

    if fixed.present?
      fixed_v = parse_version(fixed)
      return false if fixed_v && installed >= fixed_v
    end

    true
  end

  def parse_version(raw)
    cleaned = raw.to_s.strip.delete_prefix("v").gsub(/[^0-9A-Za-z.]/, "")
    return nil if cleaned.blank?

    Gem::Version.new(cleaned)
  rescue ArgumentError
    nil
  end

  def normalize_severity(sev)
    val = sev.to_s.downcase
    Vulnerability::SEVERITIES.include?(val) ? val : "medium"
  end
end
