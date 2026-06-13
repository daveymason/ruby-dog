require "bundler"
require "json"

# AuditManifestJob
# ----------------
# Runs asynchronously after a manifest is uploaded. It parses the stored file
# text with native Ruby, asks the AdvisoryClient which dependencies are
# vulnerable, persists the findings, and flips the scan to "completed".
#
# Flow: pending -> processing -> completed | failed
class AuditManifestJob < ApplicationJob
  queue_as :default

  def perform(scan_id)
    scan = Scan.find(scan_id)
    scan.update!(status: "processing")

    dependencies = parse_dependencies(scan)
    record_vulnerabilities(scan, dependencies)

    scan.update!(status: "completed", total_dependencies: dependencies.size)
  rescue => e
    Rails.logger.error("[AuditManifestJob] scan=#{scan_id} failed: #{e.class}: #{e.message}")
    scan&.update(status: "failed", error_message: "#{e.class}: #{e.message}")
  end

  private

  # Returns [{ name:, version:, ecosystem: }, ...] for the manifest.
  def parse_dependencies(scan)
    case scan.file_type
    when "gemfile"      then parse_gemfile_lock(scan.raw_content)
    when "package_json" then parse_package_json(scan.raw_content)
    else
      raise ArgumentError, "Unsupported file_type: #{scan.file_type.inspect}"
    end
  end

  # --- Gemfile.lock -------------------------------------------------------
  # Bundler::LockfileParser is the canonical, native parser. We fall back to a
  # simple regex sweep if the lockfile is malformed enough to raise.
  def parse_gemfile_lock(content)
    parser = Bundler::LockfileParser.new(content)
    parser.specs.map do |spec|
      { name: spec.name, version: spec.version.to_s, ecosystem: "rubygems" }
    end
  rescue StandardError
    content.to_s.scan(/^\s{4}([a-zA-Z0-9\-_]+) \(([^)]+)\)/).map do |name, version|
      { name: name, version: version, ecosystem: "rubygems" }
    end
  end

  # --- package.json -------------------------------------------------------
  # Merges dependencies + devDependencies into one list of npm packages.
  def parse_package_json(content)
    data = JSON.parse(content.to_s)
    deps = {}
    deps.merge!(data["dependencies"])    if data["dependencies"].is_a?(Hash)
    deps.merge!(data["devDependencies"]) if data["devDependencies"].is_a?(Hash)

    deps.map do |name, version|
      { name: name, version: version.to_s, ecosystem: "npm" }
    end
  end

  # Match each dependency against the advisory feed and store any hits.
  # A scan is single-ecosystem, so one OSV client serves every dependency.
  # If OSV is unreachable we fall back to the bundled offline advisory table.
  def record_vulnerabilities(scan, dependencies)
    return if dependencies.empty?

    ecosystem = dependencies.first[:ecosystem]
    live      = OsvClient.new(ecosystem)
    offline   = AdvisoryClient.new(ecosystem)
    use_live  = true

    rows = dependencies.flat_map do |dep|
      advisories =
        if use_live
          begin
            live.advisories_for(dep[:name], dep[:version])
          rescue OsvClient::Error => e
            Rails.logger.warn("[AuditManifestJob] OSV unavailable (#{e.message}); using offline advisory table")
            use_live = false
            offline.advisories_for(dep[:name], dep[:version])
          end
        else
          offline.advisories_for(dep[:name], dep[:version])
        end

      advisories.map { |adv| advisory_row(scan, dep, adv) }
    end

    Vulnerability.insert_all(rows) if rows.any?
  end

  def advisory_row(scan, dep, adv)
    {
      scan_id:         scan.id,
      package_name:    dep[:name],
      current_version: dep[:version],
      severity:        adv[:severity],
      cve_id:          adv[:cve_id],
      description:     adv[:description],
      fixed_version:   adv[:patched_version],
      created_at:      Time.current,
      updated_at:      Time.current
    }
  end
end
