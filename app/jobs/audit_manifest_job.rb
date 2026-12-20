# AuditManifestJob
# ----------------
# Runs asynchronously after a manifest is uploaded. It parses the stored file
# text with native Ruby (via ManifestParser), asks the AdvisoryClient which
# dependencies are vulnerable, persists the findings, and flips the scan to
# "completed".
#
# Flow: pending -> processing -> completed | failed
class AuditManifestJob < ApplicationJob
  queue_as :default

  def perform(scan_id)
    scan = Scan.find(scan_id)
    scan.update!(status: "processing")

    dependencies = ManifestParser.new(scan.file_type, scan.raw_content).dependencies
    advisory_source = record_vulnerabilities(scan, dependencies)

    scan.update!(
      status: "completed",
      total_dependencies: dependencies.size,
      advisory_source: advisory_source
    )
  rescue => e
    Rails.logger.error("[AuditManifestJob] scan=#{scan_id} failed: #{e.class}: #{e.message}")
    scan&.update(status: "failed", error_message: "#{e.class}: #{e.message}")
  end

  private

  # Match each dependency against the advisory feed and store any hits.
  # A scan is single-ecosystem, so one OSV client serves every dependency.
  # If OSV is unreachable we fall back to the bundled offline advisory table and
  # record the actual advisory provenance on the scan.
  def record_vulnerabilities(scan, dependencies)
    return "osv" if dependencies.empty?

    ecosystem = dependencies.first[:ecosystem]
    live      = OsvClient.new(ecosystem)
    offline   = AdvisoryClient.new(ecosystem)
    use_live  = true
    live_hits = 0
    offline_hits = 0

    rows = dependencies.flat_map do |dep|
      advisories =
        if use_live
          begin
            res = live.advisories_for(dep[:name], dep[:version])
            live_hits += 1
            res
          rescue OsvClient::Error => e
            Rails.logger.warn("[AuditManifestJob] OSV unavailable (#{e.message}); using offline advisory table")
            use_live = false
            offline_hits += 1
            offline.advisories_for(dep[:name], dep[:version])
          end
        else
          offline_hits += 1
          offline.advisories_for(dep[:name], dep[:version])
        end

      advisories.map { |adv| advisory_row(scan, dep, adv) }
    end

    Vulnerability.insert_all(rows) if rows.any?

    if offline_hits == 0
      "osv"
    elsif live_hits == 0
      "offline_fallback"
    else
      "partial_fallback"
    end
  ensure
    live&.close if live.respond_to?(:close)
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
