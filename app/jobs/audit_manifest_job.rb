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
    persist_dependencies(scan, dependencies)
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

  # Persist parsed dependencies as the single source of truth for SBOMs & diffs.
  def persist_dependencies(scan, dependencies)
    scan.dependencies.delete_all
    return if dependencies.empty?

    now = Time.current
    dep_rows = dependencies.map do |dep|
      {
        scan_id:    scan.id,
        name:       dep[:name],
        version:    dep[:version],
        ecosystem:  dep[:ecosystem],
        license:    dep[:license],
        created_at: now,
        updated_at: now
      }
    end
    Dependency.insert_all(dep_rows)
  end

  # Match dependencies against OSV.dev via batched queries (/v1/querybatch),
  # respecting GUARDIAN_OFFLINE_ONLY and GUARDIAN_PRIVATE_SCOPES. Enriches
  # hits with CISA KEV status and records honest advisory provenance on the scan.
  def record_vulnerabilities(scan, dependencies)
    return "osv" if dependencies.empty?

    ecosystem = dependencies.first[:ecosystem]
    offline   = AdvisoryClient.new(ecosystem)

    if offline_only?
      local_mirror = LocalOsvClient.new(ecosystem)
      if local_mirror.available?
        pairs = dependencies.flat_map { |dep| local_mirror.advisories_for(dep[:name], dep[:version]).map { |adv| [ dep, adv ] } }
        insert_enriched_vulnerabilities(scan, pairs)
        return "local_osv_mirror"
      end

      pairs = dependencies.flat_map { |dep| offline.advisories_for(dep[:name], dep[:version]).map { |adv| [ dep, adv ] } }
      insert_enriched_vulnerabilities(scan, pairs)
      return "offline_fallback"
    end

    private_deps, public_deps = dependencies.partition { |dep| private_package?(dep[:name]) }
    live = OsvClient.new(ecosystem)

    advisories_by_dep = {}
    used_offline = false
    used_live = false

    if public_deps.any?
      begin
        advisories_by_dep =
          if live.respond_to?(:advisories_for_batch)
            live.advisories_for_batch(public_deps)
          else
            public_deps.to_h { |dep| [ [ dep[:name], dep[:version] ], live.advisories_for(dep[:name], dep[:version]) ] }
          end
        used_live = true
      rescue OsvClient::Error => e
        Rails.logger.warn("[AuditManifestJob] OSV unavailable (#{e.message}); using offline advisory table")
        used_offline = true
        public_deps.each do |dep|
          advisories_by_dep[[ dep[:name], dep[:version] ]] = offline.advisories_for(dep[:name], dep[:version])
        end
      end
    end

    private_deps.each do |dep|
      used_offline = true
      advisories_by_dep[[ dep[:name], dep[:version] ]] = offline.advisories_for(dep[:name], dep[:version])
    end

    pairs = dependencies.flat_map do |dep|
      Array(advisories_by_dep[[ dep[:name], dep[:version] ]]).map { |adv| [ dep, adv ] }
    end

    insert_enriched_vulnerabilities(scan, pairs)

    if !used_offline
      "osv"
    elsif !used_live
      "offline_fallback"
    else
      "partial_fallback"
    end
  ensure
    live&.close if live.respond_to?(:close)
  end

  def offline_only?
    val = ENV["GUARDIAN_OFFLINE_ONLY"].presence || ENV["RUBY_DOG_OFFLINE_ONLY"].presence || ENV["GUARDRAIL_OFFLINE_ONLY"].presence
    ActiveModel::Type::Boolean.new.cast(val) == true
  end

  def private_package?(name)
    raw = ENV["GUARDIAN_PRIVATE_SCOPES"].presence || ENV["RUBY_DOG_PRIVATE_SCOPES"].presence || ENV["GUARDRAIL_PRIVATE_SCOPES"].presence
    scopes = raw.to_s.split(",").map(&:strip).reject(&:empty?)
    return false if scopes.empty?

    scopes.any? { |prefix| name.to_s.start_with?(prefix) }
  end

  def insert_enriched_vulnerabilities(scan, pairs)
    return if pairs.empty?

    cve_ids = pairs.filter_map { |(_dep, adv)| adv[:cve_id].presence }.uniq
    epss_by_cve = EpssClient.scores_for(cve_ids)

    rows = pairs.map { |dep, adv| advisory_row(scan, dep, adv, epss_by_cve) }
    Vulnerability.insert_all(rows)
  end

  def advisory_row(scan, dep, adv, epss_by_cve = {})
    cve_key = adv[:cve_id].to_s.strip.upcase
    epss    = epss_by_cve[cve_key]
    kev     = KevClient.known_exploited?(adv[:cve_id])
    score   = PriorityScorer.score(
      severity:      adv[:severity],
      kev:           kev,
      epss_score:    epss&.dig(:score),
      fixed_version: adv[:patched_version]
    )

    {
      scan_id:         scan.id,
      package_name:    dep[:name],
      current_version: dep[:version],
      severity:        adv[:severity],
      cve_id:          adv[:cve_id],
      description:     adv[:description],
      fixed_version:   adv[:patched_version],
      kev:             kev,
      epss_score:      epss&.dig(:score),
      epss_percentile: epss&.dig(:percentile),
      priority_score:  score,
      created_at:      Time.current,
      updated_at:      Time.current
    }
  end
end
