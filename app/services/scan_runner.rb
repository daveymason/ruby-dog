# Shared manifest validation, Scan creation, audit execution, and summary
# serialization used by the web UI, REST API, and standalone CLI scanner.
class ScanRunner
  MAX_UPLOAD_BYTES = (ENV["GUARDIAN_MAX_UPLOAD_BYTES"] || ENV["RUBY_DOG_MAX_UPLOAD_BYTES"] || ENV["GUARDRAIL_MAX_UPLOAD_BYTES"] || (5 * 1024 * 1024)).to_i

  class ValidationError < StandardError
    attr_reader :status

    def initialize(message, status: :unprocessable_entity)
      super(message)
      @status = status
    end
  end

  def self.create_scan!(filename:, raw:, project_name: nil)
    file_type = ManifestParser.detect_file_type(filename)
    unless file_type
      raise ValidationError.new(
        "Unsupported file: #{File.basename(filename.to_s)}. Supported: Gemfile.lock, package-lock.json, package.json, yarn.lock, pnpm-lock.yaml, requirements.txt, go.mod, or Cargo.lock.",
        status: :unprocessable_entity
      )
    end

    if raw.bytesize > MAX_UPLOAD_BYTES
      raise ValidationError.new(
        "File exceeds maximum size of #{MAX_UPLOAD_BYTES} bytes.",
        status: :content_too_large
      )
    end

    if raw.include?("\x00")
      raise ValidationError.new("Binary files are not supported. Upload a plain-text manifest or lockfile.", status: :unprocessable_entity)
    end

    project = Project.find_or_create_by_name(project_name)
    Scan.create!(
      project:     project,
      status:      "pending",
      file_type:   file_type,
      filename:    File.basename(filename.to_s),
      raw_content: raw.dup.force_encoding("UTF-8").scrub
    )
  end

  def self.run!(filename:, raw:, project_name: nil, sync: true)
    scan = create_scan!(filename: filename, raw: raw, project_name: project_name)
    if sync
      AuditManifestJob.perform_now(scan.id)
      scan.reload
    else
      AuditManifestJob.perform_later(scan.id)
    end
    scan
  end

  def self.summary(scan, fail_on_kev: true, fail_on_severity: "high", ignore_vex_not_affected: true, urls: nil, include_details: true)
    gate = CiGateEvaluator.new(
      scan,
      fail_on_kev:             fail_on_kev,
      fail_on_severity:        fail_on_severity,
      ignore_vex_not_affected: ignore_vex_not_affected
    ).evaluate

    vulns = scan.vulnerabilities.by_priority.to_a

    payload = {
      id: scan.id,
      project: scan.project&.name,
      filename: scan.filename,
      file_type: scan.file_type,
      status: scan.status,
      advisory_source: scan.advisory_source,
      total_dependencies: scan.total_dependencies,
      total_vulnerabilities: scan.total_vulnerabilities,
      severity_counts: scan.severity_counts,
      kev_count: vulns.count(&:kev?),
      gate_passed: scan.completed? ? gate.passed : nil,
      gate_reasons: scan.completed? ? gate.reasons : [],
      gate_policy: gate.policy
    }

    if urls
      payload.merge!(
        sbom_url: scan.completed? ? urls[:sbom] : nil,
        sarif_url: scan.completed? ? urls[:sarif] : nil,
        gitlab_url: scan.completed? ? urls[:gitlab] : nil
      )
    end

    return payload unless include_details

    top_upgrades = PriorityScorer.top_upgrades(vulns, file_type: scan.file_type)
    payload.merge(
      diff: ScanDiff.new(scan).as_json,
      top_upgrades: top_upgrades.map do |u|
        {
          package: u.package_name,
          current_version: u.current_version,
          target_version: u.target_version,
          cve_count: u.cve_count,
          kev_count: u.kev_count,
          max_priority: u.max_priority,
          command: u.command
        }
      end,
      vulnerabilities: vulns.map do |v|
        {
          id: v.id,
          package: v.package_name,
          installed_version: v.current_version,
          fixed_version: v.fixed_version,
          severity: v.severity,
          cve_id: v.cve_id,
          kev: v.kev?,
          epss_score: v.epss_score,
          epss_percentile: v.epss_percentile,
          priority_score: v.priority_score,
          vex_status: v.vex_status,
          upgrade_command: UpgradeCommandBuilder.for(file_type: scan.file_type, package_name: v.package_name, fixed_version: v.fixed_version),
          description: v.description
        }
      end
    )
  end
end
