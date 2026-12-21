# ComplianceEvaluator
# -------------------
# Evaluates 6 automated pass/fail software supply-chain & AI governance controls
# mapped directly to EU NIS2 (2022/2555) and EU CRA (2024/2847), producing a
# Continuous compliance readiness percentage (0-100%) for a scan, project, or org-wide.
class ComplianceEvaluator
  Control = Data.define(:id, :title, :framework, :status, :detail)
  Summary = Data.define(:readiness_score, :passed_count, :total_count, :controls, :evaluated_at, :latest_scan, :latest_patroller)

  RESOLVED_VEX = %w[resolved not_affected false_positive].freeze

  def initialize(policy: CompliancePolicy.current, scan: nil, project: nil)
    @policy  = policy
    @project = project || scan&.project
    @scan    = scan || latest_scan_for_scope
  end

  def evaluate
    controls = [
      evaluate_sbom_freshness,
      evaluate_kev_sla,
      evaluate_critical_sla,
      evaluate_continuous_monitoring,
      evaluate_vex_triage,
      evaluate_patroller_security
    ]

    scored = controls.reject { |c| c.status == "not_configured" && !@policy.require_patroller_clean? }
    passed = scored.count { |c| c.status == "pass" }
    total  = scored.size
    score  = total.positive? ? ((passed.to_f / total) * 100.0).round : 0

    Summary.new(
      readiness_score:  score,
      passed_count:     passed,
      total_count:      total,
      controls:         controls,
      evaluated_at:     Time.current.utc,
      latest_scan:      @scan,
      latest_patroller: latest_patroller_report
    )
  end

  def to_csv
    summary = evaluate
    rows = [ [ "control_id", "title", "framework", "status", "detail", "evaluated_at" ] ]
    summary.controls.each do |ctrl|
      rows << [ ctrl.id, ctrl.title, ctrl.framework, ctrl.status, ctrl.detail, summary.evaluated_at.iso8601 ]
    end
    rows.map { |row| row.map { |cell| csv_escape(cell) }.join(",") }.join("\n") + "\n"
  end

  private

  def csv_escape(value)
    str = value.to_s
    str = "'#{str}" if str.match?(/\A[=+\-@\t\r]/)
    str.match?(/[",\r\n]/) ? %("#{str.gsub('"', '""')}") : str
  end

  def latest_scan_for_scope
    scope = Scan.where(status: "completed").recent
    scope = scope.where(project_id: @project.id) if @project
    scope.first
  end

  def latest_patroller_report
    @latest_patroller_report ||= begin
      scope = PatrollerReport.recent
      scope = scope.where(project_id: [ @project.id, nil ]) if @project
      scope.first
    end
  end

  def active_vulnerabilities
    return [] unless @scan

    @active_vulnerabilities ||= @scan.vulnerabilities.to_a
  end

  def evaluate_sbom_freshness
    if @scan.nil?
      return Control.new("CTL-01", "SBOM Freshness", "EU CRA Annex I · NIS2 Art. 21(2)(d)", "fail",
                         "No completed scan available to generate a CycloneDX 1.5 SBOM.")
    end

    age_days = ((Time.current - @scan.updated_at) / 1.day).floor
    passed = age_days <= @policy.sbom_max_age_days
    detail = "Latest CycloneDX 1.5 SBOM (#{@scan.filename}) is #{age_days} day(s) old (limit: #{@policy.sbom_max_age_days}d)."
    Control.new("CTL-01", "SBOM Freshness", "EU CRA Annex I · NIS2 Art. 21(2)(d)", passed ? "pass" : "fail", detail)
  end

  def evaluate_kev_sla
    return Control.new("CTL-02", "24h Active Exploitation SLA (CISA KEV)", "EU CRA Art. 14 · NIS2 Art. 23", "fail",
                       "No completed scan yet.") if @scan.nil?

    cutoff = @policy.kev_sla_hours.hours.ago
    breaches = active_vulnerabilities.select do |v|
      v.kev? && !RESOLVED_VEX.include?(v.vex_status) && v.created_at <= cutoff
    end
    open_kevs = active_vulnerabilities.count { |v| v.kev? && !RESOLVED_VEX.include?(v.vex_status) }

    if breaches.empty? && open_kevs.zero?
      Control.new("CTL-02", "24h Active Exploitation SLA (CISA KEV)", "EU CRA Art. 14 · NIS2 Art. 23", "pass",
                  "Zero open CISA KEV actively exploited vulnerabilities.")
    elsif breaches.empty?
      Control.new("CTL-02", "24h Active Exploitation SLA (CISA KEV)", "EU CRA Art. 14 · NIS2 Art. 23", "pass",
                  "#{open_kevs} open KEV finding(s) detected within the #{@policy.kev_sla_hours}h triage window.")
    else
      Control.new("CTL-02", "24h Active Exploitation SLA (CISA KEV)", "EU CRA Art. 14 · NIS2 Art. 23", "fail",
                  "#{breaches.size} untriaged CISA KEV finding(s) exceeded the #{@policy.kev_sla_hours}h SLA.")
    end
  end

  def evaluate_critical_sla
    return Control.new("CTL-03", "Critical Vulnerability Patch SLA", "NIS2 Art. 21(2)(e)", "fail",
                       "No completed scan yet.") if @scan.nil?

    cutoff = @policy.critical_sla_days.days.ago
    open_crit = active_vulnerabilities.select { |v| v.severity == "critical" && !RESOLVED_VEX.include?(v.vex_status) }
    overdue   = open_crit.select { |v| v.created_at <= cutoff }

    if overdue.empty?
      Control.new("CTL-03", "Critical Vulnerability Patch SLA", "NIS2 Art. 21(2)(e)", "pass",
                  "Zero critical vulnerabilities overdue past #{@policy.critical_sla_days} day(s) (#{open_crit.size} open within SLA).")
    else
      Control.new("CTL-03", "Critical Vulnerability Patch SLA", "NIS2 Art. 21(2)(e)", "fail",
                  "#{overdue.size} critical vulnerability(s) unresolved past #{@policy.critical_sla_days}-day SLA.")
    end
  end

  def evaluate_continuous_monitoring
    return Control.new("CTL-04", "Continuous Monitoring Active", "NIS2 Art. 21(2)(f)", "fail",
                       "No completed scan recorded.") if @scan.nil?

    age_days = ((Time.current - @scan.updated_at) / 1.day).floor
    passed = age_days <= @policy.rescan_max_age_days
    Control.new("CTL-04", "Continuous Monitoring Active", "NIS2 Art. 21(2)(f)", passed ? "pass" : "fail",
                "Most recent scan completed #{age_days} day(s) ago (policy limit: #{@policy.rescan_max_age_days}d).")
  end

  def evaluate_vex_triage
    return Control.new("CTL-05", "100% High/Critical VEX Triage", "EU CRA Annex I · CycloneDX VEX", "fail",
                       "No completed scan yet.") if @scan.nil?

    high_crit = active_vulnerabilities.select { |v| %w[critical high].include?(v.severity) }
    untriaged = high_crit.select { |v| v.vex_status == "in_triage" }

    if untriaged.empty?
      Control.new("CTL-05", "100% High/Critical VEX Triage", "EU CRA Annex I · CycloneDX VEX", "pass",
                  "All #{high_crit.size} high/critical finding(s) have attributed VEX triage decisions.")
    else
      Control.new("CTL-05", "100% High/Critical VEX Triage", "EU CRA Annex I · CycloneDX VEX", "fail",
                  "#{untriaged.size} of #{high_crit.size} high/critical finding(s) remain 'in_triage'.")
    end
  end

  def evaluate_patroller_security
    report = latest_patroller_report
    if report.nil?
      status = @policy.require_patroller_clean? ? "fail" : "not_configured"
      return Control.new("CTL-06", "AI Agent & MCP Security (The Patroller)", "AI Supply-Chain Governance", status,
                         "No Patroller SARIF report ingested yet. Run `patroller check . --format sarif` and upload.")
    end

    if report.clean_high_critical?
      Control.new("CTL-06", "AI Agent & MCP Security (The Patroller)", "AI Supply-Chain Governance", "pass",
                  "Latest Patroller run (#{report.source_name}) passed with 0 critical/high findings (#{report.total_findings} total).")
    else
      Control.new("CTL-06", "AI Agent & MCP Security (The Patroller)", "AI Supply-Chain Governance", "fail",
                  "Latest Patroller run (#{report.source_name}) flagged #{report.critical_count} critical and #{report.high_count} high agent/MCP findings.")
    end
  end
end
