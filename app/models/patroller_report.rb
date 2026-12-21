require "json"

# PatrollerReport
# ---------------
# Ingests OASIS SARIF v2.1.0 output from The Patroller (AI agent harness & MCP
# security linter) so The Guardian's compliance dashboard & Evidence Zip cover both
# third-party dependency security and AI agent/MCP security in one place.
class PatrollerReport < ApplicationRecord
  belongs_to :project, optional: true

  validates :source_name, presence: true
  validates :scanned_at, presence: true

  scope :recent, -> { order(scanned_at: :desc, id: :desc) }

  def self.ingest_sarif!(raw_sarif, project: nil, source_name: "patroller.sarif")
    parsed = JSON.parse(raw_sarif.to_s)
    raise ArgumentError, "Invalid SARIF: expected JSON object with 'runs'" unless parsed.is_a?(Hash) && parsed["runs"].is_a?(Array)

    run = parsed["runs"].first || {}
    driver = run.dig("tool", "driver") || {}
    rules_by_id = Array(driver["rules"]).index_by { |r| r["id"].to_s }

    findings = Array(run["results"]).map do |res|
      rule_id = res["ruleId"].to_s
      sev = classify_severity(res, rules_by_id[rule_id])
      loc = Array(res["locations"]).first || {}
      {
        rule_id:  rule_id,
        severity: sev,
        message:  res.dig("message", "text").to_s,
        path:     loc.dig("physicalLocation", "artifactLocation", "uri").to_s,
        line:     loc.dig("physicalLocation", "region", "startLine").to_i
      }
    end

    counts = findings.group_by { |f| f[:severity] }.transform_values(&:size)

    create!(
      project:        project,
      source_name:    File.basename(source_name.to_s.presence || "patroller.sarif"),
      tool_version:   driver["version"].to_s.presence,
      total_findings: findings.size,
      critical_count: counts["critical"].to_i,
      high_count:     counts["high"].to_i,
      medium_count:   counts["medium"].to_i,
      low_count:      counts["low"].to_i,
      findings_json:  JSON.generate(findings),
      raw_sarif:      raw_sarif.to_s,
      scanned_at:     Time.current
    )
  end

  def findings
    return [] if findings_json.blank?

    JSON.parse(findings_json)
  rescue JSON::ParserError
    []
  end

  def clean_high_critical?
    critical_count.zero? && high_count.zero?
  end

  def self.classify_severity(result, rule)
    sec_sev = (result.dig("properties", "security-severity") || rule&.dig("properties", "security-severity")).to_f
    return "critical" if sec_sev >= 9.0
    return "high"     if sec_sev >= 7.0
    return "medium"   if sec_sev >= 4.0

    case result["level"].to_s.downcase
    when "error"   then "high"
    when "warning" then "medium"
    else "low"
    end
  end
  private_class_method :classify_severity
end
