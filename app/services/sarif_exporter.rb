require "json"

# SarifExporter
# -------------
# Serializes a Guardian scan into OASIS SARIF v2.1.0 JSON for native GitHub
# Code Scanning / PR security annotations and downstream GRC ingestion.
class SarifExporter
  SCHEMA_URI   = "https://json.schemastore.org/sarif-2.1.0.json".freeze
  TOOL_VERSION = "0.7.0".freeze

  LEVEL_FOR = {
    "critical" => "error",
    "high"     => "error",
    "medium"   => "warning",
    "low"      => "note"
  }.freeze

  def initialize(scan)
    @scan = scan
  end

  def filename
    base = @scan.filename.to_s.parameterize.presence || "scan-#{@scan.id}"
    "the-guardian-#{base}.sarif"
  end

  def to_json(*)
    JSON.pretty_generate(as_json)
  end

  def as_json
    vulns = @scan.vulnerabilities.by_priority.to_a
    rules = vulns.uniq { |v| v.cve_id.presence || "TG-#{v.id}" }.map { |v| rule_entry(v) }

    {
      "$schema" => SCHEMA_URI,
      "version" => "2.1.0",
      "runs" => [
        {
          "tool" => {
            "driver" => {
              "name" => "The Guardian",
              "version" => TOOL_VERSION,
              "informationUri" => "https://github.com/daveymason/the-guardian",
              "rules" => rules
            }
          },
          "results" => vulns.map { |v| result_entry(v) }
        }
      ]
    }
  end

  private

  def rule_entry(vuln)
    id = vuln.cve_id.presence || "TG-#{vuln.id}"
    {
      "id" => id,
      "name" => "#{vuln.package_name} #{id}",
      "shortDescription" => {
        "text" => "#{vuln.severity.upcase} vulnerability in #{vuln.package_name} (#{id})"
      },
      "fullDescription" => {
        "text" => vuln.description.to_s
      },
      "defaultConfiguration" => {
        "level" => LEVEL_FOR.fetch(vuln.severity.to_s, "warning")
      },
      "properties" => {
        "security-severity" => security_severity(vuln.severity),
        "tags" => [ "security", "dependency", vuln.kev? ? "cisa-kev" : nil ].compact
      }
    }
  end

  def result_entry(vuln)
    id = vuln.cve_id.presence || "TG-#{vuln.id}"
    upgrade = UpgradeCommandBuilder.for(
      file_type: @scan.file_type,
      package_name: vuln.package_name,
      fixed_version: vuln.fixed_version
    )
    msg = "#{vuln.package_name}@#{vuln.current_version} is affected by #{id} (#{vuln.severity.upcase}, priority #{vuln.priority_score}/1000)."
    msg += " Fix: #{upgrade}" if upgrade.present?

    {
      "ruleId" => id,
      "level" => LEVEL_FOR.fetch(vuln.severity.to_s, "warning"),
      "message" => { "text" => msg },
      "locations" => [
        {
          "physicalLocation" => {
            "artifactLocation" => { "uri" => @scan.filename.presence || "manifest" },
            "region" => { "startLine" => 1 }
          }
        }
      ],
      "properties" => {
        "package" => vuln.package_name,
        "installedVersion" => vuln.current_version,
        "fixedVersion" => vuln.fixed_version,
        "kev" => vuln.kev?,
        "epssScore" => vuln.epss_score,
        "priorityScore" => vuln.priority_score,
        "vexStatus" => vuln.vex_status
      }.compact
    }
  end

  def security_severity(severity)
    case severity.to_s
    when "critical" then "9.5"
    when "high"     then "7.5"
    when "medium"   then "5.0"
    else "2.5"
    end
  end
end
