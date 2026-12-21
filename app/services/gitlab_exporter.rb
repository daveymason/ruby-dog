require "json"
require "digest"

# GitlabExporter
# --------------
# Serializes a Guardian scan into GitLab Dependency Scanning JSON (schema 15.0.7)
# so vulnerabilities render natively inside GitLab Merge Request security widgets.
class GitlabExporter
  SCHEMA_VERSION = "15.0.7".freeze
  TOOL_VERSION   = "0.7.0".freeze

  SEVERITY_MAP = {
    "critical" => "Critical",
    "high"     => "High",
    "medium"   => "Medium",
    "low"      => "Low"
  }.freeze

  def initialize(scan)
    @scan = scan
  end

  def filename
    "gl-dependency-scanning-report.json"
  end

  def to_json(*)
    JSON.pretty_generate(as_json)
  end

  def as_json
    started_at = (@scan.created_at || Time.current).utc.strftime("%Y-%m-%dT%H:%M:%S")
    ended_at   = (@scan.updated_at || Time.current).utc.strftime("%Y-%m-%dT%H:%M:%S")

    {
      "version" => SCHEMA_VERSION,
      "vulnerabilities" => @scan.vulnerabilities.by_priority.map { |v| vulnerability_entry(v) },
      "scan" => {
        "analyzer" => {
          "id" => "the-guardian",
          "name" => "The Guardian",
          "url" => "https://github.com/daveymason/the-guardian",
          "vendor" => { "name" => "cyberdog.ie" },
          "version" => TOOL_VERSION
        },
        "scanner" => {
          "id" => "the-guardian-osv",
          "name" => "The Guardian OSV + KEV + EPSS",
          "url" => "https://github.com/daveymason/the-guardian",
          "vendor" => { "name" => "cyberdog.ie" },
          "version" => TOOL_VERSION
        },
        "type" => "dependency_scanning",
        "start_time" => started_at,
        "end_time" => ended_at,
        "status" => @scan.completed? ? "success" : "failure"
      }
    }
  end

  private

  def vulnerability_entry(vuln)
    cve = vuln.cve_id.presence || "TG-#{vuln.id}"
    fingerprint = Digest::SHA256.hexdigest("#{@scan.filename}:#{vuln.package_name}:#{vuln.current_version}:#{cve}")
    solution = UpgradeCommandBuilder.for(
      file_type: @scan.file_type,
      package_name: vuln.package_name,
      fixed_version: vuln.fixed_version
    )

    {
      "id" => fingerprint,
      "name" => "#{cve} in #{vuln.package_name}",
      "description" => vuln.description.to_s,
      "severity" => SEVERITY_MAP.fetch(vuln.severity.to_s, "Unknown"),
      "solution" => solution || "Upgrade #{vuln.package_name} to #{vuln.fixed_version.presence || 'a patched version'}.",
      "location" => {
        "file" => @scan.filename.presence || "manifest",
        "dependency" => {
          "package" => { "name" => vuln.package_name },
          "version" => vuln.current_version.to_s
        }
      },
      "identifiers" => [
        {
          "type" => cve.start_with?("CVE-") ? "cve" : "osv",
          "name" => cve,
          "value" => cve,
          "url" => cve.start_with?("CVE-") ? "https://nvd.nist.gov/vuln/detail/#{cve}" : "https://osv.dev/vulnerability/#{cve}"
        }
      ]
    }
  end
end
