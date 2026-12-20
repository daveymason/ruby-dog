require "net/http"
require "json"

# OsvClient
# ---------
# Queries the free OSV.dev API (https://osv.dev) for real vulnerabilities
# affecting a given package + version. Stdlib only (Net::HTTP + JSON), no gems
# and no API key. One TLS connection is reused across the whole scan.
#
# Exposes the same #advisories_for(name, version) shape as AdvisoryClient so the
# audit job can use either interchangeably (OSV live, mock as offline fallback).
# Each returned advisory: { severity:, cve_id:, description:, patched_version: }.
class OsvClient
  class Error < StandardError; end

  ENDPOINT = URI("https://api.osv.dev/v1/query").freeze

  # Our ecosystem keys → OSV's ecosystem names.
  ECOSYSTEMS = {
    "rubygems" => "RubyGems",
    "npm"      => "npm",
    "pypi"     => "PyPI",
    "go"       => "Go",
    "crates"   => "crates.io"
  }.freeze

  def initialize(ecosystem, read_timeout: 15)
    @osv_ecosystem = ECOSYSTEMS.fetch(ecosystem.to_s) do
      raise Error, "Unsupported ecosystem for OSV: #{ecosystem.inspect}"
    end
    @read_timeout = read_timeout
  end

  def advisories_for(package_name, current_version)
    version = normalize_version(current_version)
    return [] if version.nil?

    payload = { package: { ecosystem: @osv_ecosystem, name: package_name }, version: version }
    vulns = post(payload)["vulns"] || []

    vulns.map { |vuln| to_advisory(vuln, package_name, version) }
  end

  # Close any persistent keep-alive TLS socket cleanly.
  def close
    @connection&.finish if @connection&.started?
  rescue IOError
    nil
  ensure
    @connection = nil
  end

  private

  def to_advisory(vuln, package_name, current_version)
    {
      severity:        extract_severity(vuln),
      cve_id:          extract_cve(vuln),
      description:     extract_description(vuln),
      patched_version: extract_fixed_version(vuln, package_name, current_version)
    }
  end

  # Prefer qualitative severity from GHSA database_specific.severity; otherwise
  # derive qualitative severity from OSV's CVSS v3.x vector or numeric score.
  def extract_severity(vuln)
    raw = vuln.dig("database_specific", "severity").to_s.downcase
    return "medium" if raw == "moderate"
    return raw if Vulnerability::SEVERITIES.include?(raw)

    score = extract_cvss_score(vuln)
    return severity_from_cvss(score) if score

    "medium"
  end

  def extract_cvss_score(vuln)
    Array(vuln["severity"]).filter_map do |entry|
      val = entry["score"].to_s
      if val.match?(/\A\d+(?:\.\d+)?\z/)
        val.to_f
      elsif val.start_with?("CVSS:3.")
        cvss3_base_score(val)
      end
    end.max
  end

  def severity_from_cvss(score)
    case score
    when 9.0..10.0 then "critical"
    when 7.0...9.0 then "high"
    when 4.0...7.0 then "medium"
    else                "low"
    end
  end

  # Standard FIRST.org CVSS v3.0/v3.1 base score calculation (pure Ruby).
  def cvss3_base_score(vector)
    metrics = vector.split("/")[1..].to_h { |part| part.split(":", 2) }
    av = { "N" => 0.85, "A" => 0.62, "L" => 0.55, "P" => 0.20 }[metrics["AV"]]
    ac = { "L" => 0.77, "H" => 0.44 }[metrics["AC"]]
    scope_changed = metrics["S"] == "C"
    pr = if scope_changed
           { "N" => 0.85, "L" => 0.68, "H" => 0.50 }[metrics["PR"]]
         else
           { "N" => 0.85, "L" => 0.62, "H" => 0.27 }[metrics["PR"]]
         end
    ui = { "N" => 0.85, "R" => 0.62 }[metrics["UI"]]
    c  = { "H" => 0.56, "L" => 0.22, "N" => 0.0 }[metrics["C"]]
    i  = { "H" => 0.56, "L" => 0.22, "N" => 0.0 }[metrics["I"]]
    a  = { "H" => 0.56, "L" => 0.22, "N" => 0.0 }[metrics["A"]]
    return nil unless [ av, ac, pr, ui, c, i, a ].all?

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    impact = if scope_changed
               7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02)**15)
             else
               6.42 * iss
             end
    return 0.0 if impact <= 0.0

    exploitability = 8.22 * av * ac * pr * ui
    raw = scope_changed ? [ 1.08 * (impact + exploitability), 10.0 ].min : [ impact + exploitability, 10.0 ].min
    ((raw * 10.0).ceil / 10.0)
  end

  # Prefer a real CVE alias; otherwise fall back to the OSV/GHSA id.
  def extract_cve(vuln)
    aliases = vuln["aliases"] || []
    aliases.find { |a| a.to_s.start_with?("CVE-") } || vuln["id"]
  end

  def extract_description(vuln)
    summary = vuln["summary"].to_s.strip
    return summary unless summary.empty?

    vuln["details"].to_s.strip[0, 240]
  end

  # An advisory can span several release branches (e.g. a 12.x fix AND a 15.x
  # fix). Collect every "fixed" version for this package, then recommend the
  # lowest fix strictly above the installed version — the immediate upgrade
  # target. Falls back to the highest known fix if none is above current.
  def extract_fixed_version(vuln, package_name, current_version)
    fixes = []
    Array(vuln["affected"]).each do |affected|
      pkg = affected["package"] || {}
      next unless pkg["ecosystem"] == @osv_ecosystem && pkg["name"].to_s.casecmp?(package_name.to_s)

      Array(affected["ranges"]).each do |range|
        Array(range["events"]).each do |event|
          fixes << event["fixed"] if event["fixed"]
        end
      end
    end

    pick_fixed(fixes.uniq, current_version)
  end

  def pick_fixed(fixes, current_version)
    return nil if fixes.empty?

    current = safe_version(current_version)
    parsed  = fixes.filter_map { |f| (v = safe_version(f)) && [ v, f ] }
    return fixes.first if parsed.empty?

    if current
      above = parsed.select { |v, _| v > current }.min_by(&:first)
      return above.last if above
    end

    parsed.max_by(&:first).last
  end

  def safe_version(value)
    Gem::Version.new(value.to_s.sub(/\Av/i, ""))
  rescue ArgumentError
    nil
  end

  # Strip range operators (^, ~, v, >=, …) while preserving 4+ part versions
  # such as Rails security patch releases (e.g. 7.0.4.3, 8.1.4.1).
  def normalize_version(raw)
    return nil if raw.nil?

    cleaned = raw.to_s.strip.sub(/\Av/i, "").gsub(/[\^~>=<\s]/, "")
    match   = cleaned.match(/\d+(?:\.\d+)*/)
    match && match[0]
  end

  def post(payload)
    response = connection.request(build_request(payload))
    unless response.is_a?(Net::HTTPSuccess)
      raise Error, "OSV returned HTTP #{response.code}: #{response.body.to_s[0, 200]}"
    end

    JSON.parse(response.body)
  rescue Errno::ECONNREFUSED, Errno::ECONNRESET, SocketError, EOFError, IOError, OpenSSL::SSL::SSLError => e
    close
    raise Error, "Could not reach OSV.dev: #{e.message}"
  rescue Net::OpenTimeout, Net::ReadTimeout
    close
    raise Error, "OSV.dev timed out."
  rescue JSON::ParserError => e
    raise Error, "Invalid JSON from OSV.dev: #{e.message}"
  end

  def build_request(payload)
    request = Net::HTTP::Post.new(ENDPOINT)
    request["Content-Type"] = "application/json"
    request.body = payload.to_json
    request
  end

  # Lazily opened, kept alive across the scan's many lookups.
  def connection
    @connection ||= begin
      http = Net::HTTP.new(ENDPOINT.host, ENDPOINT.port)
      http.use_ssl = true
      http.open_timeout = 5
      http.read_timeout = @read_timeout
      http.start
      http
    end
  end
end
