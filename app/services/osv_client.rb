require "net/http"
require "json"
require "uri"

# OsvClient
# ---------
# Queries the free OSV.dev API (https://osv.dev) for real vulnerabilities
# affecting packages + versions. Stdlib only (Net::HTTP + JSON), no gems and no
# API key. Supports single-package queries (#advisories_for) and high-throughput
# batched queries (#advisories_for_batch via POST /v1/querybatch + GET /v1/vulns/:id)
# with local Rails.cache caching and exponential backoff retries.
class OsvClient
  class Error < StandardError; end

  ENDPOINT       = URI("https://api.osv.dev/v1/query").freeze
  BATCH_ENDPOINT = URI("https://api.osv.dev/v1/querybatch").freeze
  VULN_BASE_URL  = "https://api.osv.dev/v1/vulns/".freeze
  BATCH_SIZE     = 200
  CACHE_TTL      = 6.hours
  MAX_RETRIES    = 2
  RETRYABLE_HTTP = %w[429 500 502 503 504].freeze

  # Our ecosystem keys → OSV's ecosystem names.
  ECOSYSTEMS = {
    "rubygems" => "RubyGems",
    "npm"      => "npm",
    "pypi"     => "PyPI",
    "go"       => "Go",
    "crates"   => "crates.io"
  }.freeze

  def initialize(ecosystem, read_timeout: 15, cache: Rails.cache)
    @osv_ecosystem = ECOSYSTEMS.fetch(ecosystem.to_s) do
      raise Error, "Unsupported ecosystem for OSV: #{ecosystem.inspect}"
    end
    @read_timeout = read_timeout
    @cache        = cache
  end

  # Single-package lookup (retains interface parity with AdvisoryClient).
  def advisories_for(package_name, current_version)
    version = normalize_version(current_version)
    return [] if version.nil?

    cached = read_package_cache(package_name, version)
    return cached unless cached.nil?

    payload = { package: { ecosystem: @osv_ecosystem, name: package_name }, version: version }
    vulns = post(payload)["vulns"] || []

    advisories = vulns.map { |vuln| to_advisory(vuln, package_name, version) }
    write_package_cache(package_name, version, advisories)
    advisories
  end

  # High-throughput batch lookup via POST /v1/querybatch + GET /v1/vulns/:id.
  # Returns a Hash keyed by [dep[:name], dep[:version]] → Array of advisories.
  def advisories_for_batch(dependencies)
    results = {}
    uncached = []

    dependencies.each do |dep|
      key = [ dep[:name], dep[:version] ]
      version = normalize_version(dep[:version])
      if version.nil?
        results[key] = []
        next
      end

      cached = read_package_cache(dep[:name], version)
      if cached.nil?
        uncached << { key: key, name: dep[:name], version: version }
      else
        results[key] = cached
      end
    end

    return results if uncached.empty?

    vuln_details_by_id = {}

    uncached.each_slice(BATCH_SIZE) do |slice|
      queries = slice.map do |item|
        { package: { ecosystem: @osv_ecosystem, name: item[:name] }, version: item[:version] }
      end

      batch_response = post({ queries: queries }, uri: BATCH_ENDPOINT)
      batch_results  = Array(batch_response["results"])

      # Collect all unique vulnerability IDs that need full details fetched.
      needed_ids = batch_results.flat_map { |r| Array(r["vulns"]).filter_map { |v| v["id"] } }.uniq
      needed_ids.each do |id|
        vuln_details_by_id[id] ||= fetch_vuln_detail(id)
      end

      slice.each_with_index do |item, idx|
        raw_vulns = Array(batch_results.dig(idx, "vulns"))
        advisories = raw_vulns.filter_map do |stub_vuln|
          full = vuln_details_by_id[stub_vuln["id"]] || stub_vuln
          to_advisory(full, item[:name], item[:version])
        end.uniq { |a| a[:cve_id] }

        write_package_cache(item[:name], item[:version], advisories)
        results[item[:key]] = advisories
      end
    end

    results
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

  def fetch_vuln_detail(vuln_id)
    cache_key = "guardrail:osv:vuln:#{vuln_id}"
    cached = @cache&.read(cache_key)
    return cached if cached

    uri = URI("#{VULN_BASE_URL}#{URI.encode_uri_component(vuln_id.to_s)}")
    detail = get(uri)
    @cache&.write(cache_key, detail, expires_in: CACHE_TTL)
    detail
  end

  def package_cache_key(name, version)
    "guardrail:osv:pkg:#{@osv_ecosystem}:#{name}:#{version}"
  end

  def read_package_cache(name, version)
    @cache&.read(package_cache_key(name, version))
  end

  def write_package_cache(name, version, advisories)
    @cache&.write(package_cache_key(name, version), advisories, expires_in: CACHE_TTL)
  end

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

  def extract_cve(vuln)
    aliases = vuln["aliases"] || []
    aliases.find { |a| a.to_s.start_with?("CVE-") } || vuln["id"]
  end

  def extract_description(vuln)
    summary = vuln["summary"].to_s.strip
    return summary unless summary.empty?

    vuln["details"].to_s.strip[0, 240]
  end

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

  def normalize_version(raw)
    return nil if raw.nil?

    cleaned = raw.to_s.strip.sub(/\Av/i, "").gsub(/[\^~>=<\s]/, "")
    match   = cleaned.match(/\d+(?:\.\d+)*/)
    match && match[0]
  end

  def post(payload, uri: ENDPOINT)
    perform_with_retries do
      request = Net::HTTP::Post.new(uri)
      request["Content-Type"] = "application/json"
      request.body = payload.to_json
      connection.request(request)
    end
  end

  def get(uri)
    perform_with_retries do
      connection.request(Net::HTTP::Get.new(uri))
    end
  end

  def perform_with_retries
    attempts = 0
    begin
      attempts += 1
      response = yield
      if RETRYABLE_HTTP.include?(response.code) && attempts <= MAX_RETRIES
        sleep(0.25 * (2**(attempts - 1)))
        next
      end

      unless response.is_a?(Net::HTTPSuccess)
        raise Error, "OSV returned HTTP #{response.code}: #{response.body.to_s[0, 200]}"
      end

      return JSON.parse(response.body)
    rescue Errno::ECONNREFUSED, Errno::ECONNRESET, SocketError, EOFError, IOError, OpenSSL::SSL::SSLError => e
      close
      if attempts <= MAX_RETRIES && !e.is_a?(Errno::ECONNREFUSED)
        sleep(0.25 * (2**(attempts - 1)))
        retry
      end
      raise Error, "Could not reach OSV.dev: #{e.message}"
    rescue Net::OpenTimeout, Net::ReadTimeout
      close
      if attempts <= MAX_RETRIES
        sleep(0.25 * (2**(attempts - 1)))
        retry
      end
      raise Error, "OSV.dev timed out."
    rescue JSON::ParserError => e
      raise Error, "Invalid JSON from OSV.dev: #{e.message}"
    end while true
  end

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
