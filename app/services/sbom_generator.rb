require "json"
require "securerandom"
require "uri"

# SbomGenerator
# -------------
# Builds a CycloneDX 1.5 Software Bill of Materials (JSON) for a completed scan.
#
# Why CycloneDX: it is the OWASP SBOM standard explicitly geared toward security
# use-cases — it carries both the component inventory *and* a `vulnerabilities`
# array linking known CVEs to the affected components. That pairing is what makes
# the export useful as NIS2 evidence (supply-chain inventory + vulnerability
# handling in one artifact), rather than a bare package list.
#
#   SbomGenerator.new(scan).as_json   # => Hash
#   SbomGenerator.new(scan).to_json   # => String
class SbomGenerator
  SPEC_VERSION = "1.5".freeze
  TOOL_VERSION = "0.7.0".freeze

  PURL_TYPE = {
    "rubygems" => "gem",
    "npm"      => "npm",
    "pypi"     => "pypi",
    "go"       => "golang",
    "crates"   => "cargo"
  }.freeze

  def initialize(scan)
    @scan = scan
  end

  def to_json(*)
    JSON.pretty_generate(as_json)
  end

  # A filesystem-friendly name for the download.
  def filename
    base = @scan.filename.to_s.parameterize.presence || "scan-#{@scan.id}"
    "the-guardian-sbom-#{base}.cdx.json"
  end

  def as_json
    {
      bomFormat: "CycloneDX",
      specVersion: SPEC_VERSION,
      serialNumber: "urn:uuid:#{SecureRandom.uuid}",
      version: 1,
      metadata: metadata,
      components: components,
      vulnerabilities: vulnerabilities
    }
  end

  private

  def dependencies
    @dependencies ||=
      if @scan.dependencies.any?
        @scan.dependencies.map { |d| { name: d.name, version: d.version, ecosystem: d.ecosystem, license: d.license } }
      else
        ManifestParser.new(@scan.file_type, @scan.raw_content).dependencies
      end
  end

  def metadata
    {
      timestamp: Time.current.utc.iso8601,
      tools: [ { vendor: "cyberdog.ie", name: "The Guardian", version: TOOL_VERSION } ],
      component: {
        type: "application",
        "bom-ref": "the-guardian:scan:#{@scan.id}",
        name: @scan.filename.presence || "uploaded-manifest"
      }
    }
  end

  def components
    dependencies.map do |dep|
      ref = purl(dep[:ecosystem], dep[:name], dep[:version])
      comp = {
        type: "library",
        "bom-ref": ref,
        name: dep[:name],
        version: dep[:version].presence || "unknown",
        purl: ref
      }
      comp[:licenses] = [ { license: { id: dep[:license] } } ] if dep[:license].present?
      comp
    end.uniq { |c| c[:"bom-ref"] }
  end

  # CycloneDX vulnerabilities, each pointing back at the affected component by
  # its bom-ref (the purl). We resolve the ref from the component list so the
  # `affects` link always references a component that actually exists above.
  def vulnerabilities
    ecosystem = ManifestParser::ECOSYSTEM_FOR[@scan.file_type]
    ref_by_name = dependencies.to_h do |dep|
      [ dep[:name], purl(dep[:ecosystem], dep[:name], dep[:version]) ]
    end

    @scan.vulnerabilities.map do |vuln|
      ref = ref_by_name[vuln.package_name] ||
            purl(ecosystem, vuln.package_name, vuln.current_version)
      entry = {
        "bom-ref": "vuln-#{vuln.id}",
        id: vuln.cve_id.to_s,
        source: advisory_source_metadata,
        ratings: [ { severity: cyclonedx_severity(vuln.severity) } ],
        description: vuln.description.to_s,
        recommendation: recommendation(vuln),
        analysis: vex_analysis(vuln),
        affects: [ { ref: ref } ]
      }
      props = []
      props << { name: "cisa:kev", value: "true" } if vuln.kev?
      props << { name: "the_guardian:priority_score", value: vuln.priority_score.to_s } if vuln.priority_score.to_i.positive?
      props << { name: "epss:score", value: vuln.epss_score.round(4).to_s } if vuln.epss_score.present?
      entry[:properties] = props if props.any?
      entry.compact
    end
  end

  def vex_analysis(vuln)
    analysis = { state: vuln.vex_status }
    analysis[:justification] = vuln.vex_justification if vuln.vex_justification.present?
    analysis[:detail]        = vuln.vex_notes if vuln.vex_notes.present?
    analysis
  end

  def advisory_source_metadata
    case @scan.advisory_source
    when "local_osv_mirror"
      { name: "The Guardian Air-Gapped Local OSV Mirror", url: "https://osv.dev" }
    when "offline_fallback"
      { name: "The Guardian Offline Advisory Table" }
    when "partial_fallback"
      { name: "OSV (with The Guardian Offline Fallback)", url: "https://osv.dev" }
    else
      { name: "OSV", url: "https://osv.dev" }
    end
  end

  def recommendation(vuln)
    return nil if vuln.fixed_version.blank?

    "Upgrade #{vuln.package_name} to #{vuln.fixed_version} or later."
  end

  # CycloneDX uses the same qualitative scale we store; default unknown.
  def cyclonedx_severity(severity)
    %w[critical high medium low].include?(severity.to_s) ? severity.to_s : "unknown"
  end

  # Build a Package URL (purl). Scoped npm names (@scope/name) need the leading
  # "@" percent-encoded per the purl spec, and version strings with semver range
  # operators (^, ~, >=, spaces) must be percent-encoded to stay spec-valid.
  def purl(ecosystem, name, version)
    type = PURL_TYPE[ecosystem.to_s] || "generic"
    encoded_name = name.to_s.sub(/\A@/, "%40")
    encoded_version = URI.encode_uri_component(version.to_s)
    "pkg:#{type}/#{encoded_name}@#{encoded_version}"
  end
end
