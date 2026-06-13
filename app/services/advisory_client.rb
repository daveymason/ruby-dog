# AdvisoryClient
# -------------
# A lightweight stand-in for a real advisory feed (e.g. the GitHub Advisory
# Database, RubySec, or the OSV API). It matches a package + version against a
# small static table of well-known CVEs so the MVP produces realistic results
# offline. The public interface (#advisories_for) is intentionally shaped like a
# remote client so it can later be swapped for an HTTP-backed implementation
# without touching AuditManifestJob.
#
# Each advisory record:
#   ecosystem        - "rubygems" | "npm"
#   package          - dependency name (matched case-insensitively)
#   patched_version  - first version that fixes the issue; anything strictly
#                      below this is considered vulnerable
#   severity         - one of Vulnerability::SEVERITIES
#   cve_id           - advisory identifier
#   description      - human-readable summary
class AdvisoryClient
  ADVISORIES = [
    # ---- RubyGems ----------------------------------------------------------
    {
      ecosystem: "rubygems", package: "actionpack", patched_version: "7.0.4.3",
      severity: "high", cve_id: "CVE-2023-22795",
      description: "Possible ReDoS based DoS vulnerability in Action Dispatch's request parsing."
    },
    {
      ecosystem: "rubygems", package: "actionpack", patched_version: "6.1.7.3",
      severity: "critical", cve_id: "CVE-2023-28120",
      description: "Possible XSS via User Supplied Values to redirect_to in Action Pack."
    },
    {
      ecosystem: "rubygems", package: "nokogiri", patched_version: "1.13.10",
      severity: "high", cve_id: "CVE-2022-23437",
      description: "Infinite loop / DoS in the bundled Xerces-J XML parser used by Nokogiri."
    },
    {
      ecosystem: "rubygems", package: "rack", patched_version: "2.2.6.4",
      severity: "medium", cve_id: "CVE-2023-27530",
      description: "Denial of Service in Rack's multipart parsing via crafted requests."
    },
    {
      ecosystem: "rubygems", package: "rails-html-sanitizer", patched_version: "1.4.4",
      severity: "medium", cve_id: "CVE-2022-32209",
      description: "Possible XSS vulnerability in rails-html-sanitizer select/style handling."
    },
    {
      ecosystem: "rubygems", package: "puma", patched_version: "5.6.4",
      severity: "high", cve_id: "CVE-2022-24790",
      description: "HTTP request smuggling when Puma is used behind a proxy that forwards bad headers."
    },
    {
      ecosystem: "rubygems", package: "loofah", patched_version: "2.19.1",
      severity: "low", cve_id: "CVE-2022-23516",
      description: "Uncontrolled recursion in Loofah leading to a potential denial of service."
    },

    # ---- npm ---------------------------------------------------------------
    {
      ecosystem: "npm", package: "lodash", patched_version: "4.17.21",
      severity: "high", cve_id: "CVE-2021-23337",
      description: "Command injection in lodash via the template function's options.variable."
    },
    {
      ecosystem: "npm", package: "lodash", patched_version: "4.17.12",
      severity: "critical", cve_id: "CVE-2019-10744",
      description: "Prototype pollution in lodash's defaultsDeep allowing arbitrary property injection."
    },
    {
      ecosystem: "npm", package: "express", patched_version: "4.17.3",
      severity: "medium", cve_id: "CVE-2022-24999",
      description: "Express affected by qs prototype pollution leading to denial of service."
    },
    {
      ecosystem: "npm", package: "minimist", patched_version: "1.2.6",
      severity: "critical", cve_id: "CVE-2021-44906",
      description: "Prototype pollution in minimist allowing modification of Object.prototype."
    },
    {
      ecosystem: "npm", package: "axios", patched_version: "0.21.2",
      severity: "high", cve_id: "CVE-2021-3749",
      description: "Inefficient regular expression in axios leading to ReDoS on crafted URLs."
    },
    {
      ecosystem: "npm", package: "jsonwebtoken", patched_version: "9.0.0",
      severity: "high", cve_id: "CVE-2022-23529",
      description: "Insecure default behaviour in jsonwebtoken verify allows key confusion attacks."
    },
    {
      ecosystem: "npm", package: "moment", patched_version: "2.29.4",
      severity: "medium", cve_id: "CVE-2022-31129",
      description: "Inefficient parsing regular expression in moment leading to ReDoS."
    }
  ].freeze

  # Returns the advisories that apply to a given dependency, or [] if clean.
  #
  #   AdvisoryClient.new("rubygems").advisories_for("nokogiri", "1.13.0")
  #   # => [ { cve_id: "CVE-2022-23437", severity: "high", ... } ]
  def initialize(ecosystem)
    @ecosystem = ecosystem.to_s
  end

  def advisories_for(package_name, current_version)
    version = normalize_version(current_version)
    name    = package_name.to_s.downcase

    ADVISORIES.select do |adv|
      adv[:ecosystem] == @ecosystem &&
        adv[:package].downcase == name &&
        vulnerable?(version, adv[:patched_version])
    end
  end

  private

  # A version is vulnerable when it is below the first patched release.
  # A nil/unparseable version is treated as vulnerable so it surfaces for review.
  def vulnerable?(version, patched_version)
    return true if version.nil?

    Gem::Version.new(version) < Gem::Version.new(patched_version)
  rescue ArgumentError
    true
  end

  # Strip npm range operators (^, ~, >=, *, v, etc.) down to a bare semver that
  # Gem::Version can compare. Returns nil when nothing usable remains.
  def normalize_version(raw)
    return nil if raw.nil?

    cleaned = raw.to_s.strip.sub(/\Av/i, "").gsub(/[\^~>=<\s]/, "")
    match   = cleaned.match(/\d+(\.\d+){0,2}/)
    match && match[0]
  end
end
