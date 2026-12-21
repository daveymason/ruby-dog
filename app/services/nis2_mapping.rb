# Nis2Mapping
# -----------
# Maps the kind of evidence The Guardian produces — a dependency inventory plus the
# known vulnerabilities affecting it — onto the specific obligations of the NIS2
# Directive (Directive (EU) 2022/2555).
#
# The article quotes below are the operative phrases from the directive text. We
# surface the exact clause a scan touches so a compliance reviewer can see *why*
# a dependency audit is evidence for a given obligation, rather than a vague
# "this helps with NIS2" claim.
#
# Scope of relevance:
#   - The supply-chain, vulnerability-handling and risk-analysis measures apply
#     to *every* scan (auditing third-party packages is the activity itself).
#   - The incident-reporting obligation (Article 23) is highlighted only when a
#     scan surfaces critical/high findings, which are the ones most likely to
#     rise to a "significant incident" if exploited.
module Nis2Mapping
  DIRECTIVE = "Directive (EU) 2022/2555 (NIS2)".freeze

  Article = Struct.new(:id, :title, :clause, :relevance, keyword_init: true)

  ARTICLES = [
    Article.new(
      id: "Article 21(2)(d)",
      title: "Supply chain security",
      clause: "supply chain security, including security-related aspects " \
              "concerning the relationships between each entity and its direct " \
              "suppliers or service providers",
      relevance: "Third-party packages are your software supply chain. Auditing " \
                 "every dependency in the manifest is a direct supply-chain " \
                 "security measure and an SBOM evidences the relationships."
    ),
    Article.new(
      id: "Article 21(2)(e)",
      title: "Vulnerability handling and disclosure",
      clause: "security in network and information systems acquisition, " \
              "development and maintenance, including vulnerability handling and " \
              "disclosure",
      relevance: "Matching dependencies against OSV.dev advisories and tracking " \
                 "the fixed version is exactly the vulnerability-handling process " \
                 "this clause requires."
    ),
    Article.new(
      id: "Article 21(2)(a)",
      title: "Risk analysis and information system security policies",
      clause: "policies on risk analysis and information system security",
      relevance: "Severity-ranked findings give the risk analysis that feeds your " \
                 "information-system security policy."
    ),
    Article.new(
      id: "Article 21(2)(f)",
      title: "Assessing the effectiveness of measures",
      clause: "policies and procedures to assess the effectiveness of " \
              "cybersecurity risk-management measures",
      relevance: "Re-scanning after remediation measures whether the fix actually " \
                 "removed the finding — evidence the measures are effective."
    ),
    Article.new(
      id: "Article 23",
      title: "Reporting obligations",
      clause: "an early warning within 24 hours and an incident notification " \
              "within 72 hours of becoming aware of a significant incident",
      relevance: "Critical/high findings are the candidates that can escalate to a " \
                 "'significant incident'. If one is being exploited, the 24h/72h " \
                 "notification clock applies.",
      # Only highlighted when critical/high findings are present.
      # (relevance text explains; gated by .for_severities below.)
    )
  ].freeze

  # Article 23 only applies once a scan surfaces escalation-worthy findings;
  # every other article describes the act of auditing dependencies itself.
  REPORTING_ID = "Article 23".freeze

  module_function

  # Returns the directive articles relevant to a set of finding severities
  # (and optional CISA KEV presence). Baseline supply-chain / vulnerability-handling
  # articles always apply; Article 23 is added when critical, high, or actively
  # exploited (KEV) findings exist.
  def for_severities(severities, has_kev: false)
    severities = Array(severities).map(&:to_s)
    escalates  = has_kev || severities.any? { |s| %w[critical high].include?(s) }

    ARTICLES.select do |article|
      article.id == REPORTING_ID ? escalates : true
    end
  end

  # Convenience: the articles relevant to a completed scan.
  def for_scan(scan)
    for_severities(
      scan.vulnerabilities.distinct.pluck(:severity),
      has_kev: scan.vulnerabilities.where(kev: true).exists?
    )
  end
end
