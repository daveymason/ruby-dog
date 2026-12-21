# CraMapping
# ----------
# Maps The Guardian's SBOM, vulnerability scan, CISA KEV enrichment, and CycloneDX
# VEX triage workflow onto the operative clauses of the EU Cyber Resilience Act
# — Regulation (EU) 2024/2847 (reporting obligations active Sept 11, 2026; full
# SBOM & lifecycle enforcement Dec 11, 2027).
module CraMapping
  REGULATION = "Regulation (EU) 2024/2847 (EU Cyber Resilience Act)".freeze

  Clause = Struct.new(:id, :title, :clause, :relevance, keyword_init: true)

  CLAUSES = [
    Clause.new(
      id: "Annex I, Part II (1)",
      title: "Software Bill of Materials (SBOM)",
      clause: "identify and document vulnerabilities and components contained in " \
              "products with digital elements, including by drawing up a software " \
              "bill of materials in a commonly used and machine-readable format",
      relevance: "The Guardian's CycloneDX 1.5 SBOM export inventories every parsed " \
                 "component (with purls) and links active vulnerabilities and VEX " \
                 "triage decisions in one machine-readable artifact."
    ),
    Clause.new(
      id: "Annex I, Part II (2)",
      title: "Vulnerability handling & timely remediation",
      clause: "in relation to the risks posed to products with digital elements, " \
              "address and remediate vulnerabilities without delay",
      relevance: "Batch OSV.dev auditing, lowest-patched upgrade recommendations, " \
                 "AI remediation guidance, and scan-over-scan diffs evidence active " \
                 "vulnerability handling."
    ),
    Clause.new(
      id: "Annex I, Part I (2)(a)",
      title: "Delivery without known exploitable vulnerabilities",
      clause: "be made available on the market without known exploitable vulnerabilities",
      relevance: "CISA KEV enrichment and CI/CD scanning (`POST /api/v1/scans`) let " \
                 "teams block releases carrying known actively exploited CVEs."
    ),
    Clause.new(
      id: "Article 14(1)–(3)",
      title: "24h / 72h actively exploited vulnerability reporting",
      clause: "notify any actively exploited vulnerability contained in the product " \
              "with digital elements via an early warning within 24 hours and a " \
              "vulnerability notification within 72 hours of becoming aware of it",
      relevance: "Mandatory since September 11, 2026. Surfaced when CISA KEV or " \
                 "critical/high findings are present — review VEX exploitability " \
                 "immediately to confirm whether ENISA/CSIRT notification is required."
    )
  ].freeze

  REPORTING_ID = "Article 14(1)–(3)".freeze

  module_function

  def for_severities(severities, has_kev: false)
    severities = Array(severities).map(&:to_s)
    escalates  = has_kev || severities.any? { |s| %w[critical high].include?(s) }

    CLAUSES.select do |item|
      item.id == REPORTING_ID ? escalates : true
    end
  end

  def for_scan(scan)
    for_severities(
      scan.vulnerabilities.distinct.pluck(:severity),
      has_kev: scan.vulnerabilities.where(kev: true).exists?
    )
  end
end
