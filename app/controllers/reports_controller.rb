require "prawn"

# Generates a downloadable PDF for a single vulnerability: the finding details
# plus how to patch it (the AI remediation if one has been generated, otherwise
# a straightforward upgrade instruction). Pure Ruby via Prawn — no headless
# browser or system binaries.
class ReportsController < ApplicationController
  # GET /vulnerabilities/:id/report  → application/pdf
  def vulnerability
    vuln = Vulnerability.find(params[:id])

    pdf = build_pdf(vuln)
    send_data pdf.render,
      filename: "#{"the-guardian-#{vuln.package_name}-#{vuln.cve_id}".parameterize}.pdf",
      type: "application/pdf",
      disposition: "attachment"
  end

  # GET /scans/:id/report  → application/pdf (Executive Compliance Audit Pack)
  def scan
    scan = Scan.find(params[:id])
    unless scan.completed?
      render plain: "Executive report is only available for completed scans.", status: :unprocessable_entity
      return
    end

    base = [ "the-guardian-audit", scan.project&.name, scan.filename ].compact.join("-").parameterize
    send_data ScanReportPdf.new(scan).render,
      filename: "#{base}.pdf",
      type: "application/pdf",
      disposition: "attachment"
  end

  private

  def build_pdf(vuln)
    pdf = Prawn::Document.new(page_size: "A4", margin: 48)

    pdf.fill_color "9A6A0F"
    pdf.text "The Guardian", size: 20, style: :bold
    pdf.fill_color "000000"
    pdf.text "Dependency Vulnerability Report", size: 11, color: "666666"
    pdf.move_down 16

    pdf.text clean(vuln.package_name), size: 18, style: :bold
    pdf.text clean("#{vuln.severity.to_s.upcase} · #{vuln.cve_id}"), size: 11, color: severity_hex(vuln.severity), style: :bold
    pdf.move_down 14

    rows = [
      [ "Package",        clean(vuln.package_name) ],
      [ "Installed",      clean(vuln.current_version.to_s) ],
      [ "Fixed in",       clean(vuln.fixed_version.presence || "-") ],
      [ "Severity",       clean(vuln.severity.to_s.upcase) ],
      [ "CISA KEV",       vuln.kev? ? "YES - Actively Exploited (24h NIS2/CRA escalation)" : "No" ],
      [ "Advisory",       clean(vuln.cve_id.to_s) ],
      [ "Ecosystem",      ecosystem(vuln) ]
    ]
    pdf.table(rows, width: pdf.bounds.width, cell_style: { borders: [ :bottom ], border_color: "DDDDDD", padding: [ 6, 8 ], size: 10 }) do
      column(0).font_style = :bold
      column(0).width = 110
    end
    pdf.move_down 16

    section(pdf, "Description")
    pdf.text clean(vuln.description), size: 10, leading: 2
    pdf.move_down 16

    section(pdf, "How to patch")
    if vuln.remediation_ready?
      pdf.text clean(vuln.remediation), size: 10, leading: 3
    else
      target = vuln.fixed_version.presence || "the latest patched release"
      pdf.text clean("Upgrade #{vuln.package_name} to #{target} or later, then re-audit."), size: 10, leading: 3
      pdf.move_down 6
      pdf.text "Tip: generate AI remediation in The Guardian for step-by-step guidance.", size: 9, color: "888888", style: :italic
    end

    pdf.number_pages "The Guardian · cyberdog.ie · generated <page> — not a substitute for vendor advisories",
      at: [ 0, 0 ], size: 8, color: "AAAAAA", align: :center
    pdf
  end

  # Prawn's built-in fonts only cover Windows-1252. Normalise smart punctuation
  # and drop anything outside that range so generation never raises on emoji or
  # exotic unicode in OSV descriptions / AI remediation text.
  def clean(str)
    str.to_s
       .gsub(/[‘’]/, "'")
       .gsub(/[“”]/, '"')
       .gsub(/[–—]/, "-")
       .gsub("…", "...")
       .encode("Windows-1252", invalid: :replace, undef: :replace, replace: "")
       .encode("UTF-8")
  end

  def section(pdf, title)
    pdf.fill_color "9A6A0F"
    pdf.text title, size: 12, style: :bold
    pdf.fill_color "000000"
    pdf.move_down 4
  end

  def ecosystem(vuln)
    vuln.scan&.human_file_type || "Unknown"
  end

  def severity_hex(severity)
    { "critical" => "E5484D", "high" => "FF8A00", "medium" => "FF9800", "low" => "2EAD5C" }
      .fetch(severity.to_s, "666666")
  end
end
