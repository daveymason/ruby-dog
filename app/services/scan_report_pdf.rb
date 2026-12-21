require "prawn"

# ScanReportPdf
# -------------
# Renders the Executive Compliance Audit PDF (NIS2 + EU CRA + prioritized VEX
# findings) for a completed Scan. Shared by ReportsController#scan and
# EvidencePackBuilder.
class ScanReportPdf
  def initialize(scan)
    @scan = scan
  end

  def render
    build_document.render
  end

  private

  def build_document
    pdf = Prawn::Document.new(page_size: "A4", margin: 42)
    vulns = @scan.vulnerabilities.by_severity.to_a
    counts = @scan.severity_counts
    kev_count = vulns.count(&:kev?)

    pdf.fill_color "9A6A0F"
    pdf.text "The Guardian — Executive Compliance Audit Report", size: 18, style: :bold
    pdf.fill_color "666666"
    pdf.text clean("#{@scan.project ? "#{@scan.project.name} · " : ""}#{@scan.filename} (#{@scan.human_file_type})"), size: 10
    pdf.text "Generated #{Time.current.utc.strftime('%Y-%m-%d %H:%M UTC')} · Advisory source: #{@scan.advisory_source}", size: 9
    pdf.fill_color "000000"
    pdf.move_down 14

    summary_rows = [
      [ "Dependencies", "Total CVEs", "Critical", "High", "Medium", "Low", "CISA KEV" ],
      [
        @scan.total_dependencies.to_s,
        vulns.size.to_s,
        counts["critical"].to_s,
        counts["high"].to_s,
        counts["medium"].to_s,
        counts["low"].to_s,
        kev_count.to_s
      ]
    ]
    pdf.table(summary_rows, width: pdf.bounds.width, header: true,
              cell_style: { size: 9, padding: [ 5, 6 ], borders: [ :bottom ], border_color: "DDDDDD" }) do
      row(0).font_style = :bold
      row(0).background_color = "F0F6FC"
    end
    pdf.move_down 14

    diff = ScanDiff.new(@scan)
    if diff.comparable?
      section(pdf, "Trend vs. Previous Scan (##{diff.previous_scan.id})")
      pdf.text clean("New CVEs: +#{diff.new_vulnerabilities.size} · Resolved CVEs: -#{diff.resolved_vulnerabilities.size} · Dependencies: +#{diff.added_dependencies.size} / -#{diff.removed_dependencies.size}"), size: 9
      pdf.move_down 12
    end

    section(pdf, "Regulatory Evidence Mapping (NIS2 & EU CRA)")
    compliance_rows = [ [ "Framework", "Clause", "Scope" ] ]
    Nis2Mapping.for_scan(@scan).each do |art|
      compliance_rows << [ "NIS2", clean(art.id), clean(art.title) ]
    end
    CraMapping.for_scan(@scan).each do |cl|
      compliance_rows << [ "EU CRA", clean(cl.id), clean(cl.title) ]
    end
    pdf.table(compliance_rows, width: pdf.bounds.width, header: true,
              cell_style: { size: 8.5, padding: [ 4, 6 ], borders: [ :bottom ], border_color: "E5E5E5" }) do
      row(0).font_style = :bold
      row(0).background_color = "F0F6FC"
      column(0).width = 55
      column(1).width = 115
    end
    pdf.move_down 14

    section(pdf, "Prioritized Findings (#{vulns.size})")
    if vulns.empty?
      pdf.text "No known vulnerabilities detected across #{@scan.total_dependencies} dependencies.", size: 10
    else
      finding_rows = [ [ "Priority", "Severity", "Package", "Installed -> Fix", "Advisory", "VEX Status" ] ]
      vulns.each do |v|
        sev = v.kev? ? "#{v.severity.upcase} [KEV]" : v.severity.upcase
        finding_rows << [
          "#{v.priority_score}/1000",
          clean(sev),
          clean(v.package_name),
          clean("#{v.current_version} -> #{v.fixed_version.presence || 'latest'}"),
          clean(v.cve_id),
          clean(v.vex_status.humanize)
        ]
      end
      pdf.table(finding_rows, width: pdf.bounds.width, header: true,
                cell_style: { size: 8.5, padding: [ 4, 5 ], borders: [ :bottom ], border_color: "E5E5E5" }) do
        row(0).font_style = :bold
        row(0).background_color = "F0F6FC"
      end
    end

    pdf.number_pages "The Guardian Compliance Audit · cyberdog.ie · Page <page> of <total> — Engineering evidence, not legal advice",
                     at: [ 0, 0 ], size: 8, color: "888888", align: :center
    pdf
  end

  def section(pdf, title)
    pdf.fill_color "9A6A0F"
    pdf.text title, size: 12, style: :bold
    pdf.fill_color "000000"
    pdf.move_down 4
  end

  def clean(str)
    str.to_s
       .gsub(/[‘’]/, "'")
       .gsub(/[“”]/, '"')
       .gsub(/[–—]/, "-")
       .gsub("…", "...")
       .encode("Windows-1252", invalid: :replace, undef: :replace, replace: "")
       .encode("UTF-8")
  end
end
