require "zlib"
require "digest"
require "json"

# EvidencePackBuilder
# -------------------
# Builds a self-contained, SHA-256 checksummed Auditor Evidence Bundle (.zip)
# using Ruby stdlib Zlib only (zero external gem dependencies):
#   - executive-audit-report.pdf
#   - cyclonedx-sbom-vex.cdx.json
#   - compliance-controls.csv
#   - audit-trail.json
#   - patroller-agent-security.json (when a Patroller SARIF report exists)
#   - SHA256SUMS.txt
class EvidencePackBuilder
  def initialize(scan)
    @scan = scan
  end

  def filename
    base = @scan.filename.to_s.parameterize.presence || "scan-#{@scan.id}"
    "the-guardian-evidence-#{base}.zip"
  end

  def render
    evaluator = ComplianceEvaluator.new(scan: @scan)
    summary   = evaluator.evaluate

    entries = [
      [ "executive-audit-report.pdf",  ScanReportPdf.new(@scan).render ],
      [ "cyclonedx-sbom-vex.cdx.json", SbomGenerator.new(@scan).to_json ],
      [ "compliance-controls.csv",     evaluator.to_csv ],
      [ "audit-trail.json",            audit_trail_json ]
    ]

    if summary.latest_patroller
      entries << [ "patroller-agent-security.json", JSON.pretty_generate({
        source_name:    summary.latest_patroller.source_name,
        tool_version:   summary.latest_patroller.tool_version,
        scanned_at:     summary.latest_patroller.scanned_at.iso8601,
        total_findings: summary.latest_patroller.total_findings,
        critical_count: summary.latest_patroller.critical_count,
        high_count:     summary.latest_patroller.high_count,
        findings:       summary.latest_patroller.findings
      }) ]
    end

    checksums = entries.map { |name, data| "#{Digest::SHA256.hexdigest(data)}  #{name}" }.join("\n") + "\n"
    entries << [ "SHA256SUMS.txt", checksums ]

    build_zip(entries)
  end

  private

  def audit_trail_json
    events = AuditEvent.recent.limit(200).map do |ev|
      {
        id:          ev.id,
        timestamp:   ev.created_at.utc.iso8601,
        actor:       ev.actor,
        actor_role:  ev.actor_role,
        action:      ev.action,
        target_type: ev.target_type,
        target_id:   ev.target_id,
        summary:     ev.summary,
        metadata:    ev.parsed_metadata
      }
    end
    JSON.pretty_generate(events)
  end

  # Minimal RFC 1951 / PKZIP 2.0 archive writer (Deflate method 8, CRC32).
  def build_zip(entries)
    out = String.new(encoding: Encoding::BINARY)
    central_dir = String.new(encoding: Encoding::BINARY)

    entries.each do |name, raw_content|
      filename_bin = name.to_s.b
      data = raw_content.to_s.b
      crc = Zlib.crc32(data)
      compressed = Zlib::Deflate.new(Zlib::DEFAULT_COMPRESSION, -Zlib::MAX_WBITS).deflate(data, Zlib::FINISH)
      offset = out.bytesize

      # Local file header (30 bytes + filename)
      out << [
        0x04034b50, 20, 0, 8, 0, 0,
        crc, compressed.bytesize, data.bytesize,
        filename_bin.bytesize, 0
      ].pack("VvvvvvVVVvv")
      out << filename_bin
      out << compressed

      # Central directory file header (46 bytes + filename)
      central_dir << [
        0x02014b50, 20, 20, 0, 8, 0, 0,
        crc, compressed.bytesize, data.bytesize,
        filename_bin.bytesize, 0, 0, 0, 0, 0, offset
      ].pack("VvvvvvvVVVvvvvvVV")
      central_dir << filename_bin
    end

    cd_offset = out.bytesize
    out << central_dir

    # End of central directory record (22 bytes)
    out << [
      0x06054b50, 0, 0, entries.size, entries.size,
      central_dir.bytesize, cd_offset, 0
    ].pack("VvvvvVVv")

    out
  end
end
