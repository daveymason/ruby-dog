# ScanDiff
# --------
# Compares a completed scan against the immediately preceding completed scan
# for the same project (or matching filename). Surfaces newly introduced CVEs,
# resolved CVEs, and dependency additions/removals — providing direct NIS2
# Article 21(2)(f) ("assessing measure effectiveness") evidence.
class ScanDiff
  attr_reader :current_scan, :previous_scan

  def initialize(current_scan, previous_scan = current_scan.previous_completed_scan)
    @current_scan  = current_scan
    @previous_scan = previous_scan
  end

  def comparable?
    @previous_scan.present? && @current_scan.completed? && @previous_scan.completed?
  end

  def new_vulnerabilities
    return [] unless comparable?

    prev_keys = vuln_key_set(@previous_scan)
    @current_scan.vulnerabilities.reject { |v| prev_keys.include?(vuln_key(v)) }
  end

  def resolved_vulnerabilities
    return [] unless comparable?

    curr_keys = vuln_key_set(@current_scan)
    @previous_scan.vulnerabilities.reject { |v| curr_keys.include?(vuln_key(v)) }
  end

  def added_dependencies
    return [] unless comparable?

    prev_set = dep_key_set(@previous_scan)
    dep_rows(@current_scan).reject { |d| prev_set.include?([ d[:name], d[:version] ]) }
  end

  def removed_dependencies
    return [] unless comparable?

    curr_set = dep_key_set(@current_scan)
    dep_rows(@previous_scan).reject { |d| curr_set.include?([ d[:name], d[:version] ]) }
  end

  def as_json(*)
    return nil unless comparable?

    {
      previous_scan_id: @previous_scan.id,
      new_vulnerabilities_count: new_vulnerabilities.size,
      resolved_vulnerabilities_count: resolved_vulnerabilities.size,
      new_cves: new_vulnerabilities.map { |v| { package: v.package_name, cve_id: v.cve_id, severity: v.severity, kev: v.kev? } },
      resolved_cves: resolved_vulnerabilities.map { |v| { package: v.package_name, cve_id: v.cve_id, severity: v.severity } },
      added_dependencies_count: added_dependencies.size,
      removed_dependencies_count: removed_dependencies.size
    }
  end

  private

  def vuln_key(vuln)
    [ vuln.package_name.to_s.downcase, vuln.cve_id.to_s.upcase ]
  end

  def vuln_key_set(scan)
    scan.vulnerabilities.map { |v| vuln_key(v) }.to_set
  end

  def dep_rows(scan)
    if scan.dependencies.any?
      scan.dependencies.map { |d| { name: d.name, version: d.version } }
    else
      ManifestParser.new(scan.file_type, scan.raw_content).dependencies
    end
  rescue StandardError
    []
  end

  def dep_key_set(scan)
    dep_rows(scan).map { |d| [ d[:name], d[:version] ] }.to_set
  end
end
