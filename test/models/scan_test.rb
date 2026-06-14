require "test_helper"

class ScanTest < ActiveSupport::TestCase
  test "is valid with a known status and file type" do
    assert create_scan(status: "pending", file_type: "package_json").valid?
  end

  test "rejects an unknown status" do
    scan = build_scan(status: "weird")
    assert_not scan.valid?
    assert_includes scan.errors[:status], "is not included in the list"
  end

  test "rejects an unknown file type but allows nil" do
    assert_not build_scan(file_type: "exe").valid?
    assert build_scan(file_type: nil).valid?
  end

  test "status predicate methods reflect the status column" do
    scan = build_scan(status: "processing")
    assert scan.processing?
    assert_not scan.completed?
  end

  test "in_progress? is true while pending or processing" do
    assert build_scan(status: "pending").in_progress?
    assert build_scan(status: "processing").in_progress?
    assert_not build_scan(status: "completed").in_progress?
    assert_not build_scan(status: "failed").in_progress?
  end

  test "total_vulnerabilities counts associated records" do
    scan = create_scan
    create_vulnerability(scan, cve_id: "CVE-A")
    create_vulnerability(scan, cve_id: "CVE-B", package_name: "rack")
    assert_equal 2, scan.total_vulnerabilities
  end

  test "severity_counts returns every severity in fixed order, zero-filled" do
    scan = create_scan
    create_vulnerability(scan, severity: "critical", cve_id: "C1")
    create_vulnerability(scan, severity: "critical", cve_id: "C2", package_name: "rack")
    create_vulnerability(scan, severity: "low", cve_id: "L1", package_name: "puma")

    counts = scan.severity_counts
    assert_equal Vulnerability::SEVERITIES, counts.keys
    assert_equal 2, counts["critical"]
    assert_equal 0, counts["high"]
    assert_equal 0, counts["medium"]
    assert_equal 1, counts["low"]
  end

  test "human_file_type maps the stored type to a label" do
    assert_equal "Gemfile.lock (RubyGems)", build_scan(file_type: "gemfile").human_file_type
    assert_equal "package.json (npm)", build_scan(file_type: "package_json").human_file_type
  end

  test "remediation_in_progress? tracks pending/processing children" do
    scan = create_scan
    vuln = create_vulnerability(scan)
    assert_not scan.remediation_in_progress?

    vuln.update!(remediation_status: "processing")
    assert scan.remediation_in_progress?
  end

  test "destroying a scan destroys its vulnerabilities" do
    scan = create_scan
    create_vulnerability(scan)
    assert_difference -> { Vulnerability.count }, -1 do
      scan.destroy
    end
  end

  test "recent scope orders newest first" do
    old = create_scan(created_at: 2.days.ago)
    new = create_scan(created_at: 1.hour.ago)
    assert_equal [ new.id, old.id ], Scan.recent.pluck(:id)
  end
end
