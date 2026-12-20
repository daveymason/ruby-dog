require "test_helper"

class ScanDiffTest < ActiveSupport::TestCase
  test "identifies newly introduced and resolved CVEs across scans of the same project" do
    project = Project.create!(name: "Billing API")
    old_scan = create_scan(project: project, filename: "Gemfile.lock")
    create_vulnerability(old_scan, package_name: "nokogiri", cve_id: "CVE-OLD-1")
    create_vulnerability(old_scan, package_name: "rack", cve_id: "CVE-STILL-HERE")

    new_scan = create_scan(project: project, filename: "Gemfile.lock")
    create_vulnerability(new_scan, package_name: "rack", cve_id: "CVE-STILL-HERE")
    create_vulnerability(new_scan, package_name: "puma", cve_id: "CVE-NEW-1")

    diff = ScanDiff.new(new_scan)
    assert diff.comparable?
    assert_equal old_scan, diff.previous_scan
    assert_equal [ "CVE-NEW-1" ], diff.new_vulnerabilities.map(&:cve_id)
    assert_equal [ "CVE-OLD-1" ], diff.resolved_vulnerabilities.map(&:cve_id)
  end
end
