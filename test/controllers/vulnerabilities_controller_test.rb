require "test_helper"

class VulnerabilitiesControllerTest < ActionDispatch::IntegrationTest
  test "updates VEX status, justification, and notes and exports them in CycloneDX SBOM" do
    scan = create_scan(file_type: "gemfile", filename: "Gemfile.lock", raw_content: "GEM\n  specs:\n    nokogiri (1.13.0)\n")
    vuln = create_vulnerability(scan, package_name: "nokogiri", cve_id: "CVE-2022-23437")

    patch vulnerability_path(vuln), params: {
      vulnerability: {
        vex_status: "not_affected",
        vex_justification: "code_not_reachable",
        vex_notes: "XML external entities parser disabled in config."
      }
    }

    assert_redirected_to root_path(scan_id: scan.id, tab: "remediation")
    vuln.reload
    assert_equal "not_affected", vuln.vex_status
    assert_equal "code_not_reachable", vuln.vex_justification

    sbom_vuln = SbomGenerator.new(scan).as_json[:vulnerabilities].first
    assert_equal "not_affected", sbom_vuln.dig(:analysis, :state)
    assert_equal "code_not_reachable", sbom_vuln.dig(:analysis, :justification)
    assert_match(/XML external entities/, sbom_vuln.dig(:analysis, :detail))
  end
end
