require "test_helper"

class DashboardsControllerTest < ActionDispatch::IntegrationTest
  test "root renders the empty state when there are no scans" do
    get root_path
    assert_response :success
    assert_select "h2", text: /No scans yet/
  end

  test "root shows the most recent scan by default" do
    create_scan(filename: "old-Gemfile.lock", created_at: 2.days.ago)
    newest = create_scan(filename: "new-Gemfile.lock", created_at: 1.hour.ago)

    get root_path
    assert_response :success
    assert_select "body", text: /new-Gemfile\.lock/
  end

  test "scan_id selects a specific scan and lists its vulnerabilities by severity" do
    scan = create_scan(filename: "Gemfile.lock")
    create_vulnerability(scan, package_name: "rack", severity: "low", cve_id: "L1")
    create_vulnerability(scan, package_name: "actionpack", severity: "critical", cve_id: "C1")

    get root_path(scan_id: scan.id)
    assert_response :success
    # Critical should render before low in the table.
    body = response.body
    assert_operator body.index("actionpack"), :<, body.index("rack")
  end

  test "an unknown scan_id falls back to the empty state rather than erroring" do
    get root_path(scan_id: 999_999)
    assert_response :success
  end

  test "a completed report renders the three tabs and the SBOM download" do
    scan = create_scan(filename: "Gemfile.lock")
    create_vulnerability(scan, severity: "high", cve_id: "CVE-2022-23437")

    get root_path(scan_id: scan.id)
    assert_response :success

    # Tab nav + panes (CSS-only, radio-driven).
    assert_select "input#gr-tab-vuln[checked]"
    assert_select "label[for=?]", "gr-tab-vuln", text: /Vulnerabilities/
    assert_select "label[for=?]", "gr-tab-remediation", text: /Remediation/
    assert_select "label[for=?]", "gr-tab-compliance", text: /Compliance/
    assert_select "#gr-pane-vuln table.fh-ui-table"
    assert_select "#gr-pane-remediation .gr-rem-item"

    # Compliance pane cites the exact NIS2 clause.
    assert_select "#gr-pane-compliance", text: /Article 21\(2\)\(e\)/
    assert_select "#gr-pane-compliance", text: /Directive \(EU\) 2022\/2555/
    assert_select "#gr-pane-compliance", text: /Regulation \(EU\) 2024\/2847/

    # SBOM and Executive Audit PDF download links.
    assert_select "a[href=?]", scan_sbom_path(scan)
    assert_select "a[href=?]", scan_report_path(scan)
  end

  test "respects ?tab=remediation, renders markdown safely, and shows history when multiple scans exist" do
    first = create_scan(filename: "old.lock", created_at: 2.hours.ago)
    scan  = create_scan(filename: "new.lock", created_at: 1.hour.ago)
    create_vulnerability(scan, remediation_status: "completed",
      remediation: "**Risk** Critical <script>alert(1)</script>\n```bash\nbundle update nokogiri\nbundle exec rails test\n```\n**Fix** `bundle update nokogiri`")

    get root_path(scan_id: scan.id, tab: "remediation")
    assert_response :success
    assert_select "input#gr-tab-remediation[checked]"
    assert_select "details.gr-scan-history a[href*=?]", "scan_id=#{first.id}"
    assert_select ".gr-remediation-body strong", text: "Risk"
    assert_select ".gr-remediation-body pre.gr-code-block code", text: /bundle update nokogiri/
    assert_select ".gr-remediation-body code", text: "bundle update nokogiri"
    refute_includes response.body, "<script>alert(1)</script>"
  end

  test "the compliance tab adds Article 23 only for high/critical findings" do
    low = create_scan(filename: "low.lock")
    create_vulnerability(low, severity: "low", cve_id: "L1")
    get root_path(scan_id: low.id)
    assert_select "#gr-pane-compliance", text: /Article 21\(2\)\(d\)/
    assert_select "#gr-pane-compliance", { text: /Article 23/, count: 0 }
  end
end
