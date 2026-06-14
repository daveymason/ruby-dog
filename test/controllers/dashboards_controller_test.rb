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
end
