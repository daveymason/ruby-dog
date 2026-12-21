require "test_helper"

class V04ControllersTest < ActionDispatch::IntegrationTest
  setup do
    @project = Project.create!(name: "demo-app", repository_url: "https://github.com/example/demo-app")
    @scan = Scan.create!(
      project: @project,
      status: "completed",
      file_type: "gemfile",
      filename: "Gemfile.lock",
      total_dependencies: 1
    )
    @scan.vulnerabilities.create!(
      package_name: "nokogiri",
      current_version: "1.14.0",
      fixed_version: "1.16.5",
      severity: "high",
      cve_id: "CVE-2024-5555",
      kev: true,
      description: "Libxml issue"
    )
  end

  test "API SARIF and GitLab endpoints return valid reports and show includes gate fields" do
    get api_v1_scan_path(@scan)
    assert_response :success
    body = JSON.parse(response.body)
    assert_equal false, body["gate_passed"]
    assert_equal sarif_api_v1_scan_path(@scan), body["sarif_url"]
    assert_equal gitlab_api_v1_scan_path(@scan), body["gitlab_url"]
    assert_equal 1, body["top_upgrades"].size

    get sarif_api_v1_scan_path(@scan)
    assert_response :success
    assert_equal "2.1.0", JSON.parse(response.body)["version"]

    get gitlab_api_v1_scan_path(@scan)
    assert_response :success
    assert_equal "15.0.7", JSON.parse(response.body)["version"]
  end

  test "browser SARIF and GitLab download endpoints succeed" do
    get scan_sarif_path(@scan)
    assert_response :success
    assert_includes response.headers["Content-Disposition"], ".sarif"

    get scan_gitlab_path(@scan)
    assert_response :success
    assert_includes response.headers["Content-Disposition"], "gl-dependency-scanning-report.json"
  end

  test "ProjectsController lists, shows, and updates project settings" do
    get projects_path
    assert_response :success
    assert_includes response.body, "demo-app"

    get project_path(@project)
    assert_response :success

    get edit_project_path(@project)
    assert_response :success

    patch project_path(@project), params: {
      project: {
        webhook_url: "https://hooks.example.com/the-guardian",
        rescan_enabled: false
      }
    }
    assert_redirected_to project_path(@project)
    @project.reload
    assert_equal "https://hooks.example.com/the-guardian", @project.webhook_url
    assert_not @project.rescan_enabled?
  end
end
