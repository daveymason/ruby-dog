require "test_helper"

class V05ComplianceControllersTest < ActionDispatch::IntegrationTest
  CLEAN_SARIF = JSON.generate({
    "version" => "2.1.0",
    "runs" => [ { "tool" => { "driver" => { "name" => "The Patroller", "version" => "0.1.0", "rules" => [] } }, "results" => [] } ]
  }).freeze

  setup do
    @project = Project.create!(name: "eu-core")
    @scan = Scan.create!(project: @project, status: "completed", file_type: "gemfile", filename: "Gemfile.lock", total_dependencies: 1)
    @scan.dependencies.create!(name: "secret-internal-pkg", version: "1.0.0", ecosystem: "rubygems")
    @vuln = @scan.vulnerabilities.create!(
      package_name: "secret-internal-pkg",
      current_version: "1.0.0",
      severity: "high",
      cve_id: "CVE-2024-7777",
      description: "Test"
    )
  end

  test "compliance dashboard, policy update, Patroller API ingest, evidence zip, and public Trust Report work end-to-end" do
    get compliance_path
    assert_response :success
    assert_includes response.body, "Compliance Readiness"

    patch compliance_policy_path, params: { compliance_policy: { critical_sla_days: 5, require_patroller_clean: true } }
    assert_redirected_to compliance_path
    assert_equal 5, CompliancePolicy.current.critical_sla_days

    post api_v1_patroller_reports_path, params: { project: "eu-core", content: CLEAN_SARIF, filename: "patroller.sarif" }, as: :json
    assert_response :created
    assert_equal true, JSON.parse(response.body)["clean_high_critical"]

    get scan_evidence_path(@scan)
    assert_response :success
    assert_equal "application/zip", response.media_type
    assert response.body.b.start_with?("PK\x03\x04".b)

    post trust_reports_path, params: { project_id: @project.id, title: "Procurement Trust Pack" }
    assert_redirected_to compliance_path(project_id: @project.id)
    tr = TrustReport.last
    assert tr.active?

    get public_trust_report_path(tr.token)
    assert_response :success
    assert_includes response.body, "Procurement Trust Pack"
    assert_not_includes response.body, "secret-internal-pkg", "Public trust report must never leak internal package names"
    assert_not_includes response.body, "CVE-2024-7777"

    delete trust_report_path(tr)
    assert_redirected_to compliance_path
    get public_trust_report_path(tr.token)
    assert_response :not_found
  end

  test "RBAC blocks read-only auditor from mutating VEX or policies while allowing reads and public Trust Reports" do
    auditor = User.create!(email: "auditor@eu.example", name: "External Auditor", role: "auditor", password: "auditor-password-123")
    auditor_token = auditor.generate_api_token!

    tr = TrustReport.create!(project: @project, title: "Public Attestation")
    # Public trust link works even without authentication when users exist!
    get public_trust_report_path(tr.token)
    assert_response :success

    # Unauthenticated dashboard redirects to sign in
    get compliance_path
    assert_redirected_to new_session_path

    # Auditor can read via Bearer token, but cannot mutate via API
    get api_v1_patroller_reports_path, headers: { "Authorization" => "Bearer #{auditor_token}" }
    assert_response :success

    post api_v1_patroller_reports_path,
         params: { content: CLEAN_SARIF },
         headers: { "Authorization" => "Bearer #{auditor_token}" },
         as: :json
    assert_response :forbidden

    # Sign in as auditor in browser session -> read allowed, VEX update blocked
    post session_path, params: { email: auditor.email, password: "auditor-password-123" }
    assert_redirected_to root_path

    get compliance_path
    assert_response :success

    patch vulnerability_path(@vuln), params: { vulnerability: { vex_status: "not_affected" } }
    assert_redirected_to root_path
    assert_equal "in_triage", @vuln.reload.vex_status

    post remediate_vulnerability_path(@vuln)
    assert_redirected_to root_path
    assert_equal "idle", @vuln.reload.remediation_status
  end
end
