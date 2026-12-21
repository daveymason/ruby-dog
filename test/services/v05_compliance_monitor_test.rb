require "test_helper"

class V05ComplianceMonitorTest < ActiveSupport::TestCase
  SAMPLE_PATROLLER_SARIF = JSON.generate({
    "$schema" => "https://json.schemastore.org/sarif-2.1.0.json",
    "version" => "2.1.0",
    "runs" => [
      {
        "tool" => {
          "driver" => {
            "name" => "The Patroller",
            "version" => "0.1.0",
            "rules" => [
              { "id" => "PT001", "properties" => { "security-severity" => "9.5" } },
              { "id" => "PT102", "properties" => { "security-severity" => "7.5" } }
            ]
          }
        },
        "results" => [
          {
            "ruleId" => "PT001",
            "level" => "error",
            "message" => { "text" => "Hardcoded secret in AGENTS.md" },
            "locations" => [ { "physicalLocation" => { "artifactLocation" => { "uri" => "AGENTS.md" }, "region" => { "startLine" => 3 } } } ]
          },
          {
            "ruleId" => "PT102",
            "level" => "error",
            "message" => { "text" => "Wildcard root filesystem mount" },
            "locations" => [ { "physicalLocation" => { "artifactLocation" => { "uri" => "mcp.json" }, "region" => { "startLine" => 5 } } } ]
          }
        ]
      }
    ]
  }).freeze

  CLEAN_PATROLLER_SARIF = JSON.generate({
    "version" => "2.1.0",
    "runs" => [ { "tool" => { "driver" => { "name" => "The Patroller", "version" => "0.1.0", "rules" => [] } }, "results" => [] } ]
  }).freeze

  test "User authenticates via PBKDF2 password and per-user API token with RBAC helpers" do
    user = User.create!(email: "Sec@Example.eu", name: "Ada", role: "auditor", password: "super-strong-password")
    assert_equal "sec@example.eu", user.email
    assert_equal user, user.authenticate("super-strong-password")
    assert_equal false, user.authenticate("wrong")
    assert user.auditor?
    assert_not user.can_write?

    token = user.generate_api_token!
    assert_equal user, User.authenticate_by_api_token(token)
  end

  test "AuditEvent is strictly immutable" do
    ev = AuditEvent.record!(action: "vex.updated", actor: "ada@example.eu", actor_role: "engineer", summary: "Marked not_affected")
    assert_raises(ActiveRecord::ReadOnlyRecord) { ev.update!(summary: "tampered") }
    assert_raises(ActiveRecord::ReadOnlyRecord) { ev.destroy! }
  end

  test "PatrollerReport ingests SARIF and feeds ComplianceEvaluator + EvidencePackBuilder ZIP" do
    project = Project.create!(name: "ai-platform")
    scan = Scan.create!(project: project, status: "completed", file_type: "gemfile", filename: "Gemfile.lock", total_dependencies: 2)
    scan.dependencies.create!(name: "rails", version: "8.1.4.1", ecosystem: "rubygems")

    dirty = PatrollerReport.ingest_sarif!(SAMPLE_PATROLLER_SARIF, project: project, source_name: "patroller.sarif")
    assert_equal 2, dirty.total_findings
    assert_equal 1, dirty.critical_count
    assert_equal 1, dirty.high_count
    assert_not dirty.clean_high_critical?

    policy = CompliancePolicy.current
    policy.update!(require_patroller_clean: true)

    eval_dirty = ComplianceEvaluator.new(policy: policy, scan: scan, project: project).evaluate
    ctl6 = eval_dirty.controls.find { |c| c.id == "CTL-06" }
    assert_equal "fail", ctl6.status
    assert_equal 83, eval_dirty.readiness_score

    PatrollerReport.ingest_sarif!(CLEAN_PATROLLER_SARIF, project: project, source_name: "clean.sarif")
    eval_clean = ComplianceEvaluator.new(policy: policy, scan: scan, project: project).evaluate
    assert_equal 100, eval_clean.readiness_score

    zip_bytes = EvidencePackBuilder.new(scan).render
    assert zip_bytes.start_with?("PK\x03\x04".b), "Expected valid PKZIP magic header"
    assert_includes zip_bytes, "executive-audit-report.pdf".b
    assert_includes zip_bytes, "cyclonedx-sbom-vex.cdx.json".b
    assert_includes zip_bytes, "compliance-controls.csv".b
    assert_includes zip_bytes, "audit-trail.json".b
    assert_includes zip_bytes, "patroller-agent-security.json".b
    assert_includes zip_bytes, "SHA256SUMS.txt".b
  end
end
