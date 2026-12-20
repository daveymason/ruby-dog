require "test_helper"

class RemediationsControllerTest < ActionDispatch::IntegrationTest
  include ActiveJob::TestHelper

  setup do
    @scan = create_scan(filename: "Gemfile.lock")
    @v1   = create_vulnerability(@scan, package_name: "nokogiri", cve_id: "CVE-1")
    @v2   = create_vulnerability(@scan, package_name: "rack", cve_id: "CVE-2")
  end

  test "vulnerability enqueues one job and does not duplicate when already in progress" do
    assert_enqueued_with(job: GenerateRemediationJob, args: [ @v1.id ]) do
      post remediate_vulnerability_path(@v1)
    end
    assert_equal "pending", @v1.reload.remediation_status

    assert_no_enqueued_jobs do
      post remediate_vulnerability_path(@v1)
    end
    assert_match(/already generating/, flash[:notice])
  end

  test "remediate_all reports accurate finding count instead of 0" do
    assert_enqueued_jobs 2, only: GenerateRemediationJob do
      post remediate_scan_path(@scan)
    end
    assert_match(/2 findings/, flash[:notice])
  end

  test "remediate_selected reports accurate count for chosen rows" do
    assert_enqueued_jobs 1, only: GenerateRemediationJob do
      post remediate_selected_path(@scan), params: { vulnerability_ids: [ @v1.id ] }
    end
    assert_match(/1 selected findings/, flash[:notice])
  end
end
