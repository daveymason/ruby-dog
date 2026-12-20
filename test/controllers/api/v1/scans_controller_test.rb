require "test_helper"

class Api::V1::ScansControllerTest < ActionDispatch::IntegrationTest
  GEMFILE_LOCK = <<~LOCK
    GEM
      remote: https://rubygems.org/
      specs:
        nokogiri (1.13.0)
        rack (3.0.0)

    PLATFORMS
      ruby

    DEPENDENCIES
      nokogiri
      rack
  LOCK

  class FailingOsv
    def initialize(*) = nil
    def advisories_for(*) = raise(OsvClient::Error, "offline in tests")
    def advisories_for_batch(*) = raise(OsvClient::Error, "offline in tests")
  end

  test "POST /api/v1/scans with sync=true audits immediately and returns JSON report" do
    OsvClient.stub(:new, ->(*) { FailingOsv.new }) do
      post api_v1_scans_path,
           params: { filename: "Gemfile.lock", content: GEMFILE_LOCK, project: "Payments", sync: true },
           as: :json
    end

    assert_response :created
    body = JSON.parse(response.body)
    assert_equal "completed", body["status"]
    assert_equal "Payments", body["project"]
    assert_equal 2, body["total_dependencies"]
    assert_equal 1, body["total_vulnerabilities"]
    assert_equal "CVE-2022-23437", body["vulnerabilities"].first["cve_id"]
    assert body["sbom_url"].present?

    scan = Scan.find(body["id"])
    assert_equal 2, scan.dependencies.count

    get api_v1_scan_path(scan), as: :json
    assert_response :success
    assert_equal scan.id, JSON.parse(response.body)["id"]
  end

  test "POST /api/v1/scans rejects unsupported filenames" do
    post api_v1_scans_path, params: { filename: "notes.txt", content: "hello" }, as: :json
    assert_response :unprocessable_entity
  end
end
