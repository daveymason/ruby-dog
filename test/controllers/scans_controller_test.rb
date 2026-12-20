require "test_helper"

class ScansControllerTest < ActionDispatch::IntegrationTest
  include ActiveJob::TestHelper

  def upload(filename, content)
    file = Tempfile.new(filename)
    file.write(content)
    file.rewind
    Rack::Test::UploadedFile.new(file.path, "text/plain", original_filename: filename)
  end

  test "uploading a Gemfile.lock creates a scan and enqueues the audit" do
    assert_difference -> { Scan.count }, 1 do
      assert_enqueued_with(job: AuditManifestJob) do
        post scans_path, params: { manifest: upload("Gemfile.lock", "GEM\n") }
      end
    end

    scan = Scan.recent.first
    assert_equal "gemfile", scan.file_type
    assert_equal "pending", scan.status
    assert_redirected_to root_path(scan_id: scan.id)
  end

  test "uploading a package.json is detected as the npm ecosystem" do
    post scans_path, params: { manifest: upload("package.json", "{}") }
    assert_equal "package_json", Scan.recent.first.file_type
  end

  test "a missing file redirects back with an alert and creates nothing" do
    assert_no_difference -> { Scan.count } do
      post scans_path, params: {}
    end
    assert_redirected_to root_path
    assert_match(/Please choose a supported manifest/, flash[:alert])
  end

  test "a non-file manifest param is rejected gracefully without raising" do
    assert_no_difference -> { Scan.count } do
      post scans_path, params: { manifest: "not-a-file-object" }
    end
    assert_redirected_to root_path
    assert_match(/Please choose a supported manifest/, flash[:alert])
  end

  test "binary files containing null bytes are rejected" do
    assert_no_difference -> { Scan.count } do
      post scans_path, params: { manifest: upload("Gemfile.lock", "ELF\x00\x01\x02binary") }
    end
    assert_redirected_to root_path
    assert_match(/Binary files are not supported/, flash[:alert])
  end

  test "an unsupported file is rejected without creating a scan" do
    assert_no_difference -> { Scan.count } do
      post scans_path, params: { manifest: upload("notes.txt", "hello") }
    end
    assert_redirected_to root_path
    assert_match(/Unsupported file/, flash[:alert])
  end

  test "show redirects to the dashboard for HTML and returns status JSON for polling" do
    scan = create_scan
    get scan_path(scan)
    assert_redirected_to root_path(scan_id: scan.id)

    get scan_path(scan, format: :json)
    assert_response :success
    body = JSON.parse(response.body)
    assert_equal "completed", body["status"]
    assert_equal false, body["in_progress"]
  end
end
