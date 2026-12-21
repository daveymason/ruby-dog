require "test_helper"
require "json"

class SbomsControllerTest < ActionDispatch::IntegrationTest
  GEMFILE_LOCK = <<~LOCK
    GEM
      remote: https://rubygems.org/
      specs:
        rack (3.0.0)

    PLATFORMS
      ruby

    DEPENDENCIES
      rack
  LOCK

  test "downloads a CycloneDX SBOM as a JSON attachment" do
    scan = create_scan(file_type: "gemfile", filename: "Gemfile.lock", raw_content: GEMFILE_LOCK)

    get scan_sbom_path(scan)

    assert_response :success
    assert_equal "application/vnd.cyclonedx+json", response.media_type
    assert_match(/attachment/, response.headers["Content-Disposition"])
    assert_match(/the-guardian-sbom-gemfile-lock\.cdx\.json/, response.headers["Content-Disposition"])

    body = JSON.parse(response.body)
    assert_equal "CycloneDX", body["bomFormat"]
    assert_includes body["components"].map { |c| c["purl"] }, "pkg:gem/rack@3.0.0"
  end

  test "returns 422 for an incomplete scan" do
    scan = create_scan(status: "failed", file_type: "package_json", raw_content: "not-json")
    get scan_sbom_path(scan)
    assert_response :unprocessable_entity
  end

  test "returns 404 for an unknown scan" do
    get scan_sbom_path(999_999)
    assert_response :not_found
  end
end
