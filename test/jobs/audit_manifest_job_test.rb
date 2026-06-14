require "test_helper"

class AuditManifestJobTest < ActiveSupport::TestCase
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

    BUNDLED WITH
       2.4.0
  LOCK

  PACKAGE_JSON = {
    "dependencies" => { "lodash" => "4.17.11" },
    "devDependencies" => { "left-pad" => "1.0.0" }
  }.to_json

  # A stand-in OSV client that always fails, forcing the offline fallback path.
  class FailingOsv
    def initialize(*) = nil
    def advisories_for(*) = raise(OsvClient::Error, "offline in tests")
  end

  test "parses a Gemfile.lock into name/version/ecosystem rows" do
    deps = AuditManifestJob.new.send(:parse_gemfile_lock, GEMFILE_LOCK)
    names = deps.map { |d| d[:name] }
    assert_includes names, "nokogiri"
    assert_includes names, "rack"
    assert deps.all? { |d| d[:ecosystem] == "rubygems" }
    assert_equal "1.13.0", deps.find { |d| d[:name] == "nokogiri" }[:version]
  end

  test "parses package.json merging dependencies and devDependencies" do
    deps = AuditManifestJob.new.send(:parse_package_json, PACKAGE_JSON)
    names = deps.map { |d| d[:name] }
    assert_equal %w[left-pad lodash].sort, names.sort
    assert deps.all? { |d| d[:ecosystem] == "npm" }
  end

  test "records vulnerabilities and completes the scan (offline fallback)" do
    scan = create_scan(status: "pending", file_type: "gemfile", raw_content: GEMFILE_LOCK)

    OsvClient.stub(:new, ->(*) { FailingOsv.new }) do
      AuditManifestJob.new.perform(scan.id)
    end

    scan.reload
    assert scan.completed?
    assert_equal 2, scan.total_dependencies
    # nokogiri 1.13.0 is vulnerable; rack 3.0.0 is clean in the offline table.
    assert_equal [ "nokogiri" ], scan.vulnerabilities.pluck(:package_name)
    assert_equal "CVE-2022-23437", scan.vulnerabilities.first.cve_id
  end

  test "a clean manifest completes with no vulnerabilities" do
    clean_lock = GEMFILE_LOCK.sub("nokogiri (1.13.0)", "nokogiri (1.15.0)")
    scan = create_scan(status: "pending", file_type: "gemfile", raw_content: clean_lock)

    OsvClient.stub(:new, ->(*) { FailingOsv.new }) do
      AuditManifestJob.new.perform(scan.id)
    end

    assert scan.reload.completed?
    assert_equal 0, scan.vulnerabilities.count
  end

  test "an unsupported file type fails the scan instead of raising" do
    scan = create_scan(status: "pending", file_type: nil, raw_content: "{}")

    assert_nothing_raised do
      AuditManifestJob.new.perform(scan.id)
    end

    scan.reload
    assert scan.failed?
    assert_match(/Unsupported file_type/, scan.error_message)
  end
end
