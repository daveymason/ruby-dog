require "test_helper"

class ScanRunnerTest < ActiveSupport::TestCase
  test "create_scan! persists a valid lockfile" do
    scan = ScanRunner.create_scan!(
      filename: "Gemfile.lock",
      raw: "GEM\n  specs:\n    rack (3.0.0)\n",
      project_name: "Core API"
    )

    assert scan.persisted?
    assert_equal "gemfile", scan.file_type
    assert_equal "Gemfile.lock", scan.filename
    assert_equal "Core API", scan.project.name
  end

  test "create_scan! rejects unsupported files with unprocessable_entity status" do
    error = assert_raises(ScanRunner::ValidationError) do
      ScanRunner.create_scan!(filename: "notes.txt", raw: "hello")
    end

    assert_equal :unprocessable_entity, error.status
    assert_match(/Unsupported file/, error.message)
  end

  test "create_scan! rejects binary payloads containing null bytes" do
    error = assert_raises(ScanRunner::ValidationError) do
      ScanRunner.create_scan!(filename: "Gemfile.lock", raw: "ELF\x00binary")
    end

    assert_equal :unprocessable_entity, error.status
    assert_match(/Binary files are not supported/, error.message)
  end

  test "create_scan! rejects oversized payloads with content_too_large status" do
    oversized = "a" * (ScanRunner::MAX_UPLOAD_BYTES + 1)
    error = assert_raises(ScanRunner::ValidationError) do
      ScanRunner.create_scan!(filename: "Gemfile.lock", raw: oversized)
    end

    assert_equal :content_too_large, error.status
  end

  test "summary includes gate decision and optional detail collections" do
    scan = create_scan
    compact = ScanRunner.summary(scan, include_details: false)
    detailed = ScanRunner.summary(scan, urls: { sbom: "/sbom", sarif: "/sarif", gitlab: "/gitlab" })

    assert_equal scan.id, compact[:id]
    assert_nil compact[:vulnerabilities]
    assert_equal "/sbom", detailed[:sbom_url]
    assert_kind_of Array, detailed[:vulnerabilities]
    assert_kind_of Array, detailed[:top_upgrades]
  end
end
