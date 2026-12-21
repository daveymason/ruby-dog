require "test_helper"
require "json"

class SbomGeneratorTest < ActiveSupport::TestCase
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

  setup do
    @scan = create_scan(file_type: "gemfile", filename: "Gemfile.lock", raw_content: GEMFILE_LOCK, total_dependencies: 2)
    create_vulnerability(@scan, package_name: "nokogiri", current_version: "1.13.0",
                                fixed_version: "1.13.10", severity: "high", cve_id: "CVE-2022-23437")
    @sbom = SbomGenerator.new(@scan).as_json
  end

  test "produces a valid CycloneDX 1.5 envelope" do
    assert_equal "CycloneDX", @sbom[:bomFormat]
    assert_equal "1.5", @sbom[:specVersion]
    assert_match(/\Aurn:uuid:/, @sbom[:serialNumber])
    assert_equal "The Guardian", @sbom.dig(:metadata, :tools, 0, :name)
  end

  test "lists every third-party package as a component with a purl" do
    purls = @sbom[:components].map { |c| c[:purl] }
    assert_includes purls, "pkg:gem/nokogiri@1.13.0"
    assert_includes purls, "pkg:gem/rack@3.0.0"
    assert @sbom[:components].all? { |c| c[:type] == "library" }
  end

  test "lists known vulnerabilities and links them to a real component" do
    vuln = @sbom[:vulnerabilities].first
    assert_equal "CVE-2022-23437", vuln[:id]
    assert_equal "high", vuln.dig(:ratings, 0, :severity)
    affected_ref = vuln.dig(:affects, 0, :ref)
    component_refs = @sbom[:components].map { |c| c[:"bom-ref"] }
    assert_includes component_refs, affected_ref, "vuln must affect an existing component"
    assert_match(/Upgrade nokogiri to 1\.13\.10/, vuln[:recommendation])
  end

  test "percent-encodes scoped npm package names in the purl" do
    npm = create_scan(file_type: "package_json", filename: "package.json",
                      raw_content: { "dependencies" => { "@babel/core" => "7.0.0" } }.to_json)
    purls = SbomGenerator.new(npm).as_json[:components].map { |c| c[:purl] }
    assert_includes purls, "pkg:npm/%40babel/core@7.0.0"
  end

  test "to_json emits parseable JSON and a sensible filename" do
    parsed = JSON.parse(SbomGenerator.new(@scan).to_json)
    assert_equal "CycloneDX", parsed["bomFormat"]
    assert_equal "the-guardian-sbom-gemfile-lock.cdx.json", SbomGenerator.new(@scan).filename
  end
end
