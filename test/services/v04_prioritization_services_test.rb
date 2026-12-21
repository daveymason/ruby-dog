require "test_helper"
require "tmpdir"

class V04PrioritizationServicesTest < ActiveSupport::TestCase
  test "PriorityScorer ranks KEV + EPSS + fixable critical highest and groups top_upgrades" do
    kev_score = PriorityScorer.score(severity: "critical", kev: true, epss_score: 0.9, fixed_version: "7.1.3")
    assert_equal 970, kev_score

    low_score = PriorityScorer.score(severity: "low", kev: false, epss_score: 0.0, fixed_version: nil)
    assert_equal 25, low_score

    scan = Scan.create!(status: "completed", file_type: "gemfile", filename: "Gemfile.lock", total_dependencies: 2)
    scan.vulnerabilities.create!(package_name: "rails", current_version: "7.0.0", fixed_version: "7.0.8", severity: "critical", cve_id: "CVE-2024-0001", kev: true, epss_score: 0.85, description: "RCE")
    scan.vulnerabilities.create!(package_name: "rails", current_version: "7.0.0", fixed_version: "7.0.9", severity: "high", cve_id: "CVE-2024-0002", kev: false, description: "XSS")
    scan.vulnerabilities.create!(package_name: "nokogiri", current_version: "1.14.0", fixed_version: "1.16.0", severity: "medium", cve_id: "CVE-2024-0003", vex_status: "not_affected", description: "Mitigated")

    top = PriorityScorer.top_upgrades(scan.vulnerabilities.reload, file_type: "gemfile")
    assert_equal 1, top.size
    assert_equal "rails", top.first.package_name
    assert_equal "7.0.9", top.first.target_version
    assert_equal 2, top.first.cve_count
    assert_equal 1, top.first.kev_count
    assert_includes top.first.command, "bundle update --conservative rails"
  end

  test "UpgradeCommandBuilder supports all ecosystems and rejects unsafe shell characters" do
    assert_equal "npm install lodash@4.17.21", UpgradeCommandBuilder.for(file_type: "package_lock", package_name: "lodash", fixed_version: "4.17.21")
    assert_equal "go get golang.org/x/net@v0.23.0 && go mod tidy", UpgradeCommandBuilder.for(file_type: "go_mod", package_name: "golang.org/x/net", fixed_version: "0.23.0")
    assert_equal "cargo update -p openssl --precise 0.10.64", UpgradeCommandBuilder.for(file_type: "cargo_lock", package_name: "openssl", fixed_version: "0.10.64")
    assert_nil UpgradeCommandBuilder.for(file_type: "gemfile", package_name: "rails; rm -rf /", fixed_version: "7.1.0")
  end

  test "CiGateEvaluator evaluates KEV, severity threshold, and VEX exclusions" do
    scan = Scan.create!(status: "completed", file_type: "gemfile", filename: "Gemfile.lock", total_dependencies: 1)
    vuln = scan.vulnerabilities.create!(package_name: "rack", current_version: "2.2.0", fixed_version: "2.2.9", severity: "high", cve_id: "CVE-2024-1111", kev: true, description: "High KEV")

    res = CiGateEvaluator.new(scan, fail_on_kev: true, fail_on_severity: "high").evaluate
    assert_not res.passed
    assert_equal 2, res.reasons.size

    vuln.update!(vex_status: "not_affected")
    res_ignored = CiGateEvaluator.new(scan.reload, fail_on_kev: true, fail_on_severity: "high", ignore_vex_not_affected: true).evaluate
    assert res_ignored.passed
  end

  test "SarifExporter and GitlabExporter emit valid schemas" do
    scan = Scan.create!(status: "completed", file_type: "package_lock", filename: "package-lock.json", total_dependencies: 1)
    scan.vulnerabilities.create!(package_name: "lodash", current_version: "4.17.11", fixed_version: "4.17.21", severity: "high", cve_id: "CVE-2021-23337", kev: false, epss_score: 0.42, description: "Command injection")

    sarif = JSON.parse(SarifExporter.new(scan).to_json)
    assert_equal "2.1.0", sarif["version"]
    assert_equal "The Guardian", sarif["runs"].first["tool"]["driver"]["name"]
    assert_equal "CVE-2021-23337", sarif["runs"].first["results"].first["ruleId"]

    gitlab = JSON.parse(GitlabExporter.new(scan).to_json)
    assert_equal "15.0.7", gitlab["version"]
    assert_equal "dependency_scanning", gitlab["scan"]["type"]
    assert_equal "High", gitlab["vulnerabilities"].first["severity"]
  end

  test "LocalOsvClient matches air-gapped mirrored advisories by version range" do
    Dir.mktmpdir do |dir|
      index = {
        "ecosystem" => "rubygems",
        "synced_at" => Time.current.utc.iso8601,
        "packages" => {
          "actionpack" => [
            { "cve_id" => "CVE-2025-9999", "severity" => "critical", "introduced" => "7.0.0", "fixed" => "7.1.5", "description" => "Test air-gap CVE" }
          ]
        }
      }
      File.write(File.join(dir, "rubygems.json"), JSON.generate(index))

      prev = ENV["GUARDIAN_OSV_MIRROR_DIR"]
      ENV["GUARDIAN_OSV_MIRROR_DIR"] = dir
      begin
        client = LocalOsvClient.new("rubygems")
        assert client.available?
        hits = client.advisories_for("actionpack", "7.1.2")
        assert_equal 1, hits.size
        assert_equal "CVE-2025-9999", hits.first[:cve_id]
        assert_empty client.advisories_for("actionpack", "7.1.5")
      ensure
        ENV["GUARDIAN_OSV_MIRROR_DIR"] = prev
      end
    end
  end

  test "ManifestParser extracts SPDX license from package-lock.json and SbomGenerator includes it" do
    lock = JSON.generate({
      lockfileVersion: 3,
      packages: {
        "" => { name: "app", version: "1.0.0" },
        "node_modules/lodash" => { version: "4.17.21", license: "MIT" }
      }
    })
    deps = ManifestParser.new("package_lock", lock).dependencies
    assert_equal "MIT", deps.first[:license]

    scan = Scan.create!(status: "completed", file_type: "package_lock", filename: "package-lock.json", raw_content: lock, total_dependencies: 1)
    scan.dependencies.create!(name: "lodash", version: "4.17.21", ecosystem: "npm", license: "MIT")
    sbom = SbomGenerator.new(scan).as_json
    assert_equal "MIT", sbom[:components].first[:licenses].first[:license][:id]
  end
end
