require "test_helper"

# These tests never hit the network: the private #post is stubbed with canned
# OSV.dev JSON so we exercise the parsing/mapping logic deterministically.
class OsvClientTest < ActiveSupport::TestCase
  test "raises for an unsupported ecosystem" do
    assert_raises(OsvClient::Error) { OsvClient.new("cargo") }
  end

  test "maps an OSV vuln into our advisory shape" do
    client = OsvClient.new("rubygems")
    osv_response = {
      "vulns" => [ {
        "id" => "GHSA-xxxx",
        "summary" => "ReDoS in nokogiri",
        "aliases" => [ "CVE-2022-23437" ],
        "database_specific" => { "severity" => "HIGH" },
        "affected" => [ {
          "package" => { "ecosystem" => "RubyGems", "name" => "nokogiri" },
          "ranges" => [ { "events" => [ { "introduced" => "0" }, { "fixed" => "1.13.10" } ] } ]
        } ]
      } ]
    }

    advisories = client.stub(:post, osv_response) do
      client.advisories_for("nokogiri", "1.13.0")
    end

    assert_equal 1, advisories.size
    adv = advisories.first
    assert_equal "high", adv[:severity]
    assert_equal "CVE-2022-23437", adv[:cve_id]
    assert_equal "1.13.10", adv[:patched_version]
    assert_equal "ReDoS in nokogiri", adv[:description]
  end

  test "returns no advisories when OSV reports none" do
    client = OsvClient.new("npm")
    advisories = client.stub(:post, { "vulns" => [] }) do
      client.advisories_for("left-pad", "1.0.0")
    end
    assert_empty advisories
  end

  test "skips the lookup entirely for an unparseable version" do
    client = OsvClient.new("npm")
    # If #post were called the stub would raise, proving we short-circuit first.
    client.stub(:post, ->(*) { flunk "should not query OSV for a blank version" }) do
      assert_empty client.advisories_for("left-pad", nil)
    end
  end

  test "falls back to the OSV id when there is no CVE alias" do
    client = OsvClient.new("npm")
    response = { "vulns" => [ { "id" => "GHSA-only", "summary" => "x", "aliases" => [ "GHSA-only" ] } ] }
    adv = client.stub(:post, response) { client.advisories_for("pkg", "1.0.0") }.first
    assert_equal "GHSA-only", adv[:cve_id]
  end

  test "maps MODERATE severity to medium" do
    client = OsvClient.new("npm")
    response = { "vulns" => [ { "id" => "x", "database_specific" => { "severity" => "MODERATE" } } ] }
    adv = client.stub(:post, response) { client.advisories_for("pkg", "1.0.0") }.first
    assert_equal "medium", adv[:severity]
  end

  test "normalize_version strips operators and preserves 4-part Ruby versions" do
    client = OsvClient.new("npm")
    assert_equal "4.17.21", client.send(:normalize_version, "^4.17.21")
    assert_equal "1.2.3", client.send(:normalize_version, "v1.2.3")
    assert_equal "2.0", client.send(:normalize_version, ">= 2.0")
    assert_equal "7.0.4.3", client.send(:normalize_version, "7.0.4.3")
    assert_equal "8.1.4.1", client.send(:normalize_version, "8.1.4.1")
    assert_nil client.send(:normalize_version, nil)
    assert_nil client.send(:normalize_version, "latest")
  end

  test "derives severity from CVSS v3 vector when database_specific.severity is absent" do
    client = OsvClient.new("rubygems")
    response = {
      "vulns" => [ {
        "id" => "OSV-CVSS-CRIT",
        "severity" => [ { "type" => "CVSS_V3", "score" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } ]
      } ]
    }
    adv = client.stub(:post, response) { client.advisories_for("pkg", "1.0.0") }.first
    assert_equal "critical", adv[:severity]
  end

  test "advisories_for_batch chunks queries, fetches unique vuln details, and caches results" do
    memory_cache = ActiveSupport::Cache::MemoryStore.new
    client = OsvClient.new("rubygems", cache: memory_cache)
    deps = [
      { name: "nokogiri", version: "1.13.0" },
      { name: "rack", version: "3.0.0" }
    ]

    batch_calls = 0
    detail_calls = 0
    batch_resp = {
      "results" => [
        { "vulns" => [ { "id" => "GHSA-1" } ] },
        { "vulns" => [] }
      ]
    }
    vuln_detail = {
      "id" => "GHSA-1",
      "aliases" => [ "CVE-2022-23437" ],
      "summary" => "Nokogiri DoS",
      "database_specific" => { "severity" => "HIGH" },
      "affected" => [ {
        "package" => { "ecosystem" => "RubyGems", "name" => "nokogiri" },
        "ranges" => [ { "events" => [ { "fixed" => "1.13.10" } ] } ]
      } ]
    }

    res = client.stub(:post, ->(_payload, **_kw) { batch_calls += 1; batch_resp }) do
      client.stub(:get, ->(_uri) { detail_calls += 1; vuln_detail }) do
        first  = client.advisories_for_batch(deps)
        second = client.advisories_for_batch(deps) # should hit cache completely
        [ first, second ]
      end
    end

    assert_equal 1, batch_calls, "expected single querybatch call with cache hit on second run"
    assert_equal 1, detail_calls, "expected single detail fetch for GHSA-1"
    assert_equal "CVE-2022-23437", res.first[[ "nokogiri", "1.13.0" ]].first[:cve_id]
    assert_empty res.first[[ "rack", "3.0.0" ]]
    assert_equal res.first, res.last
  end

  test "pick_fixed recommends the lowest fix above the installed version" do
    client = OsvClient.new("rubygems")
    # Two release branches fix the issue; installed 6.0 → recommend 6.1.7.3, not 7.x.
    chosen = client.send(:pick_fixed, [ "7.0.4.3", "6.1.7.3" ], "6.0.0")
    assert_equal "6.1.7.3", chosen
  end

  test "pick_fixed falls back to the highest fix when none is above current" do
    client = OsvClient.new("rubygems")
    chosen = client.send(:pick_fixed, [ "1.0.0", "2.0.0" ], "9.9.9")
    assert_equal "2.0.0", chosen
  end
end
