require "test_helper"

class AdvisoryClientTest < ActiveSupport::TestCase
  test "flags a version below the patched release" do
    advisories = AdvisoryClient.new("rubygems").advisories_for("nokogiri", "1.13.0")
    assert_equal 1, advisories.size
    assert_equal "CVE-2022-23437", advisories.first[:cve_id]
    assert_equal "high", advisories.first[:severity]
  end

  test "considers a version at or above the patched release clean" do
    assert_empty AdvisoryClient.new("rubygems").advisories_for("nokogiri", "1.13.10")
    assert_empty AdvisoryClient.new("rubygems").advisories_for("nokogiri", "1.15.0")
  end

  test "matches package names case-insensitively" do
    assert_equal 1, AdvisoryClient.new("npm").advisories_for("LoDaSh", "4.17.20").size
  end

  test "isolates ecosystems so an npm name doesn't match a rubygems table" do
    assert_empty AdvisoryClient.new("rubygems").advisories_for("lodash", "4.0.0")
  end

  test "returns every applicable advisory for a package" do
    # lodash has two advisories; 4.17.11 is below both patched versions (4.17.12 and 4.17.21).
    cves = AdvisoryClient.new("npm").advisories_for("lodash", "4.17.11").map { |a| a[:cve_id] }
    assert_includes cves, "CVE-2021-23337"
    assert_includes cves, "CVE-2019-10744"
  end

  test "strips npm range operators before comparing" do
    assert_equal 1, AdvisoryClient.new("npm").advisories_for("express", "^4.16.0").size
  end

  test "treats an unparseable version as vulnerable so it surfaces for review" do
    assert_equal 1, AdvisoryClient.new("npm").advisories_for("minimist", "not-a-version").size
  end

  test "preserves 4-part Ruby patch versions so patched Rails releases are not false positives" do
    assert_empty AdvisoryClient.new("rubygems").advisories_for("actionpack", "7.0.4.3")
    assert_equal 1, AdvisoryClient.new("rubygems").advisories_for("actionpack", "7.0.4.2").size
  end

  test "an unknown package returns no advisories" do
    assert_empty AdvisoryClient.new("rubygems").advisories_for("totally-made-up-gem", "1.0.0")
  end
end
