require "test_helper"

class KevClientTest < ActiveSupport::TestCase
  test "matches known exploited CVEs case-insensitively and rejects non-CVE IDs" do
    KevClient.stub(:catalog, Set.new([ "CVE-2021-44228" ])) do
      assert KevClient.known_exploited?("cve-2021-44228")
      assert KevClient.known_exploited?("CVE-2021-44228")
      refute KevClient.known_exploited?("CVE-2099-00001")
      refute KevClient.known_exploited?("GHSA-xxxx-yyyy")
      refute KevClient.known_exploited?(nil)
    end
  end
end
