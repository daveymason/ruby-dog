require "test_helper"

class CraMappingTest < ActiveSupport::TestCase
  test "returns baseline CRA clauses for clean or low-severity scans" do
    ids = CraMapping.for_severities([ "low" ]).map(&:id)
    assert_includes ids, "Annex I, Part II (1)"
    assert_includes ids, "Annex I, Part II (2)"
    refute_includes ids, "Article 14(1)–(3)"
  end

  test "adds Article 14 24h/72h reporting for high/critical or CISA KEV findings" do
    assert_includes CraMapping.for_severities([ "high" ]).map(&:id), "Article 14(1)–(3)"
    assert_includes CraMapping.for_severities([ "low" ], has_kev: true).map(&:id), "Article 14(1)–(3)"
  end
end
