require "test_helper"

class Nis2MappingTest < ActiveSupport::TestCase
  test "baseline supply-chain/vulnerability articles always apply" do
    ids = Nis2Mapping.for_severities([]).map(&:id)
    assert_includes ids, "Article 21(2)(d)" # supply chain
    assert_includes ids, "Article 21(2)(e)" # vulnerability handling
    assert_includes ids, "Article 21(2)(a)" # risk analysis
  end

  test "reporting obligation (Article 23) is excluded with no high/critical findings" do
    ids = Nis2Mapping.for_severities(%w[low medium]).map(&:id)
    assert_not_includes ids, "Article 23"
  end

  test "reporting obligation is added when a critical or high finding exists" do
    assert_includes Nis2Mapping.for_severities(%w[low high]).map(&:id), "Article 23"
    assert_includes Nis2Mapping.for_severities(%w[critical]).map(&:id), "Article 23"
  end

  test "every article carries an id, clause, and relevance" do
    Nis2Mapping::ARTICLES.each do |article|
      assert article.id.present?
      assert article.clause.present?
      assert article.relevance.present?
    end
  end

  test "for_scan derives severities from the scan's vulnerabilities" do
    scan = create_scan
    create_vulnerability(scan, severity: "critical", cve_id: "C1")
    assert_includes Nis2Mapping.for_scan(scan).map(&:id), "Article 23"
  end
end
