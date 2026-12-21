require "test_helper"

class ReportsControllerTest < ActionDispatch::IntegrationTest
  setup { @scan = create_scan }

  test "renders a downloadable PDF for a vulnerability" do
    vuln = create_vulnerability(@scan)
    get vulnerability_report_path(vuln)

    assert_response :success
    assert_equal "application/pdf", response.media_type
    assert_match(/attachment/, response.headers["Content-Disposition"])
    assert_match(/the-guardian-nokogiri/, response.headers["Content-Disposition"])
    refute_match(/-pdf\.pdf/, response.headers["Content-Disposition"])
    assert response.body.start_with?("%PDF"), "expected a PDF payload"
  end

  test "PDF generation survives smart punctuation / unicode in the description" do
    vuln = create_vulnerability(@scan, description: "ReDoS — “crafted” input … 🐛 émoji")
    assert_nothing_raised do
      get vulnerability_report_path(vuln)
    end
    assert_response :success
  end

  test "renders a full-scan Executive Compliance Audit PDF" do
    create_vulnerability(@scan, severity: "critical", kev: true, cve_id: "CVE-2026-99999")
    get scan_report_path(@scan)

    assert_response :success
    assert_equal "application/pdf", response.media_type
    assert_match(/the-guardian-audit-/, response.headers["Content-Disposition"])
    assert response.body.start_with?("%PDF")
  end
end
