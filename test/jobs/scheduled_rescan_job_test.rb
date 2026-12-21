require "test_helper"

class ScheduledRescanJobTest < ActiveSupport::TestCase
  GEMFILE_LOCK = <<~LOCK
    GEM
      remote: https://rubygems.org/
      specs:
        nokogiri (1.13.0)

    PLATFORMS
      ruby

    DEPENDENCIES
      nokogiri
  LOCK

  class FailingOsv
    def initialize(*) = nil
    def advisories_for(*) = raise(OsvClient::Error, "offline")
    def advisories_for_batch(*) = raise(OsvClient::Error, "offline")
  end

  test "re-scans enabled project and invokes webhook when new CVEs are detected" do
    project = Project.create!(name: "Core App", webhook_url: "https://hooks.example.test/the-guardian")
    # Prior completed scan had 0 vulnerabilities recorded.
    create_scan(project: project, filename: "Gemfile.lock", file_type: "gemfile", raw_content: GEMFILE_LOCK)

    notified = []
    job = ScheduledRescanJob.new
    OsvClient.stub(:new, ->(*) { FailingOsv.new }) do
      job.stub(:notify_webhook, ->(proj, scan, vulns) { notified << [ proj.name, scan.id, vulns.map(&:cve_id) ] }) do
        job.perform(project.id)
      end
    end

    assert_equal 2, project.scans.count
    assert_equal 1, notified.size
    assert_equal "Core App", notified.first[0]
    assert_equal [ "CVE-2022-23437" ], notified.first[2]
  end

  test "blocks SSRF webhook targets pointing to loopback or cloud metadata IPs" do
    job = ScheduledRescanJob.new
    refute job.send(:allowed_webhook_host?, "127.0.0.1")
    refute job.send(:allowed_webhook_host?, "169.254.169.254")
    refute job.send(:allowed_webhook_host?, "10.0.0.5")
  end
end
