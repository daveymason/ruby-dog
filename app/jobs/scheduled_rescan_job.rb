require "net/http"
require "json"
require "ipaddr"
require "resolv"

# ScheduledRescanJob
# ------------------
# Re-audits the latest manifest of every project with `rescan_enabled: true`.
# When newly disclosed CVEs appear compared to the prior scan, posts a JSON
# notification to the project's configured webhook_url (if set).
class ScheduledRescanJob < ApplicationJob
  queue_as :default

  BLOCKED_RANGES = [
    IPAddr.new("127.0.0.0/8"),
    IPAddr.new("10.0.0.0/8"),
    IPAddr.new("172.16.0.0/12"),
    IPAddr.new("192.168.0.0/16"),
    IPAddr.new("169.254.0.0/16"), # Cloud instance metadata (AWS/GCP/Azure)
    IPAddr.new("0.0.0.0/8"),
    IPAddr.new("::1/128"),
    IPAddr.new("fc00::/7"),
    IPAddr.new("fe80::/10")
  ].freeze

  def perform(project_id = nil)
    scope = project_id ? Project.where(id: project_id) : Project.rescan_active
    scope.find_each { |project| rescan_project(project) }
  end

  private

  def rescan_project(project)
    previous = project.latest_completed_scan
    return unless previous && previous.raw_content.present?

    fresh = project.scans.create!(
      status:      "pending",
      file_type:   previous.file_type,
      filename:    previous.filename,
      raw_content: previous.raw_content
    )

    AuditManifestJob.perform_now(fresh.id)
    fresh.reload
    return unless fresh.completed?

    diff = ScanDiff.new(fresh, previous)
    new_vulns = diff.new_vulnerabilities
    return if new_vulns.empty? || project.webhook_url.blank?

    notify_webhook(project, fresh, new_vulns)
  end

  def notify_webhook(project, scan, new_vulns)
    uri = URI.parse(project.webhook_url)
    return unless %w[http https].include?(uri.scheme) && uri.host.present?

    resolved_ip = resolve_allowed_ip(uri.host)
    return unless resolved_ip

    payload = {
      text: "🛡️ The Guardian detected #{new_vulns.size} new CVE(s) in #{project.name} (#{scan.filename})",
      project: project.name,
      scan_id: scan.id,
      new_vulnerabilities: new_vulns.map do |v|
        { package: v.package_name, cve_id: v.cve_id, severity: v.severity, kev: v.kev?, fixed_version: v.fixed_version }
      end
    }

    http = Net::HTTP.new(uri.host, uri.port)
    http.ipaddr = resolved_ip
    http.use_ssl = uri.scheme == "https"
    http.open_timeout = 5
    http.read_timeout = 10

    request = Net::HTTP::Post.new(uri)
    request["Content-Type"] = "application/json"
    request.body = payload.to_json
    http.request(request)
  rescue StandardError => e
    Rails.logger.warn("[ScheduledRescanJob] Webhook failed for project=#{project.id}: #{e.message}")
  end

  # SSRF + DNS-rebinding defense: resolve the host once, reject any loopback,
  # RFC1918, or link-local/metadata IP (unless GUARDIAN_ALLOW_PRIVATE_WEBHOOKS=true),
  # and return the validated IP to pin directly on Net::HTTP#ipaddr.
  def resolve_allowed_ip(host)
    addrs = Resolv.getaddresses(host)
    return nil if addrs.empty?

    allow_private = (ENV["GUARDIAN_ALLOW_PRIVATE_WEBHOOKS"] || ENV["RUBY_DOG_ALLOW_PRIVATE_WEBHOOKS"] || ENV["GUARDRAIL_ALLOW_PRIVATE_WEBHOOKS"]) == "true"
    return addrs.first if allow_private

    safe = addrs.all? do |addr|
      ip = IPAddr.new(addr)
      BLOCKED_RANGES.none? { |range| range.include?(ip) }
    end
    safe ? addrs.first : nil
  rescue Resolv::ResolvError, IPAddr::InvalidAddressError
    nil
  end

  def allowed_webhook_host?(host)
    resolve_allowed_ip(host).present?
  end
end
