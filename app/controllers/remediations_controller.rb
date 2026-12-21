# Kicks off AI remediation generation (roadmap item #1). Each action just
# enqueues background work and redirects back to the dashboard, which polls for
# results via its auto-refresh.
class RemediationsController < ApplicationController
  MAX_BULK_REMEDIATIONS = (ENV["GUARDIAN_MAX_BULK_REMEDIATIONS"] || ENV["RUBY_DOG_MAX_BULK_REMEDIATIONS"] || ENV["GUARDRAIL_MAX_BULK_REMEDIATIONS"] || 25).to_i

  before_action :require_write_access!

  rate_limit to: 20, within: 1.minute,
             with: -> { redirect_to root_path, alert: "Remediation rate limit reached. Please wait a minute." }

  # POST /vulnerabilities/:id/remediate
  def vulnerability
    vuln = Vulnerability.find(params[:id])
    if vuln.remediation_in_progress?
      redirect_to root_path(scan_id: vuln.scan_id), notice: "⏳ Remediation for #{vuln.package_name} is already generating."
      return
    end

    enqueue(vuln)
    redirect_to root_path(scan_id: vuln.scan_id), notice: "🤖 Generating remediation for #{vuln.package_name}…"
  end

  # POST /scans/:id/remediate_all
  def scan
    scan = Scan.find(params[:id])
    pending = scan.vulnerabilities
                  .where.not(remediation_status: %w[pending processing])
                  .by_severity
                  .limit(MAX_BULK_REMEDIATIONS)
    count = 0
    pending.each do |vuln|
      enqueue(vuln)
      count += 1
    end
    redirect_to root_path(scan_id: scan.id), notice: "🤖 Generating remediations for #{count} findings…"
  end

  # POST /scans/:id/remediate_selected  (checkbox bulk action)
  def selected
    scan = Scan.find(params[:id])
    ids  = Array(params[:vulnerability_ids]).reject(&:blank?).first(MAX_BULK_REMEDIATIONS)
    chosen = scan.vulnerabilities
                 .where(id: ids)
                 .where.not(remediation_status: %w[pending processing])

    count = 0
    chosen.each do |vuln|
      enqueue(vuln)
      count += 1
    end

    if count.zero?
      redirect_to root_path(scan_id: scan.id), alert: "Select at least one finding to remediate."
    else
      redirect_to root_path(scan_id: scan.id), notice: "🤖 Generating remediations for #{count} selected findings…"
    end
  end

  private

  def enqueue(vuln)
    vuln.update!(remediation_status: "pending")
    GenerateRemediationJob.perform_later(vuln.id)
  end
end
