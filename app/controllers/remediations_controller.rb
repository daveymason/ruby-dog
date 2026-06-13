# Kicks off AI remediation generation (roadmap item #1). Each action just
# enqueues background work and redirects back to the dashboard, which polls for
# results via its auto-refresh.
class RemediationsController < ApplicationController
  # POST /vulnerabilities/:id/remediate
  def vulnerability
    vuln = Vulnerability.find(params[:id])
    enqueue(vuln)
    redirect_to root_path(scan_id: vuln.scan_id), notice: "🤖 Generating remediation for #{vuln.package_name}…"
  end

  # POST /scans/:id/remediate_all
  def scan
    scan = Scan.find(params[:id])
    pending = scan.vulnerabilities.where.not(remediation_status: %w[pending processing])
    pending.find_each { |vuln| enqueue(vuln) }
    redirect_to root_path(scan_id: scan.id), notice: "🤖 Generating remediations for #{pending.size} findings…"
  end

  # POST /scans/:id/remediate_selected  (checkbox bulk action)
  def selected
    scan = Scan.find(params[:id])
    ids  = Array(params[:vulnerability_ids]).reject(&:blank?)
    chosen = scan.vulnerabilities.where(id: ids).where.not(remediation_status: %w[pending processing])

    if chosen.empty?
      redirect_to root_path(scan_id: scan.id), alert: "Select at least one finding to remediate."
    else
      chosen.find_each { |vuln| enqueue(vuln) }
      redirect_to root_path(scan_id: scan.id), notice: "🤖 Generating remediations for #{chosen.size} selected findings…"
    end
  end

  private

  def enqueue(vuln)
    vuln.update!(remediation_status: "pending")
    GenerateRemediationJob.perform_later(vuln.id)
  end
end
