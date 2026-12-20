# ExportsController
# -----------------
# Serves OASIS SARIF v2.1.0 and GitLab Dependency Scanning JSON downloads from
# the web dashboard.
class ExportsController < ApplicationController
  def sarif
    scan = Scan.includes(:vulnerabilities).find(params[:id])
    unless scan.completed?
      redirect_to dashboards_path(scan_id: scan.id), alert: "SARIF export is only available for completed scans."
      return
    end

    exporter = SarifExporter.new(scan)
    send_data exporter.to_json,
              filename:    exporter.filename,
              type:        "application/sarif+json; charset=utf-8",
              disposition: "attachment"
  end

  def gitlab
    scan = Scan.includes(:vulnerabilities).find(params[:id])
    unless scan.completed?
      redirect_to dashboards_path(scan_id: scan.id), alert: "GitLab export is only available for completed scans."
      return
    end

    exporter = GitlabExporter.new(scan)
    send_data exporter.to_json,
              filename:    exporter.filename,
              type:        "application/json; charset=utf-8",
              disposition: "attachment"
  end
end
