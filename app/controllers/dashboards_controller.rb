class DashboardsController < ApplicationController
  VALID_TABS = %w[vuln remediation compliance].freeze

  # The single-page dashboard. Shows the requested scan (?scan_id=) or the most
  # recent one, preserves active tab (?tab=), and lists recent scans for quick
  # history navigation.
  def index
    @recent_scans = Scan.includes(:project).recent.limit(15)
    @scan =
      if params[:scan_id].present?
        Scan.includes(:project).find_by(id: params[:scan_id])
      else
        @recent_scans.first
      end

    @active_tab = VALID_TABS.include?(params[:tab].to_s) ? params[:tab].to_s : "vuln"
    @vulnerabilities = @scan ? @scan.vulnerabilities.by_severity : []
  end
end
