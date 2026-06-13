class DashboardsController < ApplicationController
  # The single-page dashboard. Shows the requested scan (?scan_id=) or the most
  # recent one, so the right-hand report reflects the latest upload.
  def index
    @scan =
      if params[:scan_id].present?
        Scan.find_by(id: params[:scan_id])
      else
        Scan.recent.first
      end

    @vulnerabilities = @scan ? @scan.vulnerabilities.by_severity : []
  end
end
