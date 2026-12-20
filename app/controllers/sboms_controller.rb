# Streams a CycloneDX SBOM (Software Bill of Materials) for a scan's third-party
# packages. NIS2 supply-chain evidence: the full component inventory plus the
# known vulnerabilities affecting it, in the OWASP CycloneDX JSON format.
class SbomsController < ApplicationController
  # GET /scans/:id/sbom  → application/vnd.cyclonedx+json
  def show
    scan = Scan.find(params[:id])
    unless scan.completed?
      render plain: "SBOM is only available for completed scans.", status: :unprocessable_entity
      return
    end

    sbom = SbomGenerator.new(scan)

    send_data sbom.to_json,
      filename: sbom.filename,
      type: "application/vnd.cyclonedx+json",
      disposition: "attachment"
  end
end
