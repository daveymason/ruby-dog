# Updates CycloneDX VEX triage state, justification, and reviewer notes for a
# vulnerability so compliance reviewers and engineers document exploitability
# decisions once and export them directly in the CycloneDX 1.5 SBOM & Audit PDF.
class VulnerabilitiesController < ApplicationController
  def update
    vuln = Vulnerability.find(params[:id])
    if vuln.update(vex_params)
      redirect_to root_path(scan_id: vuln.scan_id, tab: "remediation"),
                  notice: "Updated VEX triage for #{vuln.package_name} (#{vuln.cve_id}) to #{vuln.vex_status.humanize}."
    else
      redirect_to root_path(scan_id: vuln.scan_id, tab: "remediation"),
                  alert: vuln.errors.full_messages.to_sentence
    end
  end

  private

  def vex_params
    params.require(:vulnerability).permit(:vex_status, :vex_justification, :vex_notes)
  end
end
