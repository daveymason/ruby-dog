# Updates CycloneDX VEX triage state, justification, and reviewer notes for a
# vulnerability with non-repudiation (triaged_by, triaged_at, immutable AuditEvent).
class VulnerabilitiesController < ApplicationController
  before_action :require_write_access!, only: :update

  def update
    vuln = Vulnerability.find(params[:id])
    previous_status = vuln.vex_status

    if vuln.update(vex_params.merge(triaged_by: current_actor, triaged_at: Time.current))
      AuditEvent.record!(
        action:     "vex.updated",
        actor:      current_actor,
        actor_role: current_role,
        target:     vuln,
        summary:    "VEX triage for #{vuln.package_name} (#{vuln.cve_id}): #{previous_status} -> #{vuln.vex_status}",
        metadata:   {
          previous_status: previous_status,
          new_status:      vuln.vex_status,
          justification:   vuln.vex_justification,
          notes:           vuln.vex_notes
        }.compact
      )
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
