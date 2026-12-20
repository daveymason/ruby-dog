# ComplianceController
# --------------------
# Vanta-style Compliance Readiness Monitor: live EU NIS2 + EU CRA pass/fail
# controls, Patroller AI Agent/MCP SARIF ingestion, SLA policy editing,
# immutable Audit Trail timeline, and one-click Auditor Evidence ZIP download.
class ComplianceController < ApplicationController
  before_action :require_write_access!, only: [ :update_policy, :patroller_sarif ]

  def show
    @policy = CompliancePolicy.current
    @project = Project.find_by(id: params[:project_id]) if params[:project_id].present?
    @summary = ComplianceEvaluator.new(policy: @policy, project: @project).evaluate
    @projects = Project.order(:name)
    @patroller_reports = PatrollerReport.recent.limit(10)
    @audit_events = AuditEvent.recent.limit(30)
    @trust_reports = TrustReport.recent.limit(10)
  end

  def update_policy
    @policy = CompliancePolicy.current
    if @policy.update(policy_params)
      AuditEvent.record!(
        action:     "policy.updated",
        actor:      current_actor,
        actor_role: current_role,
        target:     @policy,
        summary:    "Updated compliance SLA policy (#{@policy.sbom_max_age_days}d SBOM, #{@policy.kev_sla_hours}h KEV, #{@policy.critical_sla_days}d Critical)"
      )
      redirect_to compliance_path, notice: "Compliance SLA policy updated."
    else
      redirect_to compliance_path, alert: @policy.errors.full_messages.to_sentence
    end
  end

  def patroller_sarif
    upload = params[:sarif]
    if upload.blank? || !upload.respond_to?(:read)
      redirect_to compliance_path, alert: "Choose a patroller.sarif file to upload."
      return
    end

    raw = upload.read(ScansController::MAX_UPLOAD_BYTES + 1).to_s
    if raw.bytesize > ScansController::MAX_UPLOAD_BYTES
      redirect_to compliance_path, alert: "SARIF file is too large."
      return
    end

    project = Project.find_by(id: params[:project_id]) if params[:project_id].present?
    report = PatrollerReport.ingest_sarif!(raw, project: project, source_name: upload.original_filename)

    AuditEvent.record!(
      action:     "patroller.ingested",
      actor:      current_actor,
      actor_role: current_role,
      target:     report,
      summary:    "Ingested Patroller SARIF (#{report.source_name}): #{report.total_findings} findings (#{report.critical_count} crit, #{report.high_count} high)"
    )

    redirect_to compliance_path(project_id: project&.id),
                notice: "Ingested Patroller SARIF (#{report.total_findings} findings)."
  rescue JSON::ParserError, ArgumentError => e
    redirect_to compliance_path, alert: "Could not parse SARIF file: #{e.message}"
  end

  def evidence
    scan = Scan.includes(:dependencies, :vulnerabilities, :project).find(params[:id])
    unless scan.completed?
      redirect_to dashboards_path(scan_id: scan.id), alert: "Evidence bundle is only available for completed scans."
      return
    end

    builder = EvidencePackBuilder.new(scan)
    AuditEvent.record!(
      action:     "evidence.exported",
      actor:      current_actor,
      actor_role: current_role,
      target:     scan,
      summary:    "Exported SHA-256 Auditor Evidence ZIP for #{scan.filename} (scan ##{scan.id})"
    )

    send_data builder.render,
              filename:    builder.filename,
              type:        "application/zip",
              disposition: "attachment"
  end

  private

  def policy_params
    params.require(:compliance_policy).permit(
      :name,
      :sbom_max_age_days,
      :kev_sla_hours,
      :critical_sla_days,
      :rescan_max_age_days,
      :require_patroller_clean
    )
  end
end
