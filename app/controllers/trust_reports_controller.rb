# TrustReportsController
# ----------------------
# Creates, revokes, and publicly renders sanitized Supply-Chain Trust Reports
# (`GET /trust/:token`) that EU vendors can hand directly to enterprise buyers
# without exposing internal package names or raw CVE lists.
class TrustReportsController < ApplicationController
  skip_before_action :require_authentication!, only: :show
  before_action :require_write_access!, only: [ :create, :destroy ]

  def show
    @trust_report = TrustReport.find_by(token: params[:token])
    if @trust_report.nil? || !@trust_report.active?
      render plain: "This Supply-Chain Trust Report link is invalid, expired, or has been revoked.", status: :not_found
      return
    end

    @policy  = CompliancePolicy.current
    @summary = ComplianceEvaluator.new(policy: @policy, project: @trust_report.project).evaluate
  end

  def create
    project = Project.find_by(id: params[:project_id]) if params[:project_id].present?
    title = params[:title].to_s.strip.presence ||
            (project ? "#{project.name} Supply-Chain Trust Report" : "Organization Supply-Chain Trust Report")
    expires_days = params[:expires_in_days].to_i
    expires_at = expires_days.positive? ? expires_days.days.from_now : 30.days.from_now

    report = TrustReport.create!(
      project:    project,
      title:      title,
      created_by: current_actor,
      expires_at: expires_at
    )

    AuditEvent.record!(
      action:     "trust_report.created",
      actor:      current_actor,
      actor_role: current_role,
      target:     report,
      summary:    "Created shareable Trust Report '#{report.title}' (expires #{report.expires_at.to_date})"
    )

    redirect_to compliance_path(project_id: project&.id),
                notice: "Created shareable Trust Report link: #{public_trust_report_path(report.token)}"
  end

  def destroy
    report = TrustReport.find(params[:id])
    report.revoke!

    AuditEvent.record!(
      action:     "trust_report.revoked",
      actor:      current_actor,
      actor_role: current_role,
      target:     report,
      summary:    "Revoked Trust Report '#{report.title}'"
    )

    redirect_to compliance_path, notice: "Revoked Trust Report '#{report.title}'."
  end
end
