module Api
  module V1
    # PatrollerReportsController
    # --------------------------
    # Ingests OASIS SARIF v2.1.0 output from The Patroller CLI in CI/CD so
    # The Guardian tracks AI agent harness & MCP security alongside dependency CVEs.
    class PatrollerReportsController < BaseController
      before_action :require_write_access!, only: :create

      def index
        reports = PatrollerReport.recent.limit(20)
        render json: reports.map { |r| serialize_report(r) }
      end

      def create
        raw, source_name = extract_sarif_payload
        if raw.blank?
          render json: { error: "Provide multipart `sarif` file or raw SARIF JSON body." }, status: :bad_request
          return
        end

        if raw.bytesize > ::ScansController::MAX_UPLOAD_BYTES
          render json: { error: "SARIF payload exceeds maximum size." }, status: :content_too_large
          return
        end

        project = Project.find_or_create_by_name(params[:project] || params[:project_name])
        report = PatrollerReport.ingest_sarif!(raw, project: project, source_name: source_name)

        AuditEvent.record!(
          action:     "patroller.ingested",
          actor:      current_actor,
          actor_role: current_role,
          target:     report,
          summary:    "API ingested Patroller SARIF (#{report.source_name}): #{report.total_findings} findings"
        )

        render json: serialize_report(report), status: :created
      rescue JSON::ParserError, ArgumentError => e
        render json: { error: "Invalid SARIF payload: #{e.message}" }, status: :unprocessable_entity
      end

      private

      def extract_sarif_payload
        upload = params[:sarif]
        if upload.respond_to?(:read)
          [ upload.read(::ScansController::MAX_UPLOAD_BYTES + 1).to_s, upload.original_filename ]
        elsif params[:content].is_a?(String)
          [ params[:content], params[:filename].presence || "patroller.sarif" ]
        elsif request.raw_post.present?
          [ request.raw_post, params[:filename].presence || "patroller.sarif" ]
        else
          [ nil, nil ]
        end
      end

      def serialize_report(report)
        {
          id:                  report.id,
          project:             report.project&.name,
          source_name:         report.source_name,
          tool_version:        report.tool_version,
          total_findings:      report.total_findings,
          critical_count:      report.critical_count,
          high_count:          report.high_count,
          medium_count:        report.medium_count,
          low_count:           report.low_count,
          clean_high_critical: report.clean_high_critical?,
          scanned_at:          report.scanned_at.utc.iso8601
        }
      end
    end
  end
end
