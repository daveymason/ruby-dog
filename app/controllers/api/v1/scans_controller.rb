module Api
  module V1
    # CI/CD Scanning API
    # ------------------
    # POST /api/v1/scans            - upload a lockfile and evaluate a configurable CI gate
    # GET  /api/v1/scans/:id        - fetch scan status, priority scores, gate, and CVEs
    # GET  /api/v1/scans/:id/sarif  - OASIS SARIF v2.1.0 JSON for GitHub Code Scanning
    # GET  /api/v1/scans/:id/gitlab - GitLab Dependency Scanning JSON for MR widgets
    class ScansController < BaseController
      MAX_UPLOAD_BYTES = ScanRunner::MAX_UPLOAD_BYTES

      before_action :require_write_access!, only: :create

      rate_limit to: 60, within: 1.minute, only: :create,
                 with: -> { render json: { error: "Rate limit exceeded" }, status: :too_many_requests }

      def create
        filename, raw = extract_payload
        if filename.blank? || raw.nil?
          render json: { error: "Provide multipart `manifest` file or JSON `{ filename, content }`." }, status: :bad_request
          return
        end

        sync = ActiveModel::Type::Boolean.new.cast(params[:sync])
        scan = ScanRunner.run!(
          filename: filename,
          raw: raw,
          project_name: params[:project] || params[:project_name],
          sync: sync
        )

        render json: serialize_scan(scan), status: (sync ? :created : :accepted)
      rescue ScanRunner::ValidationError => e
        render json: { error: e.message }, status: e.status
      end

      def show
        scan = Scan.find(params[:id])
        render json: serialize_scan(scan)
      end

      def sarif
        scan = Scan.includes(:vulnerabilities).find(params[:id])
        unless scan.completed?
          render json: { error: "Scan is not yet completed" }, status: :unprocessable_entity
          return
        end

        render plain: SarifExporter.new(scan).to_json, content_type: "application/sarif+json; charset=utf-8"
      end

      def gitlab
        scan = Scan.includes(:vulnerabilities).find(params[:id])
        unless scan.completed?
          render json: { error: "Scan is not yet completed" }, status: :unprocessable_entity
          return
        end

        render plain: GitlabExporter.new(scan).to_json, content_type: "application/json; charset=utf-8"
      end

      private

      def extract_payload
        upload = params[:manifest]
        if upload.respond_to?(:original_filename) && upload.respond_to?(:read)
          [ upload.original_filename, upload.read(MAX_UPLOAD_BYTES + 1).to_s ]
        elsif params[:filename].present? && params[:content].is_a?(String)
          [ params[:filename].to_s, params[:content] ]
        else
          [ nil, nil ]
        end
      end

      def serialize_scan(scan)
        ScanRunner.summary(
          scan,
          fail_on_kev:             params.fetch(:fail_on_kev, true),
          fail_on_severity:        params.fetch(:fail_on_severity, "high"),
          ignore_vex_not_affected: params.fetch(:ignore_vex_not_affected, true),
          urls: {
            sbom: scan_sbom_path(scan),
            sarif: sarif_api_v1_scan_path(scan),
            gitlab: gitlab_api_v1_scan_path(scan)
          }
        )
      end
    end
  end
end
