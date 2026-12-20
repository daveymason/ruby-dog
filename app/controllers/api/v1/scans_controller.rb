module Api
  module V1
    # CI/CD Scanning API
    # ------------------
    # POST /api/v1/scans            — upload a lockfile + evaluate configurable CI gate
    # GET  /api/v1/scans/:id        — fetch scan status, priority scores, gate & CVEs
    # GET  /api/v1/scans/:id/sarif  — OASIS SARIF v2.1.0 JSON for GitHub Code Scanning
    # GET  /api/v1/scans/:id/gitlab — GitLab Dependency Scanning JSON for MR widgets
    class ScansController < BaseController
      MAX_UPLOAD_BYTES = ::ScansController::MAX_UPLOAD_BYTES

      before_action :require_write_access!, only: :create

      rate_limit to: 60, within: 1.minute, only: :create,
                 with: -> { render json: { error: "Rate limit exceeded" }, status: :too_many_requests }

      def create
        filename, raw = extract_payload
        if filename.blank? || raw.nil?
          render json: { error: "Provide multipart `manifest` file or JSON `{ filename, content }`." }, status: :bad_request
          return
        end

        file_type = ManifestParser.detect_file_type(filename)
        unless file_type
          render json: { error: "Unsupported manifest/lockfile type: #{File.basename(filename.to_s)}" }, status: :unprocessable_entity
          return
        end

        if raw.bytesize > MAX_UPLOAD_BYTES
          render json: { error: "File exceeds maximum size of #{MAX_UPLOAD_BYTES} bytes." }, status: :content_too_large
          return
        end

        if raw.include?("\x00")
          render json: { error: "Binary files are not supported." }, status: :unprocessable_entity
          return
        end

        project = Project.find_or_create_by_name(params[:project] || params[:project_name])
        scan = Scan.create!(
          project:     project,
          status:      "pending",
          file_type:   file_type,
          filename:    File.basename(filename.to_s),
          raw_content: raw.force_encoding("UTF-8").scrub
        )

        sync = ActiveModel::Type::Boolean.new.cast(params[:sync])
        if sync
          AuditManifestJob.perform_now(scan.id)
          scan.reload
          render json: serialize_scan(scan), status: :created
        else
          AuditManifestJob.perform_later(scan.id)
          render json: serialize_scan(scan), status: :accepted
        end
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
        diff = ScanDiff.new(scan)
        gate = CiGateEvaluator.new(
          scan,
          fail_on_kev:             params.fetch(:fail_on_kev, true),
          fail_on_severity:        params.fetch(:fail_on_severity, "high"),
          ignore_vex_not_affected: params.fetch(:ignore_vex_not_affected, true)
        ).evaluate

        vulns = scan.vulnerabilities.by_priority.to_a
        top_upgrades = PriorityScorer.top_upgrades(vulns, file_type: scan.file_type)

        {
          id: scan.id,
          project: scan.project&.name,
          filename: scan.filename,
          file_type: scan.file_type,
          status: scan.status,
          advisory_source: scan.advisory_source,
          total_dependencies: scan.total_dependencies,
          total_vulnerabilities: scan.total_vulnerabilities,
          severity_counts: scan.severity_counts,
          kev_count: vulns.count(&:kev?),
          gate_passed: scan.completed? ? gate.passed : nil,
          gate_reasons: scan.completed? ? gate.reasons : [],
          gate_policy: gate.policy,
          sbom_url: scan.completed? ? scan_sbom_path(scan) : nil,
          sarif_url: scan.completed? ? sarif_api_v1_scan_path(scan) : nil,
          gitlab_url: scan.completed? ? gitlab_api_v1_scan_path(scan) : nil,
          diff: diff.as_json,
          top_upgrades: top_upgrades.map do |u|
            {
              package: u.package_name,
              current_version: u.current_version,
              target_version: u.target_version,
              cve_count: u.cve_count,
              kev_count: u.kev_count,
              max_priority: u.max_priority,
              command: u.command
            }
          end,
          vulnerabilities: vulns.map do |v|
            {
              id: v.id,
              package: v.package_name,
              installed_version: v.current_version,
              fixed_version: v.fixed_version,
              severity: v.severity,
              cve_id: v.cve_id,
              kev: v.kev?,
              epss_score: v.epss_score,
              epss_percentile: v.epss_percentile,
              priority_score: v.priority_score,
              vex_status: v.vex_status,
              upgrade_command: UpgradeCommandBuilder.for(file_type: scan.file_type, package_name: v.package_name, fixed_version: v.fixed_version),
              description: v.description
            }
          end
        }
      end
    end
  end
end
