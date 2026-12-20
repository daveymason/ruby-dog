module Api
  module V1
    # CI/CD Scanning API
    # ------------------
    # POST /api/v1/scans   — upload a lockfile (multipart `manifest` or JSON
    #                        `{ filename, content, project, sync }`)
    # GET  /api/v1/scans/:id — fetch scan status, severity counts, diff & CVEs
    class ScansController < BaseController
      MAX_UPLOAD_BYTES = ::ScansController::MAX_UPLOAD_BYTES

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
          kev_count: scan.vulnerabilities.where(kev: true).count,
          sbom_url: scan.completed? ? scan_sbom_path(scan) : nil,
          diff: diff.as_json,
          vulnerabilities: scan.vulnerabilities.by_severity.map do |v|
            {
              id: v.id,
              package: v.package_name,
              installed_version: v.current_version,
              fixed_version: v.fixed_version,
              severity: v.severity,
              cve_id: v.cve_id,
              kev: v.kev?,
              description: v.description
            }
          end
        }
      end
    end
  end
end
