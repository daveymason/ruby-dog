class ScansController < ApplicationController
  MAX_UPLOAD_BYTES = (ENV["RUBY_DOG_MAX_UPLOAD_BYTES"] || ENV["GUARDRAIL_MAX_UPLOAD_BYTES"] || (5 * 1024 * 1024)).to_i

  before_action :require_write_access!, only: :create

  rate_limit to: 30, within: 1.minute, only: :create,
             with: -> { redirect_to root_path, alert: "Too many scans requested. Please wait a minute." }

  # Accept an uploaded manifest or lockfile, validate type/size/encoding, persist
  # its text, and kick off the async audit.
  def create
    upload = params[:manifest]

    if upload.blank? || !upload.respond_to?(:original_filename) || !upload.respond_to?(:read)
      redirect_to root_path, alert: "Please choose a supported manifest or lockfile to scan."
      return
    end

    file_type = ManifestParser.detect_file_type(upload.original_filename)

    unless file_type
      redirect_to root_path, alert: "Unsupported file. Upload Gemfile.lock, package-lock.json, package.json, yarn.lock, pnpm-lock.yaml, requirements.txt, go.mod, or Cargo.lock."
      return
    end

    if upload.respond_to?(:size) && upload.size.to_i > MAX_UPLOAD_BYTES
      redirect_to root_path, alert: "File is too large (max #{MAX_UPLOAD_BYTES / 1024 / 1024} MB)."
      return
    end

    raw = upload.read(MAX_UPLOAD_BYTES + 1).to_s
    if raw.bytesize > MAX_UPLOAD_BYTES
      redirect_to root_path, alert: "File is too large (max #{MAX_UPLOAD_BYTES / 1024 / 1024} MB)."
      return
    end

    if raw.include?("\x00")
      redirect_to root_path, alert: "Binary files are not supported. Upload a plain-text manifest or lockfile."
      return
    end

    project = Project.find_or_create_by_name(params[:project_name])
    scan = Scan.create!(
      project:     project,
      status:      "pending",
      file_type:   file_type,
      filename:    File.basename(upload.original_filename.to_s),
      raw_content: raw.force_encoding("UTF-8").scrub
    )

    AuditEvent.record!(
      action:     "scan.created",
      actor:      current_actor,
      actor_role: current_role,
      target:     scan,
      summary:    "Uploaded #{scan.filename} (#{scan.file_type})#{project ? " for #{project.name}" : ""}"
    )

    AuditManifestJob.perform_later(scan.id)

    redirect_to root_path(scan_id: scan.id), notice: "Scan started for #{scan.filename}."
  end

  # Lightweight status endpoint (JSON for smart polling; HTML redirects to dashboard).
  def show
    @scan = Scan.find(params[:id])
    respond_to do |format|
      format.json do
        render json: {
          status: @scan.status,
          in_progress: @scan.in_progress?,
          remediation_in_progress: @scan.remediation_in_progress?,
          remediation_completed_count: @scan.vulnerabilities.where(remediation_status: "completed").count,
          remediation_failed_count: @scan.vulnerabilities.where(remediation_status: "failed").count
        }
      end
      format.any { redirect_to root_path(scan_id: @scan.id) }
    end
  end
end
