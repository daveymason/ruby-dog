class ScansController < ApplicationController
  MAX_UPLOAD_BYTES = ENV.fetch("GUARDRAIL_MAX_UPLOAD_BYTES", 5 * 1024 * 1024).to_i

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

    AuditManifestJob.perform_later(scan.id)

    redirect_to root_path(scan_id: scan.id), notice: "Scan started for #{scan.filename}."
  end

  # Lightweight redirect endpoint for direct scan links.
  def show
    @scan = Scan.find(params[:id])
    redirect_to root_path(scan_id: @scan.id)
  end
end
