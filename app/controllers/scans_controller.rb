class ScansController < ApplicationController
  # Accept an uploaded Gemfile.lock or package.json, persist its text, and kick
  # off the async audit. Then redirect back to the dashboard for that scan.
  def create
    upload = params[:manifest]

    if upload.blank?
      redirect_to root_path, alert: "Please choose a Gemfile.lock or package.json to scan."
      return
    end

    file_type = ManifestParser.detect_file_type(upload.original_filename)

    unless file_type
      redirect_to root_path, alert: "Unsupported file. Upload Gemfile.lock, package-lock.json, package.json, yarn.lock, pnpm-lock.yaml, requirements.txt, go.mod, or Cargo.lock."
      return
    end

    scan = Scan.create!(
      status:      "pending",
      file_type:   file_type,
      filename:    upload.original_filename,
      raw_content: upload.read
    )

    # Asynchronous so the request returns immediately and the UI stays snappy.
    AuditManifestJob.perform_later(scan.id)

    redirect_to root_path(scan_id: scan.id), notice: "Scan started for #{scan.filename}."
  end

  # Lightweight JSON/HTML status endpoint used by the report's polling refresh.
  def show
    @scan = Scan.find(params[:id])
    redirect_to root_path(scan_id: @scan.id)
  end
end
