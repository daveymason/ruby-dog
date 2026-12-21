require "net/http"
require "json"
require "fileutils"
require "tempfile"
require "open3"

namespace :guardian do
  desc "Download and index official OSV GCS ecosystem bundles into storage/osv_mirror for air-gapped scanning"
  task :sync_osv, [ :ecosystems ] => :environment do |_t, args|
    ecosystem_map = {
      "rubygems" => "RubyGems",
      "npm"      => "npm",
      "pypi"     => "PyPI",
      "go"       => "Go",
      "crates"   => "crates.io"
    }

    requested = args[:ecosystems].to_s.split(",").map(&:strip).reject(&:empty?)
    targets = requested.any? ? requested : ecosystem_map.keys

    mirror_dir = LocalOsvClient.mirror_dir
    FileUtils.mkdir_p(mirror_dir)

    targets.each do |eco|
      osv_name = ecosystem_map[eco.downcase]
      unless osv_name
        puts "[guardian:sync_osv] Unknown ecosystem '#{eco}', skipping."
        next
      end

      uri = URI("https://osv-vulnerabilities.storage.googleapis.com/#{URI.encode_uri_component(osv_name)}/all.zip")
      puts "[guardian:sync_osv] Downloading #{uri}..."

      Tempfile.create([ "osv-#{eco}", ".zip" ]) do |zip_file|
        zip_file.binmode
        Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 15, read_timeout: 120) do |http|
          http.request_get(uri.request_uri) do |resp|
            raise "HTTP #{resp.code} downloading #{uri}" unless resp.is_a?(Net::HTTPSuccess)

            resp.read_body { |chunk| zip_file.write(chunk) }
          end
        end
        zip_file.flush

        Dir.mktmpdir("osv-extract-#{eco}") do |extract_dir|
          _out, err, status = Open3.capture3("unzip", "-qq", zip_file.path, "-d", extract_dir)
          raise "unzip failed: #{err}" unless status.success?

          packages = Hash.new { |h, k| h[k] = [] }
          Dir.glob(File.join(extract_dir, "*.json")).each do |json_path|
            adv = JSON.parse(File.read(json_path))
            cve_id = Array(adv["aliases"]).find { |a| a.to_s.start_with?("CVE-") } || adv["id"]
            sev = adv.dig("database_specific", "severity").to_s.downcase
            sev = "medium" unless Vulnerability::SEVERITIES.include?(sev)
            desc = (adv["summary"].presence || adv["details"].to_s.lines.first.to_s).strip.truncate(300)

            Array(adv["affected"]).each do |aff|
              pkg_name = aff.dig("package", "name")
              next if pkg_name.blank?

              ranges = Array(aff["ranges"]).flat_map { |r| Array(r["events"]) }
              introduced = ranges.find { |e| e["introduced"] }&.dig("introduced")
              fixed      = ranges.find { |e| e["fixed"] }&.dig("fixed")

              packages[pkg_name] << {
                "cve_id"      => cve_id,
                "severity"    => sev,
                "introduced"  => introduced,
                "fixed"       => fixed,
                "description" => desc
              }
            end
          end

          out_path = LocalOsvClient.index_path(eco)
          File.write(out_path, JSON.generate({
            "ecosystem" => eco,
            "synced_at" => Time.current.utc.iso8601,
            "packages"  => packages
          }))
          puts "[guardian:sync_osv] Indexed #{packages.size} #{osv_name} packages -> #{out_path}"
        end
      end
    end
  end
end
