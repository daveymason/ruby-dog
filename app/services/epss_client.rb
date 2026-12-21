require "net/http"
require "json"
require "uri"

# EpssClient
# ----------
# Fetches Exploit Prediction Scoring System (EPSS) probabilities from FIRST.org's
# free public API in batches (up to 50 CVEs per request), cached for 24 hours.
# Fails open (returns {}) in offline/test mode so audits never stall.
class EpssClient
  API_BASE   = "https://api.first.org/data/v1/epss".freeze
  BATCH_SIZE = 50
  CACHE_TTL  = 24.hours

  class << self
    # Returns { "CVE-2024-..." => { score: 0.912, percentile: 0.994 }, ... }
    def scores_for(cve_ids)
      ids = Array(cve_ids).map { |id| id.to_s.strip.upcase }.select { |id| id.start_with?("CVE-") }.uniq
      return {} if ids.empty? || offline_only? || Rails.env.test?

      results = {}
      missing = []

      ids.each do |cve|
        cached = Rails.cache.read(cache_key(cve))
        if cached
          results[cve] = cached
        else
          missing << cve
        end
      end

      missing.each_slice(BATCH_SIZE) do |batch|
        fetched = fetch_batch(batch)
        batch.each do |cve|
          entry = fetched[cve]
          next unless entry

          Rails.cache.write(cache_key(cve), entry, expires_in: CACHE_TTL)
          results[cve] = entry
        end
      end

      results
    rescue StandardError => e
      Rails.logger.warn("[EpssClient] EPSS lookup unavailable: #{e.message}")
      {}
    end

    def offline_only?
      val = ENV["GUARDIAN_OFFLINE_ONLY"].presence || ENV["RUBY_DOG_OFFLINE_ONLY"].presence || ENV["GUARDRAIL_OFFLINE_ONLY"].presence
      ActiveModel::Type::Boolean.new.cast(val) == true
    end

    private

    def cache_key(cve)
      "guardian:epss:v1:#{cve}"
    end

    def fetch_batch(cves)
      uri = URI("#{API_BASE}?cve=#{URI.encode_www_form_component(cves.join(","))}")
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = true
      http.open_timeout = 4
      http.read_timeout = 8

      response = http.request(Net::HTTP::Get.new(uri))
      return {} unless response.is_a?(Net::HTTPSuccess)

      payload = JSON.parse(response.body)
      Array(payload["data"]).each_with_object({}) do |row, map|
        cve = row["cve"].to_s.upcase
        next if cve.blank?

        map[cve] = {
          score:      row["epss"].to_f.clamp(0.0, 1.0),
          percentile: row["percentile"].to_f.clamp(0.0, 1.0)
        }
      end
    end
  end
end
