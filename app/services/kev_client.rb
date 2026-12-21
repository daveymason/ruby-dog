require "net/http"
require "json"
require "set"

# KevClient
# ---------
# Checks CVE identifiers against CISA's Known Exploited Vulnerabilities (KEV)
# catalog (free public JSON feed). Cached for 24h via Rails.cache. Fails open
# (returns false) in offline/air-gapped environments so audits never break.
#
# Why KEV matters for EU NIS2 Art. 23 & CRA Art. 14: actively exploited
# vulnerabilities trigger the mandatory 24-hour early-warning clock.
class KevClient
  FEED_URI  = URI("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json").freeze
  CACHE_KEY = "guardian:cisa_kev_cves:v1".freeze
  CACHE_TTL = 24.hours

  class << self
    def known_exploited?(cve_id)
      id = cve_id.to_s.strip.upcase
      return false unless id.start_with?("CVE-")

      catalog.include?(id)
    end

    def catalog
      return Set.new if offline_only? || Rails.env.test?

      Rails.cache.fetch(CACHE_KEY, expires_in: CACHE_TTL) do
        fetch_catalog
      end
    rescue StandardError => e
      Rails.logger.warn("[KevClient] Could not load CISA KEV catalog: #{e.message}")
      Set.new
    end

    def offline_only?
      val = ENV["GUARDIAN_OFFLINE_ONLY"].presence || ENV["RUBY_DOG_OFFLINE_ONLY"].presence || ENV["GUARDRAIL_OFFLINE_ONLY"].presence
      ActiveModel::Type::Boolean.new.cast(val) == true
    end

    private

    def fetch_catalog
      http = Net::HTTP.new(FEED_URI.host, FEED_URI.port)
      http.use_ssl = true
      http.open_timeout = 5
      http.read_timeout = 10

      response = http.request(Net::HTTP::Get.new(FEED_URI))
      return Set.new unless response.is_a?(Net::HTTPSuccess)

      data = JSON.parse(response.body)
      Set.new(Array(data["vulnerabilities"]).filter_map { |v| v["cveID"]&.upcase })
    end
  end
end
