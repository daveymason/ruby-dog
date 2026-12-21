# PriorityScorer
# --------------
# Computes a deterministic 0-1000 exploitability priority score for each finding:
#   - CISA KEV (known active exploitation):  +400
#   - EPSS 30-day exploit probability (0..1): 0..300
#   - CVSS severity (critical/high/med/low):  200 / 140 / 75 / 25
#   - Patched version available:             +100
#
# Also computes "Top Highest-Impact Upgrades" grouping findings by package so
# teams see which single package bump eliminates the most risk at once.
class PriorityScorer
  SEVERITY_WEIGHTS = {
    "critical" => 200,
    "high"     => 140,
    "medium"   => 75,
    "low"      => 25
  }.freeze

  KEV_BONUS       = 400
  EPSS_MAX_POINTS = 300
  FIX_BONUS       = 100

  UpgradeRecommendation = Data.define(:package_name, :current_version, :target_version, :cve_count, :kev_count, :max_priority, :total_priority, :command)

  class << self
    def score(severity:, kev: false, epss_score: nil, fixed_version: nil)
      points = SEVERITY_WEIGHTS.fetch(severity.to_s.downcase, 25)
      points += KEV_BONUS if kev
      points += (epss_score.to_f.clamp(0.0, 1.0) * EPSS_MAX_POINTS).round if epss_score.present?
      points += FIX_BONUS if fixed_version.present?
      points.clamp(0, 1000)
    end

    def top_upgrades(vulnerabilities, file_type:, limit: 5)
      grouped = Array(vulnerabilities)
        .reject { |v| %w[resolved not_affected false_positive].include?(v.vex_status) }
        .group_by(&:package_name)

      grouped.map do |pkg, vulns|
        fixed_versions = vulns.filter_map { |v| v.fixed_version.presence }.uniq
        target = highest_version(fixed_versions)
        current = vulns.first.current_version

        UpgradeRecommendation.new(
          package_name:    pkg,
          current_version: current,
          target_version:  target,
          cve_count:       vulns.size,
          kev_count:       vulns.count(&:kev?),
          max_priority:    vulns.map { |v| v.priority_score.to_i }.max || 0,
          total_priority:  vulns.sum { |v| v.priority_score.to_i },
          command:         UpgradeCommandBuilder.for(file_type: file_type, package_name: pkg, fixed_version: target)
        )
      end.sort_by { |rec| [ -rec.kev_count, -rec.total_priority, -rec.cve_count, rec.package_name ] }.first(limit)
    end

    private

    def highest_version(versions)
      return nil if versions.empty?

      versions.max_by do |v|
        Gem::Version.new(v.to_s.gsub(/[^0-9A-Za-z.+-]/, ""))
      rescue ArgumentError
        Gem::Version.new("0")
      end
    end
  end
end
