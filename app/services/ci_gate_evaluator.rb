# CiGateEvaluator
# ---------------
# Evaluates configurable CI/CD pass/fail gates for a completed scan:
#   - fail_on_kev:             fail if any active finding is in CISA KEV (default: true)
#   - fail_on_severity:        minimum severity threshold (critical|high|medium|low|none)
#   - ignore_vex_not_affected: exclude findings triaged as not_affected/false_positive/resolved
class CiGateEvaluator
  IGNORED_VEX = %w[not_affected false_positive resolved].freeze

  Result = Data.define(:passed, :reasons, :blocking_count, :policy)

  def initialize(scan, fail_on_kev: true, fail_on_severity: "high", ignore_vex_not_affected: true)
    @scan = scan
    @fail_on_kev = ActiveModel::Type::Boolean.new.cast(fail_on_kev) != false
    @fail_on_severity = normalize_severity(fail_on_severity)
    @ignore_vex = ActiveModel::Type::Boolean.new.cast(ignore_vex_not_affected) != false
  end

  def evaluate
    active = @scan.vulnerabilities.to_a
    active = active.reject { |v| IGNORED_VEX.include?(v.vex_status) } if @ignore_vex

    reasons = []
    blocking_ids = []

    if @fail_on_kev
      kev_hits = active.select(&:kev?)
      if kev_hits.any?
        reasons << "#{kev_hits.size} CISA KEV actively exploited vulnerability(s) found"
        blocking_ids.concat(kev_hits.map(&:id))
      end
    end

    if @fail_on_severity != "none"
      threshold = Vulnerability::SEVERITIES.index(@fail_on_severity)
      sev_hits = active.select { |v| v.severity_rank <= threshold }
      if sev_hits.any?
        reasons << "#{sev_hits.size} vulnerability(s) at or above '#{@fail_on_severity}' severity"
        blocking_ids.concat(sev_hits.map(&:id))
      end
    end

    Result.new(
      passed:         reasons.empty?,
      reasons:        reasons,
      blocking_count: blocking_ids.uniq.size,
      policy:         {
        fail_on_kev:             @fail_on_kev,
        fail_on_severity:        @fail_on_severity,
        ignore_vex_not_affected: @ignore_vex
      }
    )
  end

  private

  def normalize_severity(raw)
    val = raw.to_s.strip.downcase
    return "none" if val == "none"
    return val if Vulnerability::SEVERITIES.include?(val)

    "high"
  end
end
