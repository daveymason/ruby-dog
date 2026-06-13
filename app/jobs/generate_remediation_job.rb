# GenerateRemediationJob
# ----------------------
# Asynchronously asks a local Ollama model to write remediation guidance for a
# single vulnerability. Kept off the request cycle because LLM generation can
# take several seconds; the dashboard polls (meta-refresh) until it completes.
#
# Flow: idle → pending → processing → completed | failed
class GenerateRemediationJob < ApplicationJob
  queue_as :default

  SYSTEM_PROMPT = <<~SYS.freeze
    You are a senior application security engineer. Given a known vulnerable
    dependency, write concise, actionable remediation guidance for a developer.
    Be specific and practical. Use short markdown sections:
    **Risk** (one sentence on the impact),
    **Fix** (the exact upgrade/command to run),
    **Verify** (how to confirm it's resolved).
    Do not invent CVEs or versions beyond what you are given. Keep it under 150 words.
  SYS

  def perform(vulnerability_id)
    vuln = Vulnerability.find(vulnerability_id)
    vuln.update!(remediation_status: "processing")

    text = OllamaClient.new.generate(build_prompt(vuln), system: SYSTEM_PROMPT)

    vuln.update!(remediation: text, remediation_status: "completed")
  rescue OllamaClient::Error => e
    Rails.logger.warn("[GenerateRemediationJob] vuln=#{vulnerability_id} ollama error: #{e.message}")
    vuln&.update(remediation: e.message, remediation_status: "failed")
  rescue => e
    Rails.logger.error("[GenerateRemediationJob] vuln=#{vulnerability_id} failed: #{e.class}: #{e.message}")
    vuln&.update(remediation: "#{e.class}: #{e.message}", remediation_status: "failed")
  end

  private

  def build_prompt(vuln)
    ecosystem = vuln.scan.file_type == "gemfile" ? "RubyGems (bundler)" : "npm"

    <<~PROMPT
      Ecosystem: #{ecosystem}
      Package: #{vuln.package_name}
      Installed version: #{vuln.current_version}
      Fixed in version: #{vuln.fixed_version}
      Severity: #{vuln.severity}
      Advisory: #{vuln.cve_id}
      Description: #{vuln.description}

      Write the remediation guidance for upgrading #{vuln.package_name} to #{vuln.fixed_version} or later.
    PROMPT
  end
end
