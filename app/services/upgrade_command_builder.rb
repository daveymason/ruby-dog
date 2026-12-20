# UpgradeCommandBuilder
# ---------------------
# Produces a deterministic, copy-paste upgrade command for any supported
# lockfile/manifest ecosystem without requiring an LLM call.
class UpgradeCommandBuilder
  SAFE_TOKEN = /\A[@A-Za-z0-9._\/-]+\z/

  class << self
    def for(file_type:, package_name:, fixed_version: nil)
      pkg = sanitize_token(package_name)
      ver = sanitize_token(fixed_version)
      return nil if pkg.blank?

      case file_type.to_s
      when "gemfile"
        ver.present? ? "bundle update --conservative #{pkg} # target >= #{ver}" : "bundle update --conservative #{pkg}"
      when "package_json", "package_lock"
        ver.present? ? "npm install #{pkg}@#{ver}" : "npm update #{pkg}"
      when "yarn_lock"
        ver.present? ? "yarn up #{pkg}@#{ver}" : "yarn up #{pkg}"
      when "pnpm_lock"
        ver.present? ? "pnpm update #{pkg}@#{ver}" : "pnpm update #{pkg}"
      when "requirements_txt"
        ver.present? ? "pip install '#{pkg}>=#{ver}'" : "pip install --upgrade #{pkg}"
      when "go_mod"
        if ver.present?
          go_ver = ver.start_with?("v") ? ver : "v#{ver}"
          "go get #{pkg}@#{go_ver} && go mod tidy"
        else
          "go get -u #{pkg} && go mod tidy"
        end
      when "cargo_lock"
        ver.present? ? "cargo update -p #{pkg} --precise #{ver}" : "cargo update -p #{pkg}"
      else
        ver.present? ? "Upgrade #{pkg} to #{ver}" : "Upgrade #{pkg} to latest patched version"
      end
    end

    private

    def sanitize_token(value)
      raw = value.to_s.strip
      return "" if raw.empty? || !SAFE_TOKEN.match?(raw)

      raw
    end
  end
end
