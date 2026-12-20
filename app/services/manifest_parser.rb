require "bundler"
require "json"
require "yaml"

# ManifestParser
# --------------
# Turns the raw text of a stored manifest or lockfile into a normalised list of
# third-party dependencies using only the Ruby stdlib + Bundler.
#
# Supported formats:
#   - Gemfile.lock      → rubygems
#   - package-lock.json → npm (lockfileVersion 1, 2, 3 — includes transitives)
#   - package.json      → npm (direct dependencies + devDependencies)
#   - yarn.lock         → npm (Classic v1 & Berry v2+)
#   - pnpm-lock.yaml    → npm (v6 & v9)
#   - requirements.txt  → pypi
#   - go.mod            → go
#   - Cargo.lock        → crates
class ManifestParser
  ECOSYSTEM_FOR = {
    "gemfile"          => "rubygems",
    "package_json"     => "npm",
    "package_lock"     => "npm",
    "yarn_lock"        => "npm",
    "pnpm_lock"        => "npm",
    "requirements_txt" => "pypi",
    "go_mod"           => "go",
    "cargo_lock"       => "crates"
  }.freeze

  def self.detect_file_type(filename)
    name = File.basename(filename.to_s).downcase
    return "gemfile"          if name.end_with?("gemfile.lock")
    return "package_lock"     if name.end_with?("package-lock.json")
    return "package_json"     if name.end_with?("package.json")
    return "yarn_lock"        if name.end_with?("yarn.lock")
    return "pnpm_lock"        if name.end_with?("pnpm-lock.yaml", "pnpm-lock.yml")
    return "requirements_txt" if name.end_with?("requirements.txt") || name.match?(/\Arequirements[-_.].*\.txt\z/)
    return "go_mod"           if name == "go.mod" || name.end_with?(".go.mod")
    return "cargo_lock"       if name.end_with?("cargo.lock")

    nil
  end

  def initialize(file_type, raw_content)
    @file_type   = file_type.to_s
    @raw_content = raw_content.to_s
  end

  def ecosystem
    ECOSYSTEM_FOR[@file_type]
  end

  # Returns [{ name:, version:, ecosystem: }, ...].
  def dependencies
    case @file_type
    when "gemfile"          then parse_gemfile_lock
    when "package_json"     then parse_package_json
    when "package_lock"     then parse_package_lock
    when "yarn_lock"        then parse_yarn_lock
    when "pnpm_lock"        then parse_pnpm_lock
    when "requirements_txt" then parse_requirements_txt
    when "go_mod"           then parse_go_mod
    when "cargo_lock"       then parse_cargo_lock
    else
      raise ArgumentError, "Unsupported file_type: #{@file_type.inspect}"
    end
  end

  private

  def parse_gemfile_lock
    parser = Bundler::LockfileParser.new(@raw_content)
    parser.specs
          .map { |spec| { name: spec.name, version: spec.version.to_s, ecosystem: "rubygems" } }
          .uniq { |dep| [ dep[:name], dep[:version] ] }
  rescue StandardError
    @raw_content.scan(/^\s{4}([a-zA-Z0-9\-_.]+) \(([^)]+)\)/).map do |name, raw_ver|
      version = raw_ver.sub(/-(?:x86_64|aarch64|arm64|arm|universal|java|jruby|mswin|mingw|linux|darwin).*\z/i, "")
      { name: name, version: version, ecosystem: "rubygems" }
    end.uniq { |dep| [ dep[:name], dep[:version] ] }
  end

  def parse_package_json
    data = JSON.parse(@raw_content)
    raise JSON::ParserError, "package.json root must be a JSON object" unless data.is_a?(Hash)

    deps = {}
    deps.merge!(data["dependencies"])    if data["dependencies"].is_a?(Hash)
    deps.merge!(data["devDependencies"]) if data["devDependencies"].is_a?(Hash)

    deps.map do |name, version|
      { name: name, version: version.to_s, ecosystem: "npm" }
    end
  end

  # Supports npm lockfileVersion 2/3 (`packages` map) and v1 (`dependencies` tree).
  def parse_package_lock
    data = JSON.parse(@raw_content)
    raise JSON::ParserError, "package-lock.json root must be a JSON object" unless data.is_a?(Hash)

    results = []
    if data["packages"].is_a?(Hash)
      data["packages"].each do |pkg_path, info|
        next if pkg_path.empty? || !info.is_a?(Hash)

        version = info["version"].to_s.strip
        next if version.empty?

        name = info["name"].presence || extract_npm_name_from_path(pkg_path)
        next if name.blank?

        license = info["license"].is_a?(String) ? info["license"].strip.presence : nil
        results << { name: name, version: version, ecosystem: "npm", license: license }.compact
      end
    elsif data["dependencies"].is_a?(Hash)
      collect_lockfile_v1_deps(data["dependencies"], results)
    end

    results.uniq { |dep| [ dep[:name], dep[:version] ] }
  end

  def extract_npm_name_from_path(pkg_path)
    idx = pkg_path.rindex("node_modules/")
    idx ? pkg_path[(idx + "node_modules/".length)..] : pkg_path
  end

  def collect_lockfile_v1_deps(deps_hash, results)
    deps_hash.each do |name, info|
      next unless info.is_a?(Hash)

      version = info["version"].to_s.strip
      results << { name: name, version: version, ecosystem: "npm" } unless version.empty?
      collect_lockfile_v1_deps(info["dependencies"], results) if info["dependencies"].is_a?(Hash)
    end
  end

  # Supports Yarn Classic (v1) and Yarn Berry (v2+) lockfiles.
  def parse_yarn_lock
    results = []
    current_names = []

    @raw_content.each_line do |line|
      stripped = line.strip
      next if stripped.empty? || stripped.start_with?("#")

      if !line.start_with?(" ", "\t") && stripped.end_with?(":")
        header = stripped.chomp(":")
        next if header == "__metadata"

        current_names = header.split(",").filter_map do |spec|
          cleaned = spec.strip.delete_prefix('"').delete_suffix('"')
          extract_yarn_package_name(cleaned)
        end.uniq
      elsif current_names.any? && stripped.match?(/\Aversion(?:\s+|:\s*)"?([^"\s]+)"?/)
        version = stripped.match(/\Aversion(?:\s+|:\s*)"?([^"\s]+)"?/)[1]
        current_names.each do |name|
          results << { name: name, version: version, ecosystem: "npm" }
        end
        current_names = []
      end
    end

    results.uniq { |dep| [ dep[:name], dep[:version] ] }
  end

  def extract_yarn_package_name(spec)
    # Examples: "lodash@^4.17.11", "@babel/core@npm:^7.0.0", "@scope/pkg@^1.0.0"
    idx = spec.start_with?("@") ? spec.index("@", 1) : spec.index("@")
    idx ? spec[0...idx] : nil
  end

  # Supports pnpm-lock.yaml v6 (/pkg@1.2.3) and v9 (pkg@1.2.3) via safe YAML load.
  # aliases: false prevents YAML anchor-expansion ("billion laughs") DoS attacks.
  def parse_pnpm_lock
    data = YAML.safe_load(@raw_content, permitted_classes: [], permitted_symbols: [], aliases: false)
    raise ArgumentError, "pnpm-lock.yaml root must be a YAML mapping" unless data.is_a?(Hash)

    packages = data["packages"]
    return [] unless packages.is_a?(Hash)

    packages.keys.filter_map do |key|
      cleaned = key.to_s.sub(%r{\A/}, "").sub(/\(.+\)\z/, "")
      # Handle both @scope/name@1.2.3 and name@1.2.3 (also legacy /name/1.2.3)
      if (m = cleaned.match(/\A((?:@[^\/@]+\/)?[^\/@]+)@([^@]+)\z/))
        { name: m[1], version: m[2], ecosystem: "npm" }
      elsif (m = cleaned.match(/\A((?:@[^\/]+\/)?[^\/]+)\/([^\/]+)\z/))
        { name: m[1], version: m[2], ecosystem: "npm" }
      end
    end.uniq { |dep| [ dep[:name], dep[:version] ] }
  end

  # Parses Python requirements.txt (==, ~=, >=, <=, etc.), ignoring flags & comments.
  def parse_requirements_txt
    results = []
    @raw_content.each_line do |raw_line|
      line = raw_line.sub(/#.*\z/, "").strip
      next if line.empty? || line.start_with?("-", "--")

      # Drop environment markers (`; python_version < "3.11"`) and hashes (`--hash=...`)
      line = line.split(";").first.to_s.split(/\s+--/).first.to_s.strip
      next if line.empty?

      if (m = line.match(/\A([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:===|==|~=|>=|<=|>|<)\s*([^\s,;]+)/))
        results << { name: m[1], version: m[2], ecosystem: "pypi" }
      end
    end
    results.uniq { |dep| [ dep[:name].downcase, dep[:version] ] }
  end

  # Parses Go go.mod single-line and block `require (...)` statements.
  def parse_go_mod
    results = []
    in_require_block = false

    @raw_content.each_line do |raw_line|
      line = raw_line.sub(%r{//.*\z}, "").strip
      next if line.empty?

      if line.match?(/\Arequire\s*\(\z/)
        in_require_block = true
        next
      elsif in_require_block && line == ")"
        in_require_block = false
        next
      end

      target =
        if in_require_block
          line
        elsif line.start_with?("require ")
          line.delete_prefix("require ").strip
        end
      next unless target

      if (m = target.match(/\A(\S+)\s+(v\S+)/))
        results << { name: m[1], version: m[2].delete_prefix("v"), ecosystem: "go" }
      end
    end

    results.uniq { |dep| [ dep[:name], dep[:version] ] }
  end

  # Parses Rust Cargo.lock [[package]] blocks.
  def parse_cargo_lock
    results = []
    current_name = nil
    current_version = nil
    in_package = false

    flush = lambda do
      if current_name && current_version
        results << { name: current_name, version: current_version, ecosystem: "crates" }
      end
      current_name = nil
      current_version = nil
    end

    @raw_content.each_line do |raw_line|
      line = raw_line.strip
      if line == "[[package]]"
        flush.call
        in_package = true
      elsif line.start_with?("[")
        flush.call
        in_package = false
      elsif in_package
        if (m = line.match(/\Aname\s*=\s*"([^"]+)"/))
          current_name = m[1]
        elsif (m = line.match(/\Aversion\s*=\s*"([^"]+)"/))
          current_version = m[1]
        end
      end
    end
    flush.call

    results.uniq { |dep| [ dep[:name], dep[:version] ] }
  end
end
