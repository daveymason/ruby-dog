require "bundler"
require "json"

# ManifestParser
# --------------
# Turns the raw text of a stored manifest into a normalised list of third-party
# dependencies. Native Ruby only — Bundler's lockfile parser for Gemfile.lock and
# JSON.parse for package.json.
#
# Extracted from AuditManifestJob so the same dependency list backs both the
# vulnerability audit and the SBOM export (a scan must report the *same* set of
# components in both places).
#
#   ManifestParser.new("gemfile", text).dependencies
#   # => [ { name: "rack", version: "3.0.0", ecosystem: "rubygems" }, ... ]
class ManifestParser
  ECOSYSTEM_FOR = { "gemfile" => "rubygems", "package_json" => "npm" }.freeze

  def initialize(file_type, raw_content)
    @file_type   = file_type.to_s
    @raw_content = raw_content.to_s
  end

  # The ecosystem these dependencies belong to ("rubygems" | "npm"), or nil for
  # an unsupported file type.
  def ecosystem
    ECOSYSTEM_FOR[@file_type]
  end

  # Returns [{ name:, version:, ecosystem: }, ...]. Raises ArgumentError for an
  # unsupported file type so callers can decide how to surface it.
  def dependencies
    case @file_type
    when "gemfile"      then parse_gemfile_lock
    when "package_json" then parse_package_json
    else
      raise ArgumentError, "Unsupported file_type: #{@file_type.inspect}"
    end
  end

  private

  # Bundler::LockfileParser is the canonical, native parser. We fall back to a
  # simple regex sweep if the lockfile is malformed enough to raise.
  def parse_gemfile_lock
    parser = Bundler::LockfileParser.new(@raw_content)
    parser.specs.map do |spec|
      { name: spec.name, version: spec.version.to_s, ecosystem: "rubygems" }
    end
  rescue StandardError
    @raw_content.scan(/^\s{4}([a-zA-Z0-9\-_]+) \(([^)]+)\)/).map do |name, version|
      { name: name, version: version, ecosystem: "rubygems" }
    end
  end

  # Merges dependencies + devDependencies into one list of npm packages.
  def parse_package_json
    data = JSON.parse(@raw_content)
    deps = {}
    deps.merge!(data["dependencies"])    if data["dependencies"].is_a?(Hash)
    deps.merge!(data["devDependencies"]) if data["devDependencies"].is_a?(Hash)

    deps.map do |name, version|
      { name: name, version: version.to_s, ecosystem: "npm" }
    end
  end
end
