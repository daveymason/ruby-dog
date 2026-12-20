require "test_helper"

class ManifestParserTest < ActiveSupport::TestCase
  GEMFILE_LOCK = <<~LOCK
    GEM
      remote: https://rubygems.org/
      specs:
        nokogiri (1.13.0)
        rack (3.0.0)

    PLATFORMS
      ruby

    DEPENDENCIES
      nokogiri
      rack
  LOCK

  PACKAGE_JSON = {
    "dependencies"    => { "lodash" => "^4.17.11", "@scope/pkg" => "1.0.0" },
    "devDependencies" => { "left-pad" => "1.0.0" }
  }.to_json

  test "exposes the ecosystem for a file type" do
    assert_equal "rubygems", ManifestParser.new("gemfile", "").ecosystem
    assert_equal "npm", ManifestParser.new("package_json", "").ecosystem
    assert_nil ManifestParser.new("exe", "").ecosystem
  end

  test "parses a Gemfile.lock into name/version/ecosystem rows" do
    deps = ManifestParser.new("gemfile", GEMFILE_LOCK).dependencies
    names = deps.map { |d| d[:name] }
    assert_includes names, "nokogiri"
    assert_includes names, "rack"
    assert deps.all? { |d| d[:ecosystem] == "rubygems" }
    assert_equal "1.13.0", deps.find { |d| d[:name] == "nokogiri" }[:version]
  end

  test "falls back to a regex sweep for a malformed lockfile" do
    malformed = "GEM\n  specs:\n    nokogiri (1.13.0)\n  this is not valid lockfile syntax {{"
    deps = ManifestParser.new("gemfile", malformed).dependencies
    assert_equal [ "nokogiri" ], deps.map { |d| d[:name] }
  end

  test "parses package.json merging dependencies and devDependencies" do
    deps = ManifestParser.new("package_json", PACKAGE_JSON).dependencies
    names = deps.map { |d| d[:name] }
    assert_equal %w[@scope/pkg left-pad lodash], names.sort
    assert deps.all? { |d| d[:ecosystem] == "npm" }
  end

  test "deduplicates multi-platform Gemfile.lock specs" do
    multi = <<~LOCK
      GEM
        remote: https://rubygems.org/
        specs:
          nokogiri (1.19.3-x86_64-linux-gnu)
          nokogiri (1.19.3-arm64-darwin)
          nokogiri (1.19.3)

      PLATFORMS
        arm64-darwin
        ruby
        x86_64-linux-gnu

      DEPENDENCIES
        nokogiri
    LOCK
    deps = ManifestParser.new("gemfile", multi).dependencies
    assert_equal [ { name: "nokogiri", version: "1.19.3", ecosystem: "rubygems" } ], deps
  end

  test "raises JSON::ParserError if package.json root is not an object" do
    assert_raises(JSON::ParserError) { ManifestParser.new("package_json", "[]").dependencies }
  end

  test "parses package-lock.json v3 including transitive and scoped packages" do
    lock = {
      "lockfileVersion" => 3,
      "packages" => {
        "" => { "name" => "root-app", "version" => "1.0.0" },
        "node_modules/lodash" => { "version" => "4.17.11" },
        "node_modules/express/node_modules/qs" => { "version" => "6.7.0" },
        "node_modules/@babel/core" => { "version" => "7.24.0" }
      }
    }.to_json
    deps = ManifestParser.new("package_lock", lock).dependencies
    assert_equal [
      { name: "@babel/core", version: "7.24.0", ecosystem: "npm" },
      { name: "lodash", version: "4.17.11", ecosystem: "npm" },
      { name: "qs", version: "6.7.0", ecosystem: "npm" }
    ], deps.sort_by { |d| d[:name] }
  end

  test "parses yarn.lock v1 and v2" do
    yarn = <<~YARN
      # yarn lockfile v1
      lodash@^4.17.11, lodash@^4.17.15:
        version "4.17.20"

      "@babel/core@npm:^7.0.0":
        version: 7.24.0
    YARN
    deps = ManifestParser.new("yarn_lock", yarn).dependencies
    assert_equal [
      { name: "@babel/core", version: "7.24.0", ecosystem: "npm" },
      { name: "lodash", version: "4.17.20", ecosystem: "npm" }
    ], deps.sort_by { |d| d[:name] }
  end

  test "parses pnpm-lock.yaml v6 and v9" do
    pnpm = <<~YAML
      lockfileVersion: '9.0'
      packages:
        lodash@4.17.21:
          resolution: {integrity: sha512-x}
        /@babel/core@7.24.0(typescript@5.4.0):
          resolution: {integrity: sha512-y}
    YAML
    deps = ManifestParser.new("pnpm_lock", pnpm).dependencies
    assert_equal [
      { name: "@babel/core", version: "7.24.0", ecosystem: "npm" },
      { name: "lodash", version: "4.17.21", ecosystem: "npm" }
    ], deps.sort_by { |d| d[:name] }
  end

  test "parses requirements.txt ignoring comments, flags, and env markers" do
    reqs = <<~TXT
      # production deps
      -r base.txt
      Django==4.2.1 ; python_version >= "3.10"
      requests[security]>=2.31.0 --hash=sha256:abc
    TXT
    deps = ManifestParser.new("requirements_txt", reqs).dependencies
    assert_equal [
      { name: "Django", version: "4.2.1", ecosystem: "pypi" },
      { name: "requests", version: "2.31.0", ecosystem: "pypi" }
    ], deps
  end

  test "parses go.mod single and block require statements" do
    gomod = <<~GO
      module example.com/app
      go 1.22

      require github.com/gin-gonic/gin v1.9.1

      require (
        golang.org/x/net v0.17.0 // indirect
      )
    GO
    deps = ManifestParser.new("go_mod", gomod).dependencies
    assert_equal [
      { name: "github.com/gin-gonic/gin", version: "1.9.1", ecosystem: "go" },
      { name: "golang.org/x/net", version: "0.17.0", ecosystem: "go" }
    ], deps
  end

  test "parses Cargo.lock package blocks" do
    cargo = <<~TOML
      version = 3

      [[package]]
      name = "serde"
      version = "1.0.197"

      [[package]]
      name = "openssl"
      version = "0.10.64"
    TOML
    deps = ManifestParser.new("cargo_lock", cargo).dependencies
    assert_equal [
      { name: "serde", version: "1.0.197", ecosystem: "crates" },
      { name: "openssl", version: "0.10.64", ecosystem: "crates" }
    ], deps
  end

  test "detect_file_type recognizes all supported manifests and lockfiles" do
    assert_equal "gemfile", ManifestParser.detect_file_type("Gemfile.lock")
    assert_equal "package_lock", ManifestParser.detect_file_type("package-lock.json")
    assert_equal "package_json", ManifestParser.detect_file_type("package.json")
    assert_equal "yarn_lock", ManifestParser.detect_file_type("yarn.lock")
    assert_equal "pnpm_lock", ManifestParser.detect_file_type("pnpm-lock.yaml")
    assert_equal "requirements_txt", ManifestParser.detect_file_type("requirements-prod.txt")
    assert_equal "go_mod", ManifestParser.detect_file_type("go.mod")
    assert_equal "cargo_lock", ManifestParser.detect_file_type("Cargo.lock")
    assert_nil ManifestParser.detect_file_type("README.md")
  end

  test "raises for an unsupported file type" do
    assert_raises(ArgumentError) { ManifestParser.new(nil, "{}").dependencies }
  end
end
