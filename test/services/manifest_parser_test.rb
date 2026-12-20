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

  test "raises for an unsupported file type" do
    assert_raises(ArgumentError) { ManifestParser.new(nil, "{}").dependencies }
  end
end
