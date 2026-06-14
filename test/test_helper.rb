ENV["RAILS_ENV"] ||= "test"
require_relative "../config/environment"
require "rails/test_help"

# The PDF report deliberately exercises non-Latin input; Prawn's core fonts only
# cover Windows-1252 and warn about it. We handle that in ReportsController#clean,
# so silence the expected warning to keep test output readable.
require "prawn"
Prawn::Fonts::AFM.hide_m17n_warning = true

# Minitest 6 dropped `minitest/mock` (and `Object#stub`). We rely on temporary
# method stubbing to keep service tests off the network, so port the small,
# well-worn `Object#stub` helper here. It swaps a method for the duration of a
# block and always restores the original afterwards.
class Object
  def stub(name, val_or_callable, *block_args, **block_kwargs)
    new_name  = "__guardrail_stub__#{name}"
    metaclass = singleton_class

    if respond_to?(name) && !methods.map(&:to_s).include?(name.to_s)
      metaclass.send(:define_method, name) { |*args, **kwargs, &blk| super(*args, **kwargs, &blk) }
    end

    metaclass.send(:alias_method, new_name, name)
    metaclass.send(:define_method, name) do |*args, **kwargs, &blk|
      if val_or_callable.respond_to?(:call)
        val_or_callable.call(*args, **kwargs, &blk)
      else
        val_or_callable
      end
    end

    yield self
  ensure
    metaclass.send(:undef_method, name)
    metaclass.send(:alias_method, name, new_name)
    metaclass.send(:undef_method, new_name)
  end
end

module ActiveSupport
  class TestCase
    # SQLite + the bundled solid_queue/solid_cache adapters don't play nicely
    # with parallel test databases for a suite this small, so run serially.
    # (Re-enable parallelize once the suite is large enough to benefit.)

    # --- shared builders ---------------------------------------------------
    # Tiny factory helpers so individual tests don't repeat boilerplate. We use
    # plain builders instead of fixtures because the data is highly per-test.

    def build_scan(attrs = {})
      Scan.new({
        status: "completed",
        file_type: "gemfile",
        filename: "Gemfile.lock",
        raw_content: "",
        total_dependencies: 0
      }.merge(attrs))
    end

    def create_scan(attrs = {})
      build_scan(attrs).tap(&:save!)
    end

    def create_vulnerability(scan, attrs = {})
      scan.vulnerabilities.create!({
        package_name: "nokogiri",
        current_version: "1.13.0",
        fixed_version: "1.13.10",
        severity: "high",
        cve_id: "CVE-2022-23437",
        description: "Test advisory."
      }.merge(attrs))
    end
  end
end
