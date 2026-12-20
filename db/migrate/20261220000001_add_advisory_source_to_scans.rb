class AddAdvisorySourceToScans < ActiveRecord::Migration[8.1]
  def change
    add_column :scans, :advisory_source, :string, default: "osv", null: false
  end
end
