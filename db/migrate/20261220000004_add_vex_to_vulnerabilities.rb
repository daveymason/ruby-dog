class AddVexToVulnerabilities < ActiveRecord::Migration[8.1]
  def change
    add_column :vulnerabilities, :vex_status, :string, default: "in_triage", null: false
    add_column :vulnerabilities, :vex_justification, :string
    add_column :vulnerabilities, :vex_notes, :text
  end
end
