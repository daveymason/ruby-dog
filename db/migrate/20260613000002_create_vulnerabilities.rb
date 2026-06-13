class CreateVulnerabilities < ActiveRecord::Migration[8.1]
  def change
    create_table :vulnerabilities do |t|
      t.references :scan, null: false, foreign_key: true
      t.string :package_name
      t.string :current_version
      t.string :severity
      t.string :cve_id
      t.text   :description
      t.string :fixed_version

      t.timestamps
    end

    add_index :vulnerabilities, :severity
  end
end
