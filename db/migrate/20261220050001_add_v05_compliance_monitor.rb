class AddV05ComplianceMonitor < ActiveRecord::Migration[8.1]
  def change
    create_table :users do |t|
      t.string :email, null: false
      t.string :name, null: false
      t.string :role, default: "engineer", null: false
      t.string :password_digest, null: false
      t.string :api_token_digest
      t.string :oidc_sub
      t.timestamps
    end
    add_index :users, :email, unique: true
    add_index :users, :api_token_digest, unique: true
    add_index :users, :oidc_sub, unique: true

    create_table :audit_events do |t|
      t.string :actor, null: false
      t.string :actor_role, default: "system", null: false
      t.string :action, null: false
      t.string :target_type
      t.integer :target_id
      t.string :summary, null: false
      t.text :metadata
      t.datetime :created_at, null: false
    end
    add_index :audit_events, :created_at
    add_index :audit_events, [ :target_type, :target_id ]

    create_table :compliance_policies do |t|
      t.string :name, default: "Default EU NIS2 & CRA Policy", null: false
      t.integer :sbom_max_age_days, default: 30, null: false
      t.integer :kev_sla_hours, default: 24, null: false
      t.integer :critical_sla_days, default: 7, null: false
      t.integer :rescan_max_age_days, default: 7, null: false
      t.boolean :require_patroller_clean, default: false, null: false
      t.timestamps
    end

    create_table :patroller_reports do |t|
      t.references :project, foreign_key: true
      t.string :source_name, default: "patroller.sarif", null: false
      t.string :tool_version
      t.integer :total_findings, default: 0, null: false
      t.integer :critical_count, default: 0, null: false
      t.integer :high_count, default: 0, null: false
      t.integer :medium_count, default: 0, null: false
      t.integer :low_count, default: 0, null: false
      t.text :findings_json
      t.text :raw_sarif
      t.datetime :scanned_at, null: false
      t.timestamps
    end

    create_table :trust_reports do |t|
      t.references :project, foreign_key: true
      t.string :title, null: false
      t.string :token, null: false
      t.string :created_by, default: "system", null: false
      t.datetime :expires_at
      t.datetime :revoked_at
      t.timestamps
    end
    add_index :trust_reports, :token, unique: true

    add_column :vulnerabilities, :triaged_by, :string
    add_column :vulnerabilities, :triaged_at, :datetime
  end
end
