# This file is auto-generated from the current state of the database. Instead
# of editing this file, please use the migrations feature of Active Record to
# incrementally modify your database, and then regenerate this schema definition.
#
# This file is the source Rails uses to define your schema when running `bin/rails
# db:schema:load`. When creating a new database, `bin/rails db:schema:load` tends to
# be faster and is potentially less error prone than running all of your
# migrations from scratch. Old migrations may fail to apply correctly if those
# migrations use external dependencies or application code.
#
# It's strongly recommended that you check this file into your version control system.

ActiveRecord::Schema[8.1].define(version: 2026_12_20_050001) do
  create_table "audit_events", force: :cascade do |t|
    t.string "actor", null: false
    t.string "actor_role", default: "system", null: false
    t.string "action", null: false
    t.string "target_type"
    t.integer "target_id"
    t.string "summary", null: false
    t.text "metadata"
    t.datetime "created_at", null: false
    t.index ["created_at"], name: "index_audit_events_on_created_at"
    t.index ["target_type", "target_id"], name: "index_audit_events_on_target_type_and_target_id"
  end

  create_table "compliance_policies", force: :cascade do |t|
    t.string "name", default: "Default EU NIS2 & CRA Policy", null: false
    t.integer "sbom_max_age_days", default: 30, null: false
    t.integer "kev_sla_hours", default: 24, null: false
    t.integer "critical_sla_days", default: 7, null: false
    t.integer "rescan_max_age_days", default: 7, null: false
    t.boolean "require_patroller_clean", default: false, null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
  end

  create_table "dependencies", force: :cascade do |t|
    t.integer "scan_id", null: false
    t.string "name", null: false
    t.string "version"
    t.string "ecosystem", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.string "license"
    t.index ["scan_id", "name", "version"], name: "index_dependencies_on_scan_id_and_name_and_version", unique: true
    t.index ["scan_id"], name: "index_dependencies_on_scan_id"
  end

  create_table "patroller_reports", force: :cascade do |t|
    t.integer "project_id"
    t.string "source_name", default: "patroller.sarif", null: false
    t.string "tool_version"
    t.integer "total_findings", default: 0, null: false
    t.integer "critical_count", default: 0, null: false
    t.integer "high_count", default: 0, null: false
    t.integer "medium_count", default: 0, null: false
    t.integer "low_count", default: 0, null: false
    t.text "findings_json"
    t.text "raw_sarif"
    t.datetime "scanned_at", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["project_id"], name: "index_patroller_reports_on_project_id"
  end

  create_table "projects", force: :cascade do |t|
    t.string "name", null: false
    t.string "slug", null: false
    t.string "repository_url"
    t.string "webhook_url"
    t.boolean "rescan_enabled", default: true, null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["name"], name: "index_projects_on_name", unique: true
    t.index ["slug"], name: "index_projects_on_slug", unique: true
  end

  create_table "scans", force: :cascade do |t|
    t.datetime "created_at", null: false
    t.text "error_message"
    t.string "file_type"
    t.string "filename"
    t.text "raw_content"
    t.string "status", default: "pending", null: false
    t.integer "total_dependencies", default: 0, null: false
    t.datetime "updated_at", null: false
    t.string "advisory_source", default: "osv", null: false
    t.integer "project_id"
    t.index ["project_id"], name: "index_scans_on_project_id"
  end

  create_table "trust_reports", force: :cascade do |t|
    t.integer "project_id"
    t.string "title", null: false
    t.string "token", null: false
    t.string "created_by", default: "system", null: false
    t.datetime "expires_at"
    t.datetime "revoked_at"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["project_id"], name: "index_trust_reports_on_project_id"
    t.index ["token"], name: "index_trust_reports_on_token", unique: true
  end

  create_table "users", force: :cascade do |t|
    t.string "email", null: false
    t.string "name", null: false
    t.string "role", default: "engineer", null: false
    t.string "password_digest", null: false
    t.string "api_token_digest"
    t.string "oidc_sub"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["api_token_digest"], name: "index_users_on_api_token_digest", unique: true
    t.index ["email"], name: "index_users_on_email", unique: true
    t.index ["oidc_sub"], name: "index_users_on_oidc_sub", unique: true
  end

  create_table "vulnerabilities", force: :cascade do |t|
    t.datetime "created_at", null: false
    t.string "current_version"
    t.string "cve_id"
    t.text "description"
    t.string "fixed_version"
    t.string "package_name"
    t.text "remediation"
    t.string "remediation_status", default: "idle", null: false
    t.integer "scan_id", null: false
    t.string "severity"
    t.datetime "updated_at", null: false
    t.boolean "kev", default: false, null: false
    t.string "vex_status", default: "in_triage", null: false
    t.string "vex_justification"
    t.text "vex_notes"
    t.float "epss_score"
    t.float "epss_percentile"
    t.integer "priority_score", default: 0, null: false
    t.string "triaged_by"
    t.datetime "triaged_at"
    t.index ["priority_score"], name: "index_vulnerabilities_on_priority_score"
    t.index ["scan_id"], name: "index_vulnerabilities_on_scan_id"
    t.index ["severity"], name: "index_vulnerabilities_on_severity"
  end

  add_foreign_key "dependencies", "scans"
  add_foreign_key "patroller_reports", "projects"
  add_foreign_key "scans", "projects"
  add_foreign_key "trust_reports", "projects"
  add_foreign_key "vulnerabilities", "scans"
end
