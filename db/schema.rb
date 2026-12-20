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

ActiveRecord::Schema[8.1].define(version: 2026_12_20_040001) do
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
    t.index ["priority_score"], name: "index_vulnerabilities_on_priority_score"
    t.index ["scan_id"], name: "index_vulnerabilities_on_scan_id"
    t.index ["severity"], name: "index_vulnerabilities_on_severity"
  end

  add_foreign_key "dependencies", "scans"
  add_foreign_key "scans", "projects"
  add_foreign_key "vulnerabilities", "scans"
end
