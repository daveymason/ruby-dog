class CreateProjectsAndDependencies < ActiveRecord::Migration[8.1]
  def change
    create_table :projects do |t|
      t.string  :name, null: false
      t.string  :slug, null: false
      t.string  :repository_url
      t.string  :webhook_url
      t.boolean :rescan_enabled, default: true, null: false
      t.timestamps
    end
    add_index :projects, :name, unique: true
    add_index :projects, :slug, unique: true

    create_table :dependencies do |t|
      t.references :scan, null: false, foreign_key: true
      t.string :name, null: false
      t.string :version
      t.string :ecosystem, null: false
      t.timestamps
    end
    add_index :dependencies, [ :scan_id, :name, :version ], unique: true

    add_reference :scans, :project, foreign_key: true
  end
end
