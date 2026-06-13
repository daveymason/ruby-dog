class CreateScans < ActiveRecord::Migration[8.1]
  def change
    create_table :scans do |t|
      t.string  :status, null: false, default: "pending"
      t.string  :file_type
      t.string  :filename
      t.integer :total_dependencies, null: false, default: 0
      # Raw manifest text is stashed here so the async job can parse it after
      # the request has returned. (Swap for Active Storage if files get large.)
      t.text    :raw_content
      t.text    :error_message

      t.timestamps
    end
  end
end
