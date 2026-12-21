class AddV04PrioritizationFields < ActiveRecord::Migration[8.1]
  def change
    add_column :vulnerabilities, :epss_score, :float
    add_column :vulnerabilities, :epss_percentile, :float
    add_column :vulnerabilities, :priority_score, :integer, default: 0, null: false
    add_index :vulnerabilities, :priority_score

    add_column :dependencies, :license, :string
  end
end
