class AddKevToVulnerabilities < ActiveRecord::Migration[8.1]
  def change
    add_column :vulnerabilities, :kev, :boolean, default: false, null: false
  end
end
