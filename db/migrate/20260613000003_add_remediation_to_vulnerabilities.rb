class AddRemediationToVulnerabilities < ActiveRecord::Migration[8.1]
  def change
    # AI-generated remediation guidance (post-MVP roadmap item #1).
    # remediation_status: idle → pending → processing → completed | failed
    add_column :vulnerabilities, :remediation, :text
    add_column :vulnerabilities, :remediation_status, :string, null: false, default: "idle"
  end
end
