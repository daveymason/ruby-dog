class Project < ApplicationRecord
  has_many :scans, dependent: :nullify

  before_validation :assign_slug

  validates :name, presence: true, uniqueness: true, length: { maximum: 120 }
  validates :slug, presence: true, uniqueness: true
  validates :webhook_url, format: { with: /\Ahttps?:\/\/\S+\z/i, message: "must be an http:// or https:// URL" }, allow_blank: true
  validates :repository_url, format: { with: /\Ahttps?:\/\/\S+\z/i, message: "must be an http:// or https:// URL" }, allow_blank: true

  scope :rescan_active, -> { where(rescan_enabled: true) }

  def self.find_or_create_by_name(raw_name)
    cleaned = raw_name.to_s.strip.truncate(120, omission: "")
    return nil if cleaned.blank?

    slug = cleaned.parameterize.presence || "project"
    find_by(slug: slug) || create!(name: cleaned, slug: slug)
  rescue ActiveRecord::RecordNotUnique, ActiveRecord::RecordInvalid
    find_by(slug: slug) || find_by(name: cleaned)
  end

  def latest_completed_scan
    scans.where(status: "completed").recent.first
  end

  private

  def assign_slug
    self.slug = name.to_s.parameterize.presence if slug.blank? && name.present?
  end
end
