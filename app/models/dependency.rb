class Dependency < ApplicationRecord
  belongs_to :scan

  validates :name, presence: true
  validates :ecosystem, presence: true
end
