Rails.application.routes.draw do
  # Reveal health status on /up that returns 200 if the app boots with no exceptions.
  get "up" => "rails/health#show", as: :rails_health_check

  # Token-based session auth (active when RUBY_DOG_AUTH_TOKEN is set).
  resource :session, only: [ :new, :create, :destroy ]

  # The single-page audit dashboard (left: upload, right: live report).
  resources :dashboards, only: [ :index ]

  # Project management UI (tracked repos, webhooks, rescan policy).
  resources :projects, only: [ :index, :show, :edit, :update ]

  # File uploads kick off an audit; #show lets the report poll for completion.
  resources :scans, only: [ :create, :show ]

  # AI remediation generation (roadmap item #1).
  post "vulnerabilities/:id/remediate" => "remediations#vulnerability", as: :remediate_vulnerability
  post "scans/:id/remediate_all"       => "remediations#scan",          as: :remediate_scan
  post "scans/:id/remediate_selected"  => "remediations#selected",      as: :remediate_selected

  # VEX triage updates (CycloneDX analysis state/justification/notes).
  resources :vulnerabilities, only: [ :update ]

  # Downloadable PDF reports (single vulnerability & full-scan Executive Compliance Audit).
  get "vulnerabilities/:id/report" => "reports#vulnerability", as: :vulnerability_report
  get "scans/:id/report"           => "reports#scan",          as: :scan_report

  # Downloadable CycloneDX SBOM, OASIS SARIF v2.1.0 & GitLab Dependency Scanning exports.
  get "scans/:id/sbom"   => "sboms#show",     as: :scan_sbom
  get "scans/:id/sarif"  => "exports#sarif",  as: :scan_sarif
  get "scans/:id/gitlab" => "exports#gitlab", as: :scan_gitlab

  # CI/CD JSON API for automated pipeline scanning, gating, SARIF & GitLab reports.
  namespace :api do
    namespace :v1 do
      resources :scans, only: [ :create, :show ] do
        member do
          get :sarif
          get :gitlab
        end
      end
    end
  end

  # Root is the Ruby Dog dashboard.
  root "dashboards#index"
end
