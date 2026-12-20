Rails.application.routes.draw do
  # Reveal health status on /up that returns 200 if the app boots with no exceptions.
  get "up" => "rails/health#show", as: :rails_health_check

  # Token-based session auth (active when GUARDRAIL_AUTH_TOKEN is set).
  resource :session, only: [ :new, :create, :destroy ]

  # The single-page audit dashboard (left: upload, right: live report).
  resources :dashboards, only: [ :index ]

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

  # Downloadable CycloneDX SBOM of every third-party package in a scan (NIS2).
  get "scans/:id/sbom" => "sboms#show", as: :scan_sbom

  # CI/CD JSON API for automated pipeline scanning & diffing.
  namespace :api do
    namespace :v1 do
      resources :scans, only: [ :create, :show ]
    end
  end

  # Root is the Guardrail dashboard.
  root "dashboards#index"
end
