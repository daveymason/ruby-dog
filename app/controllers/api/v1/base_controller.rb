module Api
  module V1
    # Base controller for CI/CD JSON API endpoints. Uses Bearer token auth
    # (when GUARDRAIL_AUTH_TOKEN is configured or in production) and disables
    # cookie CSRF checks since callers authenticate via Authorization header.
    class BaseController < ApplicationController
      skip_forgery_protection
    end
  end
end
