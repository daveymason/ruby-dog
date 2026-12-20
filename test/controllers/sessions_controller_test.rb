require "test_helper"

class SessionsControllerTest < ActionDispatch::IntegrationTest
  def with_auth_token(token)
    prev = ENV["GUARDRAIL_AUTH_TOKEN"]
    ENV["GUARDRAIL_AUTH_TOKEN"] = token
    yield
  ensure
    ENV["GUARDRAIL_AUTH_TOKEN"] = prev
  end

  test "redirects unauthenticated web requests to sign-in when GUARDRAIL_AUTH_TOKEN is set" do
    with_auth_token("super-secret-token") do
      get root_path
      assert_redirected_to new_session_path
    end
  end

  test "signs in with valid token and signs out cleanly" do
    with_auth_token("super-secret-token") do
      post session_path, params: { token: "wrong-token" }
      assert_response :unprocessable_entity

      post session_path, params: { token: "super-secret-token" }
      assert_redirected_to root_path

      get root_path
      assert_response :success

      delete session_path
      assert_redirected_to new_session_path

      get root_path
      assert_redirected_to new_session_path
    end
  end

  test "allows Bearer token authentication on non-HTML downloads" do
    scan = create_scan(file_type: "gemfile", filename: "Gemfile.lock", raw_content: "GEM\n  specs:\n    rack (3.0.0)\n")
    with_auth_token("api-secret-token") do
      get scan_sbom_path(scan), headers: { "Accept" => "application/json" }
      assert_response :unauthorized

      get scan_sbom_path(scan), headers: { "Authorization" => "Bearer api-secret-token" }
      assert_response :success
    end
  end
end
