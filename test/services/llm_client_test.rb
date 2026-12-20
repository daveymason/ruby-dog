require "test_helper"

class LlmClientTest < ActiveSupport::TestCase
  test "preserves base_url path prefix when building /chat/completions endpoint" do
    ollama = LlmClient.new(base_url: "http://localhost:11434/v1", api_key: "ollama", model: "k9/Doggo:3b")
    assert_equal "/v1/chat/completions", ollama.send(:build_endpoint_uri, "/chat/completions").path

    gemini = LlmClient.new(base_url: "https://generativelanguage.googleapis.com/v1beta/openai/", api_key: "secret", model: "gemini-2.5-flash")
    assert_equal "/v1beta/openai/chat/completions", gemini.send(:build_endpoint_uri, "/chat/completions").path

    openrouter = LlmClient.new(base_url: "https://openrouter.ai/api/v1", api_key: "sk-or", model: "openai/gpt-4o-mini")
    assert_equal "/api/v1/chat/completions", openrouter.send(:build_endpoint_uri, "/chat/completions").path
  end

  test "rejects non-http(s) base_url schemes" do
    assert_raises(LlmClient::Error) { LlmClient.new(base_url: "file:///etc/passwd") }
    assert_raises(LlmClient::Error) { LlmClient.new(base_url: "ftp://example.com/v1") }
  end

  test "generate posts OpenAI chat completions payload and parses response text" do
    client = LlmClient.new(base_url: "http://localhost:11434/v1", api_key: "ollama", model: "test-model")
    captured = nil
    canned = {
      "choices" => [ { "message" => { "role" => "assistant", "content" => "**Risk** High\n**Fix** Upgrade" } } ]
    }

    text = client.stub(:post, ->(path, body) { captured = [ path, body ]; canned }) do
      client.generate("Fix nokogiri", system: "Be concise")
    end

    assert_equal "/chat/completions", captured[0]
    assert_equal "test-model", captured[1][:model]
    assert_equal false, captured[1][:stream]
    assert_equal [
      { role: "system", content: "Be concise" },
      { role: "user", content: "Fix nokogiri" }
    ], captured[1][:messages]
    assert_equal "**Risk** High\n**Fix** Upgrade", text
  end

  test "generate raises Error when response content is blank" do
    client = LlmClient.new(base_url: "http://localhost:11434/v1", model: "test-model")
    assert_raises(LlmClient::Error) do
      client.stub(:post, { "choices" => [ { "message" => { "content" => "   " } } ] }) do
        client.generate("hi")
      end
    end
  end

  test "local? accurately distinguishes local/private hosts from cloud APIs" do
    assert LlmClient.local?("http://localhost:11434/v1")
    assert LlmClient.local?("http://127.0.0.1:8000/v1")
    assert LlmClient.local?("http://ollama:11434/v1")
    assert LlmClient.local?("http://192.168.1.25:8000/v1")
    assert LlmClient.local?("http://vllm.internal:8000/v1")

    refute LlmClient.local?("https://api.openai.com/v1")
    refute LlmClient.local?("https://openrouter.ai/api/v1")
    refute LlmClient.local?("https://generativelanguage.googleapis.com/v1beta/openai")
  end
end
