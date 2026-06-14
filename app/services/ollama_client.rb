require "net/http"
require "json"

# OllamaClient
# ------------
# Thin wrapper over a locally running Ollama server's HTTP API. Uses only the
# Ruby stdlib (Net::HTTP + JSON) — no extra gems. This powers Guardrail's
# post-MVP "AI remediation" feature: given a vulnerability, ask a local
# open-source model to write remediation guidance entirely on-device.
#
# Configure via environment:
#   OLLAMA_URL   (default http://localhost:11434)
#   OLLAMA_MODEL (default k9/Doggo:3b)
class OllamaClient
  class Error < StandardError; end

  DEFAULT_URL   = "http://localhost:11434".freeze
  DEFAULT_MODEL = "k9/Doggo:3b".freeze

  def initialize(url: ENV.fetch("OLLAMA_URL", DEFAULT_URL),
                 model: ENV.fetch("OLLAMA_MODEL", DEFAULT_MODEL),
                 read_timeout: 120)
    @base_uri     = URI.parse(url)
    @model        = model
    @read_timeout = read_timeout
  end

  # Single-shot, non-streaming completion. Returns the model's text.
  # `system` sets the model's role/instructions; `prompt` is the user content.
  def generate(prompt, system: nil)
    body = {
      model:  @model,
      prompt: prompt,
      system: system,
      stream: false,
      options: { temperature: 0.2 }
    }.compact

    response = post("/api/generate", body)
    text = response["response"].to_s.strip
    raise Error, "Empty response from Ollama model #{@model}" if text.empty?

    text
  end

  private

  def post(path, body)
    uri = @base_uri.dup
    uri.path = path

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = uri.scheme == "https"
    http.read_timeout = @read_timeout
    http.open_timeout = 5

    request = Net::HTTP::Post.new(uri)
    request["Content-Type"] = "application/json"
    request.body = body.to_json

    response = http.request(request)
    unless response.is_a?(Net::HTTPSuccess)
      raise Error, "Ollama returned HTTP #{response.code}: #{response.body.to_s[0, 200]}"
    end

    JSON.parse(response.body)
  rescue Errno::ECONNREFUSED
    raise Error, "Could not reach Ollama at #{@base_uri}. Is `ollama serve` running?"
  rescue Net::OpenTimeout, Net::ReadTimeout
    raise Error, "Ollama timed out generating with #{@model}."
  rescue JSON::ParserError => e
    raise Error, "Invalid JSON from Ollama: #{e.message}"
  end
end
