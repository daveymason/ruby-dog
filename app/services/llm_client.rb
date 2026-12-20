require "net/http"
require "json"
require "ipaddr"

# LlmClient
# ---------
# Provider-agnostic OpenAI-compatible Chat Completions client using only the
# Ruby stdlib (Net::HTTP + JSON). Works out of the box with:
#   - Ollama (local)     : LLM_BASE_URL=http://localhost:11434/v1
#   - vLLM / LiteLLM     : LLM_BASE_URL=http://vllm-host:8000/v1
#   - Google Gemini      : LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai
#   - OpenRouter         : LLM_BASE_URL=https://openrouter.ai/api/v1
#   - OpenAI             : LLM_BASE_URL=https://api.openai.com/v1
#
# Configure via environment (legacy OLLAMA_URL / OLLAMA_MODEL are still honored
# as fallbacks so existing setups keep working):
#   LLM_BASE_URL    (default http://localhost:11434/v1)
#   LLM_API_KEY     (default ollama — ignored by local Ollama)
#   LLM_MODEL       (default k9/Doggo:3b)
#   LLM_TEMPERATURE (default 0.2; set to "none" to omit for reasoning models)
class LlmClient
  class Error < StandardError; end

  DEFAULT_BASE_URL = "http://localhost:11434/v1".freeze
  DEFAULT_API_KEY  = "ollama".freeze
  DEFAULT_MODEL    = "k9/Doggo:3b".freeze
  ALLOWED_SCHEMES  = %w[http https].freeze

  LOCAL_HOSTS = %w[localhost 127.0.0.1 ::1 ollama host.docker.internal].freeze
  PRIVATE_RANGES = [
    IPAddr.new("10.0.0.0/8"),
    IPAddr.new("172.16.0.0/12"),
    IPAddr.new("192.168.0.0/16"),
    IPAddr.new("127.0.0.0/8"),
    IPAddr.new("::1/128"),
    IPAddr.new("fc00::/7")
  ].freeze

  class << self
    def default_base_url
      explicit = ENV["LLM_BASE_URL"].to_s.strip
      return explicit unless explicit.empty?

      legacy = ENV["OLLAMA_URL"].to_s.strip
      return "#{legacy.chomp('/')}/v1" unless legacy.empty?

      DEFAULT_BASE_URL
    end

    def default_model
      ENV["LLM_MODEL"].presence || ENV["OLLAMA_MODEL"].presence || DEFAULT_MODEL
    end

    def default_api_key
      ENV.fetch("LLM_API_KEY", DEFAULT_API_KEY)
    end

    def default_temperature
      raw = ENV.fetch("LLM_TEMPERATURE", "0.2").to_s.strip
      return nil if raw.empty? || raw.casecmp?("none")

      Float(raw)
    rescue ArgumentError
      0.2
    end

    def provider_host(url = default_base_url)
      URI.parse(url.to_s).host || "unknown"
    rescue URI::InvalidURIError
      "unknown"
    end

    # True when the configured LLM endpoint stays on localhost, Docker internal
    # DNS, or a private RFC1918/ULA network (no third-party cloud egress).
    def local?(url = default_base_url)
      host = provider_host(url).downcase
      return true if LOCAL_HOSTS.include?(host)
      return true if host.end_with?(".local", ".internal")

      ip = IPAddr.new(host)
      PRIVATE_RANGES.any? { |range| range.include?(ip) }
    rescue IPAddr::InvalidAddressError
      false
    end
  end

  def initialize(base_url: self.class.default_base_url,
                 api_key: self.class.default_api_key,
                 model: self.class.default_model,
                 temperature: self.class.default_temperature,
                 read_timeout: 120)
    @base_uri     = parse_and_validate_uri(base_url)
    @api_key      = api_key.to_s
    @model        = model.to_s
    @temperature  = temperature
    @read_timeout = read_timeout
  end

  # Single-shot, non-streaming chat completion. Returns the assistant text.
  def generate(prompt, system: nil)
    messages = []
    messages << { role: "system", content: system } if system.present?
    messages << { role: "user", content: prompt }

    body = {
      model:       @model,
      messages:    messages,
      stream:      false,
      temperature: @temperature
    }.compact

    response = post("/chat/completions", body)
    text = extract_content(response)
    raise Error, "Empty response from LLM model #{@model}" if text.empty?

    text
  end

  private

  def parse_and_validate_uri(url)
    uri = URI.parse(url.to_s.strip)
    unless ALLOWED_SCHEMES.include?(uri.scheme) && uri.host.present?
      raise Error, "Invalid LLM_BASE_URL: must be an http:// or https:// URL"
    end

    uri
  rescue URI::InvalidURIError => e
    raise Error, "Invalid LLM_BASE_URL: #{e.message}"
  end

  def extract_content(response)
    content = response.dig("choices", 0, "message", "content")
    case content
    when String
      content.strip
    when Array
      content.filter_map { |part| part.is_a?(Hash) ? part["text"] : part.to_s }.join.strip
    else
      ""
    end
  end

  def build_endpoint_uri(path)
    uri = @base_uri.dup
    base_path = uri.path.to_s.chomp("/")
    uri.path = "#{base_path}#{path}"
    uri
  end

  def post(path, body)
    uri = build_endpoint_uri(path)

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = uri.scheme == "https"
    http.read_timeout = @read_timeout
    http.open_timeout = 10

    request = Net::HTTP::Post.new(uri)
    request["Content-Type"] = "application/json"
    request["Authorization"] = "Bearer #{@api_key}" unless @api_key.empty?
    request.body = body.to_json

    response = http.request(request)
    unless response.is_a?(Net::HTTPSuccess)
      detail = extract_error_detail(response.body)
      raise Error, "LLM endpoint returned HTTP #{response.code}#{detail ? ": #{detail}" : ""}"
    end

    JSON.parse(response.body)
  rescue Errno::ECONNREFUSED, Errno::ECONNRESET, SocketError, EOFError, IOError, OpenSSL::SSL::SSLError
    raise Error, "Could not reach LLM endpoint at #{@base_uri.host}. Verify LLM_BASE_URL and service availability."
  rescue Net::OpenTimeout, Net::ReadTimeout
    raise Error, "LLM request timed out generating with #{@model}."
  rescue JSON::ParserError => e
    raise Error, "Invalid JSON from LLM endpoint: #{e.message}"
  end

  def extract_error_detail(raw_body)
    parsed = JSON.parse(raw_body.to_s)
    msg = parsed.dig("error", "message") || parsed["error"]
    msg.to_s.strip[0, 180].presence
  rescue JSON::ParserError
    raw_body.to_s.strip[0, 120].presence
  end
end
