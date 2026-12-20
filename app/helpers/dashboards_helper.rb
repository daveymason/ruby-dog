module DashboardsHelper
  # Renders a FatheadUI pill (.fh-ui-badge, with its built-in hover-lift) tinted
  # to the severity level via our supplemental .gr-sev-* colour modifiers.
  def severity_badge(severity)
    level = severity.to_s.downcase
    label = level.presence || "unknown"
    tag.span(label.upcase, class: "fh-ui-badge gr-sev-#{level}")
  end

  # Safely renders lightweight LLM remediation markdown (**bold**, `code`,
  # fenced ```code``` blocks, and bullet lists) by HTML-escaping all input first
  # and passing the result through Rails' strict allowlist sanitizer.
  def render_remediation_markdown(text)
    escaped = ERB::Util.html_escape(text.to_s).to_str

    # Convert fenced code blocks first.
    formatted = escaped.gsub(/```[a-zA-Z0-9_-]*\n(.*?)```/m) do
      code = Regexp.last_match(1).strip
      "<pre class=\"gr-code-block\"><code>#{code}</code></pre>"
    end

    # Convert inline code and bold markers outside pre blocks.
    formatted = formatted.gsub(/`([^`\n]+)`/, '<code class="gr-code">\1</code>')
    formatted = formatted.gsub(/\*\*([^*\n]+)\*\*/, '<strong>\1</strong>')

    # Convert simple bullet lines and paragraphs.
    lines = formatted.split("\n")
    html_parts = []
    in_list = false

    lines.each do |line|
      if line.match?(/\A\s*[-*]\s+/)
        unless in_list
          html_parts << '<ul class="gr-md-list">'
          in_list = true
        end
        html_parts << "<li>#{line.sub(/\A\s*[-*]\s+/, '')}</li>"
      else
        if in_list
          html_parts << "</ul>"
          in_list = false
        end
        html_parts << (line.strip.empty? ? "<br>" : "<p class=\"gr-md-p\">#{line}</p>")
      end
    end
    html_parts << "</ul>" if in_list

    sanitize(html_parts.join, tags: %w[p strong code pre ul li br], attributes: %w[class])
  end
end
