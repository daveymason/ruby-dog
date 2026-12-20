module DashboardsHelper
  # Renders a FatheadUI pill (.fh-ui-badge, with its built-in hover-lift) tinted
  # to the severity level via our supplemental .gr-sev-* colour modifiers.
  def severity_badge(severity)
    level = severity.to_s.downcase
    label = level.presence || "unknown"
    tag.span(label.upcase, class: "fh-ui-badge gr-sev-#{level}")
  end

  # Safely renders lightweight LLM remediation markdown (**bold**, `code`,
  # multi-line fenced ```code``` blocks, and bullet lists) by HTML-escaping all
  # input first and passing the result through Rails' strict allowlist sanitizer.
  def render_remediation_markdown(text)
    escaped = ERB::Util.html_escape(text.to_s).to_str

    # Extract fenced code blocks into placeholders so line splitting does not
    # wrap multi-line <pre> blocks in <p> tags.
    code_blocks = []
    with_placeholders = escaped.gsub(/```[a-zA-Z0-9_-]*\n(.*?)```/m) do
      code = Regexp.last_match(1).strip
      idx = code_blocks.length
      code_blocks << "<pre class=\"gr-code-block\"><code>#{code}</code></pre>"
      "\n__GR_CODE_BLOCK_#{idx}__\n"
    end

    lines = with_placeholders.split("\n")
    html_parts = []
    in_list = false

    lines.each do |raw_line|
      if (m = raw_line.strip.match(/\A__GR_CODE_BLOCK_(\d+)__\z/))
        if in_list
          html_parts << "</ul>"
          in_list = false
        end
        html_parts << code_blocks[m[1].to_i]
        next
      end

      line = raw_line.gsub(/`([^`\n]+)`/, '<code class="gr-code">\1</code>')
                     .gsub(/\*\*([^*\n]+)\*\*/, '<strong>\1</strong>')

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
