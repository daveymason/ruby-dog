module DashboardsHelper
  # Renders a FatheadUI pill (.fh-ui-badge, with its built-in hover-lift) tinted
  # to the severity level via our supplemental .hd-sev-* colour modifiers.
  def severity_badge(severity)
    level = severity.to_s.downcase
    label = level.presence || "unknown"
    tag.span(label.upcase, class: "fh-ui-badge hd-sev-#{level}")
  end
end
