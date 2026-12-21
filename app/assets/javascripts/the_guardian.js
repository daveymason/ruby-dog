// The Guardian lightweight progressive enhancement (CSP-strict external file):
// 0. Cyberdog Obsidian & Gold light/dark theme toggle (syncs meta color-scheme + localStorage)
// 1. Drag-and-drop manifest upload
// 2. Active tab URL sync (?tab=...) so refreshes never reset your active tab
// 3. Non-disruptive JSON polling while scans/remediations are in progress
// 4. Client-side FatheadUI filter chips for vulnerability table
document.addEventListener("DOMContentLoaded", function () {
  // --- 0. Light / Dark theme toggle --------------------------------------
  var themeBtn = document.getElementById("gr-theme-toggle");
  var themeMeta = document.querySelector('meta[name="color-scheme"]');
  var THEME_KEY = "guardian-color-scheme";
  var mql = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

  function systemScheme() {
    return mql && mql.matches ? "dark" : "light";
  }

  function storedScheme() {
    try {
      var v = window.localStorage.getItem(THEME_KEY);
      return v === "dark" || v === "light" ? v : null;
    } catch (_) {
      return null;
    }
  }

  function applyTheme(override) {
    var effective = override || systemScheme();
    document.body.setAttribute("data-theme", effective);
    if (themeMeta) themeMeta.setAttribute("content", override || "light dark");
    if (themeBtn) {
      themeBtn.textContent = effective === "dark" ? "Light" : "Dark";
      themeBtn.setAttribute("aria-pressed", effective === "dark" ? "true" : "false");
    }
  }

  applyTheme(storedScheme());

  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var current = document.body.getAttribute("data-theme") || systemScheme();
      var target = current === "dark" ? "light" : "dark";
      var nextOverride = target === systemScheme() ? null : target;
      try {
        if (nextOverride) window.localStorage.setItem(THEME_KEY, nextOverride);
        else window.localStorage.removeItem(THEME_KEY);
      } catch (_) { /* storage unavailable */ }
      applyTheme(nextOverride);
    });
  }

  window.addEventListener("storage", function (e) {
    if (e.key === THEME_KEY) applyTheme(storedScheme());
  });
  if (mql && mql.addEventListener) {
    mql.addEventListener("change", function () {
      if (!storedScheme()) applyTheme(null);
    });
  }

  // --- 1. Drag-and-drop upload -------------------------------------------
  var dz    = document.getElementById("gr-dropzone");
  var input = document.getElementById("manifest");
  var name  = document.getElementById("gr-filename");
  if (dz && input) {
    function showName() {
      if (input.files && input.files.length) {
        name.textContent = "📄 " + input.files[0].name;
        name.hidden = false;
        dz.classList.add("has-file");
      }
    }

    input.addEventListener("change", showName);

    ["dragenter", "dragover"].forEach(function (ev) {
      dz.addEventListener(ev, function (e) {
        e.preventDefault();
        dz.classList.add("is-dragover");
      });
    });

    ["dragleave", "drop"].forEach(function (ev) {
      dz.addEventListener(ev, function (e) {
        e.preventDefault();
        dz.classList.remove("is-dragover");
      });
    });

    dz.addEventListener("drop", function (e) {
      if (e.dataTransfer && e.dataTransfer.files.length) {
        input.files = e.dataTransfer.files;
        showName();
      }
    });
  }

  // --- 2. Persist selected tab in URL query param ------------------------
  var tabMap = {
    "gr-tab-vuln": "vuln",
    "gr-tab-remediation": "remediation",
    "gr-tab-compliance": "compliance"
  };

  Object.keys(tabMap).forEach(function (id) {
    var radio = document.getElementById(id);
    if (!radio) return;
    radio.addEventListener("change", function () {
      if (!radio.checked) return;
      var url = new URL(window.location.href);
      url.searchParams.set("tab", tabMap[id]);
      window.history.replaceState({}, "", url.toString());
    });
  });

  // --- 3. Smart background polling (only reloads on state transitions) ---
  var pollEl = document.querySelector("[data-poll-url]");
  if (pollEl) {
    var pollUrl = pollEl.getAttribute("data-poll-url");
    var initialState = pollEl.getAttribute("data-poll-state");

    var timer = window.setInterval(function () {
      var active = document.activeElement;
      if (active && (active.tagName === "INPUT" || active.tagName === "SELECT" || active.tagName === "TEXTAREA")) {
        if (active.type !== "radio" && active.type !== "checkbox") return;
      }

      fetch(pollUrl, { headers: { "Accept": "application/json" } })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (data) {
          if (!data) return;
          var nextState = [
            data.status,
            data.in_progress,
            data.remediation_in_progress,
            data.remediation_completed_count,
            data.remediation_failed_count
          ].join(":");

          if (nextState !== initialState) {
            window.clearInterval(timer);
            window.location.reload();
          } else if (!data.in_progress && !data.remediation_in_progress) {
            window.clearInterval(timer);
          }
        })
        .catch(function () { /* retry on next tick */ });
    }, 2500);
  }

  // --- 4. Client-side FatheadUI filter chips for vulnerability table -----
  var vulnTable = document.getElementById("gr-vuln-table");
  var filterChips = document.querySelectorAll(".gr-filter-chip");
  if (vulnTable && filterChips.length) {
    function applyVulnFilters() {
      var active = {};
      filterChips.forEach(function (cb) {
        if (cb.checked) active[cb.getAttribute("data-filter")] = true;
      });

      var rows = vulnTable.querySelectorAll("tbody tr");
      rows.forEach(function (row) {
        var visible = true;
        if (active.kev && row.getAttribute("data-kev") !== "true") visible = false;
        if (active.fixable && row.getAttribute("data-fixable") !== "true") visible = false;
        if (active.unresolved) {
          var vex = row.getAttribute("data-vex");
          if (vex === "resolved" || vex === "not_affected" || vex === "false_positive") visible = false;
        }
        if (active.high_crit) {
          var sev = row.getAttribute("data-severity");
          if (sev !== "critical" && sev !== "high") visible = false;
        }
        row.hidden = !visible;
      });
    }

    filterChips.forEach(function (cb) {
      cb.addEventListener("change", applyVulnFilters);
    });
  }
});
