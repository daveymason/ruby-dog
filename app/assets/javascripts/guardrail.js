// Guardrail lightweight progressive enhancement (CSP-strict external file):
// 1. Drag-and-drop manifest upload
// 2. Active tab URL sync (?tab=...) so refreshes never reset your active tab
// 3. Non-disruptive JSON polling while scans/remediations are in progress
document.addEventListener("DOMContentLoaded", function () {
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
      // Avoid interrupting the user while typing inside a form input.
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
});
