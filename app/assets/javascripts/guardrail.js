// Minimal vanilla JS for Guardrail drag-and-drop file upload.
document.addEventListener("DOMContentLoaded", function () {
  var dz    = document.getElementById("gr-dropzone");
  var input = document.getElementById("manifest");
  var name  = document.getElementById("gr-filename");
  if (!dz || !input) return;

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
});
