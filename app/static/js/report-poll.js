// Reporting: while a month collection runs, poll its status and reload when it finishes.
// Used by templates/operations/reporting/month.html.
(function () {
  var box = document.querySelector("[data-report-status]");
  if (!box) return;
  var url = box.getAttribute("data-report-status");
  var label = box.querySelector("[data-report-progress]");
  function tick() {
    fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then(function (r) { return r.json(); })
      .then(function (s) {
        if (s.status === "running") {
          if (label && s.progress) label.textContent = s.progress;
          setTimeout(tick, 4000);
        } else {
          window.location.reload();
        }
      })
      .catch(function () { setTimeout(tick, 8000); });
  }
  setTimeout(tick, 3000);
})();
