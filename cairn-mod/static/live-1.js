// cairn's live editing. A live request is an htmx request
// from inside an element whose hx-headers carry X-Cairn-Live; cairn answers
// it with the edited section alone (cairn-mod/src/ui/live.rs).
// - Before a change is sent (a form submitted or a button pressed), the
//   notices of the last one go.
// - After it lands, the updated section says "Saved." unless cairn's answer
//   brought a notice of its own, or the form is marked data-quiet (a filter,
//   a page of results, or a form whose answer says what happened itself).
(function () {
  function change(d) {
    var c = d.requestConfig;
    var ev = c && c.triggeringEvent;
    return (
      c &&
      c.verb !== "get" &&
      c.headers &&
      c.headers["X-Cairn-Live"] &&
      ev &&
      (ev.type === "submit" || ev.type === "click")
    );
  }
  document.addEventListener("htmx:beforeRequest", function (e) {
    if (!change(e.detail)) {
      return;
    }
    document.querySelectorAll("[data-notice]").forEach(function (n) {
      n.remove();
    });
  });
  document.addEventListener("htmx:afterSettle", function (e) {
    var d = e.detail;
    if (!change(d) || !d.xhr || d.xhr.getResponseHeader("HX-Retarget")) {
      return;
    }
    var from = d.requestConfig.triggeringEvent.target;
    if (from && from.closest && from.closest("[data-quiet]")) {
      return;
    }
    var id = d.requestConfig.headers["HX-Target"];
    var t = id && document.getElementById(id);
    if (!t || t.querySelector("[data-notice]")) {
      return;
    }
    var p = document.createElement("p");
    p.className = "banner ok live-notice";
    p.setAttribute("data-notice", "");
    p.setAttribute("role", "status");
    p.textContent = "Saved.";
    t.insertBefore(p, t.firstChild);
  });
})();
