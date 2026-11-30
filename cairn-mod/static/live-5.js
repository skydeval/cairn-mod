// cairn's live editing. A live request is an htmx request
// from inside an element whose hx-headers carry X-Cairn-Live; cairn answers
// it with the edited section alone (cairn-mod/src/ui/live.rs).
// - Before a change is sent (a form submitted or a button pressed), the
//   notices of the last one go.
// - After it lands, the updated section says "Saved." unless cairn's answer
//   brought a notice of its own, or the form is marked data-quiet (a filter,
//   a page of results, or a form whose answer says what happened itself).
// - Drawers (details.drawer, each with a stable id) that are open stay open
//   when an answer swaps their section, and so does the drawer of the form
//   just sent, so its notice and what was typed stay in view.
// - In a Resolve form, several outcomes can be ticked. Using an outcome's
//   own controls (ticking a label, picking a suspension length) ticks that
//   outcome. "No action taken" unticks the others and they untick it, and
//   a suspension and a permanent takedown untick each other.
(function () {
  var APART = {
    no_action: ["post_removed", "account_suspended", "account_takedown", "labeled"],
    post_removed: ["no_action"],
    account_suspended: ["no_action", "account_takedown"],
    account_takedown: ["no_action", "account_suspended"],
    labeled: ["no_action"]
  };
  function tick(form, box) {
    box.checked = true;
    (APART[box.value] || []).forEach(function (v) {
      var other = form.querySelector('input[name="outcome"][value="' + v + '"]');
      if (other) {
        other.checked = false;
      }
    });
  }
  function pickOutcome(e) {
    var t = e.target;
    if (!t || !t.closest) {
      return;
    }
    var form = t.closest(".resolve-form");
    if (!form) {
      return;
    }
    if (t.name === "outcome") {
      if (t.checked) {
        tick(form, t);
      }
      return;
    }
    var o = t.closest(".resolve-outcome");
    var box = o && o.querySelector('input[name="outcome"]');
    if (box && !box.checked) {
      tick(form, box);
    }
  }
  document.addEventListener("change", pickOutcome);
  document.addEventListener("input", pickOutcome);
  var reopen = null;
  document.addEventListener("htmx:beforeSwap", function (e) {
    var ids = [];
    document.querySelectorAll("details.drawer[open][id]").forEach(function (d) {
      ids.push(d.id);
    });
    var elt = e.detail.elt;
    var own = elt && elt.closest ? elt.closest("details.drawer[id]") : null;
    if (own && ids.indexOf(own.id) < 0) {
      ids.push(own.id);
    }
    reopen = ids;
  });
  document.addEventListener("htmx:afterSwap", function () {
    if (!reopen) {
      return;
    }
    reopen.forEach(function (id) {
      var d = document.getElementById(id);
      if (d && d.tagName === "DETAILS") {
        d.open = true;
      }
    });
    reopen = null;
  });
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
