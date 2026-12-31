// cairn: shows times in the reader's own time zone (cairn-mod/src/ui/times.rs).
// The server writes every time in UTC, as <time datetime="…">. This script
// rewrites each one, also in what htmx brings in later, as
// "Nov 3, 2026, 14:31 EST": the month in letters, a 24-hour clock and the
// zone's name on each, with the exact UTC time as its tooltip.
// - data-time="short": no year when it is this year.
// - data-time="ago": the words stay ("3h"); the tooltip has both times. A
//   date in its place becomes the reader's date.
// - input[data-utc]: a field typed in UTC. What is typed is shown below it in
//   the reader's zone, and the field itself stays UTC.
// A <time> whose datetime names no zone, or isn't a time, is left as it is.
// Without script, or without Intl, the UTC times stay.
(function () {
  "use strict";
  if (window.cairnTimes) {
    return;
  }
  window.cairnTimes = true;

  var FULL = /^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:\d\d)$/i;
  var DATE = /^[A-Z][a-z]{2} \d/;
  var full, short, date, utc;
  try {
    var parts = function (year, clock) {
      var o = { month: "short", day: "numeric", timeZoneName: "short" };
      if (year) {
        o.year = "numeric";
      }
      if (clock) {
        o.hour = "2-digit";
        o.minute = "2-digit";
        o.hourCycle = "h23";
      }
      return new Intl.DateTimeFormat("en-US", o);
    };
    full = parts(true, true);
    short = parts(false, true);
    date = parts(true, false);
    utc = full.resolvedOptions().timeZone === "UTC";
  } catch (e) {
    return;
  }

  // "2026-11-03 19:31:05 UTC", as exact as `at` is.
  function exact(d, at) {
    var end = /T\d\d:\d\d:/i.test(at) ? /(\.000)?Z$/ : /:00\.000Z$/;
    return d.toISOString().replace("T", " ").replace(end, " UTC");
  }

  function show(el) {
    var at = el.getAttribute("datetime") || "";
    var d = new Date(FULL.test(at) ? at : NaN);
    if (el.hasAttribute("data-local") || isNaN(d.getTime())) {
      return;
    }
    el.setAttribute("data-local", "");
    var kind = el.getAttribute("data-time");
    if (kind === "ago") {
      if (DATE.test(el.textContent)) {
        el.textContent = date.format(d);
      }
      el.title = full.format(d) + " (" + exact(d, at) + ")";
      return;
    }
    var now = new Date();
    var brief = kind === "short" && d.getFullYear() === now.getFullYear();
    el.textContent = (brief ? short : full).format(d);
    el.title = exact(d, at);
  }

  var fields = 0;
  function echo(input) {
    if (utc) {
      return;
    }
    var id = input.getAttribute("data-utc");
    var out = id && document.getElementById(id);
    if (!out) {
      fields += 1;
      out = document.createElement("span");
      out.id = "utc-local-" + fields;
      out.className = "utc-local";
      // Read as the field's description, not as part of its name.
      out.setAttribute("aria-hidden", "true");
      input.setAttribute("data-utc", out.id);
      input.setAttribute("aria-describedby", out.id);
      input.insertAdjacentElement("afterend", out);
    }
    var d = new Date(input.value ? input.value + "Z" : NaN);
    out.textContent = isNaN(d.getTime()) ? "" : "Your time: " + full.format(d);
  }

  function scan(root) {
    if (root.matches("time[datetime]")) {
      show(root);
    } else if (root.matches("input[data-utc]")) {
      echo(root);
    }
    root.querySelectorAll("time[datetime]").forEach(show);
    root.querySelectorAll("input[data-utc]").forEach(echo);
  }

  document.addEventListener("input", function (e) {
    if (e.target.matches && e.target.matches("input[data-utc]")) {
      echo(e.target);
    }
  });

  function start() {
    scan(document.documentElement);
    new MutationObserver(function (changes) {
      changes.forEach(function (c) {
        c.addedNodes.forEach(function (n) {
          if (n.nodeType === 1 && n.isConnected) {
            scan(n);
          }
        });
      });
    }).observe(document.documentElement, { childList: true, subtree: true });
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
