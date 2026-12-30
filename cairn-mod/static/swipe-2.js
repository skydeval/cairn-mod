// cairn's swipe gestures on the narrow case screens (cairn-mod/src/ui/work/stack.rs).
// Pointer events only; every swipe has a button beside it that does the same.
//
//   [data-swipe]                 what swipes. data-swipe-mode="card" (the
//                                default) swipes left, right and up; "row"
//                                swipes left and right, and "far" is a long
//                                swipe right.
//   data-swipe-<dir>="<name>"    the data-action of what direction <dir> does,
//                                found inside the scope ([data-swipe-scope]
//                                around the element, else the element). Empty:
//                                nothing, and data-swipe-<dir>-why says why.
//   data-swipe-<dir>-label       the words the label grows to while dragging.
//   data-swipe-<dir>-done        what the toast says once it lands ("Dismissed").
//   data-swipe-hold="5000"       how long a swiped one-press action waits, in
//                                ms, behind the Undo toast before it is sent.
//   data-swipe-open="<href>"     where a tap goes.
//   [data-swipe-away]            in the scope: the link (htmx) followed once a
//                                swipe lands: the list without this case. With
//                                none, the element is taken out of the page.
//   [data-swipe-back]            in the scope: the link that brings the case
//                                back (an undo while the action waits). With
//                                none, the element is put back where it was.
//   template[data-swipe-undo="<dir>"]
//                                forms posted in order to undo <dir>'s action
//                                once it has been sent; with none, it can't be.
//   [data-swipe-label]           in the element: the growing label.
//
// What the named action is decides what a swipe does: a data-form="direct"
// button's form is held, then posted with fetch(..., {keepalive: true}) when
// the hold ends, or at once when the page is left or hidden, or another
// action is sent. Undo during the hold sends nothing. data-form="fields" is
// opened with its first field focused, never sent; data-form="nav" is
// followed.
//
// A swipe lands past 30% of the element's size or 80 px of travel, whichever
// comes first, or on a flick: faster than 0.5 px/ms over at least 30 px.
(function () {
  "use strict";
  if (window.cairnSwipe) {
    return;
  }
  window.cairnSwipe = true;

  var FRACTION = 0.3;
  var DISTANCE = 80;
  var FLICK_SPEED = 0.5;
  var FLICK_MIN = 30;
  var FAR = 0.6;
  var SLOP = 8;
  var AFTER = 8000;
  var INTERACTIVE =
    "a, button, input, select, textarea, summary, label, video, details, [contenteditable]";

  var drag = null;
  var pending = null;
  var toastEl = null;
  var shown = null;

  function reduced() {
    return (
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
  }

  function scopeOf(el) {
    return el.closest("[data-swipe-scope]") || el;
  }

  function attr(el, name) {
    return el.getAttribute(name) || "";
  }

  function interactive(t, el) {
    var hit = t && t.closest ? t.closest(INTERACTIVE) : null;
    return !!hit && el.contains(hit);
  }

  // The fields a form sends: its hidden inputs (a one-press form has no
  // others), or everything a live form holds.
  function bodyOf(form) {
    if (form.ownerDocument === document && typeof FormData === "function") {
      return new URLSearchParams(new FormData(form));
    }
    var p = new URLSearchParams();
    var inputs = form.querySelectorAll("input[name]");
    for (var i = 0; i < inputs.length; i++) {
      p.append(inputs[i].name, inputs[i].value);
    }
    return p;
  }

  function post(path, body, keepalive) {
    return fetch(path, {
      method: "POST",
      body: body,
      credentials: "same-origin",
      redirect: "manual",
      keepalive: !!keepalive,
      headers: { "X-Cairn-Swipe": "1" }
    }).then(
      function (r) {
        // A written change answers 303 (not followed); anything else is a
        // refusal or an error page. The header has cairn answer a signed-out
        // post with a 401 in place of its redirect to the sign-in page, which
        // would read as a written change here.
        return r.type === "opaqueredirect" || (r.status >= 300 && r.status < 400);
      },
      function () {
        return false;
      }
    );
  }

  // The toast: one line, an optional button, a bar counting the hold down.
  function toast(text, button, onButton, ms, link) {
    if (!toastEl) {
      toastEl = document.createElement("div");
      toastEl.className = "swipe-toast";
      toastEl.setAttribute("role", "status");
      toastEl.setAttribute("aria-live", "polite");
      document.body.appendChild(toastEl);
    }
    var mine = {};
    shown = mine;
    toastEl.textContent = "";
    var words = document.createElement("span");
    words.className = "swipe-toast-text";
    words.textContent = text;
    toastEl.appendChild(words);
    if (link) {
      var a = document.createElement("a");
      a.href = link;
      a.textContent = "Open the case";
      toastEl.appendChild(a);
    }
    if (button) {
      var b = document.createElement("button");
      b.type = "button";
      b.className = "secondary";
      b.textContent = button;
      b.addEventListener("click", onButton);
      toastEl.appendChild(b);
    }
    if (ms) {
      var bar = document.createElement("span");
      bar.className = "swipe-toast-bar";
      bar.style.animationDuration = ms + "ms";
      toastEl.appendChild(bar);
    }
    toastEl.hidden = false;
    setTimeout(function () {
      if (shown === mine) {
        toastEl.hidden = true;
      }
    }, (ms || 0) + AFTER);
    return mine;
  }

  function hideToast() {
    shown = null;
    if (toastEl) {
      toastEl.hidden = true;
    }
  }

  // Follow `href` as an htmx swap of the page's main element, else load it.
  function follow(href) {
    var main = document.getElementById("main");
    if (!href) {
      return;
    }
    if (!main || !window.htmx) {
      window.location.assign(href);
      return;
    }
    var a = document.createElement("a");
    a.hidden = true;
    a.href = href;
    a.setAttribute("hx-get", href);
    a.setAttribute("hx-push-url", "true");
    main.appendChild(a);
    window.htmx.process(a);
    a.click();
  }

  // Send the waiting action now.
  function flush(keepalive) {
    var p = pending;
    if (!p || p.sent) {
      return;
    }
    p.sent = true;
    clearTimeout(p.timer);
    post(p.path, p.body, keepalive).then(function (ok) {
      p.ok = ok;
      if (!ok) {
        // Said even when another swipe's toast is up: it didn't happen.
        p.toast = toast("That didn't go through.", "", null, 0, p.open);
        return;
      }
      if (shown !== p.toast) {
        return;
      }
      if (p.undo.length) {
        p.toast = toast(p.label + ".", "Undo", function () {
          undo(p);
        }, 0);
      } else {
        p.toast = toast(p.label + ". It can't be undone from here.", "", null, 0);
      }
    });
  }

  // Undo `p`: while it waits, only the case comes back; once sent, its undo
  // forms are posted in order.
  function undo(p) {
    if (!p || p.undone) {
      return;
    }
    p.undone = true;
    if (pending === p) {
      pending = null;
    }
    if (!p.sent) {
      // Nothing was sent: only the case comes back.
      clearTimeout(p.timer);
      hideToast();
      p.restore();
      return;
    }
    if (!p.ok || !p.undo.length) {
      return;
    }
    var chain = Promise.resolve(true);
    p.undo.forEach(function (u) {
      chain = chain.then(function (ok) {
        return ok ? post(u.path, u.body, false) : false;
      });
    });
    chain.then(function (ok) {
      if (ok) {
        toast("Undone.", "", null, 0);
        p.restore();
      } else {
        toast("Couldn't undo it.", "", null, 0, p.open);
      }
    });
  }

  // The posts that undo direction `dir` once sent.
  function undoOf(scope, dir) {
    var t = scope.querySelector('template[data-swipe-undo="' + dir + '"]');
    if (!t || !t.content) {
      return [];
    }
    var forms = t.content.querySelectorAll("form[action]");
    var out = [];
    for (var i = 0; i < forms.length; i++) {
      out.push({ path: forms[i].getAttribute("action"), body: bodyOf(forms[i]) });
    }
    return out;
  }

  function openFields(d) {
    d.open = true;
    var f = d.querySelector("input:not([type=hidden]), select, textarea, button");
    if (f) {
      f.focus();
    }
  }

  function setLabel(el, dir, strength) {
    var l = el.querySelector("[data-swipe-label]");
    if (!l) {
      return;
    }
    if (!dir) {
      l.textContent = "";
      l.style.opacity = "0";
      return;
    }
    var name = attr(el, "data-swipe-" + dir);
    l.textContent = name
      ? attr(el, "data-swipe-" + dir + "-label")
      : attr(el, "data-swipe-" + dir + "-why") || "Nothing that way";
    l.setAttribute("data-dir", dir);
    if (name) {
      l.removeAttribute("data-none");
    } else {
      l.setAttribute("data-none", "");
    }
    var s = Math.min(1, strength);
    l.style.opacity = String(0.25 + 0.75 * s);
    l.style.transform = "scale(" + (0.8 + 0.4 * s) + ")";
  }

  function place(el, x, y, animate) {
    el.style.transition = animate && !reduced() ? "transform 0.2s ease-out" : "none";
    var turn = attr(el, "data-swipe-mode") === "row" ? 0 : x / 40;
    el.style.transform =
      x || y ? "translate(" + x + "px, " + y + "px) rotate(" + turn + "deg)" : "";
  }

  function snapBack(el) {
    place(el, 0, 0, true);
    setLabel(el, "", 0);
  }

  // Take the element off the page: the list without it (an htmx swap), or
  // the element itself.
  function leave(el, dir) {
    var scope = scopeOf(el);
    var away = scope.querySelector("[data-swipe-away]");
    var back = scope.querySelector("[data-swipe-back]");
    var parent = el.parentNode;
    var next = el.nextSibling;
    var backHref = back ? back.getAttribute("href") : "";
    var restore = function () {
      if (backHref) {
        follow(backHref);
      } else if (parent) {
        place(el, 0, 0, false);
        setLabel(el, "", 0);
        parent.insertBefore(el, next);
      }
    };
    var go = function () {
      if (away) {
        follow(away.getAttribute("href"));
      } else if (el.parentNode) {
        el.parentNode.removeChild(el);
      }
    };
    var x = dir === "left" ? -1 : dir === "up" ? 0 : 1;
    var y = dir === "up" ? -1 : 0;
    if (reduced()) {
      go();
    } else {
      place(el, x * window.innerWidth, y * window.innerHeight, true);
      setTimeout(go, 200);
    }
    return restore;
  }

  // A swipe that landed in direction `dir`.
  function land(el, dir) {
    var scope = scopeOf(el);
    var name = attr(el, "data-swipe-" + dir);
    var target = name
      ? scope.querySelector('[data-action="' + CSS.escape(name) + '"]')
      : null;
    if (!target) {
      snapBack(el);
      toast(attr(el, "data-swipe-" + dir + "-why") || "Nothing to do that way.", "", null, 0);
      return;
    }
    var form = attr(target, "data-form");
    if (form === "fields") {
      snapBack(el);
      openFields(target);
      return;
    }
    if (form === "nav") {
      snapBack(el);
      target.click();
      return;
    }
    var f = target.form || target.closest("form");
    if (!f) {
      snapBack(el);
      return;
    }
    flush(false);
    var hold = parseInt(attr(el, "data-swipe-hold"), 10) || 5000;
    var p = {
      path: f.getAttribute("action"),
      body: bodyOf(f),
      undo: undoOf(scope, dir),
      label:
        attr(el, "data-swipe-" + dir + "-done") ||
        attr(el, "data-swipe-" + dir + "-label") ||
        "Done",
      open: attr(el, "data-swipe-open"),
      sent: false,
      ok: false,
      undone: false,
      timer: 0,
      toast: null,
      restore: function () {}
    };
    pending = p;
    p.restore = leave(el, dir);
    p.toast = toast(p.label + ".", "Undo", function () {
      undo(p);
    }, hold);
    p.timer = setTimeout(function () {
      if (pending === p) {
        flush(true);
      }
    }, hold);
  }

  function dirOf(el, dx, dy) {
    var row = attr(el, "data-swipe-mode") === "row";
    if (Math.abs(dx) >= Math.abs(dy) || row) {
      if (dx < 0) {
        return "left";
      }
      if (row && attr(el, "data-swipe-far") && dx >= FAR * el.offsetWidth) {
        return "far";
      }
      return "right";
    }
    return dy < 0 ? "up" : "";
  }

  function threshold(el, dir) {
    var size = dir === "up" ? Math.min(el.offsetHeight, window.innerHeight) : el.offsetWidth;
    return Math.min(FRACTION * size, DISTANCE);
  }

  document.addEventListener("pointerdown", function (e) {
    if (e.isPrimary === false || (e.pointerType === "mouse" && e.button !== 0)) {
      return;
    }
    var el = e.target && e.target.closest ? e.target.closest("[data-swipe]") : null;
    if (!el || interactive(e.target, el)) {
      return;
    }
    drag = {
      el: el,
      id: e.pointerId,
      x0: e.clientX,
      y0: e.clientY,
      dx: 0,
      dy: 0,
      t: e.timeStamp,
      vx: 0,
      vy: 0,
      moved: false
    };
  });

  document.addEventListener("pointermove", function (e) {
    var d = drag;
    if (!d || e.pointerId !== d.id) {
      return;
    }
    var dx = e.clientX - d.x0;
    var dy = e.clientY - d.y0;
    if (!d.moved) {
      if (Math.abs(dx) < SLOP && Math.abs(dy) < SLOP) {
        return;
      }
      // A row only swipes sideways: an up or down drag is the page's scroll.
      if (attr(d.el, "data-swipe-mode") === "row" && Math.abs(dy) > Math.abs(dx)) {
        drag = null;
        return;
      }
      d.moved = true;
      if (d.el.setPointerCapture) {
        try {
          d.el.setPointerCapture(e.pointerId);
        } catch (err) {
          // The pointer is gone; the next up ends the drag.
        }
      }
    }
    var dt = Math.max(1, e.timeStamp - d.t);
    d.vx = (dx - d.dx) / dt;
    d.vy = (dy - d.dy) / dt;
    d.dx = dx;
    d.dy = dy;
    d.t = e.timeStamp;
    var row = attr(d.el, "data-swipe-mode") === "row";
    var y = row ? 0 : Math.min(0, dy);
    place(d.el, dx, y, false);
    var dir = dirOf(d.el, dx, row ? 0 : dy);
    var travel = dir === "up" ? -dy : Math.abs(dx);
    setLabel(d.el, dir, dir ? travel / threshold(d.el, dir) : 0);
  });

  function end(e, cancelled) {
    var d = drag;
    if (!d || e.pointerId !== d.id) {
      return;
    }
    drag = null;
    var el = d.el;
    if (!d.moved) {
      if (!cancelled && attr(el, "data-swipe-open") && !interactive(e.target, el)) {
        window.location.assign(attr(el, "data-swipe-open"));
      }
      return;
    }
    if (cancelled) {
      snapBack(el);
      return;
    }
    var row = attr(el, "data-swipe-mode") === "row";
    var dir = dirOf(el, d.dx, row ? 0 : d.dy);
    var travel = dir === "up" ? -d.dy : Math.abs(d.dx);
    var speed = dir === "up" ? -d.vy : Math.abs(d.vx);
    if (dir && (travel >= threshold(el, dir) || (travel >= FLICK_MIN && speed >= FLICK_SPEED))) {
      land(el, dir);
    } else {
      snapBack(el);
    }
  }

  document.addEventListener("pointerup", function (e) {
    end(e, false);
  });
  document.addEventListener("pointercancel", function (e) {
    end(e, true);
  });

  // A waiting action goes before any other change, and before the page is
  // left or put away.
  document.addEventListener("htmx:beforeRequest", function (e) {
    var c = e.detail && e.detail.requestConfig;
    if (c && c.verb && c.verb !== "get") {
      flush(false);
    }
  });
  window.addEventListener("pagehide", function () {
    flush(true);
  });
  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "hidden") {
      flush(true);
    }
  });
})();
