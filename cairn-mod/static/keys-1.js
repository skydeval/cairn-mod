// cairn's keyboard shortcuts on the case screens (cairn-mod/src/ui/work/keys.rs).
// One listener; nothing happens while <html data-keys="off"> (the member's
// choice), while a field has focus, or with Ctrl, Meta or Alt held.
//
//   [data-key-scope]     where keys act: the case on screen. With several,
//                        the one marked aria-current="true", else the first.
//   [data-key="d"]       inside the scope: what the key does. Shift is
//                        literal: "A" is written "shift+a". A
//                        data-form="direct" element is clicked (one press
//                        posts, as a mouse click would); data-form="fields"
//                        is a <details> opened with its first field focused,
//                        never submitted; data-form="nav" is a link followed.
//   [data-key-list]      a list of rows ([data-key-row]); j and k (or the
//                        down and up arrows) move aria-selected and click
//                        the row, which loads it.
//   dialog#keys-help     opened by "?"; Escape closes it and any open form.
(function () {
  "use strict";
  if (window.cairnKeys) {
    return;
  }
  window.cairnKeys = true;

  function on() {
    return document.documentElement.getAttribute("data-keys") !== "off";
  }

  function typing(el) {
    if (!el || el === document.body) {
      return false;
    }
    if (el.isContentEditable) {
      return true;
    }
    var tag = el.tagName;
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
  }

  // "d", "shift+a", "?", "Escape", "ArrowDown".
  function nameOf(e) {
    var k = e.key;
    if (k.length === 1 && /[a-z]/i.test(k)) {
      return e.shiftKey ? "shift+" + k.toLowerCase() : k.toLowerCase();
    }
    return k;
  }

  function scope() {
    return (
      document.querySelector('[data-key-scope][aria-current="true"]') ||
      document.querySelector("[data-key-scope]")
    );
  }

  function help() {
    return document.getElementById("keys-help");
  }

  function openFields(el) {
    el.open = true;
    var field = el.querySelector(
      "input:not([type=hidden]), select, textarea, button"
    );
    if (field) {
      field.focus();
    }
  }

  function act(el) {
    var form = el.getAttribute("data-form");
    if (form === "fields") {
      openFields(el);
    } else if (form === "direct" || form === "nav") {
      el.click();
    }
  }

  function move(list, by) {
    var rows = Array.prototype.slice.call(
      list.querySelectorAll("[data-key-row]")
    );
    if (!rows.length) {
      return;
    }
    var at = -1;
    for (var i = 0; i < rows.length; i++) {
      if (rows[i].getAttribute("aria-selected") === "true") {
        at = i;
      }
    }
    var next = Math.max(0, Math.min(rows.length - 1, at + by));
    if (next === at) {
      return;
    }
    rows.forEach(function (r) {
      r.setAttribute("aria-selected", "false");
    });
    var row = rows[next];
    row.setAttribute("aria-selected", "true");
    row.scrollIntoView({ block: "nearest" });
    row.focus();
    row.click();
  }

  function closeAll() {
    var d = help();
    if (d && d.open) {
      d.close();
      return true;
    }
    var s = scope();
    var open = s ? s.querySelectorAll("details[open][data-form]") : [];
    for (var i = 0; i < open.length; i++) {
      open[i].open = false;
    }
    return open.length > 0;
  }

  document.addEventListener("keydown", function (e) {
    if (!on() || e.ctrlKey || e.metaKey || e.altKey || e.defaultPrevented) {
      return;
    }
    var name = nameOf(e);
    if (name === "Escape") {
      if (closeAll()) {
        e.preventDefault();
      }
      return;
    }
    if (typing(e.target)) {
      return;
    }
    var d = help();
    if (d && d.open) {
      return;
    }
    if (name === "?") {
      if (d && typeof d.showModal === "function") {
        e.preventDefault();
        d.showModal();
      }
      return;
    }
    var list = document.querySelector("[data-key-list]");
    if (list && (name === "j" || name === "ArrowDown")) {
      e.preventDefault();
      move(list, 1);
      return;
    }
    if (list && (name === "k" || name === "ArrowUp")) {
      e.preventDefault();
      move(list, -1);
      return;
    }
    var s = scope();
    if (!s) {
      return;
    }
    var el = s.querySelector('[data-key="' + CSS.escape(name) + '"]');
    if (el) {
      e.preventDefault();
      act(el);
    }
  });
})();
