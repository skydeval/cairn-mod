// cairn's drag-and-drop reordering (cairn-mod/src/ui/sort.rs). Any list
// marked up as below is sortable; its whole new order is saved in one
// request through the list's own form, which htmx sends live. The answer
// may redraw the list, or (a form whose hx-target is elsewhere, such as the
// report screen's cards) leave it as moved.
//
//   [data-sort]          the list. data-sort-form names its save form (an
//                        id); data-sort-across lets items change group.
//   [data-sort-group]    optional: a group, data-sort-id its id (empty for
//                        a group that is not one, such as "in no group");
//                        data-sort-closed: it takes no item from another.
//   [data-sort-items]    where items sit: in each group, or the list itself.
//   [data-sort-item]     an item, data-sort-id its key.
//   data-sort-label      what an item or group is called when announced.
//   button[data-sort-handle]  inside an item or a group's head: drag it
//                        (mouse: HTML5 drag and drop; touch and pen:
//                        pointer events), or from the keyboard: Space picks
//                        up, the arrow keys move, Space drops, Escape puts
//                        it back; Alt+arrow moves it at once.
//
// The save form gets, in order: `group` for each group with an id, then
// `item` for each item and, when the list has groups, `item_group` beside
// each (its group's id). Without script the page's own buttons do the
// moving (html.sort-js hides them and shows the handles).
(function () {
  if (window.cairnSort) {
    return;
  }
  window.cairnSort = true;
  document.documentElement.classList.add("sort-js");

  var drag = null; // {el, root, pointer}: pointer null for a mouse drag
  var held = null; // {el, before}: picked up from the keyboard
  var pending = null; // the save in flight (see save)
  var nudge = null; // {root, el, before, timer}: Alt+arrow moves, saved once
  var indicator = null;
  var live = null;

  function announce(text) {
    if (!live) {
      live = document.createElement("div");
      live.className = "sort-live";
      live.setAttribute("role", "status");
      live.setAttribute("aria-live", "polite");
      document.body.appendChild(live);
    }
    live.textContent = "";
    window.setTimeout(function () {
      live.textContent = text;
    }, 50);
  }

  // The item or group a handle moves.
  function unitOf(handle) {
    return handle.closest("[data-sort-item], [data-sort-group]");
  }
  function isGroup(el) {
    return el.hasAttribute("data-sort-group");
  }
  function handleOf(el) {
    var hs = el.querySelectorAll("[data-sort-handle]");
    for (var i = 0; i < hs.length; i++) {
      if (unitOf(hs[i]) === el) {
        return hs[i];
      }
    }
    return null;
  }
  function itemsBox(el) {
    return el.matches("[data-sort-items]") ? el : el.querySelector("[data-sort-items]");
  }
  // The units beside `el` that can move: its container's children of the
  // same kind with a handle of their own.
  function movable(container, group) {
    var out = [];
    for (var c = container.firstElementChild; c; c = c.nextElementSibling) {
      var ok = group ? c.hasAttribute("data-sort-group") : c.hasAttribute("data-sort-item");
      if (ok && handleOf(c)) {
        out.push(c);
      }
    }
    return out;
  }
  function groups(root) {
    return Array.prototype.slice.call(root.querySelectorAll("[data-sort-group]"));
  }
  function label(el) {
    return el.getAttribute("data-sort-label") || el.getAttribute("data-sort-id") || "";
  }

  function serialize(root) {
    var out = [];
    groups(root).forEach(function (g) {
      var id = g.getAttribute("data-sort-id");
      if (id) {
        out.push(["group", id]);
      }
    });
    var grouped = groups(root).length > 0;
    root.querySelectorAll("[data-sort-item]").forEach(function (it) {
      out.push(["item", it.getAttribute("data-sort-id")]);
      if (grouped) {
        var g = it.closest("[data-sort-group]");
        out.push(["item_group", (g && g.getAttribute("data-sort-id")) || ""]);
      }
    });
    return out;
  }
  function same(a, b) {
    return JSON.stringify(a) === JSON.stringify(b);
  }

  // Where `el` is now, in words.
  function whereText(el) {
    var list = movable(el.parentElement, isGroup(el));
    var text = label(el) + ", " + (list.indexOf(el) + 1) + " of " + list.length;
    if (!isGroup(el)) {
      var g = el.closest("[data-sort-group]");
      if (g) {
        text += " in " + label(g);
      }
    }
    return text;
  }

  function save(root, el, focus, before) {
    var form = document.getElementById(root.getAttribute("data-sort-form"));
    if (!form || same(before.order, serialize(root))) {
      return false;
    }
    form.querySelectorAll("[data-sort-field]").forEach(function (f) {
      f.remove();
    });
    serialize(root).forEach(function (kv) {
      var i = document.createElement("input");
      i.type = "hidden";
      i.name = kv[0];
      i.value = kv[1];
      i.setAttribute("data-sort-field", "");
      form.appendChild(i);
    });
    pending = {
      root: root.id,
      id: el.getAttribute("data-sort-id"),
      group: isGroup(el),
      focus: focus,
      text: "Moved " + whereText(el) + ". Saved.",
      form: form,
      snap: before.snap,
    };
    root.classList.add("sort-busy");
    if (form.requestSubmit) {
      form.requestSubmit();
    } else {
      form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    }
    return true;
  }
  function snapshot(root) {
    return { order: serialize(root), snap: root.cloneNode(true) };
  }

  // ---- placing --------------------------------------------------------

  function clearIndicator() {
    if (indicator) {
      indicator.remove();
      indicator = null;
    }
  }
  // Show where `el` would land for a pointer at y over `over`.
  function place(el, root, y, over) {
    var group = isGroup(el);
    var container;
    if (group) {
      container = el.parentElement;
    } else if (groups(root).length) {
      var g = over && over.closest ? over.closest("[data-sort-group]") : null;
      var from = el.closest("[data-sort-group]");
      if (!g || !root.contains(g)) {
        return;
      }
      if (g !== from && (!root.hasAttribute("data-sort-across") || g.hasAttribute("data-sort-closed"))) {
        return;
      }
      container = itemsBox(g);
    } else {
      container = itemsBox(root);
    }
    if (!container) {
      return;
    }
    var list = movable(container, group).filter(function (c) {
      return c !== el;
    });
    var before = null;
    for (var i = 0; i < list.length; i++) {
      var r = list[i].getBoundingClientRect();
      if (y < r.top + r.height / 2) {
        before = list[i];
        break;
      }
    }
    if (!before) {
      var last = list[list.length - 1];
      before = last ? last.nextElementSibling : container.firstElementChild;
      if (before === el) {
        before = el.nextElementSibling;
      }
    }
    if (!indicator || indicator.parentElement !== container) {
      clearIndicator();
      var tag = /^(UL|OL)$/.test(container.tagName) ? "li" : "div";
      indicator = document.createElement(tag);
      indicator.className = "sort-indicator";
      indicator.setAttribute("aria-hidden", "true");
    }
    if (before !== indicator) {
      container.insertBefore(indicator, before);
    }
  }
  function dropAt(el, root, focus) {
    if (!indicator) {
      return false;
    }
    var parent = indicator.parentElement;
    var next = indicator.nextSibling;
    clearIndicator();
    el.classList.remove("sort-dragging");
    el.draggable = false;
    var before = snapshot(root);
    parent.insertBefore(el, next);
    return save(root, el, focus, before);
  }
  // Put back a list as it was (`snap`), its forms live again.
  function restore(root, snap) {
    root.replaceWith(snap);
    if (window.htmx) {
      window.htmx.process(snap);
    }
  }

  // ---- mouse: HTML5 drag and drop --------------------------------------

  document.addEventListener("mousedown", function (e) {
    var h = e.target.closest && e.target.closest("[data-sort-handle]");
    if (!h || e.button !== 0) {
      return;
    }
    var el = unitOf(h);
    var root = el && el.closest("[data-sort]");
    if (root && !root.classList.contains("sort-busy")) {
      el.draggable = true;
    }
  });
  document.addEventListener("mouseup", function () {
    if (!drag) {
      document.querySelectorAll("[data-sort] [draggable=true]").forEach(function (d) {
        d.draggable = false;
      });
    }
  });
  document.addEventListener("dragstart", function (e) {
    var el = e.target;
    if (!el.draggable || !el.matches || !el.matches("[data-sort-item], [data-sort-group]")) {
      return;
    }
    var root = el.closest("[data-sort]");
    // Only the innermost unit drags (a group's items are inside it).
    if (!root || drag) {
      e.preventDefault();
      return;
    }
    e.stopPropagation();
    drag = { el: el, root: root, pointer: null };
    e.dataTransfer.effectAllowed = "move";
    e.dataTransfer.setData("text/plain", el.getAttribute("data-sort-id") || "");
    window.setTimeout(function () {
      el.classList.add("sort-dragging");
    }, 0);
  });
  document.addEventListener("dragover", function (e) {
    if (!drag || drag.pointer !== null) {
      return;
    }
    if (!drag.root.contains(e.target)) {
      // Outside the list: no drop here.
      clearIndicator();
      return;
    }
    e.preventDefault();
    e.dataTransfer.dropEffect = "move";
    place(drag.el, drag.root, e.clientY, e.target);
  });
  document.addEventListener("drop", function (e) {
    if (!drag || drag.pointer !== null || !drag.root.contains(e.target)) {
      return;
    }
    e.preventDefault();
    dropAt(drag.el, drag.root, false);
  });
  document.addEventListener("dragend", function () {
    if (!drag || drag.pointer !== null) {
      return;
    }
    drag.el.classList.remove("sort-dragging");
    drag.el.draggable = false;
    clearIndicator();
    drag = null;
  });

  // ---- touch and pen: pointer events ------------------------------------

  document.addEventListener("pointerdown", function (e) {
    if (e.pointerType === "mouse" || drag) {
      return;
    }
    var h = e.target.closest && e.target.closest("[data-sort-handle]");
    if (!h) {
      return;
    }
    var el = unitOf(h);
    var root = el && el.closest("[data-sort]");
    if (!root || root.classList.contains("sort-busy")) {
      return;
    }
    e.preventDefault();
    if (h.setPointerCapture) {
      h.setPointerCapture(e.pointerId);
    }
    drag = { el: el, root: root, pointer: e.pointerId };
    el.classList.add("sort-dragging");
  });
  document.addEventListener("pointermove", function (e) {
    if (!drag || drag.pointer !== e.pointerId) {
      return;
    }
    e.preventDefault();
    var over = document.elementFromPoint(e.clientX, e.clientY);
    if (over && drag.root.contains(over)) {
      place(drag.el, drag.root, e.clientY, over);
    } else {
      clearIndicator();
    }
    // Scroll near the window's top or bottom edge.
    var edge = 48;
    if (e.clientY < edge) {
      window.scrollBy(0, -12);
    } else if (e.clientY > window.innerHeight - edge) {
      window.scrollBy(0, 12);
    }
  });
  function pointerEnd(e, drop) {
    if (!drag || drag.pointer !== e.pointerId) {
      return;
    }
    var d = drag;
    drag = null;
    d.el.classList.remove("sort-dragging");
    if (drop) {
      dropAt(d.el, d.root, false);
    }
    clearIndicator();
  }
  document.addEventListener("pointerup", function (e) {
    pointerEnd(e, true);
  });
  document.addEventListener("pointercancel", function (e) {
    pointerEnd(e, false);
  });

  // ---- keyboard ------------------------------------------------------------

  // Move `el` one place up (-1) or down (1): within its container, else
  // (items of a list whose items change group) to the next group open to
  // it. Returns whether it moved.
  function step(el, root, dir) {
    var group = isGroup(el);
    var list = movable(el.parentElement, group);
    var at = list.indexOf(el);
    var to = list[at + dir];
    if (to) {
      el.parentElement.insertBefore(el, dir < 0 ? to : to.nextElementSibling);
      return true;
    }
    if (group || !root.hasAttribute("data-sort-across")) {
      return false;
    }
    var gs = groups(root);
    var from = el.closest("[data-sort-group]");
    for (var i = gs.indexOf(from) + dir; i >= 0 && i < gs.length; i += dir) {
      if (gs[i].hasAttribute("data-sort-closed")) {
        continue;
      }
      var box = itemsBox(gs[i]);
      var there = movable(box, false);
      if (dir < 0) {
        var last = there[there.length - 1];
        box.insertBefore(el, last ? last.nextElementSibling : box.firstElementChild);
      } else {
        box.insertBefore(el, there[0] || box.firstElementChild);
      }
      return true;
    }
    return false;
  }
  function refocus(el) {
    var h = handleOf(el);
    if (h) {
      h.focus();
    }
  }
  // `step`, keeping the handle focused (moving a node blurs it).
  var moving = false;
  function move(el, root, dir) {
    moving = true;
    try {
      if (step(el, root, dir)) {
        refocus(el);
      }
    } finally {
      moving = false;
    }
  }
  // Leaving a picked-up handle puts its row back.
  document.addEventListener("focusout", function (e) {
    if (!held || moving || !e.target.closest || unitOf(e.target) !== held.el) {
      return;
    }
    var root = held.el.closest("[data-sort]");
    if (root) {
      cancelHeld(root, false);
    } else {
      held = null;
    }
  });

  document.addEventListener("keydown", function (e) {
    var h = e.target.closest && e.target.closest("[data-sort-handle]");
    if (!h) {
      return;
    }
    var el = unitOf(h);
    var root = el && el.closest("[data-sort]");
    if (!root || root.classList.contains("sort-busy")) {
      return;
    }
    var up = e.key === "ArrowUp" || e.key === "ArrowLeft";
    var down = e.key === "ArrowDown" || e.key === "ArrowRight";
    if (held && held.el === el) {
      if (up || down) {
        e.preventDefault();
        move(el, root, up ? -1 : 1);
        announce(whereText(el));
      } else if (e.key === " " || e.key === "Enter") {
        e.preventDefault();
        var before = held.before;
        held = null;
        el.classList.remove("sort-held");
        h.setAttribute("aria-pressed", "false");
        if (!save(root, el, true, before)) {
          announce("Dropped " + label(el) + ". The order is unchanged.");
        }
      } else if (e.key === "Escape") {
        e.preventDefault();
        cancelHeld(root, true);
      }
      return;
    }
    if (e.altKey && (up || down)) {
      e.preventDefault();
      if (!nudge) {
        nudge = { root: root, el: el, before: snapshot(root) };
      }
      window.clearTimeout(nudge.timer);
      move(el, root, up ? -1 : 1);
      announce(whereText(el));
      nudge.timer = window.setTimeout(function () {
        var n = nudge;
        nudge = null;
        save(n.root, n.el, true, n.before);
      }, 600);
    } else if (e.key === " " || e.key === "Enter") {
      e.preventDefault();
      held = { el: el, before: snapshot(root) };
      el.classList.add("sort-held");
      h.setAttribute("aria-pressed", "true");
      announce(
        "Picked up " + whereText(el) + ". Arrow keys move it, Space drops it, Escape puts it back."
      );
    }
  });
  function cancelHeld(root, focus) {
    var el = held.el;
    var id = el.getAttribute("data-sort-id");
    var group = isGroup(el);
    var snap = held.before.snap;
    held = null;
    if (same(serialize(root), serialize(snap))) {
      // Nothing moved: keep the list (and the focus) as it is.
      el.classList.remove("sort-held");
      var h = handleOf(el);
      if (h) {
        h.setAttribute("aria-pressed", "false");
      }
    } else {
      restore(root, snap);
      var back = find(snap, id, group);
      if (back && focus) {
        refocus(back);
      }
    }
    announce("Put back " + label(el) + ".");
  }
  function find(root, id, group) {
    var sel = group ? "[data-sort-group]" : "[data-sort-item]";
    var all = root.querySelectorAll(sel);
    for (var i = 0; i < all.length; i++) {
      if (all[i].getAttribute("data-sort-id") === id) {
        return all[i];
      }
    }
    return null;
  }

  // ---- after a save -------------------------------------------------------

  document.addEventListener("htmx:afterRequest", function (e) {
    if (!pending || e.detail.elt !== pending.form) {
      return;
    }
    var xhr = e.detail.xhr;
    var refused =
      !e.detail.successful ||
      (xhr && /^afterbegin/.test(xhr.getResponseHeader("HX-Reswap") || ""));
    if (refused) {
      // Put the list back as cairn still has it; the section shows why.
      var root = document.getElementById(pending.root);
      if (root && pending.snap) {
        restore(root, pending.snap);
      }
      pending = null;
      announce("Not saved. The order is as it was.");
    } else {
      pending.done = true;
    }
  });
  document.addEventListener("htmx:afterSettle", function () {
    if (!pending) {
      return;
    }
    var p = pending;
    var root = document.getElementById(p.root);
    if (!root) {
      return;
    }
    if (root.classList.contains("sort-busy")) {
      // Saved, and the answer left the list in place: it is ready again.
      if (!p.done) {
        return;
      }
      root.classList.remove("sort-busy");
    }
    pending = null;
    var el = find(root, p.id, p.group);
    if (el && p.focus) {
      refocus(el);
    }
    announce(p.text);
  });
})();
