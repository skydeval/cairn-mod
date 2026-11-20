// cairn: tells the server whether this device's window is narrow, so the
// case screens can open in the member's narrow-screen layout. It keeps the
// cairn_vw cookie (narrow or wide; not secret, not HttpOnly) in step with
// the 820px breakpoint of cairn.css. When the width crosses it on a case
// screen, the page is loaded once more in the right layout, unless the
// member asked for the wide one there (?force=wide).
(function () {
  "use strict";
  var mq = window.matchMedia("(max-width: 820px)");

  function want() {
    return mq.matches ? "narrow" : "wide";
  }

  function stored() {
    var m = document.cookie.match(/(?:^|;\s*)cairn_vw=(narrow|wide)/);
    return m ? m[1] : null;
  }

  function keep() {
    document.cookie =
      "cairn_vw=" + want() + "; Path=/ui; SameSite=Lax; Secure; Max-Age=31536000";
  }

  var reloaded = false;

  function reloadOnce() {
    if (reloaded) {
      return;
    }
    if (location.pathname.indexOf("/ui/work") !== 0) {
      return;
    }
    if (/[?&]force=/.test(location.search)) {
      return;
    }
    reloaded = true;
    location.reload();
  }

  var before = stored();
  keep();
  // The server guessed before the cookie said otherwise.
  if (before !== want()) {
    reloadOnce();
  }

  function changed() {
    keep();
    reloadOnce();
  }

  if (mq.addEventListener) {
    mq.addEventListener("change", changed);
  } else if (mq.addListener) {
    mq.addListener(changed);
  }
})();
