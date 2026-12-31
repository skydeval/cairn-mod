// cairn's "Go to" button for the moment of a video a reporter pointed at
// (cairn-mod/src/ui/moment.rs). A press moves the video of the version of the
// post that was reported to that second, shows it and plays it. The button's
// data-video-of names that version, and so does its video's data-video-in: no
// other video is ever used, and the button shows only while that one is on
// the page. Without script the time is there to read.
(function () {
  "use strict";
  if (window.cairnMoment) {
    return;
  }
  window.cairnMoment = true;

  function videoIn(root, key) {
    var videos = root ? root.querySelectorAll("video[data-video-in]") : [];
    for (var i = 0; i < videos.length; i++) {
      if (videos[i].getAttribute("data-video-in") === key) {
        return videos[i];
      }
    }
    return null;
  }

  // The button's video, in its own case first (a page can hold several).
  function videoFor(button) {
    var key = button.getAttribute("data-video-of");
    if (!key) {
      return null;
    }
    return (
      videoIn(button.closest("[data-key-scope]"), key) || videoIn(document, key)
    );
  }

  // The stylesheet shows the buttons with this class.
  function mark() {
    document.querySelectorAll("[data-video-at]").forEach(function (button) {
      button.classList.toggle("has-video", !!videoFor(button));
    });
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mark);
  } else {
    mark();
  }
  document.addEventListener("htmx:afterSettle", mark);

  // Lift the blur (media_veil.html) and open any fold the video is in.
  function show(video) {
    var veil = video.closest(".veil");
    var toggle = veil && veil.querySelector(".veil-toggle");
    if (toggle) {
      toggle.open = true;
    }
    for (var el = video.parentElement; el; el = el.parentElement) {
      if (el.tagName === "DETAILS") {
        el.open = true;
      }
    }
  }

  document.addEventListener("click", function (event) {
    var button = event.target.closest && event.target.closest("[data-video-at]");
    var video = button && videoFor(button);
    var at = button ? parseFloat(button.getAttribute("data-video-at")) : NaN;
    if (!video || !isFinite(at)) {
      return;
    }
    show(video);
    function go() {
      video.onloadedmetadata = null;
      video.currentTime = isFinite(video.duration)
        ? Math.min(at, video.duration)
        : at;
      var played = video.play();
      if (played && played.catch) {
        played.catch(function () {});
      }
    }
    if (video.readyState >= 1) {
      go();
    } else {
      // Nothing is loaded until asked for (preload="none").
      video.onloadedmetadata = go;
      video.preload = "metadata";
      video.load();
    }
    video.scrollIntoView({ block: "center" });
    video.focus({ preventScroll: true });
  });
})();
