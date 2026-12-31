// cairn's "Go to" button for the moment of a video a reporter pointed at
// (cairn-mod/src/ui/moment.rs). A press on [data-video-at] shows the page's
// first video (the case's own, where a page holds several cases), moves it
// to that second and plays it. Without script the time is there to read.
(function () {
  "use strict";
  if (window.cairnMoment) {
    return;
  }
  window.cairnMoment = true;
  // The stylesheet shows the buttons on this, where the page has a video.
  document.documentElement.classList.add("moment-js");

  function videoFor(button) {
    var scope = button.closest("[data-key-scope]");
    return (
      (scope && scope.querySelector("video")) ||
      document.querySelector("main video")
    );
  }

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
