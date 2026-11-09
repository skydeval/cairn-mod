// cairn's Link safety screens: a Copy button copies the text of the element
// its data-copy-from attribute names (an element id). The value itself is
// only ever element text, never an attribute a browser follows ( U11).
document.addEventListener("click", function (e) {
  var b = e.target.closest("button[data-copy-from]");
  if (!b) {
    return;
  }
  var el = document.getElementById(b.getAttribute("data-copy-from"));
  if (el && navigator.clipboard) {
    navigator.clipboard.writeText(el.textContent);
  }
});
