function renderUnsafe(el, userComment) {
  // ruleid: sast.js.xss-innerhtml
  el.innerHTML = userComment;
}

function writeUnsafe(userBanner) {
  // ruleid: sast.js.xss-innerhtml
  document.write(userBanner);
}

function renderSafeText(el, userComment) {
  // ok: sast.js.xss-innerhtml
  el.textContent = userComment;
}

function renderSafeLiteral(el) {
  // ok: sast.js.xss-innerhtml
  el.innerHTML = "<span>Loading</span>";
}
