const child_process = require("child_process");
const crypto = require("crypto");

function parseSafe(userInput) {
  return JSON.parse(userInput);
}

function listDirSafe(userDir, cb) {
  child_process.execFile("ls", [userDir], cb);
}

function renderCommentSafe(el, userComment) {
  el.textContent = userComment;
}

async function fetchHealthSafe() {
  return fetch("https://api.example.com/health");
}

function strongDigest(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

module.exports = { parseSafe, listDirSafe, renderCommentSafe, fetchHealthSafe, strongDigest };
