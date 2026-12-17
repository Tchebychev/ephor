const child_process = require("child_process");
const crypto = require("crypto");

function parseSafeConfig(userPayload) {
  return JSON.parse(userPayload);
}

function listWorkspaceSafe(userDir, callback) {
  child_process.execFile("ls", ["-la", userDir], callback);
}

function checkUptimeSafe(callback) {
  child_process.exec("uptime", callback);
}

function renderCommentSafe(container, userComment) {
  container.textContent = userComment;
}

function renderStaticPlaceholderSafe(container) {
  container.innerHTML = "<span>Loading</span>";
}

async function fetchHealthSafe() {
  return fetch("https://api.example.com/health");
}

async function fetchStatusSafe(axios) {
  return axios.get("https://api.example.com/status");
}

function strongSha256Digest(payload) {
  return crypto.createHash("sha256").update(payload).digest("hex");
}

function strongSha512Digest(payload) {
  return crypto.createHash("sha512").update(payload).digest("hex");
}

module.exports = {
  parseSafeConfig,
  listWorkspaceSafe,
  checkUptimeSafe,
  renderCommentSafe,
  renderStaticPlaceholderSafe,
  fetchHealthSafe,
  fetchStatusSafe,
  strongSha256Digest,
  strongSha512Digest,
};
