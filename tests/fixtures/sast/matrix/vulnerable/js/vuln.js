const child_process = require("child_process");
const crypto = require("crypto");

function evaluateDynamicFormula(userExpression) {
  return eval(userExpression);
}

function listWorkspaceDirectory(userDir, callback) {
  child_process.exec("ls -la " + userDir, callback);
}

function pingRemoteHost(targetHost) {
  return child_process.execSync(
    `ping -c 1 ${targetHost}`,
    { encoding: "utf8" }
  );
}

function renderProfileComment(container, userComment) {
  container.innerHTML = userComment;
}

function replaceCardMarkup(cardElement, userMarkup) {
  cardElement.outerHTML = userMarkup;
}

function injectBannerHtml(userBanner) {
  document.write(userBanner);
}

async function proxyWebhookFetch(targetUrl) {
  return fetch(targetUrl, {
    method: "GET",
    headers: { Accept: "application/json" },
  });
}

async function fetchPartnerStatus(axios, endpointUrl) {
  return axios.get(endpointUrl);
}

function legacyMd5Digest(payload) {
  return crypto.createHash("md5").update(payload).digest("hex");
}

function legacySha1Digest(payload) {
  return crypto.createHash("sha1").update(payload).digest("hex");
}

module.exports = {
  evaluateDynamicFormula,
  listWorkspaceDirectory,
  pingRemoteHost,
  renderProfileComment,
  replaceCardMarkup,
  injectBannerHtml,
  proxyWebhookFetch,
  fetchPartnerStatus,
  legacyMd5Digest,
  legacySha1Digest,
};
