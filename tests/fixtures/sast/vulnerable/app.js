const child_process = require("child_process");
const crypto = require("crypto");

function evalDynamic(userExpr) {
  return eval(userExpr);
}

function listDir(userDir, cb) {
  child_process.exec("ls " + userDir, cb);
}

function renderComment(el, userComment) {
  el.innerHTML = userComment;
}

async function proxyRequest(userUrl) {
  return fetch(userUrl);
}

function weakDigest(data) {
  return crypto.createHash("md5").update(data).digest("hex");
}

module.exports = { evalDynamic, listDir, renderComment, proxyRequest, weakDigest };
