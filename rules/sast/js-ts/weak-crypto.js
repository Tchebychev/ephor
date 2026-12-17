const crypto = require("crypto");

function hashUnsafeMd5(data) {
  // ruleid: sast.js.weak-crypto
  return crypto.createHash("md5").update(data).digest("hex");
}

function hashUnsafeSha1(data) {
  // ruleid: sast.js.weak-crypto
  return crypto.createHash("sha1").update(data).digest("hex");
}

function hashSafeSha256(data) {
  // ok: sast.js.weak-crypto
  return crypto.createHash("sha256").update(data).digest("hex");
}
