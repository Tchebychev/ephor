const child_process = require("child_process");

function runUnsafe(userDir, cb) {
  // ruleid: sast.js.command-injection
  child_process.exec("ls " + userDir, cb);
}

function runUnsafeSync(host) {
  // ruleid: sast.js.command-injection
  return child_process.execSync(`ping -c 1 ${host}`);
}

function runSafeStatic(cb) {
  // ok: sast.js.command-injection
  child_process.exec("uptime", cb);
}

function runSafeExecFile(userDir, cb) {
  // ok: sast.js.command-injection
  child_process.execFile("ls", [userDir], cb);
}
