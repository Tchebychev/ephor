function runUnsafe(userInput) {
  // ruleid: sast.js.no-eval
  return eval(userInput);
}

function runSafe(userInput) {
  // ok: sast.js.no-eval
  return JSON.parse(userInput);
}
