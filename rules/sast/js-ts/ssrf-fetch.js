async function fetchUnsafe(userUrl) {
  // ruleid: sast.js.ssrf-fetch
  return fetch(userUrl);
}

async function axiosUnsafe(axios, targetUrl) {
  // ruleid: sast.js.ssrf-fetch
  return axios.get(targetUrl);
}

async function fetchSafe() {
  // ok: sast.js.ssrf-fetch
  return fetch("https://api.example.com/health");
}

async function axiosSafe(axios) {
  // ok: sast.js.ssrf-fetch
  return axios.get("https://api.example.com/status");
}
