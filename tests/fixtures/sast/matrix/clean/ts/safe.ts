import * as child_process from "child_process";
import * as crypto from "crypto";

interface HttpClient {
  get(url: string): Promise<unknown>;
}

export function parseSafeConfig(userPayload: string): unknown {
  return JSON.parse(userPayload);
}

export function listWorkspaceSafe(
  userDir: string,
  callback: (err: Error | null, stdout: string) => void
): void {
  child_process.execFile("ls", ["-la", userDir], callback);
}

export function checkUptimeSafe(
  callback: (err: Error | null, stdout: string) => void
): void {
  child_process.exec("uptime", callback);
}

export function renderCommentSafe(container: HTMLElement, userComment: string): void {
  container.textContent = userComment;
}

export function renderStaticPlaceholderSafe(container: HTMLElement): void {
  container.innerHTML = "<span>Ready</span>";
}

export async function fetchHealthSafe(): Promise<Response> {
  return fetch("https://api.example.com/health");
}

export async function fetchStatusSafe(axios: HttpClient): Promise<unknown> {
  return axios.get("https://api.example.com/status");
}

export function strongSha256Digest(payload: string): string {
  return crypto.createHash("sha256").update(payload).digest("hex");
}
