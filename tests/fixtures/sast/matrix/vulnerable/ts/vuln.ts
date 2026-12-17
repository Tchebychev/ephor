import * as child_process from "child_process";
import * as crypto from "crypto";

interface HttpClient {
  get(url: string): Promise<unknown>;
  post(url: string, body: unknown): Promise<unknown>;
}

export function evaluateDynamicFormula(userExpression: string): unknown {
  return eval(userExpression);
}

export function listWorkspaceDirectory(
  userDir: string,
  callback: (err: Error | null, stdout: string) => void
): void {
  child_process.exec("ls -la " + userDir, callback);
}

export function pingRemoteHost(targetHost: string): string {
  return child_process.execSync(
    `ping -c 1 ${targetHost}`,
    { encoding: "utf8" }
  );
}

export function renderProfileComment(container: HTMLElement, userComment: string): void {
  container.innerHTML = userComment;
}

export function injectBannerHtml(userBanner: string): void {
  document.write(userBanner);
}

export async function proxyWebhookFetch(targetUrl: string): Promise<Response> {
  return fetch(targetUrl, {
    method: "GET",
    headers: { Accept: "application/json" },
  });
}

export async function forwardPartnerPayload(
  axios: HttpClient,
  endpointUrl: string,
  body: Record<string, unknown>
): Promise<unknown> {
  return axios.post(endpointUrl, body);
}

export function legacyMd5Digest(payload: string): string {
  return crypto.createHash("md5").update(payload).digest("hex");
}

export function legacySha1Digest(payload: string): string {
  return crypto.createHash("sha1").update(payload).digest("hex");
}
