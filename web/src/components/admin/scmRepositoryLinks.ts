import type { PublicScmProvider } from "../../types/domain";

function appendRepositoryPath(base: URL, repositoryPath: string): string | null {
  const repositorySegments = repositoryPath.split("/");
  if (
    repositorySegments.length < 2 ||
    repositorySegments.some((segment) => !segment || segment === "." || segment === "..")
  ) {
    return null;
  }

  const baseSegments = base.pathname.split("/").filter(Boolean);
  const encodedPath = [...baseSegments, ...repositorySegments]
    .map((segment) => encodeURIComponent(segment))
    .join("/");
  base.pathname = `/${encodedPath}`;
  base.search = "";
  base.hash = "";
  return base.toString().replace(/\/$/, "");
}

export function githubRepositoryWebUrl(
  apiBaseUrl: string,
  repositoryFullName: string,
): string | null {
  try {
    const url = new URL(apiBaseUrl);
    if (
      (url.protocol !== "https:" && url.protocol !== "http:") ||
      !url.hostname ||
      url.username ||
      url.password
    ) {
      return null;
    }

    if (url.hostname.toLowerCase() === "api.github.com") {
      url.hostname = "github.com";
      url.port = "";
      url.pathname = "/";
    } else {
      url.pathname = url.pathname
        .replace(/\/+$/, "")
        .replace(/\/api\/v3$/i, "")
        .replace(/\/api$/i, "");
    }

    return appendRepositoryPath(url, repositoryFullName);
  } catch {
    return null;
  }
}

export function publicRepositoryWebUrl(
  provider: PublicScmProvider,
  repositoryFullName: string,
): string | null {
  const host = provider === "github" ? "https://github.com" : "https://gitlab.com";
  try {
    return appendRepositoryPath(new URL(host), repositoryFullName);
  } catch {
    return null;
  }
}

export function ephorProjectHref(organizationSlug: string, projectSlug: string): string {
  const params = new URLSearchParams({ org: organizationSlug, project: projectSlug });
  return `/?${params.toString()}`;
}
