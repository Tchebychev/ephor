import { ApiClientError } from "../api/client";

const MAX_SLUG_LENGTH = 64;

export function slugifyDisplayName(displayName: string): string {
  return displayName
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, MAX_SLUG_LENGTH)
    .replace(/-+$/g, "");
}

export function createUniqueSlug(displayName: string, existingSlugs: Iterable<string>): string {
  const baseSlug = slugifyDisplayName(displayName);
  if (!baseSlug) {
    throw new Error("Le nom doit contenir une lettre ou un chiffre pour générer un slug.");
  }

  const existing = new Set(Array.from(existingSlugs, (slug) => slug.toLowerCase()));
  let slug = baseSlug;
  for (let suffix = 2; existing.has(slug); suffix += 1) {
    const suffixText = `-${suffix}`;
    const prefix = baseSlug
      .slice(0, Math.max(1, MAX_SLUG_LENGTH - suffixText.length))
      .replace(/-+$/g, "");
    slug = `${prefix}${suffixText}`;
  }
  return slug;
}

export async function createWithUniqueSlug<T>(
  displayName: string,
  existingSlugs: Iterable<string>,
  create: (slug: string) => Promise<T>,
): Promise<T> {
  const usedSlugs = new Set(Array.from(existingSlugs, (slug) => slug.toLowerCase()));

  for (let attempt = 0; attempt < 20; attempt += 1) {
    const slug = createUniqueSlug(displayName, usedSlugs);
    try {
      return await create(slug);
    } catch (error) {
      if (!(error instanceof ApiClientError) || error.status !== 409) throw error;
      usedSlugs.add(slug);
    }
  }

  throw new Error("Impossible de générer un slug unique pour ce nom.");
}
