export function slugifyDisplayName(displayName: string): string {
  return displayName
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

export function createUniqueSlug(displayName: string, existingSlugs: Iterable<string>): string {
  const baseSlug = slugifyDisplayName(displayName);
  if (!baseSlug) {
    throw new Error("Le nom doit contenir une lettre ou un chiffre pour générer un slug.");
  }

  const existing = new Set(Array.from(existingSlugs, (slug) => slug.toLowerCase()));
  let slug = baseSlug;
  for (let suffix = 2; existing.has(slug); suffix += 1) {
    slug = `${baseSlug}-${suffix}`;
  }
  return slug;
}
