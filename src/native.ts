/**
 * Matches `candidate` against the allow-list: same scheme and host, and the
 * path starts with the allowed path. Query and fragment are ignored when
 * matching (and the callback replaces them anyway).
 */
export function isAllowedRedirect(candidate: string, allowed: readonly string[]): boolean {
  let url: URL;
  try {
    url = new URL(candidate);
  } catch {
    return false;
  }
  if (url.username || url.password) return false;
  return allowed.some((entry) => {
    let a: URL;
    try {
      a = new URL(entry);
    } catch {
      return false;
    }
    if (a.protocol !== url.protocol || a.host !== url.host) return false;
    const base = a.pathname.endsWith("/") ? a.pathname : `${a.pathname}/`;
    return url.pathname === a.pathname || url.pathname.startsWith(base) || a.pathname === "/";
  });
}

/** Adds a query parameter to an app link, keeping what's there. */
export function withParam(link: string, key: string, value: string): string {
  const url = new URL(link);
  url.searchParams.set(key, value);
  return url.toString();
}
