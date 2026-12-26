/** Browsers say "Failed to fetch" (Chrome), "NetworkError…" (Firefox) or "Load failed" (Safari) when a service can't be reached. */
export function errorText(e: unknown, service = 'The service'): string {
  const m = e instanceof Error ? e.message : String(e);
  if (e instanceof DOMException && (e.name === 'TimeoutError' || e.name === 'AbortError')) return `${service} took too long to answer. Try again.`;
  if (e instanceof TypeError && /fetch|network|load failed/i.test(m)) return `${service} couldn’t be reached. You may be offline, or your network may block it. This says nothing about the email. Try again.`;
  return m;
}
