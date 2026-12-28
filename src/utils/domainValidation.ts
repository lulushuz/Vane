export function sanitizeDomainInput(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^\*\./, '')
    .split('/')[0]
    .split(':')[0];
}

export function isValidDomain(domain: string): boolean {
  if (
    !domain
    || domain.length > 253
    || !domain.includes('.')
    || domain.includes(':')
    || !/^[\x00-\x7F]+$/.test(domain)
  ) {
    return false;
  }
  const labels = domain.split('.');
  // Reject IPv4 literals (all-numeric labels) to match Rust config/domain.rs.
  if (labels.length === 4 && labels.every((label) => /^\d+$/.test(label))) {
    return false;
  }
  return labels.every((label) =>
    label.length > 0
    && label.length <= 63
    && /^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(label),
  );
}
