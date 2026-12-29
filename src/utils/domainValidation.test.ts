import { describe, expect, it } from 'vitest';
import { isValidDomain, sanitizeDomainInput } from './domainValidation';

describe('sanitizeDomainInput', () => {
  it('trims, lowercases, and strips scheme, wildcard prefix, path, and port', () => {
    expect(sanitizeDomainInput('  HTTPS://*.Example.COM:443/path/to/page  ')).toBe('example.com');
    expect(sanitizeDomainInput('http://sub.domain.org/foo')).toBe('sub.domain.org');
    expect(sanitizeDomainInput('*.Discord.com')).toBe('discord.com');
    expect(sanitizeDomainInput('example.com:8443')).toBe('example.com');
  });

  it('preserves bare clean domains and empty strings', () => {
    expect(sanitizeDomainInput('example.com')).toBe('example.com');
    expect(sanitizeDomainInput('   ')).toBe('');
  });
});

describe('isValidDomain', () => {
  it('accepts valid multi-label ASCII domains', () => {
    expect(isValidDomain('example.com')).toBe(true);
    expect(isValidDomain('sub.domain.co.uk')).toBe(true);
    expect(isValidDomain('a-1.example.org')).toBe(true);
    expect(isValidDomain('xn--exmple-cua.com')).toBe(true);
  });

  it('rejects empty strings, bare labels, and IPv4 literals', () => {
    expect(isValidDomain('')).toBe(false);
    expect(isValidDomain('localhost')).toBe(false);
    expect(isValidDomain('com')).toBe(false);
    expect(isValidDomain('1.1.1.1')).toBe(false);
    expect(isValidDomain('192.168.1.1')).toBe(false);
  });

  it('rejects URLs, ports, invalid hyphen placement, empty labels, non-ASCII, and control chars', () => {
    expect(isValidDomain('https://example.com')).toBe(false);
    expect(isValidDomain('example.com:443')).toBe(false);
    expect(isValidDomain('-bad.com')).toBe(false);
    expect(isValidDomain('bad-.com')).toBe(false);
    expect(isValidDomain('a..b.com')).toBe(false);
    expect(isValidDomain('exämple.com')).toBe(false);
    expect(isValidDomain('bad\n.com')).toBe(false);
  });

  it('rejects domains exceeding RFC length limits', () => {
    const label64 = 'a'.repeat(64);
    expect(isValidDomain(`${label64}.com`)).toBe(false);

    const tooLong = `${'a'.repeat(62)}.${'b'.repeat(62)}.${'c'.repeat(62)}.${'d'.repeat(62)}.com`;
    expect(tooLong.length).toBeGreaterThan(253);
    expect(isValidDomain(tooLong)).toBe(false);
  });
});
