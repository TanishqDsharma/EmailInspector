import type { Resolver } from './types';

export class DnsError extends Error {}

const endpoints = {
  cloudflare: 'https://cloudflare-dns.com/dns-query',
  google: 'https://dns.google/resolve',
};

const types = { TXT: 16, A: 1, AAAA: 28, MX: 15 } as const;

/** TXT answers may arrive as several quoted chunks that belong together. */
export function joinTxt(data: string): string {
  const parts = data.match(/"(?:[^"\\]|\\.)*"/g);
  if (!parts || !data.startsWith('"')) return data;
  return parts.map((p) => p.slice(1, -1).replace(/\\(.)/g, '$1')).join('');
}

/** DNS over HTTPS, with one cached answer per name for the life of the resolver. */
export function httpsResolver(provider: keyof typeof endpoints, fetcher: typeof fetch = fetch): Resolver {
  const cache = new Map<string, Promise<string[]>>();
  const query = (name: string, type: keyof typeof types) => {
    const clean = name.toLowerCase().replace(/\.$/, '');
    const key = `${type} ${clean}`;
    let answer = cache.get(key);
    if (!answer) cache.set(key, answer = lookup(clean, type));
    return answer;
  };
  async function lookup(name: string, type: keyof typeof types): Promise<string[]> {
    if (!/^[a-z0-9_.-]{1,253}$/.test(name)) throw new DnsError(`“${name}” isn’t a valid DNS name`);
    let body: { Status: number; Answer?: { type: number; data: string }[] };
    try {
      const url = `${endpoints[provider]}?name=${encodeURIComponent(name)}&type=${type}`;
      const res = await fetcher(url, { headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(6000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      body = await res.json();
    } catch (cause) {
      throw new DnsError(`DNS lookup for ${name} failed`, { cause });
    }
    if (body.Status === 3) return [];
    if (body.Status !== 0) throw new DnsError(`DNS server returned an error for ${name}`);
    return (body.Answer ?? []).filter((a) => a.type === types[type]).map((a) => a.data);
  }
  return {
    txt: async (n) => (await query(n, 'TXT')).map(joinTxt),
    a: (n) => query(n, 'A'),
    aaaa: (n) => query(n, 'AAAA'),
    mx: async (n) => (await query(n, 'MX')).map((r) => r.split(/\s+/).pop()!.replace(/\.$/, '')).filter(Boolean),
  };
}
