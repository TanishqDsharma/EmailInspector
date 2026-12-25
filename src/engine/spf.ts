import { inCidr, parseIp } from './net';
import type { AuthResult, Resolver } from './types';

class SpfStop extends Error {
  constructor(readonly result: AuthResult, message: string) { super(message); }
}

interface Context { ip: string; sender: string; helo: string; lookups: number; voids: number; dns: Resolver }

const qualifiers: Record<string, AuthResult> = { '+': 'pass', '-': 'fail', '~': 'softfail', '?': 'neutral' };

function expand(text: string, domain: string, ctx: Context): string {
  const at = ctx.sender.lastIndexOf('@');
  const parsed = parseIp(ctx.ip)!;
  const dotted = parsed.version === 4 ? ctx.ip : [...parsed.value.toString(16).padStart(32, '0')].join('.');
  const values: Record<string, string> = {
    s: ctx.sender, l: at > 0 ? ctx.sender.slice(0, at) : 'postmaster', o: ctx.sender.slice(at + 1),
    d: domain, i: dotted, v: parsed.version === 4 ? 'in-addr' : 'ip6', h: ctx.helo, p: 'unknown',
  };
  return text.replace(/%(?:\{([a-z])(\d*)(r?)([.\-+,/_=]*)\}|([%_-]))/gi, (_, letter, keep, reverse, marks, escape) => {
    if (escape) return escape === '%' ? '%' : escape === '_' ? ' ' : '%20';
    const splitter = new RegExp(`[${(marks || '.').replace(/[\\\]^-]/g, '\\$&')}]`);
    let parts = (values[letter.toLowerCase()] ?? '').split(splitter);
    if (reverse) parts.reverse();
    if (keep && Number(keep) > 0) parts = parts.slice(-Number(keep));
    return parts.join('.');
  });
}

function spend(ctx: Context) {
  if (++ctx.lookups > 10) throw new SpfStop('permerror', 'The SPF record needs more than 10 DNS lookups');
}

function track(ctx: Context, answers: string[]): string[] {
  if (!answers.length && ++ctx.voids > 2) throw new SpfStop('permerror', 'The SPF record points to too many missing names');
  return answers;
}

async function addressMatch(host: string, prefix: string, ctx: Context): Promise<boolean> {
  const v4 = parseIp(ctx.ip)!.version === 4;
  const [four = '', six = ''] = prefix.split('//');
  const bits = (v4 ? four.replace('/', '') : six) || (v4 ? '32' : '128');
  const answers = track(ctx, await (v4 ? ctx.dns.a(host) : ctx.dns.aaaa(host)));
  return answers.some((ip) => inCidr(ctx.ip, `${ip}/${bits}`));
}

async function check(domain: string, ctx: Context): Promise<{ result: AuthResult; detail: string }> {
  const records = (await ctx.dns.txt(domain)).filter((r) => /^v=spf1(?:\s|$)/i.test(r));
  if (!records.length) return { result: 'none', detail: `${domain} doesn’t publish an SPF record` };
  if (records.length > 1) throw new SpfStop('permerror', `${domain} publishes more than one SPF record`);
  let redirect = '';
  for (const term of records[0]!.trim().split(/\s+/).slice(1)) {
    const modifier = /^([a-z][\w.-]*)=(.*)$/i.exec(term);
    if (modifier) {
      if (modifier[1]!.toLowerCase() === 'redirect') redirect = modifier[2]!;
      continue;
    }
    const m = /^([+?~-]?)(all|include|a|mx|ptr|ip4|ip6|exists)(?::([^/]*(?:\/(?!\d)[^/]*)*|[^/]+))?((?:\/\d+)?(?:\/\/\d+)?)$/i.exec(term);
    if (!m) throw new SpfStop('permerror', `${domain} has an SPF term that can’t be read: ${term}`);
    const [, sign, rawKind, arg = '', prefix = ''] = m;
    const kind = rawKind!.toLowerCase();
    const target = arg ? expand(arg, domain, ctx) : domain;
    let hit = false;
    if (kind === 'all') hit = true;
    else if (kind === 'ip4' || kind === 'ip6') hit = inCidr(ctx.ip, `${arg}${prefix}`);
    else {
      spend(ctx);
      if (kind === 'include') {
        const inner = await check(target, ctx);
        if (inner.result === 'none') throw new SpfStop('permerror', `${target} is included but has no SPF record`);
        hit = inner.result === 'pass';
      } else if (kind === 'a') hit = await addressMatch(target, prefix, ctx);
      else if (kind === 'mx') {
        for (const host of track(ctx, await ctx.dns.mx(target)).slice(0, 10)) {
          if (await addressMatch(host, prefix, ctx)) { hit = true; break; }
        }
      } else if (kind === 'exists') hit = track(ctx, await ctx.dns.a(target)).length > 0;
    }
    if (hit) {
      const result = qualifiers[sign || '+']!;
      return { result, detail: `${ctx.ip} matched “${term}” in the SPF record for ${domain}` };
    }
  }
  if (redirect) {
    spend(ctx);
    const next = await check(expand(redirect, domain, ctx), ctx);
    if (next.result === 'none') throw new SpfStop('permerror', `${domain} redirects to a name with no SPF record`);
    return next;
  }
  return { result: 'neutral', detail: `The SPF record for ${domain} says nothing about ${ctx.ip}` };
}

/** Evaluates SPF (RFC 7208) against current DNS. */
export async function checkSpf(ip: string, sender: string, helo: string, dns: Resolver): Promise<{ result: AuthResult; domain: string; detail: string }> {
  const domain = (sender.includes('@') ? sender.slice(sender.lastIndexOf('@') + 1) : sender || helo).toLowerCase();
  if (!domain || !parseIp(ip)) return { result: 'none', domain, detail: 'No sender domain or IP address to check' };
  try {
    const ctx = { ip: ip.replace(/^ipv6:/i, ''), sender: sender || `postmaster@${helo}`, helo, lookups: 0, voids: 0, dns };
    return { domain, ...(await check(domain, ctx)) };
  } catch (error) {
    if (error instanceof SpfStop) return { result: error.result, domain, detail: error.message };
    return { result: 'temperror', domain, detail: error instanceof Error ? error.message : 'DNS lookup failed' };
  }
}
