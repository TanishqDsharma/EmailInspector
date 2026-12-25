import { readFileSync } from 'node:fs';
import type { Resolver } from '../src/engine';

export const sample = (name: string) => new Uint8Array(readFileSync(new URL(`../samples/${name}.eml`, import.meta.url)));

type Zone = Record<string, { txt?: string[]; a?: string[]; aaaa?: string[]; mx?: string[] }>;

/** A resolver that answers from a fixed table, so tests never touch the network. */
export const zone = (records: Zone): Resolver => ({
  txt: async (n) => records[n]?.txt ?? [],
  a: async (n) => records[n]?.a ?? [],
  aaaa: async (n) => records[n]?.aaaa ?? [],
  mx: async (n) => records[n]?.mx ?? [],
});

export const email = (headers: string[], body = 'Hello') => [...headers, '', body].join('\r\n');
export const bytes = (text: string) => new TextEncoder().encode(text);
