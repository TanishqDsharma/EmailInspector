import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';

/** The built app may talk to the two DNS providers and nothing else. */
const policy = [
  "default-src 'none'", "script-src 'self'", "style-src 'self' 'unsafe-inline'", "font-src 'self'", "img-src 'self' data: blob:",
  "connect-src 'self' https://cloudflare-dns.com https://dns.google", "frame-src 'self'", "base-uri 'none'", "form-action 'none'",
].join('; ');

const contentSecurityPolicy: Plugin = {
  name: 'content-security-policy',
  apply: 'build',
  transformIndexHtml: () => [{ tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: policy }, injectTo: 'head-prepend' }],
};

export default defineConfig({
  base: './',
  plugins: [react(), contentSecurityPolicy],
  // Includes the public suffix list and QR reader, because everything runs on the reader's device.
  build: { chunkSizeWarningLimit: 1000, target: 'es2022', cssTarget: ['chrome123', 'firefox120', 'safari17.5'] },
});
