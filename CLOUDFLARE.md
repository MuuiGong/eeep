# Deploying EEEP

This is a static project, not an exam policy server. No token, runtime secret, or domain is required to preview it.

- Workers Static Assets: From the repository root, after signing in to your own Cloudflare account, deploy the checked-in static-assets configuration with `npx wrangler deploy`. Review the Worker name and destination before publishing.
- Cloudflare Pages Direct Upload: Upload the site-only ZIP (index.html at the ZIP root) or upload the contents of `site/`. No build command. Direct Upload and Git-integrated Pages projects have separate setup paths; choose Git integration from the start if Git should deploy changes automatically.
- Git integration: use the repository's static assets folder `site`. Never publish the entire repository root as the web root.

The browser demo is a real Ed25519 signature check against a synthetic fixture. It needs HTTPS or localhost; it makes no requests to LLMs or exam systems.
