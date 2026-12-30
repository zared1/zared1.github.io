# IP Checker relay

AbuseIPDB and VirusTotal block direct calls from web pages. This Cloudflare Worker passes them on. It holds no keys and stores nothing.

1. Sign in at https://dash.cloudflare.com (the free plan is enough).
2. Create a Worker named `ip-relay` from the "Hello World" starter and deploy it.
3. Open **Edit code**, replace everything with `worker.js`, and deploy again.
4. Copy the Worker URL (`https://ip-relay.<name>.workers.dev`) into `ip_relay_url` in `_config.yml`.

Opening the Worker URL directly shows "Forbidden". That is expected: it only answers https://zared1.github.io.
