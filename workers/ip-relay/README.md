# IP Checker relay

Keeps the AbuseIPDB and VirusTotal keys private. The page calls this Cloudflare Worker, the Worker adds the key and returns only the result.

**Never put a key in this repository. It is public.**

1. In https://dash.cloudflare.com, create a Worker named `ip-relay` with **Start with Hello World**.
2. Open **Edit code**, replace everything with `worker.js`, and deploy.
3. In **Settings > Variables and Secrets**, add two entries of type **Secret**: `ABUSEIPDB_KEY` and `VIRUSTOTAL_KEY`.
4. Put the Worker URL (`https://ip-relay.<name>.workers.dev`) in `ip_relay_url` in `_config.yml`.

Opening the Worker URL directly shows "Forbidden". That is expected: it only answers https://zared1.github.io.
