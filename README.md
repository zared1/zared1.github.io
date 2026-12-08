# zared1.github.io

Personal cybersecurity blog of **Zakarye Ridoine** — CTF writeups (TryHackMe, PicoCTF), offensive security notes, networking and systems guides.

Live: https://zared1.github.io

## Stack
- Jekyll 4 with a custom theme (no external theme): `_layouts/`, `_includes/`, `assets/css/main.css`, `assets/js/main.js`
- Plugins: jekyll-seo-tag, jekyll-sitemap, jekyll-feed, jekyll-archives
- Deployed by GitHub Actions (`.github/workflows/pages-deploy.yml`)

## Writing a post
Create `_posts/YYYY-MM-DD-name.md`:

```yaml
---
title: TryHackMe - Machine
description: "One sentence (150–160 chars) that says what the reader will learn. Used by Google."
date: 2026-01-01 18:00:00 +01:00
categories: [Cybersecurity, CTFs]          # or [Networking, Networking Protocols] / [System Administration, Linux]
tags: [tryhackme, ctf, writeup, linux, privilege-escalation]
platform: TryHackMe                         # CTF posts only
difficulty: Easy                            # Easy / Medium / Hard
topics: [web, linux]                        # used by the home page filters
cves: [CVE-2020-1938]                       # optional
attack:                                     # optional MITRE ATT&CK techniques
  - { id: T1190, name: "Exploit Public-Facing Application" }
image: https://…/cover.png                  # optional social preview image
---
```

Home-page data: `_data/threats.yml` (Threat watch), `_data/tactics.yml`, `_data/quotes.yml`.

## Local preview
```
bundle install
bundle exec jekyll serve
```
