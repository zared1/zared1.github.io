---
title: Archives
description: Every post on the blog, newest first — CTF writeups, networking and systems notes.
order: 3
---
{%- assign years = site.posts | group_by_exp: "p", "p.date | date: '%Y'" %}
{%- for y in years %}
<h2 class="year mono">{{ y.name }}</h2>
{% include post-list.html posts=y.items %}
{%- endfor %}
