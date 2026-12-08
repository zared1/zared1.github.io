---
title: Tags
description: Browse posts by tag, technique and tool.
order: 2
---
<div class="cloud">
{%- assign tags = site.tags | sort %}
{%- for t in tags %}
{% assign t_slug = t[0] | slugify %}<a class="cloud-item" href="{{ '/tags/' | append: t_slug | append: '/' | relative_url }}"><span>#{{ t[0] }}</span><span class="mono muted">{{ t[1].size }}</span></a>
{%- endfor %}
</div>
