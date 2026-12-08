---
title: Categories
description: Browse posts by category.
order: 1
---
<div class="cloud">
{%- assign cats = site.categories | sort %}
{%- for c in cats %}
{% assign c_slug = c[0] | slugify %}<a class="cloud-item" href="{{ '/categories/' | append: c_slug | append: '/' | relative_url }}"><span>{{ c[0] }}</span><span class="mono muted">{{ c[1].size }}</span></a>
{%- endfor %}
</div>
