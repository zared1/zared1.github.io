---
title: Categories
description: Browse posts by category.
order: 1
---
<div class="cloud">
{%- assign cats = site.categories | sort %}
{%- for c in cats %}
<a class="cloud-item" href="{{ '/categories/' | append: c[0] | slugify | append: '/' | relative_url }}"><span>{{ c[0] }}</span><span class="mono muted">{{ c[1].size }}</span></a>
{%- endfor %}
</div>
