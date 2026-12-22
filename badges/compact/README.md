# Compact badges

The light and dark directories target the surrounding page colour. Keep the intrinsic 20 px height and automatic width. Use the same public label in the alt text. From a repository root README, a local example looks like this.

```html
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="badges/compact/dark/axp-gold.svg">
  <img alt="AXP Native Gold" height="20" src="badges/compact/light/axp-gold.svg">
</picture>
```

For the exact pill artwork use the SVG directly. For a badge rendered by [Shields.io](https://shields.io/badges/endpoint-badge), use its endpoint service with the dedicated JSON projection once hosted.

```markdown
![AXP Native Gold](https://img.shields.io/endpoint?url=https%3A%2F%2Fbadges.axp.dev%2Fexample%2Fstudio.json%3Fformat%3Dshields)
```

Shields controls its own typography, shape and cache. For changing tiers, use generic alt text such as “AXP assessment” to avoid a stale claim.
