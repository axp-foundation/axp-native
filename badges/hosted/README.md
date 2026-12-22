# Hosted badges · locked contract v1

Canonical origin is `https://badges.axp.dev`. This contract defines the intended service. The package contains static assets and a reference resolver. DNS, registry integration and an HTTP server are separate.

## Public routes

| GET or HEAD | Successful representation |
| --- | --- |
| `/<org>/<app>.svg` | Current Lustre hexagon |
| `/<org>/<app>/score.svg` | Current 20 px pill with label and integer score, e.g. AXP Native and 84/100 |
| `/<org>/<app>/compact.svg` | Current 20 px pill with label and tier |
| `/<org>/<app>/seal.svg` | Current circular application seal |
| `/<org>/<app>/<version>.svg` | Lustre for the exact release |
| `/<org>/<app>.json` | Current public assessment record |

The only query options are `?theme=light` (default) or `?theme=dark` on compact and score, and `?format=shields` on JSON. Reject empty, unknown, repeated or combined options with 400. Themes refer to the embedding background. Score uses the compact geometry and tier palette with the right segment fitted to the score. The public label is AXP for Compatible, Bronze and Silver and AXP Native for Gold and Platinum. All SVGs must include a descriptive title and be self-contained, with no scripts, remote fonts or external resources.

## Names and selection

Use raw, case-sensitive paths. Each registry slug matches `[a-z0-9][a-z0-9_-]{0,99}`. Version tokens are at most 128 ASCII characters. Use three decimal digit groups separated by dots, optional leading lowercase v, optional hyphen prerelease and optional plus build suffix. Each suffix contains one or more dot-separated groups of ASCII alphanumerics or hyphens. Treat the entire token as an exact opaque key. For example, `v1.2.3` and `1.2.3` do not alias. Reject percent escapes, whitespace, backslashes and fragments in the raw request target with 400. No trailing slash or extension aliases.

The registry selects one current published assessment per org/app and one per exact release. Use the current pointer for unpinned routes. Never select by the highest score or silently fall back to another release. A pin fixes the release, while corrections and revocations still apply. Use the registry's verified tier directly. Never accept a tier, score or label from a caller.

## JSON

[example.json](example.json) is a fictional complete response. The v1 fields are required. Consumers should ignore additive fields.

| Field | Value |
| --- | --- |
| schemaVersion | Integer 1 |
| org, app, version | Exact strings as defined above |
| tier | compatible, bronze, silver, gold or platinum in lowercase |
| label, message | Public label and title-case tier respectively |
| score | Integer from 0 through 100. Only Compatible can use null for an unscored result |
| assessedAt | UTC RFC 3339 timestamp ending in Z |
| reportUrl | Absolute HTTPS URL to public evidence for this assessment |

Additive AXP Native 1.0 fields included on current records when published by the registry:

| Field | Purpose |
| --- | --- |
| `standard_version` | Certification standard version (`1.0.0`) |
| `protocol_version` | AXP wire protocol version (`1.0.0`) |
| `commit_sha` | Exact 40-char assessed commit SHA |
| `verification_status` | `verified`, `self_assessed`, `stale`, or `revoked` |
| `app_surfaces` | Five applicability booleans (`gui`, `media`, `streams`, `mutations`, `human_codriving`) |
| `capabilities` | Nine standardized capability booleans |
| `dimensions` | `D1` to `D10` integer scores |
| `invariants` | `HI-1` to `HI-8` statuses (`pass`, `fail`, `not_applicable`) |
| `valid_until` | UTC RFC 3339 certification expiry timestamp |
| `provenance` | Reproducible CI proof summary (`issuer`, `workflow`, `run_id`) |

### Badge provenance states

- **Verified**: standard metallic badge.
- **Self-assessed**: explicit `SELF-ASSESSED` marking (never rendered as an unlabelled verified mark).
- **Stale**: visibly expired assessment (or HTTP `410` once expired).
- **Revoked**: certification badge withdrawn (HTTP `410`).

The [Shields endpoint](https://shields.io/badges/endpoint-badge) projection returns only schemaVersion, label, message, color (six hex digits) and style. For the example record it returns

```json
{"schemaVersion":1,"label":"AXP Native","message":"Gold","color":"b98d3b","style":"flat"}
```

## HTTP behavior

- 200 returns `image/svg+xml` or `application/json` in UTF-8. HEAD has GET status and headers with an empty body. Support anonymous public access, `Access-Control-Allow-Origin: *` and `X-Content-Type-Options: nosniff`.
- Return a representation-specific ETag and `Cache-Control: public, max-age=300, must-revalidate` for all successes, including pinned ones. Include path and query in cache keys. Check status before answering a matching If-None-Match with 304. Purge affected variants on changes. External proxies may retain copies.
- 400 covers malformed requests above. 404 covers unknown paths, unavailable public records, exact-version misses and unscored score requests. 405 includes `Allow: GET, HEAD`. 410 covers expired, superseded or revoked records. Return 503 when registry data cannot be validated or fetched. On errors send `Cache-Control: no-store`, JSON with the numeric status as in `{"status":410}`, and no badge. HEAD always omits the body.
- Preserve these routes, semantics and required fields for v1. Breaking changes require a distinct versioned contract and URL space.

[contract.mjs](contract.mjs) tests routing and asset selection with trusted registry records. The HTTP adapter owns method and header handling, full record validation, registry lookups and rendering the score descriptor. Run `node badges/hosted/test.mjs` to check the fixtures offline.
