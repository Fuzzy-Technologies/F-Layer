# ADR 0025: Active documentation locales

- Status: Accepted
- Date: 2026-12-04
- Related issue: [#171](https://github.com/Fuzzy-Technologies/F-Layer/issues/171)

## Context

[ADR 0004](0004-documentation-platform.md) established the installed-wheel site.
[ADR 0015](0015-accountable-ai-translation-review.md) authorized accountable AI
review for the translations in the original rollout. The project owner narrowed
the maintained documentation to English and Russian for release 2.1.

## Decision

English is the canonical source and the default at the Pages root. Russian is
the supported adaptation. Locale selection, navigation, alternate-language
metadata, per-locale sitemaps and search use these two languages.

Russian authored and generated prose retain the editorial and technical review
requirements of ADR 0015 and [ADR 0018](0018-generated-documentation-translations.md),
including reviewer attribution and the applicable source and translation hashes.
Missing or stale Russian translations retain their English fallback and actual
review state. The release gate requires complete current Russian review.

## Consequences

The locale scope in the original rollout is historical. Published translations
and their reviews are available at their immutable Git revisions. The Pages
builder emits a finite set of redirect pages for the former documentation URLs
using `docs/site/redirects.toml`. Redirects point to the equivalent English pages
and are outside navigation, language selection, sitemaps and search. Paths absent
from the manifest use ordinary Pages behavior for missing files.

## Alternatives considered

Maintaining a third locale would keep its translation and review requirement.
A catch-all redirect would send unknown URLs to unrelated pages. An explicit
route list preserves published document links and makes each English destination
verifiable.

## Validation

Build the English and Russian sites from a clean checkout and installed wheel
with complete translations required. Check the language choices, metadata,
search, sitemaps, and redirects in the CI preview. Verify public redirects after
the release deploys Pages.
