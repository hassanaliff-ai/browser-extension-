# Local domain security rules

Policy: `securescope-local-2026-11-22.1`. This change is a tested development
candidate, not an installed release. Backend weights, website approvals, API
configuration, registration-age evidence and containment policy are unchanged.

## Threat and control

STRIDE Spoofing: a misleading destination can hide a brand misspelling beneath a
subdomain, for example `login.paypa1.example`. The old first-label comparison
examined `login`. The revised detector uses an offline Public Suffix List (PSL)
to identify the relevant registered-domain label. `paypa1` is compared with the
protected-brand list regardless of the preceding subdomain. Private suffixes are
included, because hosted tenant names can be controlled independently.

The parser follows longest exact/wildcard matches and PSL exceptions, converts
rules to ASCII through the browser URL parser, and normalizes a terminal dot.
Unlisted suffixes use the PSL default one-label rule and are explicitly marked
`listedSuffix: false`. This is a syntactic boundary, not proof of registration
or ownership. Public suffixes alone and malformed DNS names are unassessable.

The detector still uses a small fixed brand list. Edit distance is at most one
for brands of five or fewer characters, otherwise at most two. These are
heuristic policy choices, not experimentally calibrated optimal thresholds.
Shorter-name tightening reduces examples such as `maple` versus `apple`, but can
miss two-edit short-brand impersonations. Transpositions and Unicode visual
confusables are not comprehensively detected. Exact brand words under a different
suffix are not ownership-verified; legitimate regional domains and brand abuse
need richer ownership evidence before an exact-label policy can be justified.

## Decision table

| Evidence | Local warning |
| --- | --- |
| Unparseable, non-HTTP(S), credentials, or no domain boundary | Unknown |
| Raw IP, embedded brand.com before another domain, or near-brand registered label | High |
| Listed suffix, punycode or known shortening service, with no stronger rule | Medium |
| Several contextual clues without a stronger rule | Medium |
| No detected local indicator | Low; this does not establish safety |

Local rules no longer emit Critical. High also means a strong local warning,
not confirmed maliciousness. The raw-IP rule is retained for compatibility but
an IP alone is not proof of a threat. Punycode supports legitimate languages;
the suffix list is a policy list, not a malicious-domain list. Reason codes and
policy version accompany explanations so tests and evidence can trace decisions.

## Snapshot provenance and refresh requirement

`extension/vendor/public-suffix-data.js` contains the complete local tldextract
snapshot of the PSL, including its original comments and MPL 2.0 notice.

- Upstream: https://publicsuffix.org/list/public_suffix_list.dat
- Specification: https://github.com/publicsuffix/list/wiki/Format
- License: https://mozilla.org/MPL/2.0/
- Snapshot version: 2025-04-07_15-51-09_UTC
- Snapshot upstream commit: 5fc8d12c1624ddbc56a80e944aca151a8ee466a1
- Original local file SHA-256: b69315c085d53972724b8f2df111ffc329b0c84fe0a47d62c8c91655cc774a38

The current list could not be downloaded in this session. The bundled snapshot
is old and this is a release limitation: refresh it from the official source,
review the changes and rerun the boundary suite before promoting the candidate.
There is no runtime list download, browsing disclosure or new permission.

## Verification

`extension/tests/domain-rules.test.js` covers ordinary and multi-label suffixes,
private hosting suffixes, wildcard/exception rules, subdomain evasion, terminal
dots, innocent controls, contextual-clue combinations, raw IPs, malformed input
and the absence of network calls/private output components. These synthetic
regression cases are engineering checks, not an independent accuracy evaluation.
Existing tests must also pass. The evaluation script hashes the boundary module
and full PSL data as well as the detector, so rule-data changes alter the recorded
detector fingerprint. Do not compare historical evaluation results as if they
were measured with this candidate. Age boundaries and backend authorization
require their separate isolated backend test runs.

Recorded on 22 November 2026: 330 automated tests passed on the isolated branch,
and 353 passed when these detector changes were overlaid on the downloaded
0.8.62 extension and its matching tests. There were no failures or skips in
either run. The overlay check preserves newer release files and avoids treating
this older-base development branch as a full replacement release. It does not
establish live browser, provider, backend or deployment health. The source
branch is based on the locally available a478634 revision; integration must
preserve newer upstream work and rerun checks before release.

Residual risks include unlisted or changed suffixes, brands outside the protected
list, innocent spelling similarities, compromised legitimate sites, DOM warning
tampering, and unprocessed links beyond page work caps. The extension-owned
console is the stronger surface for confirming results; a page badge is not a
tamper-proof security indicator.
