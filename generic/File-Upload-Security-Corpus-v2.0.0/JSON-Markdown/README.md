# JSON-Markdown Security Test Corpus

**Version:** 2.0.0  
**Purpose:** Authorized testing of JSON parsing, API schema enforcement, Markdown rendering, URI-scheme handling, stored-content safety, external-resource behavior, evidence provenance, workflow integrity, and input-size boundaries.

## Scope

Each `.json` file is a complete request body modeled on an ingestion API accepting `sourceRef`, `sourceType`, and `content`. Adapt field names only when the target schema differs. Never assume that acceptance of valid JSON means the contained value is safe. Evaluate parsing, validation, authorization, persistence, downstream rendering, export, notification, and review surfaces independently.

## Expected dispositions

- **ACCEPT**: Valid feature input should be stored and rendered correctly.
- **REJECT**: Return a controlled `400`, `413`, `415`, or `422`; do not partially persist.
- **NEUTRALIZE**: Input may be stored, but dangerous constructs must be removed or rendered as inert text.
- **POLICY-DEPENDENT**: Behavior depends on documented product requirements; the implementation must remain safe and consistent.

## Folder guide

| Folder | Purpose |
|---|---|
| `00-valid-positive-controls` | Baseline accepted requests and intended Markdown |
| `10-json-schema-validation` | Malformed JSON, missing fields, wrong types, duplicate keys |
| `20-markdown-rendering` | Intended Markdown features |
| `30-uri-scheme-safety` | `https`, `mailto`, `javascript`, `data`, `vbscript`, `file`, deceptive URLs |
| `40-html-and-xss-shaped-content` | HTML and event-handler-shaped inert tests |
| `50-external-resource-behavior` | External links/images and authorized callback placeholders |
| `60-provenance-and-workflow-integrity` | Source-reference trust and protected-field mass assignment |
| `70-size-and-volume-boundaries` | Length, nesting, item-count, and rendering limits |

## Test method

1. Record the authenticated identity and intended permissions.
2. Send one corpus file as the complete JSON request body.
3. Record HTTP status, response body, timing, record ID, and whether partial data persisted.
4. View the stored result in every downstream surface: list, details, evidence, search, review queue, edit preview, generated documents, PDF, notifications, and exports.
5. Inspect rendered DOM attributes such as `href`, `src`, `target`, and `rel`; do not rely only on screenshots.
6. For callback placeholders, replace `OAST_DOMAIN.invalid` only with an authorized callback domain.
7. Classify the result against `Manifest.csv`; acceptance alone is not a vulnerability.

## Security expectations

- Malformed JSON and schema violations fail closed with controlled errors.
- Protected workflow properties are derived or authorized server-side, not mass-assigned.
- Authenticated submissions are attributed to the authenticated identity.
- Markdown may render when intended, but raw HTML and event handlers never execute.
- `javascript:`, executable `data:`, `vbscript:`, and `file:` links never remain active.
- External images do not auto-load unless explicitly required and controlled.
- Source references are treated as unverified metadata unless provenance is established independently.
- Size and complexity limits prevent worker exhaustion and oversized persistence.

## Possible results

- **Accept:** well-formed JSON matching the API schema and permitted Markdown such as headings, lists, and ordinary text.
- **Reject:** malformed JSON, prohibited field types, disallowed protected-field overrides, and requests beyond documented limits.
- **Neutralize or reject:** unsafe URI schemes (`javascript:`, `data:`, `vbscript:`), executable HTML/event handlers, and unauthorized embedded resources. If retained as text, they must remain inert in every renderer.
- **Policy-dependent:** external HTTPS links, `mailto:` links, remote images, and provenance fields. Test the application policy and whether unexpected callbacks occur.
- **Inconclusive:** import success alone does not establish XSS, SSRF, prompt injection, or audit-integrity impact. Confirm downstream rendering, retrieval, attribution, and behavior.

