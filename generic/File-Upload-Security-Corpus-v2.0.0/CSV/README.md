# CSV File-Upload Fuzz Corpus

**Version:** 2.0.0  
**Scope:** Authorized development and UAT file-upload validation  
**Reference schema:** `Id,Label,Category,Order`

## Quick use

1. Start with `files/00-valid-positive-controls/01-valid-minimal.csv`.
2. Confirm the valid control is accepted through the same endpoint, user role, and workflow.
3. Test one negative or policy-dependent file at a time.
4. Record the declared multipart `Content-Type`, HTTP status, response body, processing time, and whether records were committed.
5. A rejection counts as a validation success only when it was caused by the intended test condition.

## Acceptance and rejection map

| Directory or files | Default expectation | Notes |
|---|---|---|
| `00-valid-positive-controls/01`, `02`, `03`, `05`, `06`, `07` | **Accept** | Valid CSV representations of the documented schema. |
| `00-valid-positive-controls/04-valid-embedded-newline.csv` | **Policy-dependent** | Valid CSV quoting, but multiline fields may be intentionally forbidden. |
| `10-schema-validation/11` through `15`, `18`, `21`, `22` | **Reject** | Empty file, missing/duplicate headers, duplicate IDs, or blank required values. |
| `10-schema-validation/10`, `16`, `17`, `19`, `20` | **Policy-dependent** | Header-only, reordered, extra, case-changed, or whitespace-normalized headers. |
| `20-data-type-boundaries/31` through `35` | **Reject** | Negative, decimal, exponent, text, or overflow `Order` values. |
| `20-data-type-boundaries/30`, `36` through `41` | **Policy-dependent** | Depends on the documented `Id`, `Order`, whitespace, and maximum-length policy. Long fields should be bounded. |
| `30-parser-robustness/50`, `51`, `52`, `57`, `58` | **Reject** | Inconsistent columns, unclosed quote, invalid UTF-8, or NUL byte. |
| `30-parser-robustness/53` through `56`, `59` through `63` | **Policy-dependent, controlled** | Alternate delimiters, encodings, line endings, comments, blank rows, and trailing columns must either be explicitly supported or cleanly rejected. |
| `40-content-safety/*` | **Accept only as inert data** | Formula-, HTML-, SQL-, traversal-, and logging-shaped canaries are not vulnerabilities merely because import succeeds. Verify every downstream HTML, PDF, CSV, XLSX, email, log, and AI sink. |
| `50-size-and-volume-boundaries/90` | **Accept if within documented limit** | 1,000 valid rows. |
| `50-size-and-volume-boundaries/91`, `92` | **Reject or return bounded validation errors** | Duplicate-volume and approximately 1 MiB single-field tests. |

## Formula-injection checks

Files `70` through `75` contain values beginning with `=`, `+`, `-`, `@`, apostrophe, or tab. If the application later exports CSV or XLSX, inspect the generated artifact. A secure result stores the value as literal text and does not create worksheet formula nodes or external links.

## MIME and filename checks

CSV bytes do not encode the multipart MIME type. Use an intercepting proxy or test harness to submit a known-good CSV with:

- Correct: `text/csv`
- Wrong: `text/plain`
- Wrong: `application/octet-stream`
- Missing part `Content-Type`
- Wrong extension such as `.txt`

Document the actual request headers for each case.

## Pass criteria

- A positive control succeeds.
- Invalid cases are rejected for the intended reason with controlled `400`, `415`, or `422` behavior.
- Failed imports do not partially commit, duplicate, or overwrite records.
- No unhandled `500`, stack trace, local path, secret, or internal configuration is exposed.
- Accepted shaped values remain inert in all downstream sinks.
- Bounded size tests do not cause abnormal CPU, memory, storage, or availability impact.

## Result classification

- **Confirmed:** The condition is accepted and produces reproducible security or business impact.
- **Likely:** Acceptance is observed, but persistence or downstream impact is unverified.
- **Inconclusive:** Authentication, missing form data, duplicate workflow state, or another dependency prevented the intended validation stage.
- **Not detected:** The negative case is rejected cleanly and the positive control succeeds.
- **Not applicable:** The endpoint does not support the tested CSV behavior.

Use `Manifest.csv` for the purpose and expected generic outcome of each CSV case.


## Reuse note

The schema `Id,Label,Category,Order` is intentionally generic. For a new project, first map the application's required columns and constraints, then either adapt copies of these cases or submit them through a project-specific request builder. Preserve the original corpus as the reusable baseline.

## Possible results

- **Accept:** well-formed positive controls with the documented `Id,Label,Category,Order` schema, subject to application-specific business rules.
- **Reject:** empty files, missing required headers, invalid row widths/quoting, and values violating required types or limits. Return controlled row-level errors where applicable.
- **Policy-dependent:** alternate encodings, header ordering/case, blank rows, very long fields, and duplicate IDs. Match the actual import contract rather than rejecting valid CSV solely because it is unfamiliar.
- **Accept only as inert data:** formula-, HTML-, SQL-, and path-shaped text may be stored, but must not execute in downstream browser views, logs, or CSV/XLSX exports.
- **Inconclusive:** authentication, missing required multipart fields, or unrelated backend failures prevent CSV validation.

## Possible results

- **Accept:** well-formed positive controls with the documented `Id,Label,Category,Order` schema, subject to application-specific business rules.
- **Reject:** empty files, missing required headers, invalid row widths/quoting, and values violating required types or limits. Return controlled row-level errors where applicable.
- **Policy-dependent:** alternate encodings, header ordering/case, blank rows, very long fields, and duplicate IDs. Match the actual import contract rather than rejecting valid CSV solely because it is unfamiliar.
- **Accept only as inert data:** formula-, HTML-, SQL-, and path-shaped text may be stored, but must not execute in downstream browser views, logs, or CSV/XLSX exports.
- **Inconclusive:** authentication, missing required multipart fields, or unrelated backend failures prevent CSV validation.
