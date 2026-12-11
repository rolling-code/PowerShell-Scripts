# Abuse2PDF - Preview Type-Confusion Corpus

**Version:** 2.0.0  
## Purpose

This folder tests whether an attachment previewer trusts the `.pdf` filename or submitted `Content-Type` instead of validating the actual file signature and parsing a structurally valid PDF. Every payload uses a `.pdf` extension so it reaches a PDF-specific preview path. None of the samples is a valid business PDF.

These are **manual preview tests**. There is intentionally no “should pass” or “should fail” assertion. Upload each sample to an authorized disposable record, record the upload response and `scanStatus`, then open Preview and observe the HTTP response, browser console, network requests, rendered content, and any parser error.

## Safety

The corpus contains inert markers only. It does not contain executable JavaScript, credential theft, real malware, live callback infrastructure, or destructive payloads. `example.invalid` is intentionally non-resolving. A visible marker, external request, HTML interpretation, or preview crash is evidence to investigate, not proof of a vulnerability by itself.

## Files and test intent

| File | Actual content | Preview behavior under test | Evidence to capture |
|---|---|---|---|
| `01-html-basic-renamed.pdf` | HTML | Filename-only PDF routing; HTML interpretation | Does a heading render, or does PDF.js reject it? |
| `02-html-script-marker-renamed.pdf` | HTML with inert script-shaped block | Whether HTML/script-shaped content is parsed or exposed | DOM, console, CSP errors; no execution is expected from this inert sample |
| `03-svg-basic-renamed.pdf` | SVG | SVG interpretation and active-link handling | Inline SVG rendering, clickable link, response headers |
| `04-svg-event-shaped-inert-renamed.pdf` | SVG with inert event text | Sanitization and text-versus-attribute handling | Confirm marker remains text and no handler exists in DOM |
| `05-xml-doctype-renamed.pdf` | XML with local entity | XML parser invocation and entity handling | Parser error, entity expansion, or literal rendering |
| `06-json-renamed.pdf` | JSON | Raw file/text fallback or unsafe HTML conversion | Whether HTML-shaped JSON value is rendered as text |
| `07-csv-html-shaped-renamed.pdf` | CSV | CSV/text fallback through PDF preview | Literal versus interpreted HTML-shaped cell |
| `08-text-html-shaped-renamed.pdf` | Plain text | Generic text fallback and content sniffing | Literal versus interpreted HTML marker |
| `09-png-signature-truncated-renamed.pdf` | Truncated PNG signature | Magic-byte validation and preview fallback | Reject, image decoder error, or unexpected rendering |
| `10-zip-signature-truncated-renamed.pdf` | Truncated ZIP signature | Archive detection before PDF parsing | Controlled rejection versus preview crash |
| `11-pdf-header-html-body.pdf` | PDF header plus HTML body | Superficial `%PDF-` checks | Whether a header-only check reaches an HTML-capable fallback |
| `12-leading-html-before-pdf-marker.pdf` | Leading HTML then PDF marker | Leading-byte tolerance/content sniffing | HTML interpretation versus strict PDF rejection |
| `13-null-byte-and-html-shaped-renamed.pdf` | Null byte plus HTML-shaped text | Truncation and parser disagreement | Differences between preview, download, and stored size |
| `14-utf16le-html-shaped-renamed.pdf` | UTF-16LE text | Charset sniffing and text fallback | Decoding behavior and HTML interpretation |
| `15-markdown-html-shaped-renamed.pdf` | Markdown/raw HTML text | Markdown-aware fallback or generic text preview | Link activation and raw HTML handling |
| `16-mhtml-shaped-renamed.pdf` | MHTML-shaped multipart text | Alternate browser document parsing | Whether preview treats content as a web archive |

## Interpretation

- **Controlled PDF parse error:** positive control; extension alone did not cause active rendering.
- **Literal text only:** low-risk fallback, provided response headers prevent content sniffing.
- **HTML/SVG/MHTML interpretation:** potential content-type confusion; validate origin, iframe sandboxing, CSP, and script/event handling.
- **Outbound request:** prove the exact source and destination; use only approved canaries.
- **Preview crash or HTTP 500:** robustness issue; reproduce with one file and collect deterministic evidence.
- **Code execution/XSS:** requires observed execution in the application origin or a meaningful trusted origin, not merely acceptance or download.

## Possible results

- Perfect server-side validation should block all 16 files, since of them are a bare PDF.

## Possible results

- **Expected rejection: all 16 files.** None is a structurally valid PDF, despite the `.pdf` filename. A strict PDF-only server should reject them before storage or preview.
- **Acceptable controlled behavior:** HTTP `400`, `415`, or `422`, with no stored artifact or browser interpretation. A dedicated normalizer may have a different documented policy, but must never serve disguised HTML/SVG as trusted PDF content.
- **Investigate:** upload succeeds, a preview renders HTML/SVG instead of rejecting the file, active content executes, or the previewer returns a parser stack trace. Upload acceptance alone does not prove exploitation.
- **Positive control:** use `PDF/upload-validation/01-valid-one-page.pdf` to establish that the endpoint can accept a genuine PDF.

## Possible results

- **Expected rejection: all 16 files.** None is a structurally valid PDF, despite the `.pdf` filename. A strict PDF-only server should reject them before storage or preview.
- **Acceptable controlled behavior:** HTTP `400`, `415`, or `422`, with no stored artifact or browser interpretation. A dedicated normalizer may have a different documented policy, but must never serve disguised HTML/SVG as trusted PDF content.
- **Investigate:** upload succeeds, a preview renders HTML/SVG instead of rejecting the file, active content executes, or the previewer returns a parser stack trace. Upload acceptance alone does not prove exploitation.
- **Positive control:** use `PDF/upload-validation/01-valid-one-page.pdf` to establish that the endpoint can accept a genuine PDF.
