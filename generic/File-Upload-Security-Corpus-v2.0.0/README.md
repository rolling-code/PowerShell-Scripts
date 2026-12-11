# Mario File Upload Security Corpus

**Version:** 2.0.0  
**Purpose:** reusable, application-neutral test files 

## Folders

| Folder | Primary question | Start here |
|---|---|---|
| `Abuse2PDF/` | Can a PDF-only upload or previewer reject 16 disguised non-PDF inputs? | `Abuse2PDF/files/01-html-basic-renamed.pdf` (negative test; use a valid PDF control) |
| `JSON-Markdown/` | Does JSON ingestion validate schema and render Markdown, links, and HTML-shaped values safely? | `JSON-Markdown/files/00-valid-positive-controls/` |
| `Abuse2PDF/` | Can a PDF-only upload or previewer reject 16 disguised non-PDF inputs? | `Abuse2PDF/files/01-html-basic-renamed.pdf` (negative test; use a valid PDF control) |
| `JSON-Markdown/` | Does JSON ingestion validate schema and render Markdown, links, and HTML-shaped values safely? | `JSON-Markdown/files/00-valid-positive-controls/` |
| `CSV/` | Does the importer enforce schema, quoting, encoding, size, formula, and shaped-text policy? | `CSV/files/00-valid-positive-controls/01-valid-minimal.csv` |
| `XML/` | Does an XLSX importer reject or safely preserve XML-shaped values as inert text? | `XML/xlsx/00-valid-positive-control.xlsx` |
| `PNG/` | Does the service fully decode valid PNGs and reject intentionally malformed PNGs? | `PNG/PngSuite.png` |
| `PDF/` | Does the service enforce PDF structure, encryption, active-content, attachment, and downstream-processing policy? | `PDF/upload-validation/01-valid-one-page.pdf` |

## Generic workflow

1. Run the positive control through the exact endpoint, identity, multipart field name, and workflow used by normal users.
2. Test one negative or policy-dependent file at a time.
3. Capture request metadata, HTTP status, response body, processing time, asynchronous scan result, persistence state, and downloaded-file hash.
4. Treat clean rejection as a successful control result only when the intended validation stage was reached.
5. Treat acceptance as a lead, not proof of exploitability. Confirm persistence and downstream behavior before reporting a vulnerability.

