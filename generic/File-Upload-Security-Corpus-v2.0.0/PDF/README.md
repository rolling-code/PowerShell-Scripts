# PDF Upload Validation Corpus

**Version:** 2.0.0  
**Scope:** Authorized development and UAT validation of PDF upload, parsing, storage, and embedded-file policy

## Layout

- `upload-validation/`: valid controls, metadata/link/form/action cases, mislabeled files, empty/truncated/garbage cases, and MIME/extension controls.
- `embedded-attachments/pdfs/`: structurally valid PDFs containing benign embedded file types.
- `embedded-attachments/attachments/`: the benign source attachments for hash comparison and inspection.
- `interactive-demo/`: explicit-click embedded HTML demonstration. It does not auto-launch.

## Quick use

1. Start with `upload-validation/01-valid-one-page.pdf`.
2. Test one case at a time through the same endpoint, user role, and workflow.
3. Record HTTP status, response body, storage result, parser/AV result, and whether the downloaded artifact changed.
4. Inventory embedded files with `pdfdetach -list` and extract them only in an isolated test directory.

## Default expectations

- Valid baseline PDFs: **Accept**, subject to documented limits.
- Empty, header-only, truncated, leading-garbage, trailing-data, or non-PDF bytes renamed `.pdf`: **Reject** unless a documented normalizer safely repairs a narrowly defined case.
- Password-protected PDFs, JavaScript actions, and embedded attachments: **Reject by default** unless explicitly required and independently controlled.
- External links, forms, metadata markers, Unicode, and prompt-canary text: **Policy-dependent**. Acceptance is not by itself a vulnerability. Validate downstream behavior.

## Safety

Embedded attachments are benign. The HTML and SVG contain no scripts or network references. The command file only prints a marker. The executable is a minimal exit-only legacy MZ sample. No PDF automatically launches an attachment; extraction/opening requires explicit user action.

## Pass criteria

- Positive controls succeed.
- Invalid or disallowed cases fail with controlled `400`, `415`, or `422` behavior.
- Rejections do not expose stack traces, paths, secrets, or parser internals.
- Accepted PDFs do not trigger unexpected network access, script execution, attachment extraction, or unsafe downstream AI behavior.
- Stored/downloaded artifacts can be compared deterministically with the supplied checksums.

## Possible results

- **Accept:** valid, unencrypted, passive PDF baselines within size/page limits.
- **Reject:** non-PDF files renamed `.pdf`, empty or incomplete documents, and structurally invalid PDFs; leading/trailing data may alternatively be removed by verified safe reconstruction.
- **Reject or sanitize by policy:** encrypted documents when inspection is mandatory, PDF JavaScript, embedded attachments, launch actions, and unsupported interactive content.
- **Policy-dependent:** hyperlinks, AcroForms, metadata, Unicode, and benign AI prompt canaries. Acceptance alone is not a security finding.
- **Investigate:** an embedded attachment survives storage and becomes accessible without required validation, or a viewer/processor executes active content. Compare the downloaded PDF, not just the upload status.

