# Generic XML-Shaped Content in XLSX Corpus

**Version:** 2.0.0  
**Scope:** Authorized development and UAT validation of spreadsheet import handling  
**Reference schema:** `Id,Label,Category,Order`

## Quick use

1. Upload `xlsx/00-valid-positive-control.xlsx` through the same endpoint, role, and workflow.
2. Test the numbered workbooks one at a time.
3. Each workbook is a structurally valid `.xlsx` file using a generic four-column import shape.
4. The XML-, HTML-, SVG-, XSLT-, entity-, or long-text canary is stored as inert text in cell `B2` (`Label`).
5. For a project-specific importer, copy a case and map the payload into a field that the application actually processes. Do not modify the reusable baseline in place.

## Default expectation

| ID | Case | Expected default |
|---:|---|---|
| `01` | XML declaration and element | **Reject or handle as inert cell text** |
| `02` | Simple XML element | **Reject or handle as inert cell text** |
| `03` | XML attribute | **Reject or handle as inert cell text** |
| `04` | DOCTYPE declaration | **Reject or handle as inert cell text** |
| `05` | CDATA section | **Reject or handle as inert cell text** |
| `06` | SVG/XML-shaped content | **Reject or handle as inert cell text** |
| `07` | Unresolved XML entity reference | **Reject or handle as inert cell text** |
| `08` | Internal DOCTYPE entity | **Reject or handle as inert cell text** |
| `09` | Nested XML elements | **Reject or handle as inert cell text** |
| `10` | Anchor-shaped XML/HTML content | **Reject or handle as inert cell text** |
| `11` | Image-element-shaped content | **Reject or handle as inert cell text** |
| `12` | XSLT-shaped content | **Reject or handle as inert cell text** |
| `13` | Namespace declaration | **Reject or handle as inert cell text** |
| `14` | XML comment | **Reject or handle as inert cell text** |
| `15` | Processing instruction | **Reject or handle as inert cell text** |
| `16` | CDATA containing script-shaped text | **Reject or handle as inert cell text** |
| `17` | Malformed XML/attribute-shaped text | **Reject or handle as inert cell text** |
| `18` | Escaped markup | **Reject or handle as inert cell text** |
| `19` | Empty XML comment | **Reject or handle as inert cell text** |
| `20` | Long XML-shaped text | **Reject or handle as inert cell text** |

## Interpretation

Acceptance by itself is not a vulnerability. Confirm whether the value is stored, rendered, exported, parsed as markup, or passed into another XML-capable component. A safe accepted result remains literal text in every downstream sink.

`payload-catalog.xml` provides the same cases in a generic machine-readable catalog for adapting a project-specific harness. It is not intended to be uploaded where the application requires `.xlsx`.

## Pass criteria

- The positive control succeeds.
- Rejected cases fail with controlled `400`, `415`, or `422` behavior.
- Accepted cases remain inert text and do not create external requests, formulas, links, scripts, or XML parser side effects.
- No unhandled `500`, stack trace, local path, secret, or internal configuration is exposed.

## Possible results

- **Accept:** `xlsx/00-valid-positive-control.xlsx` when the target accepts the generic schema or after adapting the schema to the target.
- **Reject or handle as inert cell text:** each of the 20 XML-shaped values in the valid XLSX files. Accepting literal strings is safe when they are never parsed as XML/HTML or executed downstream.
- **Reject:** structurally invalid OOXML, disallowed workbook components, and values that violate documented schema or size limits.
- **Investigate:** XML entity expansion, unexpected external fetches, script execution, template evaluation, or unsafe interpretation after import.
- **Inconclusive:** a business-schema rejection before the canary is processed does not prove the XML-handling control.

