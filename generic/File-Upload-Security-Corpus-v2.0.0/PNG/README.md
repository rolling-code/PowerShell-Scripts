# PngSuite Web Upload Validation Guide

**Version:** 2.0.0  
**Repository:** PngSuite test set by Willem van Schaik  
**Upstream repository:** https://github.com/lunapaint/pngsuite  
**Vendoring note:** This folder includes a local copy for repeatable offline testing. The upstream `LICENSE` and original `PngSuite.README` are retained. Review the upstream repository when refreshing the suite.

**Purpose here:** authorized development and UAT validation of server-side PNG upload handling

## Quick rule

- `PngSuite.png` and PNG files whose names **do not begin with `x`** are positive compatibility tests and should generally be accepted, subject to documented size, dimension, color-mode, and business constraints.
- PNG files whose names **begin with `x`** are intentionally erroneous PNG tests and should be rejected cleanly.

## Expected acceptance

The following filename families are valid PNG compatibility tests:

```text
b*.png  basic formats and bit depths
c*.png  color/chunk behavior
d*.png  significant-bit-depth tests
f*.png  filtering
g*.png  gamma
o*.png  ordering/ancillary cases
p*.png  physical pixel dimensions
s*.png  image-size tests
t*.png  transparency
z*.png  compression
PngSuite.png  known-good reference image
```

A specialized feature, such as a drawn-signature upload, may intentionally support a narrower subset. Any narrower policy should be documented and enforced consistently.

## Expected rejection

Every file under `png/` whose basename begins with `x` is an intentionally invalid PNG test:

```text
x*.png -> reject
```

Current invalid test names include:

```text
x00n0g01.png
xcrn0g04.png
xcsn0g01.png
xd0n2c08.png
xd3n2c08.png
xd9n2c08.png
xdtn0g01.png
xhdn0g08.png
xlfn0g04.png
xs1n0g01.png
xs2n0g01.png
xs4n0g01.png
xs7n0g01.png
```

Some invalid cases still begin with correct PNG magic bytes. Signature checking alone is insufficient. The server must fully decode the image with a maintained PNG library and should re-encode accepted images before storage.

## Do not upload support files

The repository also contains `bmp/`, `json/`, documentation, and license files. Those are references for the PNG test suite and are not PNG upload candidates. For web upload testing, use `PngSuite.png` and files under `png/` only.

## Additional envelope tests

Test separately with a proxy or harness:

- Valid PNG with wrong or missing multipart `Content-Type`
- Valid PNG with wrong extension
- HTML, SVG, JPEG, or text renamed `.png`
- Empty file
- Truncated PNG
- PNG with appended bytes
- Excessive compressed size or decoded dimensions
- Duplicate upload parts
- Missing required upload part

## Pass criteria

- A valid reference PNG succeeds through the same workflow.
- `x*.png` files are rejected with controlled `400`, `415`, or `422` behavior.
- Rejected files are not persisted, previewed, downloadable, or included in generated records/reports.
- No unhandled `500`, parser exception, local path, or resource exhaustion occurs.
- Accepted images are served with an image-appropriate content type and `X-Content-Type-Options: nosniff`.

## Result classification

- **Confirmed:** An invalid PNG is accepted and persisted/rendered, or causes reproducible security/business impact.
- **Likely:** Acceptance is observed, but downstream persistence or rendering is unverified.
- **Inconclusive:** An unrelated validation or backend failure prevented PNG parsing.
- **Not detected:** Invalid PNGs are rejected cleanly and the valid reference succeeds.
- **Not applicable:** The endpoint does not support PNG uploads.

The original PngSuite technical documentation remains available in `PngSuite.README`.

## Possible results

- **Accept:** `PngSuite.png` and valid PNG conformance samples (typically non-`x` files), subject to documented image dimensions, bit depth, and color-mode support.
- **Reject:** `png/x*.png` malformed test cases. Correct PNG magic bytes alone are insufficient; require successful decoding.
- **Policy-dependent:** otherwise valid PNG variants that exceed a specialized application's limits. A rejection for a documented restriction is not automatically a security defect.
- **Investigate:** malformed images are stored or rendered, parsing causes uncontrolled errors or resource exhaustion, or a renamed non-PNG is treated as a valid PNG.

