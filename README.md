# IIQ Stack Vulnerability Tracker

A static page that shows which published CVEs apply to a SailPoint IdentityIQ stack: IdentityIQ, Apache Tomcat and the JDK. It takes installed e-fixes into account.

## Use it

Open `index.html` in a browser. No install or server is needed.

1. Enter your Tomcat, Java and IdentityIQ versions.
2. Paste the IdentityIQ **About** page into the text box and click **Parse**. E-fix IDs are picked up, and so are any versions in the text. Console output, jar lists, CSV, JSON and plain IDs also work.
3. Click **Refresh from NVD** to pull changes made since the built-in data was generated.

Versions and e-fixes are kept in your browser's local storage. They are never uploaded. The refresh sends NVD only product names, dates and, if you enter one, your API key. The key is never stored.

## What the statuses mean

| Status | Meaning |
| --- | --- |
| Affects | Your version is in the published affected range. |
| Check Config | Your version is in range, but the issue needs a feature such as AJP, HTTP/2 or clustering. Open the row to see which. |
| Mitigated | An installed e-fix covers the CVE. |
| Fixed | Your version is newer than the affected range. |

## Where the data comes from

- **Tomcat 9.0, 10.1 and 11.0:** Apache security pages, with CVSS scores from NVD.
- **IdentityIQ:** SailPoint security advisories. An e-fix is linked to a CVE only where the advisory names it. Other e-fixes are listed without a CVE.
- **Java:** Oracle CVEs published since January 2021, from NVD.

A GitHub Actions workflow checks these sources every 6 hours and updates the page when something changed. If a source cannot be read, or entries disappear, it keeps the current data and the run fails.

To update by hand, run `node scripts/build-baseline.js` to rebuild `data/baseline.js` (Node 20 or later), and `node --test` to run the tests.

## Limits

- This compares version numbers. It does not scan servers, so confirm findings against the vendor advisory.
- "Check Config" comes from keyword rules in `core.js`, not from a vendor classification.
- Java matching uses Oracle version numbers. Other JDK vendors may fix the same CVE under a different number.
- Libraries bundled with IdentityIQ, connectors and plugins are not covered.
- CVE-2018-8014 (Tomcat before 9.0.9) is not included because Apache's page gives no affected range.

This product uses the NVD API but is not endorsed or certified by the NVD. Independent project, not affiliated with SailPoint, Apache or Oracle. Licensed under MIT.
