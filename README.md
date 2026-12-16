# IIQ Stack Vulnerability Tracker

A static page that shows which published CVEs apply to a SailPoint IdentityIQ stack: IdentityIQ, Apache Tomcat and the JDK. It takes installed e-fixes into account.

**[Open the tracker](https://abhishek20c.github.io/iiq-stack-vuln-tracker/)** · [Read the article](https://www.igafieldnotes.com/blog/iiq-stack-vulnerability-tracker/)

[![Preview of the tracker showing three example CVEs](og-iiq83.png)](https://abhishek20c.github.io/iiq-stack-vuln-tracker/)

## Use it

Open the [live page](https://abhishek20c.github.io/iiq-stack-vuln-tracker/). To run your own copy, download this repository and open `index.html` in a browser. No install or server is needed.

The page opens with example versions: IdentityIQ 8.3, OpenJDK 11.0.32 and Tomcat 9.0.120. They are not a recommendation. Replace them with your own.

1. Enter your Tomcat, Java and IdentityIQ versions, and choose OpenJDK or Oracle JDK.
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
- **Java:** Oracle CVEs published since January 2021 from NVD, and OpenJDK security advisories from the same period. Choose OpenJDK or Oracle JDK next to the version, because they can fix the same CVE in different updates.

A GitHub Actions workflow checks these sources every 6 hours and updates the page when something changed. If a source cannot be read, or entries disappear, it keeps the current data and the run fails.

To update by hand, run `node scripts/build-baseline.js` to rebuild `data/baseline.js` (Node 20 or later), and `node --test` to run the tests.

## Limits

- This compares version numbers. It does not scan servers, so confirm findings against the vendor advisory.
- "Check Config" comes from keyword rules in `core.js`, not from a vendor classification.
- For Java, enter the version that `java -version` reports. Vendors can ship a fix earlier or later than the OpenJDK project, so check your vendor's notes. Corretto build numbers such as 11.0.32.9.1 are read as 11.0.32.
- JavaFX is not covered.
- Libraries bundled with IdentityIQ, connectors and plugins are not covered.
- CVE-2018-8014 (Tomcat before 9.0.9) is not included because Apache's page gives no affected range.

## Report a problem

If a result looks wrong or your About page does not parse, [open an issue](https://github.com/abhishek20c/iiq-stack-vuln-tracker/issues). Issues are public, so remove server names and anything else sensitive first.

## Credits

Inspired by a discussion with Sunny Ajmera.

This product uses the NVD API but is not endorsed or certified by the NVD. Independent project, not affiliated with SailPoint, Apache or Oracle. Licensed under MIT.
