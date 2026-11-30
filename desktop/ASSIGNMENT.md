# WebVuln Scanner for macOS

Computer Networks · Assignment No. 4

## Run the application

1. Extract this ZIP and double-click **WebVuln Scanner.app**.
2. Click **Try offline demo**. The app analyzes a bundled HTTP response and displays eight header and cookie observations plus ten separately labeled advisory examples with project links, source records and published CVSS ratings.
3. Click **Open report** to see the summary, severity chart, evidence, and recommendations. Use **Download report (HTML)** to save the report through the standard macOS dialog.

The universal app targets macOS 13 or later and contains Apple silicon and Intel binaries. The offline demo works without internet access. The application bundles its Go engine and starts and stops it automatically within the Mac.

For a live check, enter `https://example.com/` in **Website URL** and select **Check website**. Internet access is required for this step. The scanner sends a single GET and reviews the response headers and cookie attributes. If the response redirects, enter the destination URL to review that page. Results indicate the scope and evidence for each observation.

**Published advisories** searches NIST NVD by public hostname or the recognized demo project name. It includes up to five CVE references with published CVSS scores, the score publisher where identified, affected product names when listed, and a source link next to each description. Verify keyword matches against the deployed product and version. The result and exports show whether the lookup succeeded.

To evaluate the networking portion offline, click **Open TCP and UDP demo** on the home screen, then **Run TCP and UDP demo**. Select **View network results** to see the TCP connection and DNS A/AAAA responses. **Endpoints** shows the page and form inventory, and **Reports** opens the saved result.

## Build from source (optional)

The ready-to-run app is included. To build it yourself, open `Source` in Terminal on a Mac with Go 1.26 or later, Xcode command-line tools and the macOS SDK. Run:

```sh
go test ./...
make desktop
open "build/WebVuln Scanner.app"
```

The Go dependency is included under `Source/vendor`. The build uses the AppKit and WebKit frameworks supplied by macOS.

## First launch on another Mac

This classroom build uses an ad hoc signature and has not been notarized by Apple. macOS may show a Gatekeeper warning when opening a downloaded copy. See [Apple’s first-launch guidance](https://support.apple.com/en-us/102445). On a managed Mac that disallows these builds, ask the system administrator or build the included source locally if permitted.

**Screenshot.png** shows the running app with its offline demo.
