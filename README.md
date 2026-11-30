# WebVuln Scanner

WebVuln Scanner is a desktop application for reviewing HTTP security headers and cookies. It also has an offline Computer Networks demo that opens a TCP connection to a bundled HTTP service and sends DNS queries over UDP to a bundled resolver.

## Download and run

Get the archive for your system from the [latest GitHub release](https://github.com/smehuyatina/webvuln-scanner/releases/latest).

| System | What to open |
| --- | --- |
| macOS 13+, Apple silicon or Intel | Extract the universal ZIP and open **WebVuln Scanner.app**. |
| Windows 11, x64 or ARM64 | Extract the matching ZIP and double-click **WebVuln Scanner.exe**. The interface opens in your default browser. Keep the console open while you use it. |

The ready-to-run builds include the Go engine. The macOS build is ad hoc signed and the Windows executable is unsigned. Follow the platform rules for running locally built applications.

## Try it

- **Try offline demo** reviews a bundled sample response and shows published advisory examples.
- **Open TCP and UDP demo** → **Run TCP and UDP demo** → **View network results** shows a live TCP connection and DNS A/AAAA replies. Both services run on your computer.
- **Check website** reviews one public HTTP response. Pick a publication period to look up CVEs in NIST NVD. Reports keep source-linked publications separate from the header observations. Some official incident references are bundled for offline viewing.
- **Open report** shows the summary, evidence and remediation. **Technical details and downloads** has the underlying observations and HTML/JSON exports.

## Optional integrations

A local Ollama model can draft explanations from the published evidence. A Brave Search API key enables live searches for incident publications on the requested domain.

On macOS, start Ollama and choose an installed model. Quit and reopen the scanner after setting preferences.

```sh
defaults write edu.webvuln.scanner LocalAIModel -string "qwen2.5:1.5b"
defaults write edu.webvuln.scanner BraveSearchKeyFile -string "/absolute/path/to/brave-key.txt"
```

On Windows, start Ollama and launch the scanner from PowerShell. The Brave key file is optional.

```powershell
$env:WEBVULN_OLLAMA_MODEL = "qwen2.5:1.5b"
$env:WEBVULN_BRAVE_KEY_FILE = "C:\path\to\brave-key.txt"
& ".\WebVuln Scanner.exe"
```

## Build from source

Go 1.26+ is required. The dependencies are vendored.

```sh
go test ./...
go vet ./...
```

On macOS, run `make desktop` with Xcode command-line tools installed. On Windows, run `go build -trimpath -o "WebVuln Scanner.exe" ./cmd/scanner`.

[Assignment 4 submission archive](WebVuln-Scanner-Assignment-4.zip)

![WebVuln Scanner dashboard](WebVuln-Scanner-Screenshot.png)
