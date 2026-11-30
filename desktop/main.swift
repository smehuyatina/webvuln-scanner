import AppKit
import WebKit

@MainActor
final class DesktopApp: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKScriptMessageHandler, WKDownloadDelegate {
    private let scanner = Process()
    private let output = Pipe()
    private let lifetime = Pipe()
    private var window: NSWindow!
    private var browser: WKWebView!
    private var origin: URL?
    private var startupText = ""
    private var quitting = false
    private var showDemo = CommandLine.arguments.contains("--demo")

    func applicationDidFinishLaunching(_ notification: Notification) {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.add(self, name: "saveReport")
        browser = WKWebView(frame: .zero, configuration: config)
        browser.navigationDelegate = self

        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1110, height: 760),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "WebVuln Scanner"
        window.minSize = NSSize(width: 590, height: 450)
        window.contentView = browser
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)

        let menu = NSMenu()
        let appItem = NSMenuItem()
        appItem.submenu = NSMenu(title: "WebVuln Scanner")
        appItem.submenu?.addItem(withTitle: "Quit WebVuln Scanner", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        menu.addItem(appItem)
        let edit = NSMenuItem()
        edit.submenu = NSMenu(title: "Edit")
        for (title, action, key) in [("Cut", "cut:", "x"), ("Copy", "copy:", "c"), ("Paste", "paste:", "v"), ("Select All", "selectAll:", "a")] {
            edit.submenu?.addItem(withTitle: title, action: Selector(action), keyEquivalent: key)
        }
        menu.addItem(edit)
        NSApp.mainMenu = menu
        startScanner()
    }

    private func startScanner() {
        do {
            let support = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                      appropriateFor: nil, create: true)
            let data = support.appendingPathComponent("WebVuln Scanner", isDirectory: true)
                .appendingPathComponent("Reports", isDirectory: true)
            guard let resources = Bundle.main.resourceURL else {
                throw CocoaError(.fileNoSuchFile)
            }
            scanner.executableURL = resources.appendingPathComponent("scanner")
            scanner.arguments = ["-port", "0", "-data", data.path, "-desktop"]
            // Use explicit app preferences for optional integrations.
            var environment = ProcessInfo.processInfo.environment
            environment.removeValue(forKey: "WEBVULN_LLAMA_KEY_FILE")
            environment.removeValue(forKey: "WEBVULN_OLLAMA_MODEL")
            environment.removeValue(forKey: "WEBVULN_BRAVE_SEARCH_KEY")
            environment.removeValue(forKey: "WEBVULN_BRAVE_KEY_FILE")
            environment["WEBVULN_OLLAMA_MODEL"] = UserDefaults.standard.string(forKey: "LocalAIModel")
            environment["WEBVULN_BRAVE_KEY_FILE"] = UserDefaults.standard.string(forKey: "BraveSearchKeyFile")
            scanner.environment = environment
            scanner.standardOutput = output
            scanner.standardInput = lifetime
            output.fileHandleForReading.readabilityHandler = { [weak self] handle in
                let bytes = handle.availableData
                guard !bytes.isEmpty else {
                    handle.readabilityHandler = nil
                    return
                }
                let text = String(decoding: bytes, as: UTF8.self)
                DispatchQueue.main.async { self?.receiveStartup(text) }
            }
            scanner.terminationHandler = { [weak self] _ in
                DispatchQueue.main.async {
                    guard let self = self, !self.quitting else { return }
                    self.showFailure("The scanner engine stopped. Close and reopen the app.")
                }
            }
            try scanner.run()
            DispatchQueue.main.asyncAfter(deadline: .now() + 8) { [weak self] in
                guard let self = self, self.origin == nil, !self.quitting else { return }
                self.showFailure("The scanner engine did not become ready. Close and reopen the app.")
            }
        } catch {
            showFailure("Could not start the bundled scanner engine. Extract the complete app from the ZIP and try again.")
        }
    }

    private func receiveStartup(_ text: String) {
        guard origin == nil else { return }
        startupText += text
        guard let newline = startupText.firstIndex(of: "\n") else { return }
        let line = startupText[..<newline]
        let prefix = "WebVuln Scanner dashboard at "
        guard line.hasPrefix(prefix), let url = URL(string: String(line.dropFirst(prefix.count))),
              url.scheme == "http", url.host == "127.0.0.1", url.port != nil else { return }
        origin = url
        browser.load(URLRequest(url: url))
    }

    private func showFailure(_ text: String) {
        let alert = NSAlert()
        alert.messageText = "WebVuln Scanner"
        alert.informativeText = text
        alert.alertStyle = .warning
        alert.beginSheetModal(for: window)
    }

    private func isLocal(_ url: URL) -> Bool {
        guard let origin = origin else { return false }
        return url.scheme == origin.scheme && url.host == origin.host && url.port == origin.port
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = action.request.url else {
            decisionHandler(.cancel)
            return
        }
        if isLocal(url) {
            decisionHandler(action.shouldPerformDownload ? .download : .allow)
        } else if action.navigationType == .linkActivated && ["http", "https"].contains(url.scheme ?? "") {
            NSWorkspace.shared.open(url)
            decisionHandler(.cancel)
        } else {
            decisionHandler(.cancel)
        }
    }

    func webView(_ webView: WKWebView, decidePolicyFor response: WKNavigationResponse,
                 decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
        guard let url = response.response.url, isLocal(url) else {
            decisionHandler(.cancel)
            return
        }
        let disposition = (response.response as? HTTPURLResponse)?.value(forHTTPHeaderField: "Content-Disposition") ?? ""
        decisionHandler(!response.canShowMIMEType || disposition.lowercased().hasPrefix("attachment") ? .download : .allow)
    }

    func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
        download.delegate = self
    }

    func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) {
        download.delegate = self
    }

    func download(_ download: WKDownload, decideDestinationUsing response: URLResponse,
                  suggestedFilename: String, completionHandler: @escaping (URL?) -> Void) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = URL(fileURLWithPath: suggestedFilename).lastPathComponent
        panel.beginSheetModal(for: window) { result in
            completionHandler(result == .OK ? panel.url : nil)
        }
    }

    func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
        showFailure("The report could not be saved.")
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "saveReport", message.frameInfo.isMainFrame,
              let url = message.frameInfo.request.url, isLocal(url),
              let payload = message.body as? [String: String],
              let filename = payload["filename"], let content = payload["content"],
              content.utf8.count <= 8 * 1024 * 1024,
              filename.range(of: #"^[A-Za-z0-9-]+\.(html|json)$"#, options: .regularExpression) != nil else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = filename
        panel.beginSheetModal(for: window) { [weak self] result in
            guard result == .OK, let destination = panel.url else { return }
            do {
                try content.write(to: destination, atomically: true, encoding: .utf8)
            } catch {
                self?.showFailure("Could not write the report to the selected location.")
            }
        }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        if showDemo {
            showDemo = false
            webView.evaluateJavaScript("document.getElementById('review-offline-demo').click()")
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationWillTerminate(_ notification: Notification) {
        quitting = true
        output.fileHandleForReading.readabilityHandler = nil
        try? lifetime.fileHandleForWriting.close()
        if scanner.isRunning { scanner.terminate() }
    }
}

@main
enum Launcher {
    @MainActor
    static func main() {
        let app = NSApplication.shared
        let delegate = DesktopApp()
        app.delegate = delegate
        app.setActivationPolicy(.regular)
        withExtendedLifetime(delegate) { app.run() }
    }
}
