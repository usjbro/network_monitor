import SwiftUI
import WebKit
import os

private let logger = Logger(subsystem: "com.osinetstriker.viewer", category: "ContentView")

struct TrustedWebView: NSViewRepresentable {
    let trustedURL: URL
    let status: ViewerStatus

    func makeCoordinator() -> NavigationLockDelegate {
        let delegate = NavigationLockDelegate(trustedURL: trustedURL)
        let status = self.status
        delegate.onStatusChange = { message in status.message = message }
        let keyTag = "com.osinetstriker.viewer.client-key"
        let hostName = ProcessInfo.processInfo.hostName
        let store = ClientCertStore(keyTag: keyTag, commonName: hostName)
        // Once per launch, before provisioning starts (it retries every 3 s,
        // and must not discard the renewed certificate it just imported).
        if ProcessInfo.processInfo.environment["OSINETSTRIKER_RENEW_CERT"] == "1" {
            do {
                try store.discardCurrentCertificate()
            } catch {
                logger.error("makeCoordinator: could not discard the current certificate: \(String(describing: error), privacy: .public)")
            }
        }
        Self.provisionIdentity(using: store, into: delegate)
        return delegate
    }

    /// ClientCertStore.loadOrCreateIdentity can block on a
    /// .biometryCurrentSet-gated SecKeyCreateSignature (a Touch ID/password
    /// prompt), so this always runs on a background queue -- unsafe on the
    /// main thread makeCoordinator executes on during SwiftUI view
    /// construction (risks a UI deadlock). The challenge handler tolerates
    /// a nil clientIdentity by falling through to .performDefaultHandling,
    /// so nothing needs to block waiting for this to finish.
    ///
    /// On first launch this normally throws .awaitingExternalSigning: the
    /// SE key + CSR are ready, but the CA-signing step happens outside App
    /// Sandbox entirely (see ClientCertStore's doc comment) via
    /// `deploy/sign-native-app-csr.sh`, run manually from Terminal. Rather
    /// than surface that as a dead end, this polls every 3s for the signed
    /// certificate to appear -- once you run that script, the app picks it
    /// up on its own within a few seconds, no relaunch needed.
    ///
    /// Explicitly `nonisolated`: `TrustedWebView: NSViewRepresentable`
    /// otherwise infers this whole type's members as @MainActor (the
    /// protocol's own requirements are MainActor-isolated), but this
    /// function is deliberately designed to run entirely off the main
    /// thread via plain GCD dispatch queues -- it only ever touches
    /// `delegate` back on the main queue explicitly, inside the
    /// `DispatchQueue.main.async` block below, never via Swift
    /// concurrency's actor hopping. Without `nonisolated` here, calling
    /// this recursively from the `DispatchQueue.global().asyncAfter`
    /// retry below is flagged: "call to main actor-isolated static method
    /// ... in a synchronous nonisolated context" -- exactly the same
    /// *class* of actor-isolation mismatch that made NavigationLockDelegate's
    /// WKNavigationDelegate methods silently never get called elsewhere in
    /// this app (see that file's own @MainActor closure-parameter fix) --
    /// so this was verified with a clean build showing the warning is
    /// actually gone, not just silenced.
    private nonisolated static func provisionIdentity(using store: ClientCertStore, into delegate: NavigationLockDelegate) {
        DispatchQueue.global(qos: .userInitiated).async {
            logger.notice("provisionIdentity: calling loadOrCreateIdentity")
            do {
                let identity = try store.loadOrCreateIdentity()
                logger.notice("provisionIdentity: loadOrCreateIdentity succeeded")
                DispatchQueue.main.async {
                    delegate.clientIdentity = identity
                    // The very first page load (triggered synchronously in
                    // makeNSView, below) can race ahead of provisioning and
                    // fail its TLS handshake with no client cert to present
                    // -- nothing else would ever retry it, since trustedURL
                    // is a constant (no state change to re-trigger
                    // updateNSView) and the delegate previously held no
                    // reference back to the webview. Re-issuing the load
                    // here, now that a real identity exists, picks up
                    // exactly that case.
                    //
                    // load(), NOT reload(): in precisely the case this is
                    // meant to fix, the first handshake failed, so no
                    // navigation was ever committed and there is nothing
                    // for reload() to re-fetch -- it would be a no-op.
                    // load() has no such precondition and is equivalent
                    // otherwise. The target comes off the delegate (already
                    // captured here) rather than a second captured copy,
                    // and is by construction the same URL the navigation
                    // lock permits.
                    delegate.reportStatus(nil)
                    delegate.loadTrustedURL()
                }
            } catch ClientCertStoreError.awaitingExternalSigning(let csrPath) {
                logger.notice("provisionIdentity: awaiting external signing, CSR at \(csrPath, privacy: .public); retrying in 3s")
                DispatchQueue.main.async {
                    delegate.reportStatus("This app's certificate needs signing (first launch, or the old one expired). In Terminal, from the repository, run: ./deploy/sign-native-app-csr.sh")
                }
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 3) {
                    provisionIdentity(using: store, into: delegate)
                }
            } catch {
                // Not fatal -- the app still launches; the WKWebView's own
                // TLS-failure UI communicates the problem instead of
                // crashing, and this log gives a debugging trail for why.
                let message = String(describing: error)
                logger.error("provisionIdentity: loadOrCreateIdentity failed: \(message, privacy: .public)")
                DispatchQueue.main.async {
                    delegate.reportStatus("Couldn't set up this app's certificate: \(message)")
                }
            }
        }
    }

    func makeNSView(context: Context) -> WKWebView {
        let configuration = WKWebViewConfiguration()
        let webView = WKWebView(frame: .zero, configuration: configuration)
        webView.navigationDelegate = context.coordinator
        webView.uiDelegate = context.coordinator
        // Gives the delegate a way to reload this webview once identity
        // provisioning (still running in the background at this point --
        // see makeCoordinator) finishes, in case this first load races
        // ahead of it.
        context.coordinator.webView = webView
        webView.load(URLRequest(url: trustedURL))
        return webView
    }

    func updateNSView(_ nsView: WKWebView, context: Context) {}
}

/// The window's one-line status, set from the provisioning step and the
/// navigation delegate on the main thread.
@MainActor
final class ViewerStatus: ObservableObject {
    @Published var message: String?
}

struct ContentView: View {
    /// What Caddy listens on as shipped (deploy/Caddyfile): loopback only.
    static let defaultURL = URL(string: "https://localhost:8443")!

    // The one origin this app is allowed to render. Defaults to the
    // shipped front door, so it works with no settings. After the manual
    // LAN switch to ":443" (deploy/README.md step 5), set
    // OSINETSTRIKER_URL=https://<hostname>.local (macos-app/run.sh passes
    // it through; or Xcode scheme > Run > Arguments > Environment
    // Variables). The host must be in the server certificate's SAN list:
    // deploy/setup-ca.sh includes "localhost" and "<hostname>.local".
    let trustedURL: URL = ContentView.resolveTrustedURL()

    @StateObject private var status = ViewerStatus()

    static func resolveTrustedURL(
        override: String? = ProcessInfo.processInfo.environment["OSINETSTRIKER_URL"]
    ) -> URL {
        // An override that isn't a usable absolute URL falls through to the
        // default rather than trapping at launch. The navigation lock
        // re-validates the scheme regardless, so a plaintext override can't
        // downgrade anything.
        if let override, let url = URL(string: override), url.host != nil {
            return url
        }
        return defaultURL
    }

    var body: some View {
        VStack(spacing: 0) {
            if let message = status.message {
                Text(message)
                    .font(.callout)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
                    .background(Color.yellow.opacity(0.25))
            }
            TrustedWebView(trustedURL: trustedURL, status: status)
        }
        .frame(minWidth: 800, minHeight: 600)
    }
}
