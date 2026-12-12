# macos-app/

Native macOS viewer: a thin `WKWebView` shell locked to this Mac's own
HTTPS+mTLS origin, with a Secure-Enclave-backed client certificate. See
`docs/superpowers/specs/2026-08-26-live-capture-ingestion-design.md`
(Component 4) for the design.

## Quick start

Once `deploy/` is set up (`./deploy/setup-ca.sh <name>`, see
`deploy/README.md`), from the repository root:

    brew install xcodegen   # one-time
    ./macos-app/run.sh

That builds the app signed, launches it, and on first launch signs its
certificate request. There are no Xcode settings to change:

- **Team:** `run.sh` reads your team ID from the Apple Development signing
  certificate Xcode creates when you sign in (Xcode > Settings > Accounts)
  and saves it in `macos-app/Local.xcconfig`, which is gitignored and
  survives `xcodegen generate`. Only certificates still in date count. Set
  `DEVELOPMENT_TEAM=<team id>` to choose one yourself (it replaces the saved
  one), or if you belong to several.
- **URL:** the app opens `https://localhost:8443`, what `deploy/Caddyfile`
  serves as shipped. After the LAN switch in `deploy/README.md` step 5,
  run `OSINETSTRIKER_URL=https://<hostname>.local ./macos-app/run.sh`.
- **Order:** start the agent, the relay and Caddy before or after the app.
  Until the front door answers, the window says so and retries every 3
  seconds.

A line at the top of the window says what the app is waiting for: the
front door, or a certificate that needs signing.

## Build

    brew install xcodegen   # one-time
    cd macos-app
    xcodegen generate
    open OSINetStrikerViewer.xcodeproj

`OSINetStrikerViewer.xcodeproj` is generated from `project.yml` and is
gitignored -- regenerate it with `xcodegen generate` after any
`project.yml` change or a fresh checkout; don't hand-edit the
`.xcodeproj`.

`project.yml` doesn't pin a `DEVELOPMENT_TEAM` (that's per-developer).
Both targets read `Signing.xcconfig`, which includes the gitignored
`Local.xcconfig` if it exists. `run.sh` writes it; to build from Xcode
without running `run.sh` first, create it yourself:

    echo 'DEVELOPMENT_TEAM = <your team id>' > macos-app/Local.xcconfig

Without it, the Team in Signing & Capabilities is blank and a signed build
fails with "has entitlements that require signing with a development
certificate".

## Test

    xcodebuild -project OSINetStrikerViewer.xcodeproj -scheme OSINetStrikerViewer \
      -destination 'platform=macOS' test CODE_SIGNING_ALLOWED=NO

`CODE_SIGNING_ALLOWED=NO` is required: the test bundle target has no
`Info.plist`, so a signing-enabled build of it fails outright with
"Cannot code sign because the target does not have an Info.plist file".

Known failure: `ClientCertStoreTests.testGeneratesAP256SecureEnclaveKey`
fails with an `OSStatus` error (observed: `-25308`, `-34018` -- same root
cause, different manifestation) in an unsigned and/or headless build --
Secure Enclave key generation gated on `.biometryCurrentSet` needs a real
signed app, a real Team ID, and an interactive session (see "Provisioning
the client certificate" below for what a real run needs). The
`NavigationLockDelegateTests` suite passes in full and has no such
requirement.

When changing `NavigationLockDelegate`, always run a **`clean build`**,
not an incremental one, and check for `nearly matches optional
requirement` in the output. `WKNavigationDelegate`'s methods are all
optional, so a signature that doesn't exactly match the protocol's
(including the `@MainActor` isolation the SDK declares on its
completion-handler parameters) is only a warning -- the method silently
isn't bound and WebKit never calls it. Xcode's incremental cache hides
that warning on rebuilds.
`NavigationLockDelegateTests.testConformsToRequiredWKNavigationDelegateSelectors`
guards it via `responds(to:)`.

## Requires

`deploy/` set up first -- this app points at the same HTTPS+mTLS origin
any browser with an installed client cert would use.

The app connects to `https://localhost:8443` (`deploy/Caddyfile`'s
loopback-only default) unless `OSINETSTRIKER_URL` says otherwise, for
example `https://<hostname>.local` after `deploy/README.md` step 5. Set it
through `run.sh`, Xcode's scheme (Run > Arguments > Environment
Variables), or `open OSINetStrikerViewer.app --env OSINETSTRIKER_URL=...`.
The host must appear in the server certificate's SAN list;
`deploy/setup-ca.sh` puts both `<hostname>.local` and `localhost` there.

## Provisioning the client certificate

**Confirmed working end-to-end on real Secure Enclave hardware.** The app
generates its own P-256 Secure Enclave key and builds its own PKCS#10
CSR, but it never touches the CA private key -- App Sandbox blocks that
outright (confirmed: `SecKeyCreateRandomKey`/keychain operations that
need it fail with `errSecMissingEntitlement`, `OSStatus -34018`, unless
the app is given a security-relevant entitlement this design deliberately
avoids). Instead, the CA-signing step happens entirely outside the
sandbox:

1. Launch the app. On first run it generates the Secure Enclave key
   (a Touch ID/password prompt appears) and writes its CSR to its own
   sandbox container -- always writable, no extra entitlement needed.
   The window's status line then says the certificate needs signing.
2. From Terminal (**not** from inside the sandboxed app -- this script
   runs unsandboxed and is the only thing that ever reads the CA private
   key), run:
   ```
   ./deploy/sign-native-app-csr.sh
   ```
   `run.sh` does this for you when it sees the request appear. It signs
   the CSR in the app's container against the same local CA
   `deploy/setup-ca.sh` established, and writes the result back to that
   same container directory.
3. The app polls for the signed certificate every 3 seconds while it's
   running and imports it automatically once it appears -- no relaunch
   needed.

**Renewal.** The signed certificate is valid for 90 days. At launch, a
certificate that has expired, or has less than an hour left, is deleted
from the app's keychain; the Secure Enclave key stays, and the app writes
a new CSR for it, exactly as on first launch (one Touch ID prompt, then
the signing script, which `run.sh` runs). Before this, an expired
certificate left a blank window: Caddy answered every handshake with a
"certificate expired" alert. If the certificate expires while the app is
open, quit and reopen it.

A certificate that is still in date but rejected -- for example after the
local CA was reissued -- isn't renewed on its own. Run
`./macos-app/run.sh --renew`: the app discards it at launch
(`OSINETSTRIKER_RENEW_CERT=1`) and requests a new one.

Signing needs a real Apple ID **Team** (see Quick start; Secure-Enclave-
backed *permanent* Keychain items need a properly provisioned signing
identity) and the `keychain-access-groups` entitlement (already in
`OSINetStrikerViewer.entitlements`). `run.sh` passes
`-allowProvisioningUpdates`, so Xcode updates your provisioning profile
when it needs to.

See `docs/security.md` ("Residual risks in the LAN-access design") for
what this design does and doesn't protect against.
