# deploy/

One-time setup for securing the app for LAN access: a local CA, a server
certificate for this Mac, and one client certificate per trusted viewing
device. See `docs/superpowers/specs/2026-08-26-live-capture-ingestion-design.md`
for the full design and threat model.

## One-time setup

1. Install the tools:

       brew install mkcert caddy

2. Generate the CA + server cert + a first client cert:

       ./deploy/setup-ca.sh my-phone

   Re-run with a different name for each additional trusted device
   (`./deploy/setup-ca.sh my-laptop`, etc). Certs land in `deploy/certs/`
   (gitignored -- never commit these).

   It also creates the relay proxy secret (`deploy/write-proxy-secret.sh`)
   at `~/.network-monitor/relay-proxy-secret` (0600, in a 0700 directory),
   or at `RELAY_PROXY_SECRET_FILE` if set, and keeps one that already
   exists. Caddy sends it to the relay as `X-Relay-Proxy-Auth`, so a relay
   running with `RELAY_CALLER_AUTH=1` (KAN-105) knows a request passed
   mTLS. The script never prints it.

3. Install the client cert + CA root on the viewing device: copy
   `deploy/certs/client-<name>.pem`, `client-<name>-key.pem`, and
   `ca-root.pem` to it (AirDrop/USB/however), then follow that device's
   OS instructions to trust the CA root and install the client
   certificate.

4. Verify mTLS is actually enforced before trusting this setup:

       RELAY_CALLER_AUTH=1 npm run dev &
       RELAY_PROXY_SECRET="$(cat ~/.network-monitor/relay-proxy-secret)" caddy run --config deploy/Caddyfile &

   (Run no loopback capture during this check unless the agent has
   `RELAY_CALLER_AUTH=1` too; see "Running" below. Without the flag, plain
   `caddy run --config deploy/Caddyfile &` and `npm run dev &` run checks
   1-3 only.)
       ./deploy/test-mtls-rejection.sh

   The first three checks must pass: a connection with **no** client cert is
   rejected, a connection with a **valid** one is accepted (HTTP 200),
   and a connection with an **untrusted** self-signed one is rejected.
   That third check is the one that distinguishes `mode
   require_and_verify` from a `mode require` misconfiguration, which
   would demand a certificate but accept any self-signed cert an
   attacker minted for themselves.

   With the relay running with `RELAY_CALLER_AUTH=1`, checks 4-7 run too
   (otherwise the script prints `SKIP` for them): through Caddy with a
   valid cert, a forged `X-Relay-Proxy-Auth` is replaced by Caddy's secret
   and the feed opens; straight to the relay, a forged `X-Mtls-Verified`
   gets `401`; and the relay token (`RELAY_TOKEN_FILE`, default
   `~/.network-monitor/relay-token`) gets the feed. Check 7 (KAN-402)
   sends a forged `X-Mtls-Subject` through Caddy and expects the relay to
   accept the request, which it does only if Caddy replaced the header
   with the certificate's own subject; the relay passes that subject to
   the agent's scan audit log as who asked. Set `RELAY_PORT` if the relay
   isn't on 3000.

   Both processes can be stopped afterward (`kill %1 %2`, or `Ctrl+C`
   each).

5. **Only after step 4 passes**, and only when you actually want LAN
   access: edit `deploy/Caddyfile` and make **both** of these changes
   (see the comments in that file):

   - change the site address from `localhost:8443` to `:443`
   - **delete** the `bind {$CADDY_BIND_ADDR:127.0.0.1}` line, so Caddy
     goes back to its default of every interface (prefer deleting it
     over setting `bind 0.0.0.0`, which is IPv4-only)

   Both are needed and they do different jobs: the site address is the
   name Caddy *matches* requests against, while `bind` is what chooses
   the network *interface*. Until you change `bind`, Caddy listens on
   loopback only (verify with `lsof -nP -iTCP:8443 -sTCP:LISTEN` --
   `127.0.0.1:8443` means loopback-only, `*:8443` means every
   interface). This is a deliberate manual step, not automated by this
   repo. Binding `:443` also needs elevated privileges, since it's a
   privileged port.

   Then start the relay with that hostname allowed, for example
   `ALLOWED_HOSTS=<mac-hostname>.local npm run start` (comma-separate
   several names). Without it, the relay answers `421 Misdirected Request`
   to every LAN request: it only serves `Host` values it recognises, which
   is its defence against DNS rebinding (JAM-176, see `docs/security.md`).
   The loopback-only default (`localhost:8443`) needs no setting.

   If the capture agent runs with `FOLLOW_STREAM=1`, also start it with
   `FRONT_DOOR_PORT=443`, so it keeps the front door's own traffic out of
   capture (see `capture-agent/README.md`, Follow Stream).

## Running (each session, once set up)

    ./capture-agent/target/release/capture-agent &   # or: cd capture-agent && cargo run --release
    npm run start &                                    # or npm run dev; after step 5: ALLOWED_HOSTS=<mac-hostname>.local npm run start &
    caddy run --config deploy/Caddyfile &

With relay caller authentication on (KAN-105), set `RELAY_CALLER_AUTH=1`
for **both** the agent and the relay, and give Caddy the proxy secret:

    RELAY_CALLER_AUTH=1 ./capture-agent/target/release/capture-agent &
    RELAY_CALLER_AUTH=1 npm run start &
    RELAY_PROXY_SECRET="$(cat ~/.network-monitor/relay-proxy-secret)" caddy run --config deploy/Caddyfile &

Caddy reads the proxy secret from `RELAY_PROXY_SECRET` and the relay from
`RELAY_PROXY_SECRET_FILE`; both must be the same secret. Without it, a
flag-on relay answers `401` to every request through Caddy, including the
macOS app's.

**Give Caddy the secret only when the agent runs with
`RELAY_CALLER_AUTH=1` too.** Caddy sends it to the relay in plaintext HTTP
over loopback, and only with that flag (or `FOLLOW_STREAM=1`) does the
agent leave the relay's port out of live capture. Otherwise a loopback
capture file can record the secret. If the secret was ever sent while the
agent was capturing loopback without the flag, rotate it (below). Caddy's
own log never contains the secret: the Caddyfile drops that header from
every log line.

Caddy runs with its admin API off (`admin off` in the Caddyfile): on by
default it listens on `localhost:2019` without authentication, and any
local user could use it to pass for the front door. So `caddy stop` and
`caddy reload` don't work. Stop Caddy with `Ctrl+C` or `kill`, and restart
it to change its config. `test-mtls-rejection.sh` checks that nothing
answers on 2019.

From a device with an installed, trusted client certificate, browse to:

- **after step 5** (`:443`): `https://<mac-hostname>.local`
- **before step 5** (the loopback-only default): `https://localhost:8443`,
  from this Mac only

Connect **by hostname, never by bare IP address**. Caddy turns on strict
SNI-Host enforcement automatically whenever `client_auth` is configured,
and most TLS clients (confirmed: curl on macOS) send no SNI at all when
you point them at a literal IP -- so the handshake is rejected outright
(observed: `tlsv1 alert internal error`) before your client certificate
is ever looked at. `deploy/setup-ca.sh` does put this Mac's LAN IP in the
server certificate's SAN list, but that only makes the *certificate*
valid for the IP; it does not make an IP-literal connection work.

## Rotating the relay proxy secret

    rm ~/.network-monitor/relay-proxy-secret
    ./deploy/write-proxy-secret.sh

Then restart the relay (it reads the file once, at startup) and Caddy with
the new value, as in "Running" above. Rotate it if it may have leaked,
including if a loopback capture without `RELAY_CALLER_AUTH=1` on the agent
may have recorded it: a process that knows it can pass for Caddy to a
flag-on relay.

## Reissuing certificates

This project's stated preference is short-lived, periodically-reissued
certs over OCSP revocation checking. Note that `setup-ca.sh` takes
mkcert's *default* validity, which is not short: about two years and
three months (measured -- a cert issued 2026-08-28 expires 2028-11-28).
Re-run `./deploy/setup-ca.sh <name>` to reissue a given device's client
cert, then reinstall it on that device.

There is no revocation mechanism, by design. If a device is lost or a
client key leaks, reissuing that one device's cert does **not** stop the
old one from working -- you have to reissue the CA itself (`mkcert
-uninstall`, delete `$(mkcert -CAROOT)`, then re-run `setup-ca.sh` for
every device) so the leaked cert no longer chains to anything Caddy
trusts. See `docs/security.md` for the rest of the residual risks here.

## The native macOS app's client certificate

`macos-app/` provisions its own client certificate differently from the
devices above: it generates a Secure-Enclave-backed key and CSR itself
(App Sandbox blocks it from ever reading the CA private key directly),
and `deploy/sign-native-app-csr.sh` -- a separate script, run from
Terminal after the app's first launch and again each time its 90-day
certificate expires -- signs that CSR against the same local CA this file
sets up. `./macos-app/run.sh` builds and launches the app and runs that
script when the app asks for it. See `macos-app/README.md` ("Quick start",
"Provisioning the client certificate") for the full flow.
