#!/usr/bin/env bash
# Builds and launches the native viewer in one step, with no Xcode settings
# to touch:
#
#   ./macos-app/run.sh
#
# - Finds your Apple Development team ID (from the signing certificate Xcode
#   created when you signed in under Xcode > Settings > Accounts) and saves
#   it in macos-app/Local.xcconfig (gitignored). Set DEVELOPMENT_TEAM to
#   choose one yourself; it replaces the saved one.
# - Generates the Xcode project, builds it signed, and (re)launches the app.
# - On first launch, or after the app's 90-day certificate expires, signs
#   the app's certificate request with deploy/sign-native-app-csr.sh.
#
# The app opens https://localhost:8443 (deploy/Caddyfile as shipped). After
# the LAN switch in deploy/README.md step 5, pass the LAN name:
#   OSINETSTRIKER_URL=https://<hostname>.local ./macos-app/run.sh
#
# Start the agent, the relay and Caddy in any order (deploy/README.md,
# "Running"); the app waits for the front door.
#
#   ./macos-app/run.sh --renew
#
# discards the app's certificate even though it's in date and requests a
# new one: for when the front door rejects it, e.g. after the local CA was
# reissued.
set -euo pipefail

RENEW=0
case "${1:-}" in
  "") ;;
  --renew) RENEW=1 ;;
  *) echo "usage: $0 [--renew]" >&2; exit 2 ;;
esac

APP_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(dirname "$APP_DIR")"
BUNDLE_ID="com.osinetstriker.viewer"
CSR_PATH="$HOME/Library/Containers/$BUNDLE_ID/Data/Library/Application Support/OSINetStrikerViewer/client.csr"
LOCAL_CONFIG="$APP_DIR/Local.xcconfig"
BUILD_DIR="$APP_DIR/build"
APP_PATH="$BUILD_DIR/Build/Products/Debug/OSINetStrikerViewer.app"

for tool in xcodegen xcodebuild; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    case "$tool" in
      xcodegen) echo "xcodegen not found. Install it: brew install xcodegen" >&2 ;;
      xcodebuild) echo "xcodebuild not found. Install Xcode from the App Store, then open it once." >&2 ;;
    esac
    exit 1
  fi
done

# Team IDs (the OU of each Apple Development signing certificate that is
# still valid), one per line, without duplicates.
detect_teams() {
  security find-certificate -a -c "Apple Development" -p 2>/dev/null |
    awk -v dir="$1" '/BEGIN CERTIFICATE/{n++} {print > (dir "/cert" n ".pem")}'
  for pem in "$1"/cert*.pem; do
    [ -f "$pem" ] || continue
    openssl x509 -in "$pem" -noout -checkend 0 >/dev/null 2>&1 || continue
    openssl x509 -in "$pem" -noout -subject 2>/dev/null |
      sed -nE 's/.*OU ?= ?([A-Z0-9]{10}).*/\1/p'
  done | sort -u
}

if [ -n "${DEVELOPMENT_TEAM:-}" ] || ! grep -qE '^DEVELOPMENT_TEAM = [A-Z0-9]{10}$' "$LOCAL_CONFIG" 2>/dev/null; then
  TEAM="${DEVELOPMENT_TEAM:-}"
  if [ -z "$TEAM" ]; then
    WORK_DIR="$(mktemp -d)"
    trap 'rm -rf "$WORK_DIR"' EXIT
    TEAMS="$(detect_teams "$WORK_DIR")"
    COUNT="$(printf '%s' "$TEAMS" | grep -c . || true)"
    if [ "$COUNT" = "0" ]; then
      echo "No valid Apple Development signing certificate found." >&2
      echo "Open Xcode > Settings > Accounts, sign in with your Apple ID, then run this again." >&2
      exit 1
    elif [ "$COUNT" != "1" ]; then
      echo "Several Apple Development teams found:" >&2
      printf '  %s\n' $TEAMS >&2
      echo "Choose one: DEVELOPMENT_TEAM=<team id> $0" >&2
      exit 1
    fi
    TEAM="$TEAMS"
  fi
  if ! printf '%s' "$TEAM" | grep -qxE '[A-Z0-9]{10}'; then
    echo "DEVELOPMENT_TEAM must be a 10-character team ID (got '$TEAM')." >&2
    exit 1
  fi
  printf 'DEVELOPMENT_TEAM = %s\n' "$TEAM" >"$LOCAL_CONFIG"
  echo "Saved team $TEAM in macos-app/Local.xcconfig."
fi

echo "Building OSINetStrikerViewer..."
(cd "$APP_DIR" && xcodegen generate --quiet)
xcodebuild -project "$APP_DIR/OSINetStrikerViewer.xcodeproj" \
  -scheme OSINetStrikerViewer -configuration Debug \
  -destination "platform=macOS,arch=$(uname -m)" \
  -derivedDataPath "$BUILD_DIR" -allowProvisioningUpdates -quiet build

# Quit a running copy so the new build is the one that opens.
if pgrep -x OSINetStrikerViewer >/dev/null; then
  osascript -e "quit app id \"$BUNDLE_ID\"" >/dev/null 2>&1 || true
  for _ in $(seq 1 30); do
    pgrep -x OSINetStrikerViewer >/dev/null || break
    sleep 0.5
  done
  # open would only bring the old copy forward, without the new build or
  # settings.
  if pgrep -x OSINetStrikerViewer >/dev/null; then
    echo "OSINetStrikerViewer is still running (a Touch ID prompt may be open). Quit it, then run this again." >&2
    exit 1
  fi
fi

LAUNCHED_AT="$(date '+%Y-%m-%d %H:%M:%S')"
OPEN_ARGS=()
if [ -n "${OSINETSTRIKER_URL:-}" ]; then
  OPEN_ARGS+=(--env "OSINETSTRIKER_URL=$OSINETSTRIKER_URL")
fi
if [ "$RENEW" = "1" ]; then
  OPEN_ARGS+=(--env "OSINETSTRIKER_RENEW_CERT=1")
fi
open ${OPEN_ARGS[@]+"${OPEN_ARGS[@]}"} "$APP_PATH"
echo "Launched. Approve the Touch ID or password prompt if one appears."

# Wait for the app to either reuse its certificate or ask for a new one.
# A CSR already in the container (one the app wrote earlier and is still
# waiting on) is signed too: the app reuses it rather than writing another.
DEADLINE=$((SECONDS + 120))
while [ "$SECONDS" -lt "$DEADLINE" ]; do
  if [ -f "$CSR_PATH" ]; then
    echo "The app needs its certificate signed; signing it now."
    "$REPO_DIR/deploy/sign-native-app-csr.sh"
    exit 0
  fi
  if log show --start "$LAUNCHED_AT" --style compact \
      --predicate "subsystem == \"$BUNDLE_ID\" AND eventMessage CONTAINS \"found an existing identity, returning it\"" 2>/dev/null |
      grep -q "found an existing identity"; then
    echo "The app has a valid certificate."
    exit 0
  fi
  sleep 2
done
echo "No certificate request appeared within 2 minutes. If the app asks for one later, run ./deploy/sign-native-app-csr.sh." >&2
