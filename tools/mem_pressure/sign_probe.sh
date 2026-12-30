#!/bin/zsh -f
# mem_pressure probe — pinned-archive signing (adapted from xtrim-iphone).
# Usage: sign_probe.sh <app_bundle_dir>
# Signs a ready-built .app with the pinned p12/mobileprovision archive.
# Bundle id is FIXED by the profile: <PINNED_BUNDLE_ID>.
set -euo pipefail
setopt extendedglob
umask 077
TRAPZERR() { echo "failed at $funcfiletrace" >&2; }
export PATH="/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"

APP="${1:?app bundle required}"
APP_ABS=$(cd "$(dirname "$APP")" && pwd)/$(basename "$APP")
[[ -d "$APP_ABS" && -x "$APP_ABS/DevProbe" ]] || { echo "need $APP_ABS with DevProbe" >&2; exit 1; }

work=$(mktemp -d)
kc=$work/sign.keychain-db
cleanup() {
  if [[ -f "$kc" ]]; then security delete-keychain "$kc" || return 1; fi
  [[ -d "$work" && ${work:t} == tmp.* ]] && rm -r "$work"
}
trap cleanup EXIT

cd "$work"
for archive in "$HOME/Library/Mobile Documents/com~apple~CloudDocs/Downloads"/*.zip(N.L13495); do
  [[ $(shasum -a 256 < "$archive" | cut -d' ' -f1) == 5d956f82c80afee4685ba063fb82350f0c67045579b80f8347a180ec5a6f8213 ]] || continue
  item=$(unzip -Z1 "$archive" '*.p12')
  pass=${item:t:r}
  pass=${pass##*_}
  [[ $pass == [a-zA-Z0-9]## ]] || exit 1
  unzip -p "$archive" '*.p12' > identity.p12
  unzip -p "$archive" '*.mobileprovision' > profile
  break
done
[[ -s profile ]] || { echo 'Missing pinned signing archive' >&2; exit 1; }
security cms -D -i profile > profile.plist

keypass=$(openssl rand -hex 32)
quiet_security() { print -r -- "$1" | security -i >"$work/log" 2>&1 || { grep -Eo "Sec[A-Za-z]+: [A-Za-z ,.-]+" "$work/log"; return 1; }; }
quiet_security "create-keychain -p $keypass $kc"
quiet_security "unlock-keychain -p $keypass $kc"
/opt/homebrew/bin/openssl pkcs12 -legacy -in identity.p12 -passin fd:3 -nokeys -out cert.pem 3<<<"$pass"
/opt/homebrew/bin/openssl pkcs12 -legacy -in identity.p12 -passin fd:3 -nocerts -nodes 3<<<"$pass" | /opt/homebrew/bin/openssl pkcs12 -export -inkey /dev/stdin -in cert.pem -legacy -out temp.p12 -passout fd:3 3<<<"$keypass"
quiet_security "import $work/temp.p12 -k $kc -x -T /usr/bin/codesign -P $keypass"
rm temp.p12
unset pass item
rm identity.p12
quiet_security "set-key-partition-list -S apple-tool:,apple: -s -k $keypass $kc"
unset keypass
id=$(security find-identity -v -p codesigning "$kc" | awk '/1\)/{print $2}')
[[ ${#id} == 40 ]] || { echo 'No signing identity' >&2; exit 1; }

# entitlements: minimal probe subset (app-id + team + kernel memory limits + debug)
/usr/libexec/PlistBuddy -x -c 'Print :Entitlements' profile.plist > ent_full.plist
cat > ent.plist <<'EOF2'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict/></plist>
EOF2
for key in application-identifier com.apple.developer.team-identifier \
           com.apple.developer.kernel.increased-memory-limit \
           com.apple.developer.kernel.extended-virtual-addressing \
           get-task-allow; do
  val=$(/usr/libexec/PlistBuddy -c "Print :$key" ent_full.plist 2>/dev/null) || continue
  case "$val" in true|false) typ=bool ;; *) typ=string ;; esac
  /usr/libexec/PlistBuddy -c "Add :$key $typ $val" ent.plist 2>/dev/null || true
done
# profile fixes get-task-allow=false; keep it (devicectl launch works without it)

cp profile "$APP_ABS/embedded.mobileprovision"
codesign --force --sign "$id" --keychain "$kc" --timestamp=none \
  --entitlements ent.plist --generate-entitlement-der "$APP_ABS"
codesign --verify --strict "$APP_ABS"
echo "signed: $(codesign -dv "$APP_ABS" 2>&1 | grep -E 'TeamIdentifier|Authority' | head -2 | tr '\n' ' ')"
