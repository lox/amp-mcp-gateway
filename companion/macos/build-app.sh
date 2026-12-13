#!/bin/sh
# Builds the AmpRelay.app menu bar app into .build/AmpRelay.app.
# Set AMP_RELAY_SIGN_IDENTITY to a code signing identity (see
# `security find-identity -v -p codesigning`) so Full Disk Access and the
# Keychain key stay granted across rebuilds. Ad-hoc builds ask again each time.
set -eu
cd "$(dirname "$0")"
swift build -c release --product AmpRelay
app=.build/AmpRelay.app
rm -rf "$app"
bin=$(swift build -c release --show-bin-path)
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$bin/AmpRelay" "$app/Contents/MacOS/AmpRelay"
cp -R "$bin/PhoneNumberKit_PhoneNumberKit.bundle" "$app/Contents/Resources/"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.ampcode.relay</string>
<key>CFBundleName</key><string>Amp Relay</string>
<key>CFBundleExecutable</key><string>AmpRelay</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.1</string>
<key>LSMinimumSystemVersion</key><string>15.0</string>
<key>LSUIElement</key><true/>
<key>NSContactsUsageDescription</key><string>Shows contact names in the Messages tools, and lets the Contacts tools you switch on search, read, add and edit contacts for your gateway.</string>
<key>NSRemindersFullAccessUsageDescription</key><string>Lists reminders for your gateway and creates reminders only when you switch on creation.</string>
<key>NSAppleEventsUsageDescription</key><string>Searches and reads unlocked notes in Apple Notes for your gateway.</string>
</dict></plist>
PLIST
codesign --force --sign "${AMP_RELAY_SIGN_IDENTITY:--}" "$app"
echo "Built $PWD/$app"
