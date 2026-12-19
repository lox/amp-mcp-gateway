# iPhone approvals

The [SwiftUI companion](../companion/ios/) requires iOS 18 or later. Each gateway
account can pair one iPhone. You can still approve in a browser, including when
notifications are off. Standing approvals stay in the browser.

1. In the signed-in gateway, choose **Approvals → iPhone approvals**. Create a
   pairing link. In Gateway on the iPhone, tap **Paste**, check the gateway
   address and tap **Continue** within ten minutes.
2. Wait for the browser to show a code. If it doesn't appear, refresh the page.
   Confirm in the browser only if the gateway address and all 12 characters
   match the phone. If they differ, start over.
3. Tap **Check pairing** in the app. If your gateway supports push, enable
   notifications from the empty inbox or Settings. Pull down to refresh at any time.
4. Open a request and check the project, connection and exact arguments. Expand
   **Request details** for the full thread and request IDs and approval deadline.
   Choose **Approve once** or **Deny**. Check the receipt for the actual
   outcome. If it says `unknown`, check the upstream before taking further action.
   [Orb watches](dev.md#orb-approval-notifications) can resume the submitting thread.

**Revoke iPhone** in the browser stops the device from reading or deciding new
requests. Do this before replacing a phone or changing biometric enrolment.
Forgetting on the phone deletes its local keys only. Neither action cancels
decisions already recorded. A gateway restart cancels unconfirmed pairings.

## Faster review

Gateway batches new requests for one second. Four requests in the same Amp
thread produce one summary. Another thread gets its own alert. Later alerts
for that thread use the same opaque APNs collapse ID, so iOS can replace the
earlier alert. Each approval still needs its own decision.

Tap a single-request alert to open that exact receipt, even after a decision.
Tap a summary to review the highest-priority pending request in that thread.
If none remain, the app says so without opening another thread. While the app
is open, the inbox refreshes without showing a banner.

Summary counts reflect the time of delivery. The app clears a thread's alerts
when a signed inbox refresh finds no remaining requests. A browser decision or
expiry can wake the app for cleanup. If iOS delays delivery or the phone is
locked, the next successful refresh catches up.

**Review next** opens time-sensitive requests first, newest within each priority.
The review screen labels the requester's reason as unverified. You can also add Gateway’s
**Review approval** control to Control Centre or the Lock Screen, or choose it
under **Settings → Action Button → Controls** on supported phones. None of these
shortcuts approve or deny a request.

The badge counts pending requests. In Gateway Settings, **Time Sensitive** controls
which alerts can interrupt Focus when iOS permits it. **When requested** (default)
only allows requests marked time sensitive. **Never** keeps all alerts ordinary.
**Always** makes every new approval eligible. Your choice persists until changed
or you forget the phone. The running gateway allows one interruption per account
per minute and sends the rest as ordinary alerts. Each Time Sensitive push expires
after an hour or at the approval deadline, whichever comes first.

Optional **Live Activities** show the count and whether any request is time
sensitive on the Lock Screen and Dynamic Island. The reason stays out of pushes
and Live Activities. When a new request starts the activity, its required alert
replaces the banner for the thread **Review next** would open. Tap the activity
to review the next request. Without push, a Live Activity starts locally
when you view pending requests and only updates when the app checks the gateway.

## What the gateway verifies

The pairing link only permits submitting two public keys for comparison. The
browser confirms them under the signed-in owner. The gateway stores the keys
and optional push tokens encrypted in that owner's database. The owner header
on `POST /phone` selects the database, not the authority.

The app uses separate P-256 keys for reads and decisions. On hardware it creates
both in the Secure Enclave and requires the current biometric set for the
decision key. The gateway verifies a signature, not hardware attestation. Only
pair an app you trust. Each signature covers a single-use one-minute challenge,
origin, owner, device code, action and request fields. Decisions include the
operation ID and a digest of the stored receipt and authority. They use the
same ledger and dispatch checks as [browser approvals](dev.md#what-approval-actually-guarantees).
The app gets status and arguments, never the upstream result or redemption URL.

## Push and distribution

Register `cc.ljd.gateway` with Push Notifications and Time Sensitive Notifications
enabled on the Apple team in `project.yml`. Provision `cc.ljd.gateway.approvals`
for the embedded widget extension. Only the app needs an App Store Connect record.
Configure these gateway secrets together for production APNs:

- `GATEWAY_APNS_KEY`: the complete PEM contents of the APNs signing key (.p8),
  distinct from the App Store Connect API key.
- `GATEWAY_APNS_KEY_ID`: its Apple key ID.
- `GATEWAY_APNS_TEAM_ID`: the Apple developer team ID.

Without these settings the inbox works without delivery. Use a TestFlight or
App Store build for production push. Deploy the gateway before upgrading the app.
Older apps retain their existing delivery format until the upgraded app registers
for grouping. Alerts carry a badge count and a pairing-specific group identifier.
Single requests also carry an encrypted reference resolved by a signed read.
ActivityKit gets a random session identifier, count and priority. Neither contains readable request IDs, tool
names, arguments or decision actions. Delivery can be missed or late. In particular,
a locked phone may need to reopen Gateway to register an activity update token.
The app reconciles the count against the inbox when active.

## Local check

On a Mac with release Xcode and XcodeGen, run `xcodegen generate --spec companion/ios/project.yml`
and open `companion/ios/Gateway.xcodeproj`. Run on an iPhone simulator with
normal simulator signing enabled for Keychain. Use the [local demo](dev.md#run-the-demo)
at `http://localhost:8080`, connect notes, then pair and submit two distinct
note requests. Approve one and deny the other. Read both with `get_operation`.
Only the approved ID should have a fixture result. Simulator builds use software
keys and permit that loopback origin. The demo disables APNs and orb watches.

To test opening a notification, allow alerts in the simulator (the demo can't
register for live delivery). Background Gateway, submit a new demo request and
simulate the alert:

```sh
echo '{"aps":{"alert":"An approval is waiting in your inbox."}}' | xcrun simctl push booted cc.ljd.gateway -
```

Open the alert from Notification Centre. Gateway should stay running and show
the new request without deciding it. Repeat with Gateway in the foreground:
the inbox should refresh without opening the alert.

For release, archive on a non-beta Xcode with a fresh `CURRENT_PROJECT_VERSION`
and `CODE_SIGNING_ALLOWED=NO`, then use automatic distribution signing at export
for App Store Connect. Check the production push entitlement and verify a real
biometric decision, delivery and thread resumption before wider distribution.
