# Local MCP relay

A local relay connection serves MCP tools from a device the owner controls, such
as their Mac, without opening a port or running a tunnel. A companion app on the
device dials out to the gateway over a WebSocket and serves MCP on that socket.
The gateway runs its normal MCP client session over it, so policies, approvals,
private connections and the audit ledger apply exactly as for remote servers.

The [Mac app](#mac-companion) serves Messages, Contacts, Reminders and Notes.

## How a device is trusted

Pairing works like Amp Browser Bridge:

1. The owner adds a device under Integrations › **Local devices**, which creates
   its relay connection, then chooses **Pair a device**. The gateway shows a single-use pairing
   address that expires after 10 minutes.
2. The companion creates a P-256 key in the Keychain and posts its public key to
   that address, signed over the gateway origin and pairing token.
3. The dashboard and the companion both show a code derived from the key's
   SHA-256. The owner approves only if they match.
4. Approval pins the public key to that connection in the owner's account. Each
   connection then signs a fresh 32-byte challenge bound to the gateway origin.

![Comparing the device code before approving](images/local-relay-compare-code.png)

Only the newest socket per connection stays open. Revoking the key, pairing a
different device or removing the connection closes the socket, and the device can
no longer connect. Approving or revoking a key denies the connection's queued
requests and revokes its standing approvals, like reconnecting OAuth.

Unauthenticated device requests only route to the account that issued the token
or pinned the key; signature checks in that account decide access. A key serves
one connection: pinning it on a second connection is refused, and a key pinned
in two accounts cannot connect until one revokes it.

## Rolling back

Gateway versions before local relay connections fail to start when a catalogue
holds one, because they see a connection without a URL. Before rolling back,
remove every local relay connection, in every account, while the newer gateway
is still running.

## Failure behavior

- With no live socket, such as when the device is paused, offline or revoked, a
  call fails at the `connect` stage before anything reaches the device.
- A socket that drops mid-call fails the call at the `request` stage. The gateway
  records it as `unknown` and never retries it.

## Wire protocol

All frames are JSON text messages on `GET /relay/connect?key=<hex SHA-256 of the SPKI public key>`.

| Direction | Frame |
| --- | --- |
| Gateway → device | `{"type":"challenge","nonce":"…","origin":"https://gateway.example"}` |
| Device → gateway | `{"type":"hello","signature":"<base64 DER ECDSA>"}` |
| Gateway → device | `{"type":"ready","connection":"<id>"}` |
| Either way | `{"session":"<id>","message":<JSON-RPC message>}` |
| Gateway → device | `{"session":"<id>","close":true}` |

Signatures cover `amp-mcp-gateway local relay v1\n<action>\n<origin>\n<value>`,
where the action is `pair` (value: pairing token) or `connect` (value: nonce).
Each gateway MCP session has its own session ID on the shared socket.

## Mac companion

`companion/macos` is a menu bar app with no network listener. **Connected** means
the device is online. After pairing, choose **Set up tools → Refresh tools** and
click **Finish setup** before agents can use them. After upgrading, choose **Tools &
permissions → Refresh tools** to review new and changed tools and save. No new
pairing is needed. **Gateway history retains call
arguments and results**, including message and note text, attachment bytes and
reminder details. Only enable tools whose results you want to share.

### Messages

`messages_list_chats` lists recent conversations. The companion reads
`~/Library/Messages/chat.db` through SQLite opened read-only with `query_only`,
decodes the `attributedBody` column that holds most text on modern macOS, and
optionally reads Contacts for names. It cannot send, mark messages read or ask
for Automation access to Messages.

`messages_read_chat`, `messages_search` and the two inbox tools accept `since`
(inclusive) and `before` (exclusive), e.g. `2026-01-03T10:00:00+11:00`. Supply
seconds and an offset or `Z`. `person` matches the sender by handle, part of a
contact name or `Me`. To include both sides, find the chat and read by `chat_id`.
Search accepts text, person or dates alone or together. Reads scan at most the
newest 200,000 rows, so older matches can be missing.

- `messages_unread` returns the newest matching incoming message marked unread
  on this Mac per chat. Sync and manually marking a chat unread can make the
  Messages badge differ. Missing `is_read` produces an error.
- `messages_unanswered` returns the last ordinary message per chat if incoming,
  even if read. A later outgoing message counts even outside the filters. Both
  inboxes ignore recognized reactions and system events and show an empty `text`
  when the message archive can't be decoded. This heuristic can't
  tell whether a reply is expected, especially in groups or threaded replies.

Search and chat reads return the original `sender_handle` (which can be a phone
number or email) even when `sender` shows a contact name. `sender_kind` describes
the handle and `contact_name` is present only for a unique match. Outgoing
messages show `Me` without the recipient's handle. Chat lists keep the display
strings in `participants` and include the same identity fields in
`participant_details`. Treat names as local labels, not verified identities.

PhoneNumberKit uses the Mac's region for national numbers. Explicit international
numbers keep their country code. Numeric codes of 3–8 digits match all digits,
including leading zeros. Emails and alphanumeric IDs match in full ignoring case.
Numbers the parser can't interpret require an exact match after formatting is
removed. Missing Contacts access or ambiguous matches leave the handle unnamed.

The reader returns rows with decodable text, including reactions and system
events with text, and flagged attachment-only rows. It skips rows retracted by
`date_retracted`. The `kind`, `edited`, `reply`, `has_attachments` and `service`
fields reflect available database metadata. Older schemas may lack those markers;
the reader doesn't reconstruct edit histories.

Both attachment switches start off. `messages_list_attachments` takes `message_id`
and lists up to 50 names and IDs. `messages_get_attachment` requires that message
and its `attachment_id`. It returns base64 for a local regular file up to 1 MiB
under Messages/Attachments. No paths, links or cloud downloads. The gateway
stores the result, so consider **Require approval** even for reads.

### Reminders and Notes

Ask Amp to find a commitment in a conversation, confirm the title and time,
then call `reminders_create` with `title` and `due` (same timestamp format as
Messages). Nothing scans conversations in the background. `reminders_lists`
returns every list, including empty ones, with its ID and account; names can
repeat, so filter by ID. `reminders_list` pages through incomplete reminders in
ID order. It takes optional `query` (title search), `list_id`, `limit` (1 to 100,
default 50) and `cursor`. Each page has `total` matches and, until the last page,
`next_cursor` to pass back as `cursor`. Completing reminders between pages
doesn't skip or repeat others; if `total` changes otherwise, start again. Each reminder has its list name and ID,
`priority` (`none`, `high`, `medium` or `low`) and, when EventKit has them, `due`,
`created` and `modified`. Invalid input or an unknown list ID is a tool error.

Choose **Reminders: allow access…** locally. EventKit grants read and write
access together. Before switching on `reminders_create (changes data)`, set its
gateway policy to **Require approval** and check for standing connection grants.
Use **Approve once**. Each new reminder has an alarm at the due time. Notification
delivery depends on macOS settings. All-day reminders show a date only, floating
times have no offset and zoned times keep their own offset. Saves go to the default list and may sync. If a save
is uncertain, check the list before trying again to avoid duplicates.

Open Notes and choose **Notes: check or allow access…** locally. Only Notes
receives Apple events. Tool calls cannot prompt. `notes_search` scans titles and
plain text in the first 250 notes in app order and returns up to 20 IDs and titles.
It skips notes removed during sync and stops starting new reads after 30 seconds.
`incomplete: true` means a limit stopped the search; `matches` keeps the hits so far.
`notes_get` reads up to 32,000 plain-text characters by ID. Both exclude password-
protected notes, even when unlocked. No edits, formatting or attachments.
Manage grants under **Privacy & Security › Automation** and **Reminders**.

### Local switches

The app menu shows the connection state, the device code, **Pair with Gateway…**,
**Pause** (closes the socket until resumed), an on/off switch per tool, and the
local permission controls. A switched-off tool stays listed so the
gateway's review stays valid, but the app refuses calls to it without running them.
Tools not marked read-only, shown as **(changes data)**, start switched off,
including when an upgrade adds them, and stay off until switched on in the menu.

### Contacts tools

- `contacts_search` finds contacts by part of a name, organisation or email, or
  by a phone number in any format or a run of its digits. It returns at most 50
  contacts (10 by default) and says when there are more.
- `contacts_get` reads one contact by the ID from a search.
- `contacts_create` adds a contact with given and family names, organisation,
  phones and emails. It refuses when an existing contact has the same name, or
  shares a phone number or email, and lists those contacts. The caller must
  repeat with their IDs in `distinct_from` to create it anyway.
- `contacts_update` changes those fields on one contact. It takes the `version`
  from the caller's latest read and refuses if the contact changed since then.
  Removals must name a value exactly as shown and match one entry; an addition
  already on the contact is refused. Every other field and entry, including notes,
  addresses, birthdays, photos and entry labels, stays as it was, because the
  app fetches and saves only the fields it shows.

Results report what Contacts holds after the save. There is no delete tool. The
app never asks for Contacts access from a tool call; without access each tool
says so. On macOS one Contacts permission covers reading and writing, so writes
are governed by the menu switches and gateway policy.

The version check covers only the fields the tools show, and Contacts has no
conditional save, so a change made in the moment between the check and the save
can still be overwritten. Linked cards are read and saved as one unified contact;
how Contacts spreads an edit across the linked cards has not been tested.

To let agents edit contacts:

1. On the device's **Tools & permissions** page, choose **Refresh tools**, set
   `contacts_create` and `contacts_update` to **Require approval** (or Block),
   and save. Approval shows the exact arguments before anything runs.
2. In the app menu, switch on `contacts_create (changes data)` and
   `contacts_update (changes data)`. Switching one off refuses later calls at
   once; a call already running still finishes.

Keep these risks in mind:

- **Standing grants.** The **Approve & trust …** choices on an approval let
  later calls of one tool, or of every tool on the device's connection, run
  without asking for the rest of that thread or project. A grant made for a
  read can then let writes through. Use **Approve once** for Contacts writes.
- **History.** The gateway's operation history and audit ledger keep each call's
  arguments and results, which include names, numbers and emails. Contacts keeps
  no undo history for these edits; to reverse one, edit the contact again.
- **Sync.** Contacts syncs saves to iCloud, Exchange or Google accounts, and from
  there to the owner's other devices. A mistaken edit spreads, and a sync
  conflict can overwrite it or an edit made elsewhere.

### Build and install

The app runs on macOS 15 or later. Building it needs Swift 6.2.3 or later
(Xcode 26.2 or later, which itself needs macOS 15.6), because the pinned MCP
Swift SDK `1.0.0-rc.1` requires that toolchain.

```sh
companion/macos/build-app.sh
open companion/macos/.build/AmpRelay.app
```

macOS ties Full Disk Access and the Keychain key to the app's signature. An
ad-hoc build asks again after each rebuild. To keep grants across rebuilds, set
`AMP_RELAY_SIGN_IDENTITY` to an identity from `security find-identity -v -p codesigning`.

### Grant access

1. In System Settings › Privacy & Security › Full Disk Access, click **+**, choose
   `AmpRelay.app`, and turn it on. Quit and reopen the app. The menu then shows
   **Messages: readable**.
2. Optional: choose **Contacts: allow access…** in the menu and allow access.
   Messages tools then show contact names, and the Contacts tools work.

### Pair

1. On the gateway, open Integrations › **Local devices**, name the device, and
   add it.
2. On its page, choose **Pair a device** and copy the address.
3. In the menu, choose **Pair with Gateway…** and paste it. The app shows a code.
4. On the dashboard, approve only if it shows the same code.
5. Follow **Tools & permissions** to the device's connection, choose
   **Refresh tools**, set policies and save.

To keep the pairing and permissions but stop agent access, disable the connection
in **Settings**. To delete the connection and its tools, choose **Remove device**
under **Integrations › Local devices**. Adding it again requires a new pairing
and another tool review.

### Develop

```sh
cd companion/macos
swift test
swift run relay-fixture /tmp/fixture-chat.db
```

`relay-fixture` writes a synthetic `chat.db` with invented contacts and messages.
It only creates new files and refuses a path that already exists.
`AMP_RELAY_DB` points the app at it, `AMP_RELAY_CONTACTS=fixture` uses invented
Contacts, Notes and Reminders without live name lookup, and `AMP_RELAY_PROFILE` keeps a
separate key and settings, so a demo never touches real data:

```sh
open -n --env AMP_RELAY_PROFILE=demo --env AMP_RELAY_DB=/tmp/fixture-chat.db \
  --env AMP_RELAY_CONTACTS=fixture \
  companion/macos/.build/AmpRelay.app --args --pair '<pairing address>'
```

`--pair` submits the key without the dialog. Settings live in the
`com.ampcode.relay[.profile]` defaults domain (`paused`, `disabledTools`,
`enabledWriteTools`, `enabledSensitiveReads`, `gatewayOrigin`); the app applies changes immediately. Changing or clearing
`gatewayOrigin` closes the socket to the previous gateway.

Signal Desktop, whose database key is wrapped by the "Signal Safe Storage"
Keychain item, is a later slice.
