# Delivery plan

Start with the [feature matrix](todo.md) for current coverage and the
[architecture](architecture.md) for the rules each change must preserve.
The gateway lets agents select explicit tools and owners control consequential
calls. It does not plan workflows or promise exactly-once execution upstream.

## Prove one real integration first

Choose a provider and get permission to use a disposable account or repository
before connecting it. Follow the [integration checklist](todo.md#next-prove-a-real-integration)
through a normal Amp thread. Use a low-risk read and a reversible write.

Check the effect at the provider, including which account performed the write.
If the provider cannot verify the account, record that limitation and keep the
configured label visibly unverified. Check that denial, expiry and revocation
prevent unauthorized writes and that restarting never duplicates a write.
Record reproducible steps without credentials.

Two paths need evidence beyond the local fixtures:

- For [JavaScript adapters](javascript.md), measure memory under production limits
  and exercise the HTTP broker against a live provider.
- For the [Mac companion](local-relay.md), validate read-only search against a
  real `chat.db` with the owner's permission and Full Disk Access. Check Pause,
  tool switches and revocation without recording private messages. Exercise one
  Contacts create and update on an invented contact in the real address book,
  then delete it by hand in Contacts. Signal Desktop
  can wait. Messenger is out of scope.

## Try one resource-scoped approval before generalizing

Pick one tool whose effect the owner can inspect. Show the affected resource
and bind consent to its current state, the action, expiry and use count. Require
fresh review if the state changes. Distinguish the authorizing subject, executing
workload, client, agent run and approver. Record model provenance as unknown,
client-reported or runtime-observed. A reported model name proves no identity.

Negative tests must show that changing arguments, resource state or account
cannot reuse consent, and that delegation can only narrow authority. Use this
example to decide whether a broader policy language is warranted.

## Rehearse recovery before operational use

Use a disposable copy of the [deployment](dev.md#fly-amp-browser-login-and-workload-clients)
to exercise the [operations checklist](todo.md#before-operational-use). Restore a
backup with separately held keys, revoke access, restart during a write and
verify the upstream saw no replay. Confirm that no backend HTTP port is public.
If the operator must be unable to rewrite history undetected, require independent
audit storage and signed checkpoints.

For each slice, add behavior tests, run `mise run check` and `mise run build`,
exercise affected browser states and update the matrix when coverage changes.
Fixture tests and screenshots alone cannot establish what a live provider did.
