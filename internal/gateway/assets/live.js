// SSE carries only invalidations; authenticated htmx GETs render current state.
let ledgerSource = null;
let livePending = false;

function notificationTarget() {
  return document.querySelector('#notification-feed[data-notifications-enabled]');
}

function refreshNotifications() {
  const target = notificationTarget();
  if (target) htmx.trigger(target, 'approval-update');
}

function deferLiveSwap(target) {
  const selection = window.getSelection();
  const selected = selection && !selection.isCollapsed && selection.rangeCount > 0 &&
    selection.getRangeAt(0).intersectsNode(target);
  return selected || (target.id !== 'operation-live' &&
    (target.contains(document.activeElement) || target.querySelector('a:hover')));
}

function refreshLive() {
  const target = document.querySelector('[data-live]');
  if (!livePending || !target || document.hidden || deferLiveSwap(target)) return;
  livePending = false;
  htmx.trigger(document.body, 'live-update');
}

function stopLive() {
  ledgerSource?.close();
  ledgerSource = null;
}

function syncLive() {
  if (!notificationTarget() && (document.hidden || !document.querySelector('[data-live]'))) {
    stopLive();
    return;
  }
  if (ledgerSource) return;
  const source = new EventSource('/events');
  ledgerSource = source;
  source.addEventListener('ledger', () => {
    if (source !== ledgerSource) return;
    refreshNotifications();
    livePending = true;
    refreshLive();
  });
  source.onerror = () => {
    if (source !== ledgerSource) return;
    const error = document.querySelector('.live-error') || document.querySelector('.notification-error');
    if (error) {
      error.hidden = false;
      error.textContent = 'Live updates disconnected. Reconnecting; you can also refresh the page.';
    }
    if (source.readyState === EventSource.CLOSED) {
      // A rejected stream (e.g. expired login) cannot reconnect automatically.
      // A normal htmx GET will apply the existing full-page login redirect.
      refreshNotifications();
      htmx.trigger(document.body, 'live-update');
      setTimeout(() => {
        if (source === ledgerSource) {
          stopLive();
          syncLive();
        }
      }, 1000);
    }
  };
}

document.addEventListener('visibilitychange', () => {
  syncLive();
  refreshLive();
});
document.addEventListener('gateway:notifications', () => {
  syncLive();
  refreshNotifications();
  const error = document.querySelector('.notification-error');
  if (error && !notificationTarget()) error.hidden = true;
});
window.addEventListener('pagehide', stopLive);
window.addEventListener('pageshow', syncLive);
for (const name of ['focusout', 'mouseout', 'selectionchange']) {
  document.addEventListener(name, () => queueMicrotask(refreshLive));
}
syncLive();

// Preserve local UI state and report errors for all enhanced requests.
document.addEventListener('htmx:beforeRequest', event => {
  const { elt } = event.detail;
  const notification = elt.id === 'notification-feed';
  if ((notification && !notificationTarget()) ||
      (elt.hasAttribute('hx-get') && document.hidden && !notification)) {
    event.preventDefault();
    return;
  }
  if (elt.matches('.connection-test button')) {
    if (!elt.matches('.icon-button')) elt.textContent = 'Testing…';
    elt.closest('.connection-status, .connection-row').querySelector('.test-error').hidden = true;
  }
});

document.addEventListener('htmx:beforeSwap', event => {
  const { target } = event.detail;
  // A user may start interacting while the fragment GET is in flight.
  if (target.hasAttribute('data-live') && deferLiveSwap(target)) {
    event.detail.shouldSwap = false;
    livePending = true;
  }
  if ((target.id === 'audit-live' || target.id === 'operations-live') && event.detail.shouldSwap) {
    const fragment = document.createElement('template');
    fragment.innerHTML = event.detail.serverResponse;
    if (target.id === 'operations-live') {
      // Keep the bulk selection for requests that are still pending.
      const selected = new Set([...target.querySelectorAll('input[name="id"]:checked')].map(box => box.value));
      for (const box of fragment.content.querySelectorAll('input[name="id"]')) {
        if (selected.has(box.value)) box.setAttribute('checked', '');
      }
      event.detail.serverResponse = fragment.innerHTML;
    }
    if (target.id === 'audit-live') {
      const expanded = new Set([...target.querySelectorAll('.audit-entry[open]')].map(entry => entry.dataset.requestId));
      for (const entry of fragment.content.querySelectorAll('.audit-entry')) {
        if (expanded.has(entry.dataset.requestId)) entry.open = true;
      }
      event.detail.serverResponse = fragment.innerHTML;
    }
    if (fragment.innerHTML === target.innerHTML) event.detail.shouldSwap = false;
  }
  if (target.matches('.connection-health')) {
    target.dataset.expanded = String(!!target.querySelector('details')?.open);
  }
  if (target.id === 'operation-live' && event.detail.shouldSwap) {
    const fragment = new DOMParser().parseFromString(event.detail.serverResponse, 'text/html');
    if (target.querySelector('#operation-history')?.open) {
      fragment.querySelector('#operation-history')?.setAttribute('open', '');
    }
    event.detail.serverResponse = fragment.body.innerHTML;
  }
});

document.addEventListener('htmx:afterSwap', event => {
  const { target } = event.detail;
  if (target.id === 'operations-live') syncBulk();
  if (target.matches('.connection-health') && target.dataset.expanded === 'true') {
    const details = target.querySelector('details');
    if (details) details.open = true;
  }
  syncLive();
});

document.addEventListener('htmx:afterRequest', event => {
  const { elt, successful } = event.detail;
  const notification = elt.id === 'notification-feed';
  if (!successful && (elt.hasAttribute('data-live') || notification)) {
    // A failed GET consumed its invalidation. Reconnect for a fresh one instead
    // of waiting for another ledger change or the stream's minute-long lease.
    stopLive();
    setTimeout(syncLive, 1000);
  }
  const health = elt.closest('.connection-status, .connection-row');
  if (health && !elt.matches?.('.icon-button')) elt.textContent = 'Test connection';
  const error = notification ? document.querySelector('.notification-error')
    : health?.querySelector('.test-error') || document.querySelector('.live-error');
  if (!error) return;
  const live = notification ? notificationTarget() : document.querySelector('[data-live]');
  error.hidden = !!successful && (!live || ledgerSource?.readyState === EventSource.OPEN);
  error.textContent = health
    ? 'Could not complete the test. Check your session and try again. Your tool permissions are unchanged.'
    : notification ? 'Approval alerts are unavailable. Refresh the page to reconnect.'
      : 'Live updates are unavailable. Refresh the page to check the latest status.';
});

// Connection list: local filtering and bulk tests reuse each row's test action.
const connectionFilter = document.querySelector('#connection-filter');
if (connectionFilter) {
  connectionFilter.hidden = false;
  connectionFilter.addEventListener('input', () => {
    const query = connectionFilter.value.trim().toLowerCase();
    let shown = 0;
    for (const row of document.querySelectorAll('.connection-row')) {
      row.hidden = !row.dataset.filter.toLowerCase().includes(query);
      if (!row.hidden) shown++;
    }
    document.querySelector('#connection-filter-empty').hidden = shown > 0;
  });
}
const testAll = document.querySelector('#test-all');
if (testAll) {
  let pending = 0;
  testAll.hidden = false;
  testAll.addEventListener('click', () => {
    const buttons = [...document.querySelectorAll('.connection-row:not([hidden]) .connection-test button:enabled')];
    if (!buttons.length) return;
    pending = buttons.length;
    testAll.disabled = true;
    testAll.textContent = 'Testing…';
    for (const button of buttons) button.click();
  });
  // A successful test replaces its row before htmx:afterRequest, detaching the button, so
  // count the last events dispatched while it is still in the document.
  const settled = event => {
    if (!pending || !event.detail.elt.matches?.('.connection-row .icon-button') || --pending) return;
    testAll.disabled = false;
    testAll.textContent = 'Test all';
    // Concurrent row responses can arrive out of order; reread the summary once all settle.
    htmx.ajax('GET', '/connections', {target: '#connection-summary', select: '#connection-summary', swap: 'outerHTML'});
  };
  for (const name of ['htmx:beforeOnLoad', 'htmx:sendError', 'htmx:timeout', 'htmx:sendAbort']) {
    document.addEventListener(name, settled);
  }
}

// Approvals list: select requests, all at once or by connection or thread,
// then approve once or deny them together. The server decides each request
// separately, exactly as its own review card does.
function syncBulk() {
  const form = document.querySelector('#bulk-approvals');
  if (!form) return;
  const boxes = [...form.querySelectorAll('input[name="id"]')];
  const selected = boxes.filter(box => box.checked).length;
  const all = form.querySelector('[data-select-all]');
  all.hidden = false;
  all.checked = selected > 0 && selected === boxes.length;
  all.indeterminate = selected > 0 && selected < boxes.length;
  const groups = form.querySelector('.bulk-select');
  if (groups) groups.hidden = false;
  form.querySelector('.bulk-count').textContent = selected
    ? `${selected} of ${boxes.length} selected`
    : 'Select requests to approve once or deny together.';
  const [approve, deny] = form.querySelectorAll('.bulk-actions button');
  approve.disabled = deny.disabled = !selected;
  approve.textContent = selected ? `Approve ${selected} once` : 'Approve selected once';
  deny.textContent = selected ? `Deny ${selected}` : 'Deny selected';
}
document.addEventListener('change', event => {
  const form = event.target.closest?.('#bulk-approvals');
  if (!form) return;
  if (event.target.matches('[data-select-all]')) {
    for (const box of form.querySelectorAll('input[name="id"]')) box.checked = event.target.checked;
  }
  syncBulk();
});
document.addEventListener('click', event => {
  const button = event.target.closest?.('#bulk-approvals [data-select]');
  if (!button) return;
  for (const row of button.form.querySelectorAll('tbody tr')) {
    const { select, value } = button.dataset;
    row.querySelector('input[name="id"]').checked = select === 'all' || row.dataset[select] === value;
  }
  syncBulk();
});
syncBulk();
