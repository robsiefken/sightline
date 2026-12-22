const $ = (id) => document.getElementById(id);
const CONTACTS_API_BASE = '/api/shared-contacts';

function contactsApiUrl(path) {
  return path.startsWith('/api/') ? `${CONTACTS_API_BASE}/${path.slice('/api/'.length)}` : path;
}

function returnToSightlineLogin() {
  if (window.top) window.top.location.href = '/';
  else window.location.href = '/';
}

const EMAIL_RE =
  /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;

const EMPTY_GOOGLE = { configured: false, method: null, domain: '', problems: [] };
const NAME_COLLATOR = new Intl.Collator(undefined, { sensitivity: 'base', numeric: true });
const MAX_CSV_BYTES = 1024 * 1024;

const SYNC_INFO = {
  synced: { label: 'Synced', hint: 'This contact matches its Google shared contact.' },
  pending_create: { label: 'Not in Google', hint: 'The next sync adds this contact to Google.' },
  pending_update: { label: 'Update pending', hint: 'The next sync sends these changes to Google.' },
  pending_delete: { label: 'Removal pending', hint: 'The next sync deletes this contact from Google.' },
  none: { label: 'Local only', hint: 'This contact exists only in the local database and is not in Google.' },
};

const SCHEDULE_STATUS = {
  success: { label: 'Complete', tone: 'success' },
  issues: { label: 'Finished with issues', tone: 'issues' },
  error: { label: 'Failed', tone: 'error' },
};

const state = {
  canEdit: false,
  contacts: [],
  filter: 'all',
  syncFilter: 'all',
  sort: 'last_asc',
  search: '',
  setup: { google: { ...EMPTY_GOOGLE } },
  busyAction: null,
  progress: null,
  editingId: null,
  confirmResolver: null,
  savingContact: false,
  schedule: { enabled: false, last_run_at: null, last_status: null, last_message: null, runs: [] },
  savingSchedule: false,
};

class ApiError extends Error {
  constructor(message, status, data) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data || {};
    this.silent = false;
  }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function icon(name, extraClass = '') {
  return `<svg class="icon ${extraClass}" aria-hidden="true"><use href="#icon-${name}"></use></svg>`;
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => {
    switch (ch) {
      case '&':
        return '&amp;';
      case '<':
        return '&lt;';
      case '>':
        return '&gt;';
      case '"':
        return '&quot;';
      default:
        return '&#39;';
    }
  });
}

function cleanText(value) {
  return String(value ?? '').replace(/\s+/g, ' ').trim();
}

function cleanEmail(value) {
  return String(value ?? '').trim().toLowerCase();
}

function plural(count, singular, pluralForm = `${singular}s`) {
  return `${count} ${count === 1 ? singular : pluralForm}`;
}

function nameOf(contact) {
  const name = [contact.first_name, contact.last_name].filter(Boolean).join(' ').trim();
  return name || contact.email || 'Unnamed contact';
}

function initialsOf(contact) {
  const first = (contact.first_name || '').trim();
  const last = (contact.last_name || '').trim();
  if (first && last) return (first[0] + last[0]).toUpperCase();
  const base = first || last || (contact.email || '?').split('@')[0];
  return base.slice(0, 2).toUpperCase();
}

function avatarClassOf(contact) {
  const text = `${contact.email}|${contact.id}`;
  let hash = 0;
  for (let i = 0; i < text.length; i += 1) hash = (hash * 31 + text.charCodeAt(i)) % 360;
  return `avatar--${Math.floor(hash / 30)}`;
}

function googleConfigured() {
  return Boolean(state.setup?.google?.configured);
}

function canEdit() {
  return state.canEdit === true;
}

function computeCounts() {
  let active = 0;
  let pending = 0;
  for (const contact of state.contacts) {
    if (contact.active) active += 1;
    if (contact.sync_state === 'pending_create' || contact.sync_state === 'pending_update' || contact.sync_state === 'pending_delete') {
      pending += 1;
    }
  }
  return { total: state.contacts.length, active, inactive: state.contacts.length - active, pending };
}

function contactById(id) {
  return state.contacts.find((contact) => contact.id === id) || null;
}

function syncBreakdown() {
  const counts = { create: 0, update: 0, delete: 0, synced: 0, local: 0 };
  for (const contact of state.contacts) {
    if (contact.sync_state === 'pending_create') counts.create += 1;
    else if (contact.sync_state === 'pending_update') counts.update += 1;
    else if (contact.sync_state === 'pending_delete') counts.delete += 1;
    else if (contact.sync_state === 'synced') counts.synced += 1;
    else counts.local += 1;
  }
  return counts;
}

async function api(path, options = {}) {
  const method = options.method || 'GET';
  const init = { method, credentials: 'same-origin', headers: {} };
  if (options.body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(options.body);
  } else if (options.rawBody !== undefined) {
    init.headers['Content-Type'] = options.contentType || 'text/plain; charset=utf-8';
    init.body = options.rawBody;
  }

  let response;
  try {
    response = await fetch(contactsApiUrl(path), init);
  } catch {
    throw new ApiError('Could not reach the server. Check your connection and try again.', 0, {});
  }

  const text = await response.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = {};
  }

  if (!response.ok) {
    const error = new ApiError(data.error || `Request failed (${response.status}).`, response.status, data);
    if (response.status === 401 && options.authRedirect !== false) {
      // The Sightline session ended. Return to the Sightline sign-in page.
      error.silent = true;
      returnToSightlineLogin();
    }
    throw error;
  }
  return data;
}

// ---------------------------------------------------------------------------
// Toasts and dialogs
// ---------------------------------------------------------------------------

function removeToast(element) {
  if (!element.isConnected) return;
  element.classList.add('is-leaving');
  window.setTimeout(() => {
    const stack = element.parentElement;
    element.remove();
    if (stack && !stack.children.length && stack.hidePopover && stack.matches(':popover-open')) {
      stack.hidePopover();
    }
  }, 180);
}

function toast(message, tone = 'info') {
  const stack = $('toast-stack');
  const element = document.createElement('div');
  element.className = `toast toast--${tone}`;
  const iconName = tone === 'error' ? 'warning' : tone === 'success' ? 'check' : 'info';
  element.innerHTML = `${icon(iconName)}<span>${esc(message)}</span>`;
  const timer = window.setTimeout(() => removeToast(element), tone === 'error' ? 7000 : 4500);
  element.addEventListener('click', () => {
    window.clearTimeout(timer);
    removeToast(element);
  });
    stack.appendChild(element);
  if (stack.showPopover && !stack.matches(':popover-open')) stack.showPopover();
}




function openDialog(dialog) {
  if (!dialog.open) dialog.showModal();
}

function closeAllDialogs() {
  document.querySelectorAll('dialog[open]').forEach((dialog) => dialog.close());
}

document.addEventListener('click', (event) => {
  const closer = event.target.closest('[data-close-dialog]');
  if (closer) closer.closest('dialog')?.close();
});

document.querySelectorAll('dialog').forEach((dialog) => {
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog) dialog.close();
  });
});

/** Show a confirmation dialog. Resolves true only when the confirm button is used. */
function confirmAction({ eyebrow = 'Confirm', title, bodyHtml, confirmLabel = 'Continue', cancelLabel = 'Cancel', tone = 'primary' }) {
  return new Promise((resolve) => {
    state.confirmResolver = resolve;
    $('confirm-eyebrow').textContent = eyebrow;
    $('confirm-title').textContent = title;
    $('confirm-body').innerHTML = bodyHtml;
    $('confirm-cancel-btn').textContent = cancelLabel;
    const okButton = $('confirm-ok-btn');
    okButton.textContent = confirmLabel;
    okButton.className = `btn ${tone === 'danger' ? 'btn--danger' : 'btn--primary'}`;
    okButton.disabled = false;
    openDialog($('confirm-dialog'));
  });
}

function resolveConfirm(value) {
  const resolver = state.confirmResolver;
  state.confirmResolver = null;
  const dialog = $('confirm-dialog');
  if (dialog.open) dialog.close();
  if (resolver) resolver(value);
}

$('confirm-ok-btn').addEventListener('click', () => resolveConfirm(true));
$('confirm-dialog').addEventListener('close', () => {
  const resolver = state.confirmResolver;
  state.confirmResolver = null;
  if (resolver) resolver(false);
});

function showResultDialog({ eyebrow, title, bodyHtml }) {
  $('result-eyebrow').textContent = eyebrow;
  $('result-title').textContent = title;
  $('result-body').innerHTML = bodyHtml;
  openDialog($('result-dialog'));
}

function resultChip(label, value, tone = '') {
  return `<div class="result-chip ${tone ? `result-chip--${tone}` : ''}"><strong>${esc(value)}</strong><span>${esc(label)}</span></div>`;
}

function applyPermissions() {
  const editable = canEdit();
  $('google-settings-btn').hidden = !editable;
  $('hero-actions').hidden = !editable;
  $('schedule-card').hidden = !editable;
  $('csv-import-btn').hidden = !editable;
  $('add-btn').hidden = !editable;
  $('actions-head').hidden = !editable;
}

function showApp() {
  closeAllDialogs();
  $('boot').hidden = true;
  $('app').hidden = false;
  applyPermissions();
  renderAll();
}

function bootFailure(error) {
  const boot = $('boot');
  boot.innerHTML = `
    <div class="boot-error">
      ${icon('warning')}
      <strong>Could not open the app.</strong>
      <p>${esc(error?.message || 'The server did not answer. Check that the local database migration has been applied, then reload.')}</p>
      <button class="btn btn--primary" type="button" id="boot-retry">Reload</button>
    </div>`;
  $('boot-retry').addEventListener('click', () => window.location.reload());
}

// ---------------------------------------------------------------------------
// Dashboard rendering
// ---------------------------------------------------------------------------

async function loadContacts() {
  try {
    const data = await api('/api/contacts');
    state.contacts = Array.isArray(data.contacts) ? data.contacts : [];
    renderAll();
    return true;
  } catch (error) {
    if (!error.silent) toast(error.message, 'error');
    return false;
  }
}

function normalizeSchedule(schedule) {
  const runs = Array.isArray(schedule?.runs)
    ? schedule.runs
        .filter((run) => run && typeof run.run_at === 'string' && typeof run.status === 'string')
        .map((run) => ({
          run_at: run.run_at,
          status: run.status,
          message: typeof run.message === 'string' ? run.message : '',
        }))
    : [];
  return {
    enabled: Boolean(schedule?.enabled),
    last_run_at: typeof schedule?.last_run_at === 'string' ? schedule.last_run_at : null,
    last_status: typeof schedule?.last_status === 'string' ? schedule.last_status : null,
    last_message: typeof schedule?.last_message === 'string' ? schedule.last_message : null,
    runs,
  };
}

async function loadSchedule() {
  try {
    const data = await api('/api/schedule');
    state.schedule = normalizeSchedule(data.schedule);
    renderSchedule();
    return true;
  } catch (error) {
    if (!error.silent) toast(error.message, 'error');
    return false;
  }
}

function resetListControls(resetSort = false) {
  state.search = '';
  state.filter = 'all';
  state.syncFilter = 'all';
  $('search-input').value = '';
  $('sync-filter').value = 'all';
  if (resetSort) {
    state.sort = 'last_asc';
    $('sort-filter').value = 'last_asc';
  }
}

function normalizeSearchText(value) {
  return String(value ?? '')
    .normalize('NFD')
    .replace(/\p{Diacritic}/gu, '')
    .toLowerCase();
}

/** Contacts that match the sync status filter and search, before the active status filter. */
function contactsInScope() {
  const query = normalizeSearchText(state.search).trim();
  return state.contacts.filter((contact) => {
    if (state.syncFilter !== 'all' && contact.sync_state !== state.syncFilter) return false;
    if (!query) return true;
    const haystack = normalizeSearchText([contact.first_name, contact.last_name, contact.email, contact.department].join(' '));
    return query.split(/\s+/).every((word) => haystack.includes(word));
  });
}

function sortColumnOf(sort) {
  if (sort.startsWith('active_')) return 'active';
  if (sort.startsWith('sync_')) return 'sync';
  return 'name';
}

function visibleContacts(scoped = contactsInScope()) {
  const filtered = scoped.filter((contact) => {
    if (state.filter === 'active') return contact.active;
    if (state.filter === 'inactive') return !contact.active;
    return true;
  });

  const column = sortColumnOf(state.sort);
  const direction = state.sort.endsWith('_desc') ? -1 : 1;
  return filtered.sort((a, b) => {
    let main = 0;
    if (column === 'active') {
      main = (Number(Boolean(b.active)) - Number(Boolean(a.active))) * direction;
    } else if (column === 'sync') {
      const aLabel = SYNC_INFO[a.sync_state]?.label || a.sync_state || '';
      const bLabel = SYNC_INFO[b.sync_state]?.label || b.sync_state || '';
      main = NAME_COLLATOR.compare(aLabel, bLabel) * direction;
    } else if (state.sort.startsWith('name_')) {
      main = NAME_COLLATOR.compare(nameOf(a), nameOf(b)) * direction;
    } else {
      const primary = state.sort.startsWith('first_') ? 'first_name' : 'last_name';
      const secondary = primary === 'first_name' ? 'last_name' : 'first_name';
      main = NAME_COLLATOR.compare(a[primary] || '', b[primary] || '') * direction;
      if (main === 0) main = NAME_COLLATOR.compare(a[secondary] || '', b[secondary] || '');
    }
    if (main !== 0) return main;
    const tie = NAME_COLLATOR.compare(nameOf(a), nameOf(b));
    if (tie !== 0) return tie;
    return NAME_COLLATOR.compare(a.email || '', b.email || '');
  });
}

function renderSetup() {
  const google = state.setup?.google || { ...EMPTY_GOOGLE };
  const configured = Boolean(google.configured);
  const banner = $('setup-banner');

  if (!configured) {
    const problems = Array.isArray(google.problems) && google.problems.length > 0
      ? google.problems.map((problem) => `<span>${esc(problem)}</span>`).join(' ')
      : canEdit()
        ? '<span>Open Google Settings and save your OAuth settings. Empty fields use <code>.dev.vars</code>.</span>'
        : '';
    banner.hidden = false;
    const copy = canEdit()
      ? `You can add and edit contacts in SQLite. Import and Sync need Google credentials. ${problems}`
      : `You can read contacts here. Ask a user who can edit inventory to connect Google. ${problems}`;
    const action = canEdit()
      ? '<div class="banner-actions"><button class="btn btn--primary btn--small" type="button" data-open-google-settings>Open Google Settings</button></div>'
      : '';
    banner.innerHTML = `${icon('warning')}<div><strong>Google is not connected yet.</strong><p>${copy}</p>${action}</div>`;
  } else {
    banner.hidden = true;
    banner.innerHTML = '';
  }

  const pill = $('domain-pill');
  pill.classList.toggle('is-off', !configured);
  $('domain-pill-text').textContent = configured
    ? google.domain
    : google.domain
      ? `${google.domain} · not connected`
      : 'Google not connected';
}

function scheduleWhen(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
}

function renderSchedule() {
  const schedule = state.schedule;
  const configured = googleConfigured();
  const card = $('schedule-card');
  const toggle = $('schedule-toggle');
  const label = $('schedule-toggle-label');
  const description = $('schedule-description');
  const last = $('schedule-last');

  card.classList.toggle('is-on', schedule.enabled);
  toggle.checked = schedule.enabled;
  // Turning off must stay possible even if Google settings are missing or broken.
  toggle.disabled = state.savingSchedule || (!configured && !schedule.enabled);
  label.textContent = state.savingSchedule ? 'Saving...' : schedule.enabled ? 'On' : 'Off';

  if (state.savingSchedule) {
    description.textContent = 'Saving the scheduled sync setting...';
  } else if (schedule.enabled) {
    description.textContent = "Pending changes go to Google on the 15-minute schedule. Inactive contacts are deleted in Google, just like a manual Sync.";
  } else if (!configured) {
    description.textContent = 'Connect Google first. Then you can send pending changes automatically on the 15-minute schedule.';
  } else {
    description.textContent = "Turn this on to send pending changes to Google automatically on the 15-minute schedule.";
  }

  const history = schedule.runs.length > 0
    ? schedule.runs
    : schedule.last_run_at
      ? [{ run_at: schedule.last_run_at, status: schedule.last_status, message: schedule.last_message || '' }]
      : [];

  if (history.length > 0) {
    last.hidden = false;
    last.innerHTML = `
      <div class="schedule-history-head">
        <span>Recent runs</span>
        <span class="schedule-history-count">Newest first</span>
      </div>
      <ul class="schedule-runs" aria-label="Recent scheduled sync runs">
        ${history.map((run) => {
          const info = SCHEDULE_STATUS[run.status] || null;
          const pill = info ? `<span class="schedule-status schedule-status--${info.tone}">${esc(info.label)}</span>` : '';
          const message = run.message ? `<p class="schedule-run-message">${esc(run.message)}</p>` : '';
          return `<li class="schedule-run"><div class="schedule-run-top">${pill}<span class="schedule-run-time">${esc(scheduleWhen(run.run_at))}</span></div>${message}</li>`;
        }).join('')}
      </ul>`;
  } else if (schedule.enabled) {
    last.hidden = false;
    last.innerHTML = '<span>No scheduled run yet. The next cron run will send pending changes.</span>';
  } else {
    last.hidden = true;
    last.innerHTML = '';
  }
}

function renderActions() {
  const configured = googleConfigured();
  const busy = state.busyAction !== null;
  if (!canEdit()) return;
  const importBtn = $('import-btn');
  const syncBtn = $('sync-btn');
  const addBtn = $('add-btn');
  const csvImportBtn = $('csv-import-btn');
  const csvExportBtn = $('csv-export-btn');
  const importLabel = $('import-btn-label');
  const syncLabel = $('sync-btn-label');

  importBtn.disabled = !configured || busy;
  syncBtn.disabled = !configured || busy;
  addBtn.disabled = busy;
  csvImportBtn.disabled = busy;
  csvExportBtn.disabled = busy;

  importBtn.classList.toggle('is-busy', state.busyAction === 'import');
  syncBtn.classList.toggle('is-busy', state.busyAction === 'sync');
  importBtn.setAttribute('aria-busy', state.busyAction === 'import' ? 'true' : 'false');
  syncBtn.setAttribute('aria-busy', state.busyAction === 'sync' ? 'true' : 'false');

  importBtn.title = configured ? 'Read current shared contacts from Google' : 'Connect Google first';
  syncBtn.title = configured ? 'Send pending changes to Google' : 'Connect Google first';
  importLabel.textContent = state.busyAction === 'import' && state.progress ? state.progress : 'Import from Google';
  syncLabel.textContent = state.busyAction === 'sync' && state.progress ? state.progress : 'Sync to Google';
}

function renderStats(counts) {
  $('stat-total').textContent = String(counts.total);
  $('stat-active').textContent = String(counts.active);
  $('stat-inactive').textContent = String(counts.inactive);
  $('stat-pending').textContent = String(counts.pending);

  const pendingCard = $('stat-pending-card');
  pendingCard.classList.toggle('has-pending', counts.pending > 0);
  pendingCard.classList.toggle('is-clear', counts.pending === 0);
  $('stat-pending-caption').textContent = counts.pending > 0 ? 'waiting for the next sync' : 'all changes synced';
}

function renderTabs(counts) {
  $('tab-all-count').textContent = String(counts.total);
  $('tab-active-count').textContent = String(counts.active);
  $('tab-inactive-count').textContent = String(counts.inactive);

  document.querySelectorAll('.tab[data-filter]').forEach((tab) => {
    const selected = tab.dataset.filter === state.filter;
    tab.classList.toggle('is-active', selected);
    tab.setAttribute('aria-pressed', selected ? 'true' : 'false');
  });

  const hideButton = $('hide-inactive-btn');
  const hidden = state.filter === 'active';
  hideButton.setAttribute('aria-pressed', hidden ? 'true' : 'false');
  hideButton.title = hidden ? 'Show inactive contacts' : 'Hide inactive contacts';
  $('hide-inactive-label').textContent = hidden ? 'Show inactive' : 'Hide inactive';
}

function renderSortHeaders() {
  const activeColumn = sortColumnOf(state.sort);
  const descending = state.sort.endsWith('_desc');
  document.querySelectorAll('.sort-header').forEach((button) => {
    const column = button.dataset.sortColumn;
    const active = column === activeColumn;
    const header = button.closest('th');
    if (header) header.setAttribute('aria-sort', active ? (descending ? 'descending' : 'ascending') : 'none');
    button.classList.toggle('is-sorted', active);
    const indicator = button.querySelector('.sort-indicator');
    if (indicator) indicator.textContent = active ? (descending ? '↓' : '↑') : '↕';
  });

  $('sort-direction').textContent = descending ? '↓' : '↑';
}

function contactRowHtml(contact) {
  const name = nameOf(contact);
  const sync = SYNC_INFO[contact.sync_state] || SYNC_INFO.none;
  const avatarClass = avatarClassOf(contact);
  const disabled = state.busyAction !== null ? ' disabled' : '';
  const statusAction = contact.active ? 'inactive' : 'active';
  const editable = canEdit();
  const nameHtml = editable
    ? `<button class="name-link" type="button" data-action="edit" data-id="${contact.id}"${disabled}>${esc(name)}</button>`
    : `<span class="name-text">${esc(name)}</span>`;
  const statusClass = `status-pill ${contact.active ? 'status-pill--active' : 'status-pill--inactive'}${editable ? '' : ' status-pill--static'}`;
  const statusHtml = editable
    ? `<button
          class="${statusClass}"
          type="button"
          data-action="toggle"
          data-id="${contact.id}"
          aria-label="Mark ${esc(name)} ${statusAction}"
          title="Click to mark ${statusAction}"
          ${disabled}
        ><span class="status-dot"></span>${contact.active ? 'Active' : 'Inactive'}</button>`
    : `<span class="${statusClass}"><span class="status-dot"></span>${contact.active ? 'Active' : 'Inactive'}</span>`;
  const actionsHtml = editable
    ? `<td class="cell-actions">
        <button class="icon-btn" type="button" data-action="edit" data-id="${contact.id}" aria-label="Edit ${esc(name)}" title="Edit contact"${disabled}>
          ${icon('edit')}
        </button>
      </td>`
    : '';

  return `
    <tr class="contact-row" data-id="${contact.id}">
      <td class="cell-name">
        <div class="person">
          <span class="avatar ${avatarClass}" aria-hidden="true">${esc(initialsOf(contact))}</span>
          <div class="person-text">
            ${nameHtml}
          </div>
        </div>
      </td>
      <td class="cell-status" data-label="Active">
        ${statusHtml}
      </td>
      <td class="cell-google" data-label="Sync">
        <span class="sync-badge sync-badge--${esc(contact.sync_state)}" title="${esc(sync.hint)}"><span class="sync-dot"></span>${esc(sync.label)}</span>
      </td>
      ${actionsHtml}
    </tr>`;
}

function renderTable(visible) {
  $('contacts-body').innerHTML = visible.map(contactRowHtml).join('');
  $('table-wrap').hidden = visible.length === 0;
}

function renderEmpty(visible) {
  const empty = $('empty-state');
  if (visible.length > 0) {
    empty.hidden = true;
    empty.innerHTML = '';
    return;
  }

  empty.hidden = false;
  const hasAny = state.contacts.length > 0;
  const configured = googleConfigured();

  if (!hasAny) {
    const actions = canEdit()
      ? `<div class="empty-actions">
          <button class="btn btn--primary" type="button" data-empty-action="import"${configured ? '' : ' disabled title="Connect Google first"'}>${icon('import')}<span>Import from Google</span></button>
          <button class="btn btn--ghost" type="button" data-empty-action="add">${icon('plus')}<span>Add contact</span></button>
        </div>`
      : '';
    const copy = canEdit()
      ? 'Start with the shared contacts that already exist in Google Workspace, or add the first one by hand.'
      : 'There are no contacts to show yet.';
    empty.innerHTML = `
      <span class="empty-icon">${icon('mark')}</span>
      <h3>No contacts yet</h3>
      <p>${copy}</p>
      ${actions}`;
    return;
  }

  empty.innerHTML = `
    <span class="empty-icon">${icon('search')}</span>
    <h3>No contacts match</h3>
    <p>Try another search, or change the active or sync status filter.</p>
    <div class="empty-actions">
      <button class="btn btn--ghost" type="button" data-empty-action="clear">Clear search and filters</button>
    </div>`;
}

function renderRowCount(visible) {
  const total = state.contacts.length;
  if (total === 0) {
    $('row-count').textContent = 'Showing 0 contacts';
  } else if (visible.length === total) {
    $('row-count').textContent = `Showing ${plural(total, 'contact')}`;
  } else {
    $('row-count').textContent = `Showing ${visible.length} of ${plural(total, 'contact')}`;
  }
}

function renderAll() {
  applyPermissions();
  const counts = computeCounts();
  const scoped = contactsInScope();
  const visible = visibleContacts(scoped);
  const tabCounts = {
    total: scoped.length,
    active: scoped.filter((contact) => contact.active).length,
    inactive: scoped.filter((contact) => !contact.active).length,
  };
  const badge = $('sync-badge');

  renderSetup();
  renderActions();
  renderSchedule();
  renderStats(counts);
  renderTabs(tabCounts);
  renderSortHeaders();

  if (counts.pending > 0) {
    badge.hidden = false;
    badge.textContent = String(counts.pending);
  } else {
    badge.hidden = true;
    badge.textContent = '0';
  }

  renderTable(visible);
  renderEmpty(visible);
  renderRowCount(visible);
}

// ---------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------

document.querySelector('.tabs').addEventListener('click', (event) => {
  const tab = event.target.closest('.tab[data-filter]');
  if (!tab) return;
  state.filter = tab.dataset.filter;
  renderAll();
});

$('search-input').addEventListener('input', (event) => {
  state.search = event.target.value;
  renderAll();
});

$('sync-filter').addEventListener('change', (event) => {
  state.syncFilter = event.target.value;
  renderAll();
});

$('sort-filter').addEventListener('change', (event) => {
  state.sort = event.target.value;
  renderAll();
});

$('hide-inactive-btn').addEventListener('click', () => {
  state.filter = state.filter === 'active' ? 'all' : 'active';
  renderAll();
});

document.querySelector('.contacts-table thead').addEventListener('click', (event) => {
  const button = event.target.closest('.sort-header');
  if (!button) return;
  const column = button.dataset.sortColumn;
  const current = sortColumnOf(state.sort);
  const descending = state.sort.endsWith('_desc');
  if (column === 'name' && !state.sort.startsWith('name_')) {
    // Name shares its column with last/first name sorts, so start with A-Z.
    state.sort = 'name_asc';
  } else {
    state.sort = current === column ? `${column}_${descending ? 'asc' : 'desc'}` : `${column}_asc`;
  }
  $('sort-filter').value = state.sort;
  renderAll();
});

document.addEventListener('keydown', (event) => {
  if (event.key !== '/' || event.metaKey || event.ctrlKey || event.altKey) return;
  const target = event.target;
  const tag = target?.tagName?.toLowerCase();
  if (tag === 'input' || tag === 'textarea' || tag === 'select' || target?.isContentEditable) return;
  if (document.querySelector('dialog[open]') || $('app').hidden) return;
  event.preventDefault();
  $('search-input').focus();
});

// ---------------------------------------------------------------------------
// Contact row actions
// ---------------------------------------------------------------------------

$('contacts-body').addEventListener('click', (event) => {
  const button = event.target.closest('[data-action]');
  if (!button || button.disabled) return;
  const id = Number(button.dataset.id);
  if (!Number.isSafeInteger(id)) return;

  if (button.dataset.action === 'edit') openContactDialog(id);
  else if (button.dataset.action === 'toggle') toggleStatus(button, id);
});

$('empty-state').addEventListener('click', (event) => {
  const button = event.target.closest('[data-empty-action]');
  if (!button || button.disabled) return;
  const action = button.dataset.emptyAction;
  if (action === 'add') openContactDialog(null);
  else if (action === 'import') startImport();
  else if (action === 'clear') {
    resetListControls();
    renderAll();
  }
});

async function toggleStatus(button, id) {
  if (state.busyAction) return;
  const contact = contactById(id);
  if (!contact) return;

  button.disabled = true;
  button.classList.add('is-busy');

  try {
    const data = await api(`/api/contacts/${id}/status`, {
      method: 'PATCH',
      body: { active: !contact.active },
    });
    const updated = data.contact;
    const index = state.contacts.findIndex((item) => item.id === id);
    if (index !== -1) state.contacts[index] = updated;
    renderAll();

    if (updated.active) {
      toast(`${nameOf(updated)} is active. Sync will add or update it in Google.`, 'success');
    } else if (updated.google_id) {
      toast(`${nameOf(updated)} is inactive. Sync will delete it from Google.`, 'success');
    } else {
      toast(`${nameOf(updated)} is inactive. It is not in Google.`, 'success');
    }
  } catch (error) {
    if (!error.silent) toast(error.message, 'error');
    renderAll();
  }
}

// ---------------------------------------------------------------------------
// Add / edit contact dialog
// ---------------------------------------------------------------------------

const contactDialog = $('contact-dialog');
const contactForm = $('contact-form');
const fieldInputs = {
  first_name: $('contact-first'),
  last_name: $('contact-last'),
  email: $('contact-email'),
  department: $('contact-department'),
};

function getSelectedActive() {
  return contactForm.querySelector('input[name="active"]:checked')?.value === 'true';
}

function clearContactErrors() {
  const box = $('contact-form-error');
  box.hidden = true;
  box.textContent = '';
  contactForm.querySelectorAll('[data-error-for]').forEach((element) => {
    element.textContent = '';
  });
  contactForm.querySelectorAll('[aria-invalid]').forEach((element) => {
    element.removeAttribute('aria-invalid');
  });
}

function showContactFormError(message) {
  const box = $('contact-form-error');
  box.textContent = message;
  box.hidden = false;
}

function showContactErrors(errors) {
  let firstInvalid = null;
  for (const [key, message] of Object.entries(errors || {})) {
    if (!message) continue;
    if (key === 'active') {
      showContactFormError(message);
      continue;
    }
    const input = fieldInputs[key];
    const errorElement = contactForm.querySelector(`[data-error-for="${key}"]`);
    if (errorElement) errorElement.textContent = message;
    if (input) {
      input.setAttribute('aria-invalid', 'true');
      if (!firstInvalid) firstInvalid = input;
    }
  }
  if (firstInvalid) firstInvalid.focus();
}

function validateContact(data) {
  const errors = {};
  if (!data.first_name && !data.last_name) errors.first_name = 'Enter a first name or a last name.';
  if (data.first_name.length > 100) errors.first_name = 'First name must be 100 characters or fewer.';
  if (data.last_name.length > 100) errors.last_name = 'Last name must be 100 characters or fewer.';
  if (!data.email) errors.email = 'Enter an email address.';
  else if (data.email.length > 254 || !EMAIL_RE.test(data.email)) {
    errors.email = 'Enter a valid email address, such as name@example.com.';
  }
  if (data.department.length > 100) errors.department = 'Department must be 100 characters or fewer.';
  return errors;
}

function updateContactStatusHelp() {
  const active = getSelectedActive();
  const editing = state.editingId ? contactById(state.editingId) : null;
  const linked = Boolean(editing?.google_id);

  if (active) {
    $('status-hint').textContent = linked
      ? 'Saving changes updates this contact in Google on the next sync.'
      : 'Active contacts are added to Google on the next sync.';
  } else {
    $('status-hint').textContent = linked
      ? 'Sync deletes this contact from Google shared contacts. The local record stays in SQLite.'
      : 'This contact is not in Google. The local record stays in SQLite.';
  }

  const note = $('contact-google-note');
  if (!editing) {
    note.hidden = true;
    note.innerHTML = '';
    return;
  }

  let text;
  if (editing.google_id) {
    text = active
      ? 'Linked to Google. Pending changes are sent on the next sync.'
      : 'Linked to Google. Sync will delete it from Google shared contacts.';
  } else {
    text = active
      ? 'Not in Google yet. The next sync adds this contact.'
      : 'Not in Google. It stays in SQLite only.';
  }
  note.innerHTML = `${icon('info')}<span>${esc(text)}</span>`;
  note.hidden = false;
}

function openContactDialog(id = null) {
  if (state.busyAction) return;
  state.editingId = id;
  const existing = id ? contactById(id) : null;

  contactForm.reset();
  clearContactErrors();

  $('contact-dialog-title').textContent = existing ? 'Edit contact' : 'Add contact';
  $('contact-id').value = existing ? String(existing.id) : '';
  fieldInputs.first_name.value = existing?.first_name || '';
  fieldInputs.last_name.value = existing?.last_name || '';
  fieldInputs.email.value = existing?.email || '';
  fieldInputs.department.value = existing?.department || '';

  const activeValue = existing ? String(Boolean(existing.active)) : 'true';
  contactForm.querySelectorAll('input[name="active"]').forEach((radio) => {
    radio.checked = radio.value === activeValue;
  });

  const deleteButton = $('delete-contact-btn');
  deleteButton.hidden = !(existing && !existing.google_id);
  deleteButton.disabled = false;

  const saveButton = $('contact-save-btn');
  saveButton.disabled = false;
  saveButton.classList.remove('is-busy');
  saveButton.textContent = 'Save contact';

  updateContactStatusHelp();
  openDialog(contactDialog);
  fieldInputs.first_name.focus();
}

contactForm.querySelectorAll('input[name="active"]').forEach((radio) => {
  radio.addEventListener('change', updateContactStatusHelp);
});

contactForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (state.savingContact) return;

  clearContactErrors();
  const data = {
    first_name: cleanText(fieldInputs.first_name.value),
    last_name: cleanText(fieldInputs.last_name.value),
    email: cleanEmail(fieldInputs.email.value),
    department: cleanText(fieldInputs.department.value),
    active: getSelectedActive(),
  };

  const errors = validateContact(data);
  if (Object.keys(errors).length > 0) {
    showContactErrors(errors);
    return;
  }

  const editingId = state.editingId;
  const saveButton = $('contact-save-btn');
  state.savingContact = true;
  saveButton.disabled = true;
  saveButton.classList.add('is-busy');

  try {
    if (editingId) {
      await api(`/api/contacts/${editingId}`, { method: 'PUT', body: data });
    } else {
      await api('/api/contacts', { method: 'POST', body: data });
    }
    if (contactDialog.open) contactDialog.close();
    await loadContacts();
    toast(editingId ? 'Contact updated.' : 'Contact added.', 'success');
  } catch (error) {
    if (error.silent) {
      if (contactDialog.open) contactDialog.close();
      return;
    }
    if (error.data?.fields && Object.keys(error.data.fields).length > 0) showContactErrors(error.data.fields);
    else showContactFormError(error.message);
  } finally {
    state.savingContact = false;
    saveButton.disabled = false;
    saveButton.classList.remove('is-busy');
  }
});

$('delete-contact-btn').addEventListener('click', async () => {
  const contact = state.editingId ? contactById(state.editingId) : null;
  if (!contact || contact.google_id) return;

  const confirmed = await confirmAction({
    eyebrow: 'Delete local record',
    title: `Delete ${nameOf(contact)}?`,
    bodyHtml: `<p>This removes the contact from SQLite. It was never added to Google, so Google shared contacts will not change.</p>`,
    confirmLabel: 'Delete record',
    tone: 'danger',
  });
  if (!confirmed) return;

  try {
    await api(`/api/contacts/${contact.id}`, { method: 'DELETE' });
    if (contactDialog.open) contactDialog.close();
    await loadContacts();
    toast('Local contact deleted.', 'success');
  } catch (error) {
    if (!error.silent) showContactFormError(error.message);
  }
});

// ---------------------------------------------------------------------------
// CSV import and export
// ---------------------------------------------------------------------------

function showCsvImportResult(summary) {
  const inserted = Number(summary.inserted) || 0;
  const skipped = Number(summary.skipped) || 0;
  const total = Number(summary.total_rows) || 0;
  let lead;
  if (total === 0) {
    lead = 'The CSV file had no contact rows. SQLite was not changed.';
  } else if (inserted > 0) {
    lead = `Read ${plural(total, 'row')} from the CSV file and added ${plural(inserted, 'contact')} to SQLite.`;
  } else {
    lead = `Read ${plural(total, 'row')} from the CSV file, but no contacts were added. Review the skipped rows below.`;
  }

  const skippedRows = Array.isArray(summary.skipped_rows) ? summary.skipped_rows : [];
  const skippedHtml = skipped > 0 && skippedRows.length
    ? `<h3 class="result-subhead">Skipped rows</h3>
       <ul class="result-list">
         ${skippedRows.map((item) => `<li><div><strong>Row ${esc(item.row)}${item.email ? ` - ${esc(item.email)}` : ''}</strong><span>${esc(item.reason)}</span></div></li>`).join('')}
       </ul>
       ${skipped > skippedRows.length ? `<p class="result-note">Showing the first ${skippedRows.length} skipped rows.</p>` : ''}`
    : '';

  showResultDialog({
    eyebrow: 'CSV to SQLite',
    title: skipped > 0 ? 'CSV import finished with skips' : 'CSV import complete',
    bodyHtml: `
      <p class="result-lead">${esc(lead)}</p>
      <div class="result-chips">
        ${resultChip('Added', inserted, inserted > 0 ? 'good' : '')}
        ${resultChip('Skipped', skipped, skipped > 0 ? 'warn' : '')}
      </div>
      ${skippedHtml}
      <p class="result-note">${icon('info')}<span>Added contacts have no Google link yet. Active contacts are added to Google on the next Sync. Inactive contacts stay in SQLite only.</span></p>`,
  });
}

async function handleCsvFile(event) {
  const input = event.target;
  const file = input.files && input.files[0];
  input.value = '';
  if (!file || state.busyAction) return;

  if (file.size > MAX_CSV_BYTES) {
    toast('The CSV file is too large. The limit is 1 MB.', 'error');
    return;
  }

  let text;
  try {
    text = await file.text();
  } catch {
    toast('Could not read the CSV file.', 'error');
    return;
  }
  if (!text.trim()) {
    toast('The CSV file is empty.', 'error');
    return;
  }

  const confirmed = await confirmAction({
    eyebrow: 'Import CSV',
    title: 'Add contacts from this CSV file?',
    bodyHtml: `
      <p>This reads <strong>${esc(file.name)}</strong> and adds new contacts to SQLite.</p>
      <div class="confirm-box">
        <strong>How rows are handled</strong>
        <ul>
          <li>Rows with a valid name and email are added.</li>
          <li>Rows whose email is already in SQLite or repeated in the file are skipped.</li>
          <li>Active rows sync to Google on the next Sync. Inactive rows stay in SQLite only.</li>
        </ul>
      </div>
      <p class="confirm-note">Existing contacts in SQLite are not changed.</p>`,
    confirmLabel: 'Import CSV',
  });
  if (!confirmed) return;

  state.busyAction = 'csv-import';
  renderAll();
  try {
    const data = await api('/api/csv/import', {
      method: 'POST',
      rawBody: text,
      contentType: 'text/csv; charset=utf-8',
    });
    await loadContacts();
    showCsvImportResult(data.summary);
  } catch (error) {
    if (error.silent) return;
    toast(error.message, 'error');
    // Refresh the list even after a stopped run so saved progress is visible.
    await loadContacts();
  } finally {
    state.busyAction = null;
    renderAll();
  }
}

async function exportCsv() {
  if (state.busyAction) return;
  state.busyAction = 'csv-export';
  renderAll();
  try {
    let response;
    try {
      response = await fetch(contactsApiUrl('/api/csv/export'), { credentials: 'same-origin' });
    } catch {
      throw new ApiError('Could not reach the server. Check your connection and try again.', 0, {});
    }

    if (!response.ok) {
      let data = {};
      const text = await response.text();
      try {
        data = text ? JSON.parse(text) : {};
      } catch {
        data = {};
      }
      const error = new ApiError(data.error || `Export failed (${response.status}).`, response.status, data);
      if (response.status === 401) {
        error.silent = true;
        returnToSightlineLogin();
      }
      throw error;
    }

    const blob = await response.blob();
    const disposition = response.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="([^"]+)"/i);
    const filename = match ? match[1] : 'shared-contacts.csv';
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast('CSV export downloaded.', 'success');
  } catch (error) {
    if (!error.silent) toast(error.message, 'error');
  } finally {
    state.busyAction = null;
    renderAll();
  }
}

// ---------------------------------------------------------------------------
// Import and sync
// ---------------------------------------------------------------------------

function mergeImportSummary(total, batch) {
  total.total_from_google += Number(batch.total_from_google) || 0;
  total.inserted += Number(batch.inserted) || 0;
  total.updated += Number(batch.updated) || 0;
  total.unchanged += Number(batch.unchanged) || 0;
  total.skipped += Number(batch.skipped) || 0;
  const skipped = Array.isArray(batch.skipped_contacts) ? batch.skipped_contacts : [];
  for (const item of skipped) {
    if (total.skipped_contacts.length < 50) total.skipped_contacts.push(item);
  }
}

function mergeSyncSummary(total, batch) {
  total.created += Number(batch.created) || 0;
  total.updated += Number(batch.updated) || 0;
  total.deleted += Number(batch.deleted) || 0;
  total.skipped += Number(batch.skipped) || 0;
  total.failed += Number(batch.failed) || 0;
  total.processed += Number(batch.processed) || 0;
  total.remaining = Number(batch.remaining) || 0;
  const failures = Array.isArray(batch.failures) ? batch.failures : [];
  for (const item of failures) {
    if (total.failures.length < 50) total.failures.push(item);
  }
}

function showImportResult(summary) {
  const changed = summary.inserted + summary.updated;
  let lead;
  if (summary.total_from_google === 0) {
    lead = 'Google returned no shared contacts. SQLite was not changed.';
  } else if (changed > 0) {
    lead = `Read ${plural(summary.total_from_google, 'shared contact')} from Google. SQLite now has the latest values, and the imported contacts are marked active.`;
  } else if (summary.skipped > 0) {
    lead = `Read ${plural(summary.total_from_google, 'shared contact')} from Google, but none could be imported. Review the skipped contacts below.`;
  } else {
    lead = `Read ${plural(summary.total_from_google, 'shared contact')} from Google. SQLite already matched all of them, and they are marked active.`;
  }

  const skippedHtml = summary.skipped > 0 && summary.skipped_contacts?.length
    ? `<h3 class="result-subhead">Skipped contacts</h3>
       <ul class="result-list">
         ${summary.skipped_contacts.map((item) => `<li><div><strong>${esc(item.email)}</strong><span>${esc(item.reason)}</span></div></li>`).join('')}
       </ul>`
    : '';

  showResultDialog({
    eyebrow: 'Google to SQLite',
    title: summary.skipped > 0 ? 'Import finished with skips' : 'Import complete',
    bodyHtml: `
      <p class="result-lead">${esc(lead)}</p>
      <div class="result-chips">
        ${resultChip('Added', summary.inserted, 'good')}
        ${resultChip('Updated', summary.updated)}
        ${resultChip('Unchanged', summary.unchanged)}
        ${resultChip('Skipped', summary.skipped, summary.skipped > 0 ? 'warn' : '')}
      </div>
      ${skippedHtml}
      <p class="result-note">${icon('info')}<span>Every imported contact is active. Edit or mark contacts inactive, then run Sync to send those changes to Google.</span></p>`,
  });
}

function showSyncResult(summary) {
  const changed = summary.created + summary.updated + summary.deleted;
  let lead;
  if (summary.failed > 0) {
    lead = `${plural(changed, 'Google change')} saved. ${plural(summary.failed, 'contact')} could not be updated and will stay pending.`;
  } else if (changed === 0) {
    lead = 'Everything was already in step. No Google changes were needed.';
  } else {
    lead = `${plural(changed, 'Google change')} saved to the shared address book.`;
  }

  const failuresHtml = summary.failed > 0 && summary.failures?.length
    ? `<h3 class="result-subhead">Could not finish</h3>
       <ul class="result-list result-list--failure">
         ${summary.failures.map((item) => `<li><div><strong>${esc(item.email)}</strong><span><b>${esc(item.action)}</b> ${esc(item.message)}</span></div></li>`).join('')}
       </ul>`
    : '';

  showResultDialog({
    eyebrow: 'SQLite to Google',
    title: summary.failed > 0 ? 'Sync finished with issues' : 'Sync complete',
    bodyHtml: `
      <p class="result-lead">${esc(lead)}</p>
      <div class="result-chips">
        ${resultChip('Added', summary.created, 'good')}
        ${resultChip('Updated', summary.updated)}
        ${resultChip('Deleted', summary.deleted, summary.deleted > 0 ? 'removed' : '')}
        ${resultChip('Unchanged', summary.skipped)}
        ${resultChip('Failed', summary.failed, summary.failed > 0 ? 'bad' : '')}
      </div>
      ${failuresHtml}
      <p class="result-note">${icon('info')}<span>Google can take up to 24 hours to show these changes in autocomplete and the contact manager.</span></p>`,
  });
}

async function startImport() {
  if (state.busyAction) return;
  if (!googleConfigured()) {
    toast('Connect Google first. Open Google Settings and save valid OAuth settings.', 'error');
    return;
  }

  const google = state.setup.google;
  const counts = computeCounts();
  const pending = counts.pending;
  const bodyHtml = `
    <p>This reads every current shared contact from <strong>${esc(google.domain)}</strong> and saves it in SQLite with the status <strong>Active</strong>.</p>
    <div class="confirm-box">
      <strong>What changes in SQLite</strong>
      <ul>
        <li>Contacts with a matching email are overwritten with the values from Google.</li>
        <li>Inactive contacts that still exist in Google become active again.</li>
        <li>Pending local edits are replaced by the Google values.</li>
      </ul>
    </div>
    <p class="confirm-note">${pending > 0 ? `You have ${plural(pending, 'pending change')}. Run Sync first if you want to keep ${pending === 1 ? 'it' : 'them'}.` : 'There are no pending changes to lose.'}</p>`;

  const confirmed = await confirmAction({
    eyebrow: 'Import from Google',
    title: 'Replace local values with Google values?',
    bodyHtml,
    confirmLabel: 'Import contacts',
    cancelLabel: 'Cancel',
  });
  if (!confirmed) return;

  state.busyAction = 'import';
  state.progress = 'Importing...';
  renderAll();
  try {
    const total = { total_from_google: 0, inserted: 0, updated: 0, unchanged: 0, skipped: 0, skipped_contacts: [] };
    let pageUrl = null;
    const seenPages = new Set();
    for (let page = 0; ; page += 1) {
      if (page >= 1000) throw new ApiError('The Google shared contacts feed has too many pages to finish.', 502, {});
      const data = await api('/api/import', { method: 'POST', body: pageUrl ? { page_url: pageUrl } : {} });
      const batch = data.summary || {};
      mergeImportSummary(total, batch);
      const nextUrl = batch.has_more && typeof batch.next_page_url === 'string' && batch.next_page_url ? batch.next_page_url : null;
      if (!nextUrl) break;
      if (nextUrl === pageUrl || seenPages.has(nextUrl)) {
        throw new ApiError('Google returned the same contacts page twice.', 502, {});
      }
      seenPages.add(nextUrl);
      pageUrl = nextUrl;
      state.progress = `Importing ${total.total_from_google}...`;
      renderActions();
    }
    await loadContacts();
    showImportResult(total);
  } catch (error) {
    if (error.silent) return;
    if (error.data?.setup) {
      state.setup.google = error.data.setup;
      renderAll();
    }
    toast(error.message, 'error');
    // Refresh the list even after a stopped run so saved progress is visible.
    await loadContacts();
  } finally {
    state.busyAction = null;
    state.progress = null;
    renderAll();
  }
}

async function startSync() {
  if (state.busyAction) return;
  if (!googleConfigured()) {
    toast('Connect Google first. Open Google Settings and save valid OAuth settings.', 'error');
    return;
  }

  const counts = computeCounts();
  if (counts.pending === 0) {
    toast('Everything is already in sync. There are no pending changes.', 'info');
    return;
  }

  const google = state.setup.google;
  const breakdown = syncBreakdown();
  const rows = [];

  if (breakdown.create > 0) rows.push(`<div class="breakdown-row"><span>Add to Google</span><strong>${breakdown.create}</strong></div>`);
  if (breakdown.update > 0) rows.push(`<div class="breakdown-row"><span>Update in Google</span><strong>${breakdown.update}</strong></div>`);
  if (breakdown.delete > 0) rows.push(`<div class="breakdown-row breakdown-row--danger"><span>Delete from Google</span><strong>${breakdown.delete}</strong></div>`);
  if (breakdown.synced > 0) rows.push(`<div class="breakdown-row breakdown-row--muted"><span>Already in step</span><strong>${breakdown.synced}</strong></div>`);

  const deleteWarning = breakdown.delete > 0
    ? `<div class="confirm-danger">${icon('warning')}<div><strong>${plural(breakdown.delete, 'inactive contact')} will be permanently deleted from Google shared contacts.</strong><p>This cannot be undone.</p></div></div>`
    : '';
  const updateNote = breakdown.update > 0
    ? `<p class="confirm-note">On update, other Google fields such as phone numbers, notes and photo links are kept.</p>`
    : '';
  const localNote = breakdown.local > 0
    ? `<p class="confirm-note">${plural(breakdown.local, 'inactive contact')} never added to Google will be skipped.</p>`
    : '';

  const bodyHtml = `
    <p>This sends the pending changes from SQLite to <strong>${esc(google.domain)}</strong>.</p>
    <div class="breakdown">${rows.join('')}</div>
    ${deleteWarning}
    ${updateNote}
    ${localNote}`;

  const confirmed = await confirmAction({
    eyebrow: 'Sync to Google',
    title: 'Sync these changes to Google?',
    bodyHtml,
    confirmLabel: breakdown.delete > 0 ? 'Sync and delete' : 'Sync changes',
    cancelLabel: 'Cancel',
    tone: breakdown.delete > 0 ? 'danger' : 'primary',
  });
  if (!confirmed) return;

  state.busyAction = 'sync';
  state.progress = `Syncing 0/${counts.pending}`;
  renderAll();
  try {
    const total = { created: 0, updated: 0, deleted: 0, skipped: 0, failed: 0, failures: [], processed: 0, remaining: 0 };
    let afterId = 0;
    for (;;) {
      const data = await api('/api/sync', { method: 'POST', body: afterId > 0 ? { after_id: afterId } : {} });
      const batch = data.summary || {};
      mergeSyncSummary(total, batch);
      if (!batch.has_more) break;
      const nextAfter = Number(batch.next_after_id);
      if (!Number.isSafeInteger(nextAfter) || nextAfter <= afterId) {
        throw new ApiError('The sync batch did not return a valid next position.', 502, {});
      }
      afterId = nextAfter;
      state.progress = `Syncing ${Math.min(total.processed, counts.pending)}/${counts.pending}`;
      renderActions();
    }
    await loadContacts();
    showSyncResult(total);
  } catch (error) {
    if (error.silent) return;
    if (error.data?.setup) {
      state.setup.google = error.data.setup;
      renderAll();
    }
    toast(error.message, 'error');
    // Refresh the list even after a stopped run so saved progress is visible.
    await loadContacts();
  } finally {
    state.busyAction = null;
    state.progress = null;
    renderAll();
  }
}

// ---------------------------------------------------------------------------
// Google OAuth settings dialog
// ---------------------------------------------------------------------------

const googleSettingsDialog = $('google-settings-dialog');
const googleSettingsForm = $('google-settings-form');
const googleSettingsFields = {
  domain: $('google-domain'),
  client_id: $('google-client-id'),
  client_secret: $('google-client-secret'),
  refresh_token: $('google-refresh-token'),
};
let googleSettingsLoading = false;
let googleSettingsSaving = false;

function clearGoogleSettingsErrors() {
  const box = $('google-settings-error');
  box.hidden = true;
  box.textContent = '';
  googleSettingsForm.querySelectorAll('[data-google-error-for]').forEach((element) => {
    element.textContent = '';
  });
  googleSettingsForm.querySelectorAll('[aria-invalid]').forEach((element) => {
    element.removeAttribute('aria-invalid');
  });
}

function showGoogleSettingsError(message) {
  const box = $('google-settings-error');
  box.textContent = message;
  box.hidden = false;
}

function showGoogleSettingsErrors(errors) {
  let firstInvalid = null;
  for (const [key, message] of Object.entries(errors || {})) {
    if (!message) continue;
    const errorElement = googleSettingsForm.querySelector(`[data-google-error-for="${key}"]`);
    if (errorElement) errorElement.textContent = message;
    const input = googleSettingsFields[key];
    if (input) {
      input.setAttribute('aria-invalid', 'true');
      if (!firstInvalid) firstInvalid = input;
    }
  }
  if (firstInvalid) firstInvalid.focus();
}

function applyGoogleSettings(settings) {
  googleSettingsFields.domain.value = settings.domain || '';
  googleSettingsFields.client_id.value = settings.clientId || '';
  googleSettingsFields.client_secret.value = '';
  googleSettingsFields.refresh_token.value = '';
  googleSettingsFields.client_secret.placeholder = settings.hasClientSecret
    ? 'Saved - leave blank to keep it'
    : 'Enter the OAuth client secret';
  googleSettingsFields.refresh_token.placeholder = settings.hasRefreshToken
    ? 'Saved - leave blank to keep it'
    : 'Enter the OAuth refresh token';
  $('google-client-secret-hint').hidden = !settings.hasClientSecret;
  $('google-refresh-token-hint').hidden = !settings.hasRefreshToken;
  googleSettingsFields.client_secret.setAttribute('aria-required', settings.hasClientSecret ? 'false' : 'true');
  googleSettingsFields.refresh_token.setAttribute('aria-required', settings.hasRefreshToken ? 'false' : 'true');
}

async function openGoogleSettings() {
  if (googleSettingsLoading) return;
  clearGoogleSettingsErrors();
  $('google-oauth-redirect-uri').textContent = `${window.location.origin}/api/shared-contacts/oauth/callback`;
  applyGoogleSettings({ domain: '', clientId: '', hasClientSecret: false, hasRefreshToken: false });
  const saveButton = $('google-settings-save-btn');
  saveButton.disabled = true;
  openDialog(googleSettingsDialog);

  googleSettingsLoading = true;
  try {
    const data = await api('/api/settings/google');
    applyGoogleSettings(data.settings || {});
    saveButton.disabled = false;
  } catch (error) {
    if (error.silent) {
      if (googleSettingsDialog.open) googleSettingsDialog.close();
    } else {
      showGoogleSettingsError(error.message);
    }
  } finally {
    googleSettingsLoading = false;
  }
}

async function copyGoogleOAuthRedirectUri() {
  const text = $('google-oauth-redirect-uri').textContent || '';
  if (!text) return;
  let copied = false;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      copied = true;
    }
  } catch {
    // Use the fallback below.
  }
  if (!copied) {
    // The Clipboard API needs HTTPS. Use the older method on plain HTTP.
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    try {
      copied = document.execCommand('copy');
    } catch {
      // The toast below reports the failure.
    }
    area.remove();
  }
  toast(copied ? 'Redirect URI copied.' : 'Could not copy. Select the URI and copy it.', copied ? 'success' : 'error');
}

async function saveGoogleSettings(event) {
  event.preventDefault();
  if (googleSettingsSaving || googleSettingsLoading) return;
  clearGoogleSettingsErrors();

  const saveButton = $('google-settings-save-btn');
  googleSettingsSaving = true;
  saveButton.disabled = true;
  saveButton.textContent = 'Saving...';
  try {
    const data = await api('/api/settings/google', {
      method: 'PUT',
      body: {
        domain: googleSettingsFields.domain.value.trim(),
        client_id: googleSettingsFields.client_id.value.trim(),
        client_secret: googleSettingsFields.client_secret.value.trim(),
        refresh_token: googleSettingsFields.refresh_token.value.trim(),
      },
    });
    const configured = Boolean(data.setup?.configured);
    state.setup.google = data.setup || { ...EMPTY_GOOGLE };
    renderAll();
    googleSettingsDialog.close();
    toast(configured ? 'Google settings saved. Google is connected.' : 'Google settings saved.', 'success');
  } catch (error) {
    if (error.silent) {
      if (googleSettingsDialog.open) googleSettingsDialog.close();
    } else {
      if (error.data?.fields) showGoogleSettingsErrors(error.data.fields);
      showGoogleSettingsError(error.message);
    }
  } finally {
    googleSettingsSaving = false;
    saveButton.disabled = false;
    saveButton.textContent = 'Save settings';
  }
}

// Google OAuth refresh token flow. The popup signs in to Google; this window checks the result.
const GOOGLE_OAUTH_POLL_MS = 1500;
const GOOGLE_OAUTH_TIMEOUT_MS = 5 * 60 * 1000;
let googleOAuth = null;

function setGoogleOAuthBusy(busy) {
  const button = $('google-oauth-btn');
  button.disabled = busy;
  button.textContent = busy ? 'Waiting for Google...' : 'Generate refresh token';
}

function stopGoogleOAuth(closePopup) {
  if (!googleOAuth) return;
  const active = googleOAuth;
  googleOAuth = null;
  window.clearInterval(active.pollTimer);
  window.clearTimeout(active.timeoutTimer);
  if (closePopup && active.popup && !active.popup.closed) active.popup.close();
  setGoogleOAuthBusy(false);
}

async function pollGoogleOAuth(oauthState) {
  const active = googleOAuth;
  if (!active || active.state !== oauthState || active.polling) return;
  active.polling = true;
  try {
    const data = await api(`/api/oauth/refresh-token/status?state=${encodeURIComponent(oauthState)}`);
    if (!googleOAuth || googleOAuth.state !== oauthState) return;
    if (data.status === 'pending') return;
    if (data.status === 'done') {
      stopGoogleOAuth(false);
      state.setup.google = data.setup || { ...EMPTY_GOOGLE };
      renderAll();
      googleSettingsDialog.close();
      toast('Google connected. The refresh token is saved.', 'success');
      return;
    }
    stopGoogleOAuth(false);
    showGoogleSettingsError(data.message || 'Google sign-in failed. Try again.');
  } catch (error) {
    if (!googleOAuth || googleOAuth.state !== oauthState) return;
    stopGoogleOAuth(false);
    if (error.silent) {
      if (googleSettingsDialog.open) googleSettingsDialog.close();
    } else {
      showGoogleSettingsError(error.message);
    }
  } finally {
    active.polling = false;
  }
}

async function startGoogleOAuth() {
  if (googleOAuth || googleSettingsSaving || googleSettingsLoading) return;
  clearGoogleSettingsErrors();
  // Open the window here so the browser treats it as part of the click.
  const popup = window.open('about:blank', 'sightline-google-oauth', 'width=540,height=680');
  if (!popup) {
    showGoogleSettingsError('The Google sign-in window did not open. Allow popups for this site and try again.');
    return;
  }
  setGoogleOAuthBusy(true);

  let data;
  try {
    data = await api('/api/oauth/refresh-token/start', {
      method: 'POST',
      body: {
        domain: googleSettingsFields.domain.value.trim(),
        client_id: googleSettingsFields.client_id.value.trim(),
        client_secret: googleSettingsFields.client_secret.value.trim(),
      },
    });
  } catch (error) {
    if (!popup.closed) popup.close();
    setGoogleOAuthBusy(false);
    if (error.silent) {
      if (googleSettingsDialog.open) googleSettingsDialog.close();
    } else {
      if (error.data?.fields) showGoogleSettingsErrors(error.data.fields);
      showGoogleSettingsError(error.message);
    }
    return;
  }

  if (popup.closed) {
    setGoogleOAuthBusy(false);
    return;
  }
  popup.location.href = data.url;
  googleOAuth = {
    state: data.state,
    popup,
    polling: false,
    pollTimer: window.setInterval(() => pollGoogleOAuth(data.state), GOOGLE_OAUTH_POLL_MS),
    timeoutTimer: window.setTimeout(() => {
      if (!googleOAuth || googleOAuth.state !== data.state) return;
      stopGoogleOAuth(true);
      showGoogleSettingsError('Google sign-in timed out. Try again.');
    }, GOOGLE_OAUTH_TIMEOUT_MS),
  };
  try {
    popup.focus();
  } catch {
    // The window can still be open without focus.
  }
}

$('google-oauth-redirect-copy').addEventListener('click', copyGoogleOAuthRedirectUri);
$('google-oauth-btn').addEventListener('click', startGoogleOAuth);
$('google-settings-btn').addEventListener('click', openGoogleSettings);
document.addEventListener('click', (event) => {
  const opener = event.target.closest('[data-open-google-settings]');
  if (opener) openGoogleSettings();
});
googleSettingsForm.addEventListener('submit', saveGoogleSettings);
googleSettingsDialog.addEventListener('close', () => {
  stopGoogleOAuth(true);
  clearGoogleSettingsErrors();
  googleSettingsFields.client_secret.value = '';
  googleSettingsFields.refresh_token.value = '';
});

$('import-btn').addEventListener('click', startImport);
$('sync-btn').addEventListener('click', startSync);
$('add-btn').addEventListener('click', () => openContactDialog(null));
$('csv-import-btn').addEventListener('click', () => {
  if (state.busyAction) return;
  const input = $('csv-file-input');
  input.value = '';
  input.click();
});
$('csv-export-btn').addEventListener('click', exportCsv);
$('csv-file-input').addEventListener('change', handleCsvFile);

$('schedule-toggle').addEventListener('change', async (event) => {
  const toggle = event.target;
  if (state.savingSchedule) return;
  const wanted = toggle.checked;

  if (wanted) {
    // Keep the switch off until the admin confirms that automatic deletes can run.
    toggle.checked = false;
    const domain = state.setup?.google?.domain || 'Google';
    const confirmed = await confirmAction({
      eyebrow: 'Scheduled sync',
      title: 'Turn on scheduled sync?',
      bodyHtml: `
        <p>Each cron run sends every pending change from SQLite to <strong>${esc(domain)}</strong>.</p>
        <div class="confirm-box">
          <strong>This can delete contacts in Google</strong>
          <ul>
            <li>Inactive contacts linked to Google are deleted automatically.</li>
            <li>New and edited active contacts are added or updated.</li>
            <li>Failed contacts stay pending for the next run.</li>
          </ul>
        </div>
        <p class="confirm-note">You can turn scheduled sync off at any time.</p>`,
      confirmLabel: 'Turn on',
    });
    if (!confirmed) return;
  }

  state.savingSchedule = true;
  renderSchedule();
  try {
    const data = await api('/api/schedule', { method: 'PUT', body: { enabled: wanted } });
    state.schedule = normalizeSchedule(data.schedule);
    toast(wanted ? 'Scheduled sync is on.' : 'Scheduled sync is off.', 'success');
  } catch (error) {
    if (!error.silent) toast(error.message, 'error');
  } finally {
    state.savingSchedule = false;
    renderSchedule();
  }
});

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------

function applySetup(data) {
  state.canEdit = data.canEdit === true;
  state.setup = data.setup || { google: { ...EMPTY_GOOGLE } };
  state.setup.google = state.setup.google || { ...EMPTY_GOOGLE };
}

async function boot() {
  try {
    applySetup(await api('/api/session'));
    showApp();
    await Promise.all([loadContacts(), ...(canEdit() ? [loadSchedule()] : [])]);
  } catch (error) {
    bootFailure(error);
  }
}

boot();
