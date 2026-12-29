/*
 * Customers block script.
 *
 * Load ../workspace-api.js before this file. Records are read and written with
 * window.workspaceAPI.request(path, {method, body}); path starts with "/" and
 * body is a JSON value.
 */
(function () {
  'use strict';

  var PAGE = 50;
  var STAGES = [
    { key: 'new', label: 'New' },
    { key: 'in_progress', label: 'In progress' },
    { key: 'won', label: 'Won' },
    { key: 'lost', label: 'Lost' }
  ];
  var STAGE_LABELS = {};
  STAGES.forEach(function (stage) { STAGE_LABELS[stage.key] = stage.label; });

  var root = document.getElementById('crm-root');

  var pendingRequests = new Map();
  var personPromises = new Map();
  var companyPromises = new Map();

  function newList() {
    return { items: [], after: '', hasMore: true, loaded: false, loading: false, token: 0, error: '' };
  }

  var state = {
    view: 'people',
    stage: '',
    lists: { people: newList(), companies: newList(), deals: newList() },
    selectedKind: '',
    selectedID: '',
    detailToken: 0,
    detail: null,
    detailError: '',
    people: new Map(),
    companies: new Map(),
    contactOptions: { after: '', hasMore: true, loading: false, loaded: false },
    companyOptions: { after: '', hasMore: true, loading: false, loaded: false },
    contactTarget: '',
    contactToken: 0,
    companyOptionToken: 0,
    directoryToken: 0,
    dealToken: 0,
    form: null,
    appliedHash: null,
    focusAfterNav: false,
    restoreFocus: false,
    lastSelection: null
  };

  var els = {
    records: document.getElementById('records'),
    recordsPanel: document.getElementById('records-panel'),
    loadMore: document.getElementById('load-more'),
    listStatus: document.getElementById('list-status'),
    detail: document.getElementById('detail'),
    stageFilter: document.getElementById('stage-filter'),
    newEntry: document.getElementById('new-entry'),
    directoryDialog: document.getElementById('directory-dialog'),
    directoryForm: document.getElementById('directory-form'),
    directoryTitle: document.getElementById('directory-title'),
    directoryName: document.getElementById('directory-name'),
    directoryEmail: document.getElementById('directory-email'),
    directoryPhone: document.getElementById('directory-phone'),
    directoryCompany: document.getElementById('directory-company'),
    directoryCompanyLabel: document.getElementById('directory-company-label'),
    directoryCompanyMore: document.getElementById('directory-company-more'),
    directoryCompanyNote: document.getElementById('directory-company-note'),
    directoryError: document.getElementById('directory-error'),
    directoryCancel: document.getElementById('directory-cancel'),
    directorySave: document.getElementById('directory-save'),
    dealDialog: document.getElementById('deal-dialog'),
    dealForm: document.getElementById('deal-form'),
    dealTitle: document.getElementById('deal-title'),
    dealContact: document.getElementById('deal-contact'),
    dealContactMore: document.getElementById('deal-contact-more'),
    dealStage: document.getElementById('deal-stage'),
    dealNote: document.getElementById('deal-note'),
    dealError: document.getElementById('deal-error'),
    dealCancel: document.getElementById('deal-cancel'),
    dealCreate: document.getElementById('deal-create')
  };

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function button(label, className, onClick) {
    var node = el('button', className, label);
    node.type = 'button';
    if (onClick) node.addEventListener('click', onClick);
    return node;
  }

  function option(label, value) {
    var node = document.createElement('option');
    node.textContent = label;
    node.value = String(value);
    return node;
  }

  function field(labelText, control, id) {
    var wrapper = el('div', 'crm-field');
    var label = el('label', null, labelText);
    if (id) {
      control.id = id;
      label.htmlFor = id;
    }
    wrapper.appendChild(label);
    wrapper.appendChild(control);
    return wrapper;
  }

  function badge(text, modifier) {
    return el('span', 'crm-badge' + (modifier ? ' crm-badge-' + modifier : ''), text);
  }

  function stageBadge(stage) {
    return badge(STAGE_LABELS[stage] || stage, 'stage-' + String(stage).replace(/_/g, '-'));
  }

  function errorMessage(err) {
    if (err && err.message) return err.message;
    return 'The request could not be completed. Try again.';
  }

  function request(path, settings) {
    settings = settings || {};
    var api = window.workspaceAPI;
    if (!api || typeof api.request !== 'function') {
      var missing = new Error('Workspace data is unavailable. Open this page inside an Easley app.');
      missing.code = 'workspace_api_unavailable';
      missing.status = 0;
      return Promise.reject(missing);
    }
    var options = { method: settings.method || 'GET' };
    if (settings.body !== undefined) options.body = settings.body;
    return api.request(path, options);
  }

  function mutate(path, method, payload) {
    return request(path, { method: method, body: payload });
  }

  function uuid() {
    if (window.crypto && typeof window.crypto.randomUUID === 'function') {
      return window.crypto.randomUUID();
    }
    var bytes = new Uint8Array(16);
    if (window.crypto && typeof window.crypto.getRandomValues === 'function') {
      window.crypto.getRandomValues(bytes);
    } else {
      for (var i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    var hex = '';
    for (var j = 0; j < bytes.length; j++) {
      hex += (bytes[j] + 0x100).toString(16).slice(1);
    }
    return hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' + hex.slice(12, 16) + '-' +
      hex.slice(16, 20) + '-' + hex.slice(20);
  }

  // A failed create keeps the same request ID for identical input. Editing any
  // field produces a new identity for the new request.
  function requestIdentity(kind, input) {
    var key = kind + '\u0000' + JSON.stringify(input);
    var id = pendingRequests.get(key);
    if (!id) {
      id = uuid();
      pendingRequests.set(key, id);
    }
    return { key: key, id: id };
  }

  function clearIdentity(key) {
    pendingRequests.delete(key);
  }

  function formatDate(value) {
    if (!value) return '';
    var date = new Date(value);
    if (isNaN(date.getTime())) return '';
    return date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  }

  function entryName(entry) {
    if (!entry) return '';
    return entry.name || entry.email || ('Record ' + String(entry.id || '').slice(0, 6));
  }

  function personLabel(id) {
    if (!id) return 'No contact';
    var entry = state.people.get(id);
    if (entry) return entryName(entry) + (entry.archived_at ? ' (archived)' : '');
    return 'Contact ' + String(id).slice(0, 6);
  }

  function companyLabel(id) {
    if (!id) return 'No company';
    var entry = state.companies.get(id);
    if (entry) return entryName(entry) + (entry.archived_at ? ' (archived)' : '');
    return 'Company ' + String(id).slice(0, 6);
  }

  function ensurePerson(id) {
    if (!id) return Promise.resolve(null);
    if (state.people.has(id)) return Promise.resolve(state.people.get(id));
    if (personPromises.has(id)) return personPromises.get(id);
    var pending = request('/directory/contacts/' + encodeURIComponent(id))
      .then(function (entry) {
        if (entry && entry.id) state.people.set(entry.id, entry);
        return entry;
      }, function () { return null; })
      .finally(function () { personPromises.delete(id); });
    personPromises.set(id, pending);
    return pending;
  }

  function ensureCompany(id) {
    if (!id) return Promise.resolve(null);
    if (state.companies.has(id)) return Promise.resolve(state.companies.get(id));
    if (companyPromises.has(id)) return companyPromises.get(id);
    var pending = request('/directory/companies/' + encodeURIComponent(id))
      .then(function (entry) {
        if (entry && entry.id) state.companies.set(entry.id, entry);
        return entry;
      }, function () { return null; })
      .finally(function () { companyPromises.delete(id); });
    companyPromises.set(id, pending);
    return pending;
  }

  function pathFor(kind) {
    if (kind === 'people') return '/directory/contacts';
    if (kind === 'companies') return '/directory/companies';
    return '/crm/deals';
  }

  function collectionFor(kind) {
    return kind === 'deals' ? 'deals' : 'entries';
  }

  function singularFor(kind) {
    if (kind === 'people') return 'person';
    if (kind === 'companies') return 'company';
    return 'deal';
  }

  function cacheEntry(kind, entry) {
    if (!entry || !entry.id) return;
    if (kind === 'people') state.people.set(entry.id, entry);
    else if (kind === 'companies') state.companies.set(entry.id, entry);
  }

  function listFrom(items) {
    items = Array.isArray(items) ? items : [];
    return {
      items: items,
      after: items.length ? items[items.length - 1].id : '',
      hasMore: items.length === PAGE,
      loaded: true,
      loading: false,
      token: 0,
      error: ''
    };
  }

  function failedList(err) {
    var list = newList();
    list.loaded = true;
    list.hasMore = false;
    list.error = errorMessage(err);
    return list;
  }

  function setListStatus(message, isError) {
    els.listStatus.textContent = message || '';
    els.listStatus.classList.toggle('is-error', Boolean(isError));
  }

  function emptyMessage(kind) {
    if (kind === 'people') return 'No people yet. Create a person to get started.';
    if (kind === 'companies') return 'No companies yet. Create one and link people to it.';
    if (state.stage) {
      return 'No ' + (STAGE_LABELS[state.stage] || state.stage).toLowerCase() + ' deals.';
    }
    return 'No deals yet. Create one from a contact or from this view.';
  }

  function updateTabs() {
    document.querySelectorAll('.crm-tab[data-view]').forEach(function (tab) {
      var active = tab.dataset.view === state.view;
      tab.classList.toggle('is-active', active);
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
      tab.tabIndex = active ? 0 : -1;
    });
    document.querySelectorAll('.crm-stage-tabs .crm-tab').forEach(function (tab) {
      var active = tab.dataset.stage === state.stage;
      tab.classList.toggle('is-active', active);
      tab.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
  }

  function renderList() {
    var kind = state.view;
    var list = state.lists[kind];
    var labels = { people: 'People', companies: 'Companies', deals: 'Deals' };

    els.records.replaceChildren();
    els.records.setAttribute('aria-label', labels[kind]);
    els.recordsPanel.setAttribute('aria-labelledby', 'tab-' + kind);
    els.recordsPanel.setAttribute('aria-busy', list.loading ? 'true' : 'false');
    els.stageFilter.hidden = kind !== 'deals';
    els.loadMore.hidden = !(list.hasMore && list.loaded && !list.loading);
    els.loadMore.disabled = list.loading;
    els.loadMore.textContent = list.error ? 'Try again' : 'Load more';

    if (list.loading) {
      setListStatus(list.items.length ? 'Loading more...' : 'Loading...', false);
    } else if (list.error) {
      setListStatus('Could not load this list: ' + list.error, true);
    } else if (!list.loaded) {
      setListStatus('Loading...', false);
    } else if (!list.items.length) {
      setListStatus(emptyMessage(kind), false);
    } else {
      setListStatus('', false);
    }

    list.items.forEach(function (item) {
      els.records.appendChild(rowFor(kind, item));
    });

    if (state.restoreFocus && !state.selectedKind) {
      state.restoreFocus = false;
      var target = null;
      els.records.querySelectorAll('.crm-record').forEach(function (row) {
        if (target || !state.lastSelection) return;
        if (row.dataset.kind === state.lastSelection.kind && row.dataset.id === state.lastSelection.id) {
          target = row;
        }
      });
      if (!target) target = els.records.querySelector('.crm-record');
      if (!target) target = document.querySelector('.crm-tab[data-view="' + kind + '"]');
      if (target) target.focus();
    }
  }

  function rowFor(kind, item) {
    var wrapper = document.createElement('li');
    var singular = singularFor(kind);
    var selected = state.selectedKind === singular && state.selectedID === item.id;
    var row = el('button', 'crm-record' + (selected ? ' is-selected' : ''));
    row.type = 'button';
    row.dataset.kind = singular;
    row.dataset.id = item.id;
    if (selected) row.setAttribute('aria-current', 'true');

    var top = el('div', 'crm-row-top');
    var meta = el('div', 'crm-row-meta');

    if (kind === 'people') {
      top.appendChild(el('span', 'crm-row-title', item.name || 'Unnamed person'));
      if (item.archived_at) top.appendChild(badge('Archived', 'archived'));
      if (item.email) meta.appendChild(el('span', null, item.email));
      if (item.phone) meta.appendChild(el('span', null, item.phone));
      if (item.company_id) meta.appendChild(el('span', null, companyLabel(item.company_id)));
    } else if (kind === 'companies') {
      top.appendChild(el('span', 'crm-row-title', item.name || 'Unnamed company'));
      if (item.archived_at) top.appendChild(badge('Archived', 'archived'));
      if (item.email) meta.appendChild(el('span', null, item.email));
      if (item.phone) meta.appendChild(el('span', null, item.phone));
    } else {
      top.appendChild(el('span', 'crm-row-title', item.title || 'Untitled deal'));
      top.appendChild(stageBadge(item.stage));
      meta.appendChild(el('span', null, personLabel(item.contact_id)));
      if (item.updated_at) meta.appendChild(el('span', null, 'Updated ' + formatDate(item.updated_at)));
    }

    row.appendChild(top);
    row.appendChild(meta);
    row.addEventListener('click', function () { goEntity(singular, item.id); });
    wrapper.appendChild(row);
    return wrapper;
  }

  async function resolveLabels(kind) {
    var list = state.lists[kind];
    var ids = [];
    var seen = new Set();
    list.items.forEach(function (item) {
      var id = kind === 'deals' ? item.contact_id : item.company_id;
      if (!id || seen.has(id)) return;
      if (kind === 'deals' ? state.people.has(id) : state.companies.has(id)) return;
      seen.add(id);
      ids.push(id);
    });
    if (!ids.length) return;

    var next = 0;
    async function worker() {
      while (next < ids.length) {
        var id = ids[next];
        next += 1;
        if (kind === 'deals') await ensurePerson(id);
        else await ensureCompany(id);
      }
    }
    var workers = [];
    for (var i = 0; i < Math.min(4, ids.length); i++) workers.push(worker());
    await Promise.all(workers);
    if (state.view === kind) renderList();
  }

  async function loadList(kind, reset) {
    var list = state.lists[kind];
    if (reset) {
      list.token += 1;
      list.items = [];
      list.after = '';
      list.hasMore = true;
      list.loaded = false;
      list.loading = false;
      list.error = '';
    } else if (list.loading || !list.hasMore || !list.loaded) {
      return;
    }

    var token = list.token;
    list.loading = true;
    list.error = '';
    renderList();

    var query = new URLSearchParams({ limit: String(PAGE) });
    if (list.after) query.set('after', list.after);
    if (kind === 'deals' && state.stage) query.set('stage', state.stage);

    try {
      var data = await request(pathFor(kind) + '?' + query.toString());
      if (token !== list.token) return;
      var items = data && Array.isArray(data[collectionFor(kind)]) ? data[collectionFor(kind)] : [];
      items.forEach(function (item) { cacheEntry(kind, item); });
      list.items = list.items.concat(items);
      if (items.length) list.after = items[items.length - 1].id;
      list.hasMore = items.length === PAGE;
      list.loaded = true;
    } catch (err) {
      if (token !== list.token) return;
      list.loaded = true;
      list.error = errorMessage(err);
    } finally {
      if (token === list.token) {
        list.loading = false;
        renderList();
        if (kind === 'deals' || kind === 'people') {
          resolveLabels(kind).catch(function () { /* labels stay abbreviated */ });
        }
      }
    }
  }

  function refreshList(kind) {
    if (state.view === kind) {
      loadList(kind, true);
      return;
    }
    var list = state.lists[kind];
    list.token += 1;
    list.loaded = false;
    list.loading = false;
    list.items = [];
    list.after = '';
    list.error = '';
  }

  function setDetailOpen(open) {
    if (!root) return;
    if (open) root.setAttribute('data-detail', 'open');
    else root.removeAttribute('data-detail');
  }

  function showDetailMessage(message, isError) {
    setDetailOpen(false);
    var node = el('p', isError ? 'crm-empty crm-error' : 'crm-empty', message);
    node.setAttribute('role', isError ? 'alert' : 'status');
    els.detail.replaceChildren(node);
  }

  function clearDetail() {
    if (state.selectedKind) {
      state.lastSelection = { kind: state.selectedKind, id: state.selectedID };
    }
    state.selectedKind = '';
    state.selectedID = '';
    state.detailToken += 1;
    state.detail = null;
    state.detailError = '';
    showDetailMessage('Select a person, company or deal to see details.');
  }

  function detailErrorNode() {
    if (!state.detailError) return null;
    var node = el('p', 'crm-error', state.detailError);
    node.setAttribute('role', 'alert');
    return node;
  }

  function renderDetailError(kind, id, message) {
    var article = el('article');
    var bar = el('div', 'crm-detail-bar');
    bar.appendChild(backButton());
    var actions = el('div', 'crm-detail-actions');
    actions.appendChild(button('Try again', 'crm-btn crm-btn-secondary', function () {
      openEntity(kind, id);
    }));
    bar.appendChild(actions);
    article.appendChild(bar);

    var node = el('p', 'crm-empty crm-error', message);
    node.setAttribute('role', 'alert');
    node.tabIndex = -1;
    article.appendChild(node);
    els.detail.replaceChildren(article);
    if (state.focusAfterNav) {
      state.focusAfterNav = false;
      node.focus();
    }
  }

  function addField(list, label, value) {
    var cell = value instanceof Node ? value : document.createTextNode(value);
    list.appendChild(el('dt', null, label));
    var dd = document.createElement('dd');
    dd.appendChild(cell);
    list.appendChild(dd);
  }

  function backButton() {
    return button('Back', 'crm-btn crm-btn-secondary crm-back', backToList);
  }

  function detailTitle(text) {
    var title = el('h2', 'crm-detail-title', text);
    title.tabIndex = -1;
    return title;
  }

  function focusDetailIfNeeded() {
    if (!state.focusAfterNav) return;
    state.focusAfterNav = false;
    var title = els.detail.querySelector('.crm-detail-title');
    if (title) title.focus();
  }

  /* Hash routes: #view=people, #view=deals&stage=won, plus contact=, company=
   * or deal=<id>. The requested requester link, /customers/#contact=<id>, is a
   * supported subset. */

  function parseRoute() {
    var params = new URLSearchParams(String(window.location.hash || '').replace(/^#/, ''));
    var view = params.get('view');
    if (view !== 'people' && view !== 'companies' && view !== 'deals') view = 'people';
    var stage = view === 'deals' ? (params.get('stage') || '') : '';
    if (stage && !STAGE_LABELS[stage]) stage = '';

    var kind = '';
    var id = '';
    if (params.get('contact')) {
      kind = 'person';
      id = params.get('contact');
    } else if (params.get('company')) {
      kind = 'company';
      id = params.get('company');
    } else if (params.get('deal')) {
      kind = 'deal';
      id = params.get('deal');
    }
    if (!/^[0-9a-f]{32}$/.test(id)) {
      kind = '';
      id = '';
    }
    return { view: view, stage: stage, kind: kind, id: id };
  }

  function routeHash(view, stage, kind, id) {
    var params = new URLSearchParams();
    params.set('view', view);
    if (view === 'deals' && stage) params.set('stage', stage);
    if (kind === 'person') params.set('contact', id);
    else if (kind === 'company') params.set('company', id);
    else if (kind === 'deal') params.set('deal', id);
    return '#' + params.toString();
  }

  function setRoute(view, stage, kind, id, push) {
    var hash = routeHash(view, stage, kind, id);
    try {
      if (push) window.history.pushState({ crmDetail: Boolean(kind) }, '', hash);
      else window.history.replaceState({ crmDetail: Boolean(kind) }, '', hash);
    } catch (err) {
      window.location.hash = hash;
    }
    state.appliedHash = null;
    applyRoute();
  }

  function applyRoute() {
    var hash = String(window.location.hash || '');
    if (hash === state.appliedHash) return;
    state.appliedHash = hash;

    var route = parseRoute();
    var changed = state.view !== route.view || state.stage !== route.stage;
    state.view = route.view;
    state.stage = route.stage;
    updateTabs();
    updateNewEntryLabel();

    if (changed) {
      clearDetail();
      renderList();
      loadList(state.view, true);
    } else {
      renderList();
      var list = state.lists[state.view];
      if (!list.loaded && !list.loading) loadList(state.view, true);
    }

    if (route.kind && route.id) {
      openEntity(route.kind, route.id);
    } else if (state.selectedKind) {
      clearDetail();
      renderList();
    }
  }

  function openEntity(kind, id) {
    id = String(id);
    if (kind === 'person') openPerson(id);
    else if (kind === 'company') openCompany(id);
    else openDeal(id);
  }

  function goEntity(kind, id) {
    id = String(id);
    if (state.selectedKind === kind && state.selectedID === id) return;
    state.focusAfterNav = true;
    setRoute(state.view, state.stage, kind, id, true);
  }

  function showEntityInView(kind, view, id) {
    id = String(id);
    var stage = view === 'deals' ? state.stage : '';
    var push = state.view === view;
    state.focusAfterNav = true;
    setRoute(view, stage, kind, id, push);
  }

  function backToList() {
    state.restoreFocus = true;
    if (state.selectedKind && window.history && window.history.state && window.history.state.crmDetail) {
      window.history.back();
      return;
    }
    setRoute(state.view, state.stage, '', '', false);
  }

  function chooseView(view) {
    if (state.view === view && !state.selectedKind) return;
    state.focusAfterNav = false;
    setRoute(view, view === 'deals' ? state.stage : '', '', '', false);
  }

  function chooseStage(stage) {
    if (state.stage === stage && !state.selectedKind) return;
    state.focusAfterNav = false;
    setRoute('deals', stage, '', '', false);
  }

  async function openPerson(id) {
    state.restoreFocus = false;
    state.selectedKind = 'person';
    state.selectedID = id;
    state.detailToken += 1;
    var token = state.detailToken;
    state.detailError = '';
    state.detail = null;
    showDetailMessage('Loading person...');
    setDetailOpen(true);
    renderList();

    try {
      var entry = await request('/directory/contacts/' + encodeURIComponent(id));
      if (token !== state.detailToken) return;
      state.people.set(entry.id, entry);
      state.detail = {
        kind: 'person',
        entry: entry,
        deals: newList(),
        loading: true
      };
      renderDetail();
      loadPersonRelated(token, entry);
    } catch (err) {
      if (token !== state.detailToken) return;
      state.detail = null;
      state.detailError = '';
      setDetailOpen(true);
      renderDetailError('person', id, 'Could not open this person: ' + errorMessage(err));
      renderList();
    }
  }

  async function loadPersonRelated(token, entry) {
    var [deals] = await Promise.allSettled([
      request('/crm/deals?contact_id=' + encodeURIComponent(entry.id) + '&limit=' + PAGE),
      entry.company_id ? ensureCompany(entry.company_id) : Promise.resolve(null)
    ]);
    if (token !== state.detailToken) return;
    var detail = state.detail;
    if (!detail || detail.kind !== 'person' || detail.entry.id !== entry.id) return;

    detail.deals = deals.status === 'fulfilled'
      ? listFrom(deals.value && deals.value.deals)
      : failedList(deals.reason);
    detail.loading = false;
    renderDetail();
  }

  async function openCompany(id) {
    state.restoreFocus = false;
    state.selectedKind = 'company';
    state.selectedID = id;
    state.detailToken += 1;
    var token = state.detailToken;
    state.detailError = '';
    state.detail = null;
    showDetailMessage('Loading company...');
    setDetailOpen(true);
    renderList();

    try {
      var entry = await request('/directory/companies/' + encodeURIComponent(id));
      if (token !== state.detailToken) return;
      state.companies.set(entry.id, entry);
      state.detail = {
        kind: 'company',
        entry: entry,
        contacts: newList(),
        loading: true
      };
      renderDetail();
      loadCompanyRelated(token, entry);
    } catch (err) {
      if (token !== state.detailToken) return;
      state.detail = null;
      state.detailError = '';
      setDetailOpen(true);
      renderDetailError('company', id, 'Could not open this company: ' + errorMessage(err));
      renderList();
    }
  }

  async function loadCompanyRelated(token, entry) {
    var contacts;
    try {
      var data = await request('/directory/contacts?company_id=' + encodeURIComponent(entry.id) + '&limit=' + PAGE);
      contacts = listFrom(data && data.entries);
    } catch (err) {
      contacts = failedList(err);
    }
    if (token !== state.detailToken) return;
    var detail = state.detail;
    if (!detail || detail.kind !== 'company' || detail.entry.id !== entry.id) return;

    detail.contacts = contacts;
    detail.loading = false;
    renderDetail();
  }

  async function openDeal(id) {
    state.restoreFocus = false;
    state.selectedKind = 'deal';
    state.selectedID = id;
    state.detailToken += 1;
    var token = state.detailToken;
    state.detailError = '';
    state.detail = null;
    showDetailMessage('Loading deal...');
    setDetailOpen(true);
    renderList();

    try {
      var entry = await request('/crm/deals/' + encodeURIComponent(id));
      if (token !== state.detailToken) return;
      if (entry.contact_id) await ensurePerson(entry.contact_id);
      if (token !== state.detailToken) return;
      state.detail = { kind: 'deal', entry: entry };
      renderDetail();
    } catch (err) {
      if (token !== state.detailToken) return;
      state.detail = null;
      state.detailError = '';
      setDetailOpen(true);
      renderDetailError('deal', id, 'Could not open this deal: ' + errorMessage(err));
      renderList();
    }
  }

  async function loadMorePersonDeals() {
    var detail = state.detail;
    if (!detail || detail.kind !== 'person' || !detail.deals.hasMore || detail.deals.loading) return;
    var token = state.detailToken;
    var list = detail.deals;
    list.loading = true;
    list.error = '';
    renderDetail();

    try {
      var query = new URLSearchParams({ contact_id: detail.entry.id, limit: String(PAGE) });
      if (list.after) query.set('after', list.after);
      var data = await request('/crm/deals?' + query.toString());
      if (token !== state.detailToken) return;
      var items = data && Array.isArray(data.deals) ? data.deals : [];
      list.items = list.items.concat(items);
      if (items.length) list.after = items[items.length - 1].id;
      list.hasMore = items.length === PAGE;
    } catch (err) {
      if (token === state.detailToken) list.error = errorMessage(err);
    } finally {
      if (token === state.detailToken) {
        list.loading = false;
        renderDetail();
      }
    }
  }

  async function loadMoreCompanyContacts() {
    var detail = state.detail;
    if (!detail || detail.kind !== 'company' || !detail.contacts.hasMore || detail.contacts.loading) return;
    var token = state.detailToken;
    var list = detail.contacts;
    list.loading = true;
    list.error = '';
    renderDetail();

    try {
      var query = new URLSearchParams({ company_id: detail.entry.id, limit: String(PAGE) });
      if (list.after) query.set('after', list.after);
      var data = await request('/directory/contacts?' + query.toString());
      if (token !== state.detailToken) return;
      var items = data && Array.isArray(data.entries) ? data.entries : [];
      items.forEach(function (entry) { state.people.set(entry.id, entry); });
      list.items = list.items.concat(items);
      if (items.length) list.after = items[items.length - 1].id;
      list.hasMore = items.length === PAGE;
    } catch (err) {
      if (token === state.detailToken) list.error = errorMessage(err);
    } finally {
      if (token === state.detailToken) {
        list.loading = false;
        renderDetail();
      }
    }
  }

  function appendDealRows(container, list, emptyText, moreHandler) {
    if (list.loading) container.appendChild(el('p', 'crm-empty', 'Loading deals...'));
    if (list.error) container.appendChild(el('p', 'crm-error', 'Could not load deals: ' + list.error));
    if (list.items.length) {
      var rows = el('ul', 'crm-related');
      list.items.forEach(function (deal) {
        var item = document.createElement('li');
        var row = el('button', 'crm-related-row');
        row.type = 'button';
        var top = el('div', 'crm-row-top');
        top.appendChild(el('span', 'crm-row-title', deal.title || 'Untitled deal'));
        top.appendChild(stageBadge(deal.stage));
        var meta = el('div', 'crm-row-meta');
        if (deal.updated_at) meta.appendChild(el('span', null, 'Updated ' + formatDate(deal.updated_at)));
        row.appendChild(top);
        row.appendChild(meta);
        row.addEventListener('click', function () { goEntity('deal', deal.id); });
        item.appendChild(row);
        rows.appendChild(item);
      });
      container.appendChild(rows);
    } else if (!list.loading && !list.error) {
      container.appendChild(el('p', 'crm-empty', emptyText));
    }
    if (list.hasMore && !list.loading) {
      container.appendChild(button('Load more deals', 'crm-btn crm-btn-secondary crm-load-related', moreHandler));
    }
  }

  function appendContactRows(container, list, emptyText, moreHandler) {
    if (list.loading) container.appendChild(el('p', 'crm-empty', 'Loading contacts...'));
    if (list.error) container.appendChild(el('p', 'crm-error', 'Could not load contacts: ' + list.error));
    if (list.items.length) {
      var rows = el('ul', 'crm-related');
      list.items.forEach(function (person) {
        var item = document.createElement('li');
        var row = el('button', 'crm-related-row');
        row.type = 'button';
        var top = el('div', 'crm-row-top');
        top.appendChild(el('span', 'crm-row-title', person.name || 'Unnamed person'));
        var meta = el('div', 'crm-row-meta');
        if (person.email) meta.appendChild(el('span', null, person.email));
        if (person.phone) meta.appendChild(el('span', null, person.phone));
        row.appendChild(top);
        row.appendChild(meta);
        row.addEventListener('click', function () { goEntity('person', person.id); });
        item.appendChild(row);
        rows.appendChild(item);
      });
      container.appendChild(rows);
    } else if (!list.loading && !list.error) {
      container.appendChild(el('p', 'crm-empty', emptyText));
    }
    if (list.hasMore && !list.loading) {
      container.appendChild(button('Load more contacts', 'crm-btn crm-btn-secondary crm-load-related', moreHandler));
    }
  }

  function renderPerson(detail) {
    var entry = detail.entry;
    var article = el('article');

    var bar = el('div', 'crm-detail-bar');
    bar.appendChild(backButton());
    var actions = el('div', 'crm-detail-actions');
    if (entry.archived_at) {
      actions.appendChild(badge('Archived', 'archived'));
    } else {
      actions.appendChild(button('Edit', 'crm-btn crm-btn-secondary', function () { openDirectoryDialog('person', entry); }));
      actions.appendChild(button('Archive', 'crm-btn crm-btn-danger', function () { archiveEntry('person', entry); }));
    }
    bar.appendChild(actions);
    article.appendChild(bar);

    var head = el('div', 'crm-detail-head');
    var info = el('div');
    info.appendChild(detailTitle(entry.name || 'Unnamed person'));
    info.appendChild(el('p', 'crm-detail-sub', 'Person in the workspace directory'));
    head.appendChild(info);
    article.appendChild(head);

    if (entry.archived_at) {
      article.appendChild(el('p', 'crm-archived-note', 'This person is archived. Existing deals stay editable.'));
    }

    var error = detailErrorNode();
    if (error) article.appendChild(error);

    var fields = el('dl', 'crm-fields');
    addField(fields, 'Email', entry.email || 'Not set');
    addField(fields, 'Phone', entry.phone || 'Not set');
    var companyCell;
    if (entry.company_id) {
      companyCell = button(companyLabel(entry.company_id), 'crm-linkish', function () {
        goEntity('company', entry.company_id);
      });
    } else {
      companyCell = document.createTextNode('No company');
    }
    addField(fields, 'Company', companyCell);
    article.appendChild(fields);

    if (detail.loading) {
      article.appendChild(el('p', 'crm-empty', 'Loading related records...'));
    } else {

      var dealsSection = el('section', 'crm-section');
      var dealsHead = el('div', 'crm-section-head');
      dealsHead.appendChild(el('h3', null, 'Deals'));
      if (!entry.archived_at) {
        dealsHead.appendChild(button('New deal', 'crm-btn crm-btn-secondary', function () { openDealDialog(entry.id); }));
      }
      dealsSection.appendChild(dealsHead);
      appendDealRows(dealsSection, detail.deals, 'No deals for this person yet.', loadMorePersonDeals);
      article.appendChild(dealsSection);
    }

    els.detail.replaceChildren(article);
    focusDetailIfNeeded();
  }

  function renderCompany(detail) {
    var entry = detail.entry;
    var article = el('article');

    var bar = el('div', 'crm-detail-bar');
    bar.appendChild(backButton());
    var actions = el('div', 'crm-detail-actions');
    if (entry.archived_at) {
      actions.appendChild(badge('Archived', 'archived'));
    } else {
      actions.appendChild(button('Edit', 'crm-btn crm-btn-secondary', function () { openDirectoryDialog('company', entry); }));
      actions.appendChild(button('Archive', 'crm-btn crm-btn-danger', function () { archiveEntry('company', entry); }));
    }
    bar.appendChild(actions);
    article.appendChild(bar);

    var head = el('div', 'crm-detail-head');
    var info = el('div');
    info.appendChild(detailTitle(entry.name || 'Unnamed company'));
    info.appendChild(el('p', 'crm-detail-sub', 'Company in the workspace directory'));
    head.appendChild(info);
    article.appendChild(head);

    if (entry.archived_at) {
      article.appendChild(el('p', 'crm-archived-note', 'This company is archived. Existing people and deals still show the link.'));
    }

    var error = detailErrorNode();
    if (error) article.appendChild(error);

    var fields = el('dl', 'crm-fields');
    addField(fields, 'Email', entry.email || 'Not set');
    addField(fields, 'Phone', entry.phone || 'Not set');
    article.appendChild(fields);

    if (detail.loading) {
      article.appendChild(el('p', 'crm-empty', 'Loading contacts...'));
    } else {
      var section = el('section', 'crm-section');
      var head2 = el('div', 'crm-section-head');
      head2.appendChild(el('h3', null, 'Active contacts'));
      section.appendChild(head2);
      appendContactRows(section, detail.contacts, 'No active contacts at this company.', loadMoreCompanyContacts);
      article.appendChild(section);
    }

    els.detail.replaceChildren(article);
    focusDetailIfNeeded();
  }

  function renderDeal(detail) {
    var deal = detail.entry;
    var article = el('article');

    var bar = el('div', 'crm-detail-bar');
    bar.appendChild(backButton());
    var actions = el('div', 'crm-detail-actions');
    actions.appendChild(stageBadge(deal.stage));
    bar.appendChild(actions);
    article.appendChild(bar);

    var head = el('div', 'crm-detail-head');
    var info = el('div');
    info.appendChild(detailTitle(deal.title || 'Untitled deal'));
    info.appendChild(el('p', 'crm-detail-sub', 'Sales deal'));
    head.appendChild(info);
    article.appendChild(head);

    var error = detailErrorNode();
    if (error) article.appendChild(error);

    var form = el('form', 'crm-deal-form');

    var titleInput = document.createElement('input');
    titleInput.type = 'text';
    titleInput.maxLength = 200;
    titleInput.required = true;
    titleInput.value = deal.title || '';
    form.appendChild(field('Title', titleInput, 'deal-detail-title'));

    var contactRow = el('p', 'crm-deal-contact');
    contactRow.appendChild(document.createTextNode('Contact: '));
    if (deal.contact_id) {
      contactRow.appendChild(button(personLabel(deal.contact_id), 'crm-linkish', function () {
        goEntity('person', deal.contact_id);
      }));
      var contact = state.people.get(deal.contact_id);
      if (contact && contact.archived_at) {
        contactRow.appendChild(document.createTextNode(' (archived; this deal stays editable)'));
      }
    } else {
      contactRow.appendChild(document.createTextNode('None'));
    }
    form.appendChild(contactRow);

    var stageSelect = document.createElement('select');
    STAGES.forEach(function (stage) { stageSelect.appendChild(option(stage.label, stage.key)); });
    if (!STAGE_LABELS[deal.stage]) stageSelect.appendChild(option(deal.stage || 'Unknown', deal.stage));
    stageSelect.value = deal.stage || 'new';
    form.appendChild(field('Stage', stageSelect, 'deal-detail-stage'));

    var noteInput = document.createElement('textarea');
    noteInput.rows = 5;
    noteInput.maxLength = 4096;
    noteInput.value = deal.note || '';
    form.appendChild(field('Note', noteInput, 'deal-detail-note'));

    var formError = el('p', 'crm-error');
    formError.setAttribute('role', 'alert');
    form.appendChild(formError);

    var actionsRow = el('div', 'crm-dialog-actions');
    var save = button('Save changes', 'crm-btn crm-btn-primary');
    save.type = 'submit';
    actionsRow.appendChild(save);
    form.appendChild(actionsRow);

    form.addEventListener('submit', function (event) {
      event.preventDefault();
      saveDeal(deal.id, titleInput, stageSelect, noteInput, formError, save);
    });
    article.appendChild(form);

    var dates = el('p', 'crm-deal-dates');
    var created = formatDate(deal.created_at);
    var updated = formatDate(deal.updated_at);
    dates.textContent = (created ? 'Created ' + created : '') +
      (created && updated ? ' \u00b7 ' : '') +
      (updated ? 'Updated ' + updated : '');
    article.appendChild(dates);

    els.detail.replaceChildren(article);
    focusDetailIfNeeded();
  }

  function renderDetail() {
    var detail = state.detail;
    if (!detail) {
      showDetailMessage('Select a person, company or deal to see details.');
      return;
    }
    if (detail.kind === 'person') renderPerson(detail);
    else if (detail.kind === 'company') renderCompany(detail);
    else renderDeal(detail);
  }

  async function saveDeal(id, titleInput, stageInput, noteInput, errorNode, saveButton) {
    var title = titleInput.value.trim();
    var note = noteInput.value.trim();
    if (!title) {
      errorNode.textContent = 'Enter a title.';
      titleInput.focus();
      return;
    }
    var detail = state.detail;
    if (!detail || detail.kind !== 'deal' || detail.entry.id !== id) return;
    var deal = detail.entry;
    var token = state.detailToken;
    errorNode.textContent = '';
    saveButton.disabled = true;

    try {
      var updated = await mutate('/crm/deals/' + encodeURIComponent(id), 'PATCH', {
        revision: deal.revision,
        title: title,
        stage: stageInput.value,
        note: note
      });
      refreshList('deals');
      if (token !== state.detailToken) return;
      if (!state.detail || state.detail.kind !== 'deal' || state.detail.entry.id !== id) return;
      state.detail.entry = updated;
      state.detailError = '';
      renderDetail();
    } catch (err) {
      refreshList('deals');
      if (token !== state.detailToken) return;
      if (err.status === 409) {
        var latest = null;
        try {
          latest = await request('/crm/deals/' + encodeURIComponent(id));
        } catch (reloadErr) { /* keep the stale record on screen */ }
        if (token !== state.detailToken) return;
        if (latest) {
          if (latest.contact_id) await ensurePerson(latest.contact_id);
          if (token !== state.detailToken) return;
          state.detail.entry = latest;
          state.detailError = 'This deal changed while you were editing it. The latest version is shown.';
        } else {
          state.detailError = 'This deal changed while you were editing it. Reload it and try again.';
        }
        renderDetail();
      } else {
        errorNode.textContent = errorMessage(err);
      }
    } finally {
      saveButton.disabled = false;
    }
  }

  async function archiveEntry(kind, entry) {
    var noun = kind === 'person' ? 'person' : 'company';
    if (!window.confirm('Archive this ' + noun + '? Existing deal links stay available.')) return;
    var listKind = kind === 'person' ? 'people' : 'companies';
    var token = state.detailToken;
    var path = kind === 'person' ? '/directory/contacts/' : '/directory/companies/';
    state.detailError = '';

    try {
      var updated = await mutate(path + encodeURIComponent(entry.id), 'DELETE', { revision: entry.revision });
      cacheEntry(listKind, updated);
      refreshList(listKind);
      if (token !== state.detailToken) return;
      if (!state.detail || state.detail.kind !== kind || state.detail.entry.id !== entry.id) return;
      state.detail.entry = updated;
      renderDetail();
    } catch (err) {
      if (token !== state.detailToken) return;
      if (!state.detail || state.detail.kind !== kind || state.detail.entry.id !== entry.id) return;
      if (err.status === 409) {
        try {
          var latest = await request(path + encodeURIComponent(entry.id));
          if (token !== state.detailToken) return;
          if (!state.detail || state.detail.kind !== kind || state.detail.entry.id !== entry.id) return;
          state.detail.entry = latest;
        } catch (reloadErr) { /* keep the stale record on screen */ }
        if (token !== state.detailToken) return;
        if (!state.detail || state.detail.kind !== kind || state.detail.entry.id !== entry.id) return;
        state.detailError = 'This ' + noun + ' changed while you were editing it. The latest version is shown.';
      } else {
        state.detailError = errorMessage(err);
      }
      renderDetail();
    }
  }

  function openDirectoryDialog(kind, entry) {
    state.form = { kind: kind, entry: entry || null };
    state.directoryToken += 1;
    els.directoryForm.reset();
    els.directoryError.textContent = '';
    els.directoryTitle.textContent = (entry ? 'Edit ' : 'New ') + kind;
    els.directorySave.textContent = entry ? 'Save changes' : 'Create ' + kind;
    els.directorySave.disabled = false;
    els.directoryName.value = entry ? entry.name || '' : '';
    els.directoryEmail.value = entry ? entry.email || '' : '';
    els.directoryPhone.value = entry ? entry.phone || '' : '';
    els.directoryCompanyLabel.hidden = kind !== 'person';
    els.directoryCompanyNote.hidden = true;
    els.directoryCompanyNote.textContent = '';

    state.companyOptionToken += 1;
    var companyToken = state.companyOptionToken;
    state.companyOptions = { after: '', hasMore: true, loading: false, loaded: false };
    els.directoryCompanyMore.hidden = true;
    if (kind === 'person') {
      els.directoryCompany.replaceChildren(option('No company', ''));
      els.directorySave.disabled = true;
      var selectedCompany = entry ? entry.company_id || '' : '';
      Promise.all([
        loadCompanyPage(companyToken, true),
        preserveCompanyOption(selectedCompany, companyToken)
      ]).then(function () {
        if (companyToken === state.companyOptionToken) els.directorySave.disabled = false;
      });
    } else {
      els.directoryCompany.replaceChildren(option('No company', ''));
    }

    if (typeof els.directoryDialog.showModal === 'function') {
      els.directoryDialog.showModal();
    } else {
      els.directoryDialog.setAttribute('open', '');
    }
  }

  function selectedCompanyOption(id) {
    return Array.prototype.some.call(els.directoryCompany.options, function (item) {
      return item.value === id;
    });
  }

  function appendCompanyOption(company) {
    if (!company || !company.id || selectedCompanyOption(company.id)) return;
    els.directoryCompany.appendChild(option(
      entryName(company) + (company.archived_at ? ' (archived)' : ''),
      company.id
    ));
  }

  function updateCompanyMore(token) {
    if (token !== state.companyOptionToken) return;
    var options = state.companyOptions;
    els.directoryCompanyMore.hidden = !options.hasMore;
    els.directoryCompanyMore.disabled = options.loading;
    els.directoryCompanyMore.textContent = options.loading ? 'Loading companies...' : 'Load more companies';
  }

  async function loadCompanyPage(token, reset) {
    var options = state.companyOptions;
    if (reset) {
      options.after = '';
      options.hasMore = true;
      options.loaded = false;
      options.loading = false;
    }
    if (options.loading || !options.hasMore) return;
    options.loading = true;
    updateCompanyMore(token);

    try {
      var query = new URLSearchParams({ limit: '100' });
      if (options.after) query.set('after', options.after);
      var data = await request('/directory/companies?' + query.toString());
      if (token !== state.companyOptionToken) return;
      var entries = data && Array.isArray(data.entries) ? data.entries : [];
      entries.forEach(function (company) {
        state.companies.set(company.id, company);
        appendCompanyOption(company);
      });
      if (entries.length) options.after = entries[entries.length - 1].id;
      options.hasMore = entries.length === 100;
      options.loaded = true;
    } catch (err) {
      if (token !== state.companyOptionToken) return;
      els.directoryError.textContent = 'Could not load companies: ' + errorMessage(err);
      options.hasMore = false;
    } finally {
      if (token === state.companyOptionToken) {
        options.loading = false;
        updateCompanyMore(token);
      }
    }
  }

  async function preserveCompanyOption(id, token) {
    if (!id || token !== state.companyOptionToken) return;
    if (selectedCompanyOption(id)) {
      els.directoryCompany.value = id;
      return;
    }
    var company = state.companies.get(id);
    if (!company) company = await ensureCompany(id);
    if (token !== state.companyOptionToken) return;
    if (!selectedCompanyOption(id)) {
      if (company) {
        appendCompanyOption(company);
      } else {
        // Keep the exact ID selectable when its record cannot be read so saving
        // unrelated contact fields does not unlink the person.
        els.directoryCompany.appendChild(option('Current company (unavailable)', id));
      }
    }
    els.directoryCompany.value = id;
    if (company && company.archived_at) {
      els.directoryCompanyNote.textContent = 'The current company is archived. Keep it to preserve the link, or choose another company.';
      els.directoryCompanyNote.hidden = false;
    } else if (!company) {
      els.directoryCompanyNote.textContent = 'The current company could not be loaded. It is kept unless you choose another company.';
      els.directoryCompanyNote.hidden = false;
    }
  }

  async function submitDirectory(event) {
    event.preventDefault();
    var form = state.form;
    if (!form) return;
    var name = els.directoryName.value.trim();
    var email = els.directoryEmail.value.trim();
    var phone = els.directoryPhone.value.trim();
    els.directoryError.textContent = '';
    if (!name) {
      els.directoryError.textContent = 'Enter a name.';
      els.directoryName.focus();
      return;
    }

    var payload = { name: name, email: email, phone: phone };
    if (form.kind === 'person') payload.company_id = els.directoryCompany.value;
    var path = form.kind === 'person' ? '/directory/contacts' : '/directory/companies';
    var kind = form.kind;
    var listKind = kind === 'person' ? 'people' : 'companies';
    var token = state.directoryToken;
    els.directorySave.disabled = true;

    try {
      var entry;
      if (form.entry) {
        payload.revision = form.entry.revision;
        entry = await mutate(path + '/' + encodeURIComponent(form.entry.id), 'PUT', payload);
      } else {
        entry = await mutate(path, 'POST', payload);
      }
      cacheEntry(listKind, entry);
      if (token !== state.directoryToken) {
        refreshList(listKind);
        return;
      }
      els.directoryDialog.close();
      state.form = null;
      refreshList(listKind);
      showEntityInView(kind, listKind, entry.id);
    } catch (err) {
      if (token !== state.directoryToken) {
        refreshList(listKind);
        return;
      }
      if (err.status === 409 && form.entry) {
        var id = form.entry.id;
        var noun = kind === 'person' ? 'person' : 'company';
        els.directoryDialog.close();
        state.form = null;
        refreshList(listKind);
        if (kind === 'person') await openPerson(id);
        else await openCompany(id);
        if (state.detail && state.detail.kind === kind && state.detail.entry.id === id) {
          state.detailError = 'This ' + noun + ' changed while you were editing it. The latest version is shown.';
          renderDetail();
        }
      } else {
        els.directoryError.textContent = errorMessage(err);
      }
    } finally {
      if (token === state.directoryToken) els.directorySave.disabled = false;
    }
  }

  function addContactOption(entry) {
    if (!entry || entry.archived_at) return;
    var found = Array.prototype.some.call(els.dealContact.options, function (item) {
      return item.value === entry.id;
    });
    if (found) return;
    els.dealContact.appendChild(option(entryName(entry), entry.id));
  }

  function openDealDialog(contactID) {
    state.dealToken += 1;
    els.dealForm.reset();
    els.dealError.textContent = '';
    els.dealStage.value = 'new';
    els.dealCreate.disabled = false;
    els.dealContact.replaceChildren(option('Choose a contact', ''));
    els.dealContactMore.hidden = true;
    state.contactOptions = { after: '', hasMore: true, loading: false, loaded: false };
    state.contactTarget = contactID || '';
    state.contactToken += 1;
    var token = state.contactToken;

    if (contactID) {
      ensurePerson(contactID).then(function (entry) {
        if (token !== state.contactToken) return;
        addContactOption(entry);
        if (!els.dealContact.value && entry && !entry.archived_at) {
          els.dealContact.value = entry.id;
        }
      });
    }

    loadContactOptions(true).catch(function () { /* the dialog explains the failure */ });
    if (typeof els.dealDialog.showModal === 'function') {
      els.dealDialog.showModal();
    } else {
      els.dealDialog.setAttribute('open', '');
    }
  }

  async function loadContactOptions(reset) {
    var options = state.contactOptions;
    var token = state.contactToken;
    if (reset) {
      options.after = '';
      options.hasMore = true;
      options.loaded = false;
      options.loading = false;
    }
    if (options.loading || !options.hasMore) return;
    options.loading = true;
    els.dealContactMore.disabled = true;

    try {
      var query = new URLSearchParams({ limit: '100' });
      if (options.after) query.set('after', options.after);
      var data = await request('/directory/contacts?' + query.toString());
      if (token !== state.contactToken) return;
      var entries = data && Array.isArray(data.entries) ? data.entries : [];
      entries.forEach(function (entry) {
        state.people.set(entry.id, entry);
        addContactOption(entry);
      });
      if (entries.length) options.after = entries[entries.length - 1].id;
      options.hasMore = entries.length === 100;
      options.loaded = true;
    } catch (err) {
      if (token !== state.contactToken) return;
      els.dealError.textContent = 'Could not load contacts: ' + errorMessage(err);
      options.hasMore = false;
    } finally {
      if (token === state.contactToken) {
        options.loading = false;
        els.dealContactMore.disabled = false;
        els.dealContactMore.hidden = !options.hasMore;
        if (state.contactTarget && !els.dealContact.value) {
          var found = Array.prototype.some.call(els.dealContact.options, function (item) {
            return item.value === state.contactTarget;
          });
          if (found) els.dealContact.value = state.contactTarget;
        }
      }
    }
  }

  async function createDeal(event) {
    event.preventDefault();
    els.dealError.textContent = '';
    var title = els.dealTitle.value.trim();
    var contactID = els.dealContact.value;
    var stage = els.dealStage.value;
    var note = els.dealNote.value.trim();
    if (!title) {
      els.dealError.textContent = 'Enter a title.';
      els.dealTitle.focus();
      return;
    }
    if (!contactID) {
      els.dealError.textContent = 'Choose a contact.';
      els.dealContact.focus();
      return;
    }

    var payload = { title: title, contact_id: contactID, stage: stage, note: note };
    var identity = requestIdentity('deal-create', payload);
    payload.request_id = identity.id;
    var token = state.dealToken;
    els.dealCreate.disabled = true;

    try {
      var created = await mutate('/crm/deals', 'POST', payload);
      clearIdentity(identity.key);
      if (token !== state.dealToken) {
        refreshList('deals');
        return;
      }
      els.dealDialog.close();
      state.form = null;
      if (created && created.id) {
        showEntityInView('deal', 'deals', created.id);
      } else {
        refreshList('deals');
      }
    } catch (err) {
      if (token !== state.dealToken) return;
      if (err.code === 'request_conflict') clearIdentity(identity.key);
      els.dealError.textContent = errorMessage(err);
    } finally {
      if (token === state.dealToken) els.dealCreate.disabled = false;
    }
  }

  function newEntry() {
    if (state.view === 'people') openDirectoryDialog('person', null);
    else if (state.view === 'companies') openDirectoryDialog('company', null);
    else openDealDialog('');
  }

  function updateNewEntryLabel() {
    if (state.view === 'people') els.newEntry.textContent = 'New person';
    else if (state.view === 'companies') els.newEntry.textContent = 'New company';
    else els.newEntry.textContent = 'New deal';
  }

  function bindTablist(list) {
    if (!list) return;
    list.addEventListener('keydown', function (event) {
      if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft' &&
        event.key !== 'Home' && event.key !== 'End') return;
      var tabs = Array.prototype.slice.call(list.querySelectorAll('[role="tab"]'));
      var index = tabs.indexOf(document.activeElement);
      if (index < 0) return;
      event.preventDefault();
      var next;
      if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = tabs.length - 1;
      else if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
      else next = (index - 1 + tabs.length) % tabs.length;
      tabs[next].focus();
      tabs[next].click();
    });
  }

  function bind() {
    document.querySelectorAll('.crm-tab[data-view]').forEach(function (tab) {
      tab.addEventListener('click', function () { chooseView(tab.dataset.view); });
    });
    document.querySelectorAll('.crm-stage-tabs .crm-tab').forEach(function (tab) {
      tab.addEventListener('click', function () { chooseStage(tab.dataset.stage); });
    });
    bindTablist(document.querySelector('[role="tablist"][aria-label="Customers view"]'));

    els.newEntry.addEventListener('click', newEntry);
    els.loadMore.addEventListener('click', function () { loadList(state.view, false); });

    els.directoryForm.addEventListener('submit', submitDirectory);
    els.directoryCompanyMore.addEventListener('click', function () {
      loadCompanyPage(state.companyOptionToken, false);
    });
    els.directoryCancel.addEventListener('click', function () { els.directoryDialog.close(); });
    els.directoryDialog.addEventListener('close', function () { state.directoryToken += 1; });
    els.directoryDialog.addEventListener('click', function (event) {
      if (event.target === els.directoryDialog) els.directoryDialog.close();
    });

    els.dealForm.addEventListener('submit', createDeal);
    els.dealContactMore.addEventListener('click', function () { loadContactOptions(false); });
    els.dealCancel.addEventListener('click', function () { els.dealDialog.close(); });
    els.dealDialog.addEventListener('close', function () { state.dealToken += 1; });
    els.dealDialog.addEventListener('click', function (event) {
      if (event.target === els.dealDialog) els.dealDialog.close();
    });

    window.addEventListener('popstate', applyRoute);
    window.addEventListener('hashchange', applyRoute);
  }

  bind();
  updateTabs();
  updateNewEntryLabel();
  applyRoute();
})();
