// Workspace data adapter. Load before the Customers screen.
// Paths start with "/" and are relative to the workspace data service.
// Callers own request IDs, revisions and pagination.
(function () {
  'use strict';

  var base = '/__easley/blocks/v1';
  var unavailable = 'Workspace data is unavailable here. Open the private app on Easley and sign in, or provide a compatible data service.';

  function failure(message, code, status) {
    var error = new Error(message);
    error.code = code;
    error.status = status;
    return error;
  }

  async function request(path, options) {
    if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//') || path.includes('#')) {
      throw failure('Use a workspace data path beginning with one "/" and no fragment.', 'invalid_path', 0);
    }

    options = options || {};
    var method = (options.method || 'GET').toUpperCase();
    var init = { method: method, headers: { Accept: 'application/json' }, credentials: 'same-origin' };
    if (options.body !== undefined) {
      if (method === 'GET' || method === 'HEAD') {
        throw failure('A read request cannot send a body.', 'invalid_body', 0);
      }
      try {
        init.body = JSON.stringify(options.body);
      } catch (err) {
        throw failure('The data request body must be a JSON value.', 'invalid_body', 0);
      }
      if (init.body === undefined) {
        throw failure('The data request body must be a JSON value.', 'invalid_body', 0);
      }
      init.headers['Content-Type'] = 'application/json';
    }

    var response;
    var text;
    try {
      response = await fetch(base + path, init);
      text = await response.text();
    } catch (err) {
      throw failure(unavailable, 'data_service_unavailable', response ? response.status : 0);
    }
    if (response.ok && !text) return null;

    var data;
    try {
      data = JSON.parse(text);
    } catch (err) {
      throw failure(unavailable, 'data_service_unavailable', response.status);
    }
    if (!response.ok) {
      var problem = data && data.error;
      var message = typeof problem === 'string' ? problem : problem && problem.message;
      throw failure(message || 'Workspace data request failed (HTTP ' + response.status + ').',
        (problem && problem.code) || 'http_' + response.status, response.status);
    }
    return data;
  }

  window.workspaceAPI = { request: request };
})();
