(() => {
  let expiryTimer;
  let revealGeneration = 0;
  const resultNode = () => document.getElementById('secret-reveal-result');
  function clearReveal(message = '') {
    revealGeneration++;
    clearInterval(expiryTimer);
    const node = resultNode();
    if (node) node.replaceChildren();
    if (node && message) {
      const status = document.createElement('p');
      status.className = 'muted';
      status.textContent = message;
      node.append(status);
    }
  }
  function countdown(until, status) {
    const tick = () => {
      const seconds = Math.max(0, Math.ceil((until - Date.now()) / 1000));
      if (!seconds) { clearReveal('Value hidden. Request it again when needed.'); return false; }
      status.textContent = `Hidden in ${seconds}s.`;
      return true;
    };
    if (tick()) expiryTimer = setInterval(tick, 1000);
  }
  document.addEventListener('submit', async event => {
    const form = event.target;
    if (!form.matches('.secret-reveal-form')) return;
    event.preventDefault();
    clearReveal();
    const generation = revealGeneration;
    const node = resultNode();
    const button = form.querySelector('button');
    button.disabled = true;
    try {
      const response = await fetch(form.action, {
        method: 'POST', body: new URLSearchParams(new FormData(form)),
        credentials: 'same-origin', cache: 'no-store',
        headers: { Accept: 'application/json' }
      });
      if (generation !== revealGeneration || document.hidden) return;
      if (response.redirected) { window.location.assign('/login?next=%2Fsecrets'); return; }
      if (!response.ok) {
        const error = document.createElement('p');
        error.className = 'alert alert-error';
        error.textContent = response.status === 403 ? 'Session or CSRF validation failed. Sign in again.' : 'Could not request the value. Refresh metadata and retry.';
        node.append(error);
        return;
      }
      const data = await response.json();
      if (generation !== revealGeneration || document.hidden) return;
      const value = data.kind === 'totp' ? data.code : data.value;
      if (typeof value !== 'string' || !['view', 'copy'].includes(data.purpose)) throw new Error('invalid response');
      const output = document.createElement('pre');
      output.className = 'code-block secret-plaintext';
      output.textContent = value;
      node.append(output);
      const notice = document.createElement('p');
      notice.className = 'muted';
      if (data.purpose === 'copy') {
        try { await navigator.clipboard.writeText(value); notice.textContent = 'Copied to clipboard.'; }
        catch { notice.textContent = 'Clipboard is unavailable. Select and copy the displayed value.'; }
      } else { notice.textContent = data.kind === 'totp' ? 'Current TOTP code.' : 'Secret shown.'; }
      node.append(notice);
      const status = document.createElement('p');
      status.className = 'muted secret-reveal-status';
      node.append(status);
      countdown(data.valid_until ? Date.parse(data.valid_until) : Date.now() + 60000, status);
    } catch {
      if (generation === revealGeneration && !document.hidden) clearReveal('Could not request the value. Refresh metadata and retry.');
    } finally { button.disabled = false; }
  });
  document.addEventListener('htmx:beforeSwap', event => {
    if (['secret-feedback', 'secret-import-result', 'secret-results'].includes(event.detail.target.id)) {
      event.detail.shouldSwap = true;
      event.detail.isError = false;
    }
  });
  window.addEventListener('pagehide', () => clearReveal());
  document.addEventListener('visibilitychange', () => { if (document.hidden) clearReveal('Value hidden.'); });
  const initial = document.querySelector('.secret-plaintext');
  if (initial) countdown(initial.dataset.validUntil ? Date.parse(initial.dataset.validUntil) : Date.now() + 60000, document.querySelector('.secret-reveal-status'));
})();
