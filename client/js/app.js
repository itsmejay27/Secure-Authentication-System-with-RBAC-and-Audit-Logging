/* app.js – shared utilities loaded on every page */

const API = {
  async get(url) {
    const r = await fetch(url, { credentials: 'include' });
    return r.json();
  },
  async post(url, data) {
    const r = await fetch(url, {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    return r.json();
  },
  async put(url, data) {
    const r = await fetch(url, {
      method: 'PUT', credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    return r.json();
  },
  async delete(url, data) {
    const r = await fetch(url, {
      method: 'DELETE', credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    return r.json();
  },
};

function showAlert(el, msg, type = 'error') {
  el.className = `alert alert-${type} show`;
  if (Array.isArray(msg)) {
    el.innerHTML = '<ul>' + msg.map(m => `<li>${m}</li>`).join('') + '</ul>';
  } else {
    el.textContent = msg;
  }
  setTimeout(() => el.classList.remove('show'), 6000);
}

function setLoading(btn, loading) {
  if (loading) {
    btn.dataset.orig = btn.innerHTML;
    btn.innerHTML = '<span class="spinner"></span>';
    btn.disabled = true;
  } else {
    btn.innerHTML = btn.dataset.orig || btn.innerHTML;
    btn.disabled = false;
  }
}

function initials(name) {
  if (!name) return '?';
  return name.trim().split(/\s+/).map(p => p[0]).slice(0, 2).join('').toUpperCase();
}

function formatDate(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleString();
}

function formatDateOnly(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleDateString(undefined, { year:'numeric', month:'short', day:'numeric' });
}

// Guard: redirect if not logged in
async function requireLogin(adminOnly = false) {
  const data = await API.get('/api/auth/me').catch(() => null);
  if (!data || !data.user) {
    window.location.href = '/';
    return null;
  }
  if (adminOnly && data.user.role !== 'admin') {
    window.location.href = '/dashboard';
    return null;
  }
  return data.user;
}

// Guard: redirect if already logged in
async function requireGuest() {
  const data = await API.get('/api/auth/me').catch(() => null);
  if (data && data.user) {
    window.location.href = data.user.role === 'admin' ? '/admin' : '/dashboard';
  }
}

async function logout() {
  const data = await API.post('/api/auth/logout', {});
  if (data.message) window.location.href = '/';
}

// Populate sidebar user info
function fillSidebar(user) {
  const av = document.getElementById('sidebar-avatar');
  const nm = document.getElementById('sidebar-name');
  const rl = document.getElementById('sidebar-role');
  if (av) av.textContent = initials(user.name);
  if (nm) nm.textContent = user.name;
  if (rl) {
    rl.textContent = user.role.toUpperCase();
    rl.className   = `badge badge-${user.role}`;
  }
}
