# Cheyenne-chatter
#!/data/data/com.termux/files/usr/bin/bash
# ============================================================
#  Cheyenne Chatter - all-in-one Termux installer
#  Creates a full social app (accounts, feed, photos, likes,
#  comments, follows, profiles, search) + a GitHub-ready repo.
#
#  Run:  bash install-cheyenne-chatter.sh
# ============================================================
set -e

APP="cheyenne-chatter"
DIR="$HOME/$APP"

echo "==> Installing Termux packages..."
pkg update -y
pkg install -y nodejs git openssh

mkdir -p "$DIR"/{src,public,data,uploads}
cd "$DIR"

# ---------------------------------------------------------- package.json
cat > package.json <<'CC_EOF'
{
  "name": "cheyenne-chatter",
  "version": "1.0.0",
  "description": "Cheyenne Chatter - a social network app you can run from your phone.",
  "main": "src/server.js",
  "scripts": {
    "start": "node src/server.js"
  },
  "license": "MIT",
  "dependencies": {
    "bcryptjs": "^2.4.3",
    "express": "^4.19.2",
    "jsonwebtoken": "^9.0.2"
  }
}
CC_EOF

# ---------------------------------------------------------- server
cat > src/server.js <<'CC_EOF'
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const ROOT = path.join(__dirname, '..');
const DATA_DIR = path.join(ROOT, 'data');
const UPLOAD_DIR = path.join(ROOT, 'uploads');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const SECRET_FILE = path.join(DATA_DIR, 'secret.key');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// ---- secret (env var or generated once and stored locally)
let SECRET = process.env.JWT_SECRET;
if (!SECRET) {
  if (fs.existsSync(SECRET_FILE)) SECRET = fs.readFileSync(SECRET_FILE, 'utf8');
  else {
    SECRET = crypto.randomBytes(48).toString('hex');
    fs.writeFileSync(SECRET_FILE, SECRET, { mode: 0o600 });
  }
}

// ---- tiny JSON database (no native modules, works everywhere in Termux)
let db = { users: [], posts: [] };
if (fs.existsSync(DB_FILE)) {
  try { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch (e) { console.error('DB read error', e); }
}
let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    const tmp = DB_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db));
    fs.renameSync(tmp, DB_FILE);
  }, 200);
}
const uid = () => crypto.randomBytes(8).toString('hex');

// ---- helpers
const pubUser = (u) => u && ({
  id: u.id, username: u.username, name: u.name,
  bio: u.bio || '', hometown: u.hometown || '',
  followers: db.users.filter((x) => x.following.includes(u.id)).length,
  following: u.following.length,
  joined: u.createdAt
});
const shortUser = (id) => {
  const u = db.users.find((x) => x.id === id);
  return u ? { id: u.id, username: u.username, name: u.name } : { id, username: 'deleted', name: 'Deleted user' };
};
const pubPost = (p, me) => ({
  id: p.id, author: shortUser(p.userId), text: p.text, image: p.image || null,
  createdAt: p.createdAt, likes: p.likes.length, liked: p.likes.includes(me.id),
  comments: p.comments.map((c) => ({ id: c.id, author: shortUser(c.userId), text: c.text, createdAt: c.createdAt }))
});
const clean = (s, max) => String(s || '').replace(/\u0000/g, '').trim().slice(0, max);

// ---- simple in-memory rate limit for auth routes
const hits = new Map();
function limit(max, windowMs) {
  return (req, res, next) => {
    const key = req.ip + req.path;
    const now = Date.now();
    const arr = (hits.get(key) || []).filter((t) => now - t < windowMs);
    if (arr.length >= max) return res.status(429).json({ error: 'Too many attempts. Try again soon.' });
    arr.push(now); hits.set(key, arr); next();
  };
}

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const t = h.startsWith('Bearer ') ? h.slice(7) : null;
  try {
    const p = jwt.verify(t, SECRET);
    const u = db.users.find((x) => x.id === p.id);
    if (!u) throw new Error('no user');
    req.user = u; next();
  } catch (e) { res.status(401).json({ error: 'Please log in.' }); }
}

// ---- app
const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '6mb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  next();
});
app.use('/uploads', express.static(UPLOAD_DIR, { maxAge: '7d' }));
app.use(express.static(path.join(ROOT, 'public')));

// -- auth
app.post('/api/register', limit(10, 60 * 60 * 1000), (req, res) => {
  const username = clean(req.body.username, 20).toLowerCase();
  const name = clean(req.body.name, 40);
  const hometown = clean(req.body.hometown, 60);
  const password = String(req.body.password || '');
  if (!/^[a-z0-9_]{3,20}$/.test(username)) return res.status(400).json({ error: 'Username: 3-20 letters, numbers or underscores.' });
  if (!name) return res.status(400).json({ error: 'Please enter your name.' });
  if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  if (db.users.some((u) => u.username === username)) return res.status(409).json({ error: 'That username is taken.' });
  const user = { id: uid(), username, name, hometown, bio: '', passwordHash: bcrypt.hashSync(password, 10), following: [], createdAt: Date.now() };
  db.users.push(user); save();
  res.json({ token: jwt.sign({ id: user.id }, SECRET, { expiresIn: '30d' }), user: pubUser(user) });
});

app.post('/api/login', limit(20, 15 * 60 * 1000), (req, res) => {
  const username = clean(req.body.username, 20).toLowerCase();
  const u = db.users.find((x) => x.username === username);
  if (!u || !bcrypt.compareSync(String(req.body.password || ''), u.passwordHash))
    return res.status(401).json({ error: 'Wrong username or password.' });
  res.json({ token: jwt.sign({ id: u.id }, SECRET, { expiresIn: '30d' }), user: pubUser(u) });
});

app.get('/api/me', auth, (req, res) => res.json(pubUser(req.user)));

app.put('/api/me', auth, (req, res) => {
  req.user.name = clean(req.body.name, 40) || req.user.name;
  req.user.bio = clean(req.body.bio, 200);
  req.user.hometown = clean(req.body.hometown, 60);
  save(); res.json(pubUser(req.user));
});

// -- feed & posts
app.get('/api/feed', auth, (req, res) => {
  const all = req.query.scope === 'all';
  const ids = new Set([req.user.id, ...req.user.following]);
  const posts = db.posts.filter((p) => all || ids.has(p.userId))
    .sort((a, b) => b.createdAt - a.createdAt).slice(0, 100)
    .map((p) => pubPost(p, req.user));
  res.json(posts);
});

app.post('/api/posts', auth, limit(60, 60 * 60 * 1000), (req, res) => {
  const text = clean(req.body.text, 2000);
  let image = null;
  if (req.body.image) {
    const m = /^data:image\/(png|jpeg|webp|gif);base64,([A-Za-z0-9+/=]+)$/.exec(req.body.image);
    if (!m) return res.status(400).json({ error: 'Unsupported image.' });
    const buf = Buffer.from(m[2], 'base64');
    if (buf.length > 4 * 1024 * 1024) return res.status(400).json({ error: 'Image too large (max 4 MB).' });
    const ext = m[1] === 'jpeg' ? 'jpg' : m[1];
    const file = uid() + '.' + ext;
    fs.writeFileSync(path.join(UPLOAD_DIR, file), buf);
    image = '/uploads/' + file;
  }
  if (!text && !image) return res.status(400).json({ error: 'Write something or add a photo.' });
  const post = { id: uid(), userId: req.user.id, text, image, createdAt: Date.now(), likes: [], comments: [] };
  db.posts.push(post); save();
  res.json(pubPost(post, req.user));
});

app.delete('/api/posts/:id', auth, (req, res) => {
  const i = db.posts.findIndex((p) => p.id === req.params.id && p.userId === req.user.id);
  if (i < 0) return res.status(404).json({ error: 'Post not found.' });
  const [p] = db.posts.splice(i, 1);
  if (p.image) fs.unlink(path.join(ROOT, p.image), () => {});
  save(); res.json({ ok: true });
});

app.post('/api/posts/:id/like', auth, (req, res) => {
  const p = db.posts.find((x) => x.id === req.params.id);
  if (!p) return res.status(404).json({ error: 'Post not found.' });
  const i = p.likes.indexOf(req.user.id);
  if (i >= 0) p.likes.splice(i, 1); else p.likes.push(req.user.id);
  save(); res.json(pubPost(p, req.user));
});

app.post('/api/posts/:id/comments', auth, limit(120, 60 * 60 * 1000), (req, res) => {
  const p = db.posts.find((x) => x.id === req.params.id);
  const text = clean(req.body.text, 500);
  if (!p) return res.status(404).json({ error: 'Post not found.' });
  if (!text) return res.status(400).json({ error: 'Comment is empty.' });
  p.comments.push({ id: uid(), userId: req.user.id, text, createdAt: Date.now() });
  save(); res.json(pubPost(p, req.user));
});

// -- people
app.get('/api/users/:username', auth, (req, res) => {
  const u = db.users.find((x) => x.username === req.params.username.toLowerCase());
  if (!u) return res.status(404).json({ error: 'User not found.' });
  const posts = db.posts.filter((p) => p.userId === u.id).sort((a, b) => b.createdAt - a.createdAt).map((p) => pubPost(p, req.user));
  res.json({ user: pubUser(u), isMe: u.id === req.user.id, isFollowing: req.user.following.includes(u.id), posts });
});

app.post('/api/users/:username/follow', auth, (req, res) => {
  const u = db.users.find((x) => x.username === req.params.username.toLowerCase());
  if (!u || u.id === req.user.id) return res.status(400).json({ error: 'Cannot follow that user.' });
  const i = req.user.following.indexOf(u.id);
  if (i >= 0) req.user.following.splice(i, 1); else req.user.following.push(u.id);
  save(); res.json({ isFollowing: i < 0, user: pubUser(u) });
});

app.get('/api/search', auth, (req, res) => {
  const q = clean(req.query.q, 40).toLowerCase();
  if (!q) return res.json([]);
  res.json(db.users.filter((u) => u.username.includes(q) || u.name.toLowerCase().includes(q) || (u.hometown || '').toLowerCase().includes(q))
    .slice(0, 30).map(pubUser));
});

app.use('/api', (req, res) => res.status(404).json({ error: 'Not found.' }));

app.listen(PORT, '0.0.0.0', () => {
  console.log('\n  Cheyenne Chatter is running!');
  console.log('  Open on this phone:  http://localhost:' + PORT + '\n');
});
CC_EOF

# ---------------------------------------------------------- frontend: HTML
cat > public/index.html <<'CC_EOF'
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#c2410c">
  <title>Cheyenne Chatter</title>
  <link rel="stylesheet" href="style.css">
</head>
<body>
  <div id="app"></div>
  <script src="app.js"></script>
</body>
</html>
CC_EOF

# ---------------------------------------------------------- frontend: CSS
cat > public/style.css <<'CC_EOF'
:root {
  --bg: #fbf5ef; --card: #ffffff; --ink: #2b1d14; --muted: #7b6a5d;
  --brand: #c2410c; --brand-dark: #9a3412; --line: #ecdfd2; --accent: #0f766e;
}
@media (prefers-color-scheme: dark) {
  :root { --bg: #17110d; --card: #241a14; --ink: #f5e9de; --muted: #b3a090; --line: #3a2b20; }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 16px/1.45 system-ui, sans-serif; }
.wrap { max-width: 640px; margin: 0 auto; padding: 12px 12px 90px; }
header.top { position: sticky; top: 0; z-index: 5; background: var(--brand); color: #fff; }
header.top .in { max-width: 640px; margin: 0 auto; padding: 10px 14px; display: flex; align-items: center; justify-content: space-between; }
header.top h1 { margin: 0; font-size: 20px; letter-spacing: .3px; }
header.top button { background: transparent; color: #fff; border: 1px solid #ffffff88; border-radius: 8px; padding: 4px 10px; }
nav.bottom { position: fixed; bottom: 0; left: 0; right: 0; background: var(--card); border-top: 1px solid var(--line); display: flex; justify-content: space-around; }
nav.bottom a { flex: 1; text-align: center; padding: 12px 0; color: var(--muted); text-decoration: none; font-weight: 600; }
nav.bottom a.on { color: var(--brand); }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 14px; margin: 12px 0; }
.auth { max-width: 400px; margin: 40px auto; padding: 0 16px; }
.auth h1 { color: var(--brand); text-align: center; margin-bottom: 4px; }
.auth p.sub { text-align: center; color: var(--muted); margin-top: 0; }
input, textarea { width: 100%; padding: 11px; margin: 6px 0; border: 1px solid var(--line); border-radius: 10px; background: var(--bg); color: var(--ink); font: inherit; }
textarea { resize: vertical; min-height: 70px; }
button.primary, label.btn { display: inline-block; background: var(--brand); color: #fff; border: 0; border-radius: 10px; padding: 10px 16px; font-weight: 600; cursor: pointer; }
button.primary:active { background: var(--brand-dark); }
button.primary.full { width: 100%; margin-top: 6px; }
button.ghost { background: transparent; border: 1px solid var(--line); color: var(--ink); border-radius: 10px; padding: 8px 12px; }
button.link { background: none; border: 0; color: var(--accent); padding: 0; font: inherit; cursor: pointer; }
.err { color: #b91c1c; min-height: 1.2em; font-size: 14px; }
.row { display: flex; gap: 8px; align-items: center; }
.row.between { justify-content: space-between; }
.avatar { width: 40px; height: 40px; border-radius: 50%; background: var(--brand); color: #fff; display: grid; place-items: center; font-weight: 700; flex: none; }
.avatar.big { width: 72px; height: 72px; font-size: 28px; }
.meta { font-size: 13px; color: var(--muted); }
.name { font-weight: 700; cursor: pointer; }
.post-text { white-space: pre-wrap; word-wrap: break-word; margin: 10px 0; }
.post-img { width: 100%; border-radius: 10px; margin-top: 6px; }
.actions { display: flex; gap: 16px; border-top: 1px solid var(--line); padding-top: 8px; margin-top: 8px; }
.actions button { background: none; border: 0; color: var(--muted); font: inherit; cursor: pointer; padding: 4px 0; }
.actions button.liked { color: var(--brand); font-weight: 700; }
.comment { background: var(--bg); border-radius: 10px; padding: 8px 10px; margin: 6px 0; font-size: 15px; }
.tabs { display: flex; gap: 8px; margin: 8px 0; }
.tabs button { flex: 1; }
.tabs button.on { background: var(--brand); color: #fff; border-color: var(--brand); }
.preview { max-width: 100%; border-radius: 10px; margin-top: 6px; }
CC_EOF

# ---------------------------------------------------------- frontend: JS
cat > public/app.js <<'CC_EOF'
(() => {
  const root = document.getElementById('app');
  let token = localStorage.getItem('cc_token');
  let me = null;

  // ---------- helpers
  function h(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === 'class') e.className = v;
      else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v);
    }
    for (const k of kids.flat()) { if (k == null || k === false) continue; e.append(k.nodeType ? k : document.createTextNode(k)); }
    return e;
  }
  async function api(path, opts = {}) {
    const res = await fetch('/api' + path, {
      method: opts.method || 'GET',
      headers: Object.assign({ 'Content-Type': 'application/json' }, token ? { Authorization: 'Bearer ' + token } : {}),
      body: opts.body ? JSON.stringify(opts.body) : undefined
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && token) { logout(); throw new Error('Session expired.'); }
    if (!res.ok) throw new Error(data.error || 'Something went wrong.');
    return data;
  }
  function ago(ts) {
    const s = Math.floor((Date.now() - ts) / 1000);
    if (s < 60) return 'just now';
    if (s < 3600) return Math.floor(s / 60) + 'm';
    if (s < 86400) return Math.floor(s / 3600) + 'h';
    return new Date(ts).toLocaleDateString();
  }
  const avatar = (u, big) => h('div', { class: 'avatar' + (big ? ' big' : '') }, (u.name || '?').charAt(0).toUpperCase());
  const go = (hash) => { location.hash = hash; };
  function logout() { token = null; me = null; localStorage.removeItem('cc_token'); render(); }
  function fileToDataURL(file) {
    return new Promise((ok, no) => { const r = new FileReader(); r.onload = () => ok(r.result); r.onerror = no; r.readAsDataURL(file); });
  }
  // shrink big photos so uploads are quick on mobile data
  async function shrink(file) {
    const url = await fileToDataURL(file);
    if (file.type === 'image/gif') return url;
    const img = await new Promise((ok, no) => { const i = new Image(); i.onload = () => ok(i); i.onerror = no; i.src = url; });
    const max = 1280, sc = Math.min(1, max / Math.max(img.width, img.height));
    const c = document.createElement('canvas');
    c.width = Math.round(img.width * sc); c.height = Math.round(img.height * sc);
    c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
    return c.toDataURL('image/jpeg', 0.82);
  }

  // ---------- auth screen
  function authView() {
    let mode = 'login';
    const box = h('div', { class: 'auth' });
    function draw() {
      const err = h('div', { class: 'err' });
      const f = {};
      const field = (k, ph, type) => (f[k] = h('input', { placeholder: ph, type: type || 'text', autocomplete: 'off', autocapitalize: 'off' }));
      const submit = async () => {
        err.textContent = '';
        try {
          const body = mode === 'login'
            ? { username: f.username.value, password: f.password.value }
            : { username: f.username.value, password: f.password.value, name: f.name.value, hometown: f.hometown.value };
          const r = await api('/' + mode, { method: 'POST', body });
          token = r.token; localStorage.setItem('cc_token', token); me = r.user; go('#/'); render();
        } catch (e) { err.textContent = e.message; }
      };
      box.replaceChildren(
        h('h1', {}, 'Cheyenne Chatter'),
        h('p', { class: 'sub' }, 'Where the conversation lives.'),
        h('div', { class: 'card' },
          mode === 'register' && field('name', 'Your name'),
          field('username', 'Username'),
          mode === 'register' && field('hometown', 'Where are you from?'),
          field('password', 'Password (8+ characters)', 'password'),
          err,
          h('button', { class: 'primary full', onclick: submit }, mode === 'login' ? 'Log in' : 'Create account'),
          h('p', { class: 'meta', style: 'text-align:center' },
            mode === 'login' ? 'New here? ' : 'Have an account? ',
            h('button', { class: 'link', onclick: () => { mode = mode === 'login' ? 'register' : 'login'; draw(); } },
              mode === 'login' ? 'Sign up' : 'Log in')))
      );
    }
    draw();
    return box;
  }

  // ---------- post card
  function postCard(p, refresh) {
    const card = h('div', { class: 'card' });
    function draw(post) {
      p = post;
      const cList = h('div', {});
      const cBox = h('div', { style: 'display:none' });
      const cInput = h('input', { placeholder: 'Write a comment...', maxlength: '500' });
      const sendC = async () => {
        if (!cInput.value.trim()) return;
        try { draw(await api('/posts/' + p.id + '/comments', { method: 'POST', body: { text: cInput.value } })); showC(); }
        catch (e) { alert(e.message); }
      };
      p.comments.forEach((c) => cList.append(h('div', { class: 'comment' },
        h('span', { class: 'name', onclick: () => go('#/u/' + c.author.username) }, c.author.name), ' ', c.text)));
      cBox.append(cList, h('div', { class: 'row' }, cInput, h('button', { class: 'primary', onclick: sendC }, 'Send')));
      const showC = () => { cBox.style.display = 'block'; };
      card.replaceChildren(
        h('div', { class: 'row' }, avatar(p.author),
          h('div', { style: 'flex:1' },
            h('div', { class: 'name', onclick: () => go('#/u/' + p.author.username) }, p.author.name),
            h('div', { class: 'meta' }, '@' + p.author.username + ' · ' + ago(p.createdAt))),
          p.author.id === me.id && h('button', { class: 'link', onclick: async () => {
            if (!confirm('Delete this post?')) return;
            await api('/posts/' + p.id, { method: 'DELETE' }); refresh();
          } }, 'Delete')),
        p.text && h('div', { class: 'post-text' }, p.text),
        p.image && h('img', { class: 'post-img', src: p.image, loading: 'lazy', alt: 'Post photo' }),
        h('div', { class: 'actions' },
          h('button', { class: p.liked ? 'liked' : '', onclick: async () => draw(await api('/posts/' + p.id + '/like', { method: 'POST' })) },
            (p.liked ? '♥ ' : '♡ ') + p.likes),
          h('button', { onclick: () => { cBox.style.display = cBox.style.display === 'none' ? 'block' : 'none'; } },
            '💬 ' + p.comments.length)),
        cBox);
    }
    draw(p);
    return card;
  }

  // ---------- composer
  function composer(onPosted) {
    let image = null;
    const ta = h('textarea', { placeholder: "What's on your mind, " + me.name.split(' ')[0] + '?', maxlength: '2000' });
    const prev = h('div', {});
    const err = h('div', { class: 'err' });
    const pick = h('input', { type: 'file', accept: 'image/*', style: 'display:none', onchange: async (e) => {
      const f = e.target.files[0]; if (!f) return;
      try { image = await shrink(f); prev.replaceChildren(h('img', { class: 'preview', src: image })); }
      catch (x) { err.textContent = 'Could not read that image.'; }
    } });
    return h('div', { class: 'card' }, ta, prev, err,
      h('div', { class: 'row between' },
        h('label', { class: 'btn', style: 'background:var(--accent)' }, '📷 Photo', pick),
        h('button', { class: 'primary', onclick: async () => {
          err.textContent = '';
          try { await api('/posts', { method: 'POST', body: { text: ta.value, image } }); onPosted(); }
          catch (e) { err.textContent = e.message; }
        } }, 'Post')));
  }

  // ---------- views
  let feedScope = 'following';
  async function feedView() {
    const wrap = h('div', {});
    const list = h('div', {});
    async function load() {
      list.replaceChildren(h('p', { class: 'meta' }, 'Loading...'));
      try {
        const posts = await api('/feed?scope=' + (feedScope === 'all' ? 'all' : 'following'));
        list.replaceChildren(...(posts.length ? posts.map((p) => postCard(p, load))
          : [h('div', { class: 'card meta' }, feedScope === 'all' ? 'No posts yet. Be the first!' : 'Nothing here yet. Follow people from Search, or switch to Everyone.')]));
      } catch (e) { list.replaceChildren(h('p', { class: 'err' }, e.message)); }
    }
    const tab = (id, label) => h('button', { class: 'ghost' + (feedScope === id ? ' on' : ''), onclick: () => { feedScope = id; render(); } }, label);
    wrap.append(composer(() => { render(); }), h('div', { class: 'tabs' }, tab('following', 'Following'), tab('all', 'Everyone')), list);
    load();
    return wrap;
  }

  async function profileView(username) {
    const wrap = h('div', {});
    try {
      const d = await api('/users/' + encodeURIComponent(username));
      const u = d.user;
      const followBtn = !d.isMe && h('button', { class: 'primary', onclick: async () => { await api('/users/' + u.username + '/follow', { method: 'POST' }); render(); } },
        d.isFollowing ? 'Following ✓' : 'Follow');
      const editBtn = d.isMe && h('button', { class: 'ghost', onclick: async () => {
        const bio = prompt('Your bio:', u.bio); if (bio === null) return;
        const hometown = prompt('Where are you from?', u.hometown); if (hometown === null) return;
        await api('/me', { method: 'PUT', body: { name: u.name, bio, hometown } }); render();
      } }, 'Edit profile');
      wrap.append(h('div', { class: 'card' },
        h('div', { class: 'row' }, avatar(u, true),
          h('div', { style: 'flex:1' }, h('div', { class: 'name' }, u.name), h('div', { class: 'meta' }, '@' + u.username),
            u.hometown && h('div', { class: 'meta' }, '📍 ' + u.hometown))),
        u.bio && h('p', {}, u.bio),
        h('div', { class: 'meta' }, u.followers + ' followers · ' + u.following + ' following'),
        h('div', { style: 'margin-top:10px' }, followBtn, editBtn)));
      wrap.append(...d.posts.map((p) => postCard(p, render)));
      if (!d.posts.length) wrap.append(h('div', { class: 'card meta' }, 'No posts yet.'));
    } catch (e) { wrap.append(h('p', { class: 'err' }, e.message)); }
    return wrap;
  }

  function searchView() {
    const out = h('div', {});
    const inp = h('input', { placeholder: 'Search people by name, username or hometown...' });
    let t;
    inp.addEventListener('input', () => {
      clearTimeout(t);
      t = setTimeout(async () => {
        if (!inp.value.trim()) return out.replaceChildren();
        const r = await api('/search?q=' + encodeURIComponent(inp.value)).catch(() => []);
        out.replaceChildren(...(r.length ? r.map((u) => h('div', { class: 'card row', onclick: () => go('#/u/' + u.username), style: 'cursor:pointer' },
          avatar(u), h('div', {}, h('div', { class: 'name' }, u.name), h('div', { class: 'meta' }, '@' + u.username + (u.hometown ? ' · ' + u.hometown : ''))))) : [h('p', { class: 'meta' }, 'No one found.')]));
      }, 250);
    });
    return h('div', {}, inp, out);
  }

  // ---------- shell + router
  async function render() {
    if (!token) { root.replaceChildren(authView()); return; }
    if (!me) { try { me = await api('/me'); } catch (e) { return; } }
    const hash = location.hash || '#/';
    let view;
    if (hash.startsWith('#/u/')) view = await profileView(decodeURIComponent(hash.slice(4)));
    else if (hash === '#/search') view = searchView();
    else view = await feedView();
    const link = (href, label) => h('a', { href, class: hash === href || (href === '#/' && !hash.startsWith('#/s') && !hash.startsWith('#/u/')) ? 'on' : '' }, label);
    root.replaceChildren(
      h('header', { class: 'top' }, h('div', { class: 'in' }, h('h1', {}, 'Cheyenne Chatter'), h('button', { onclick: logout }, 'Log out'))),
      h('div', { class: 'wrap' }, view),
      h('nav', { class: 'bottom' }, link('#/', '🏠 Home'), link('#/search', '🔍 Search'), link('#/u/' + me.username, '👤 Me')));
  }
  window.addEventListener('hashchange', render);
  render();
})();
CC_EOF

# ---------------------------------------------------------- repo files
cat > .gitignore <<'CC_EOF'
node_modules/
data/
uploads/*
!uploads/.gitkeep
.env
*.log
CC_EOF
touch uploads/.gitkeep

cat > LICENSE <<'CC_EOF'
MIT License

Copyright (c) 2026 Cheyenne Chatter

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
CC_EOF

cat > README.md <<'CC_EOF'
# Cheyenne Chatter

A Facebook-style social app: accounts, news feed, photo posts, likes, comments,
follows, profiles and people search. Runs on Node.js (including Termux on Android).

## Run (Termux or any machine with Node 18+)

    npm install
    npm start

Open http://localhost:3000

## Settings (optional environment variables)

- `PORT` - port to listen on (default 3000)
- `JWT_SECRET` - login-token secret (auto-generated into `data/secret.key` if unset)

## Notes

- Data is stored in `data/db.json`; photos go to `uploads/`. Both are git-ignored.
- To expose it beyond your phone, put it behind HTTPS (e.g. a reverse proxy or tunnel).
CC_EOF

cat > start.sh <<'CC_EOF'
#!/data/data/com.termux/files/usr/bin/bash
cd "$(dirname "$0")"
command -v termux-wake-lock >/dev/null && termux-wake-lock
npm start
CC_EOF
chmod +x start.sh

cat > push-to-github.sh <<'CC_EOF'
#!/data/data/com.termux/files/usr/bin/bash
# Usage: bash push-to-github.sh https://github.com/YOUR_USER/cheyenne-chatter.git
set -e
cd "$(dirname "$0")"
[ -z "$1" ] && { echo "Usage: bash push-to-github.sh <github-repo-url>"; exit 1; }
git config user.name  >/dev/null || { read -p "Git name: " n;  git config --global user.name  "$n"; }
git config user.email >/dev/null || { read -p "Git email: " e; git config --global user.email "$e"; }
git remote remove origin 2>/dev/null || true
git remote add origin "$1"
git branch -M main
git push -u origin main
echo "Pushed! (Use a GitHub personal access token as the password.)"
CC_EOF
chmod +x push-to-github.sh

# ---------------------------------------------------------- install + git
echo "==> Installing dependencies..."
npm install --no-audit --no-fund

if [ ! -d .git ]; then
  git init -q
  git config user.name  >/dev/null 2>&1 || git config user.name  "Cheyenne Chatter"
  git config user.email >/dev/null 2>&1 || git config user.email "you@example.com"
  git add -A
  git commit -q -m "Initial commit: Cheyenne Chatter"
fi

echo
echo "============================================================"
echo " Cheyenne Chatter is installed in: $DIR"
echo
echo " Start it:      cd $APP && ./start.sh"
echo " Then open:     http://localhost:3000"
echo
echo " Put on GitHub: create an empty repo on github.com, then"
echo "   bash push-to-github.sh https://github.com/YOU/$APP.git"
echo "============================================================"
