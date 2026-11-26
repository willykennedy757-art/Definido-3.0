'use strict';
require('dotenv').config();
const express = require('express');
const http = require('http');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { WebSocketServer } = require('ws');

const app = express();
const server = http.createServer(app);
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error('ERRO: defina JWT_SECRET com pelo menos 32 caracteres.');
  process.exit(1);
}
const dbPath = process.env.DATABASE_PATH || './data/mirafriends.sqlite';
fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
const db = new Database(dbPath);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
 username TEXT NOT NULL, bio TEXT DEFAULT '', avatar_url TEXT DEFAULT '', role TEXT NOT NULL DEFAULT 'user',
 suspended INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS posts (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
 body TEXT NOT NULL, media_url TEXT DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS reports (
 id INTEGER PRIMARY KEY AUTOINCREMENT, reporter_id INTEGER NOT NULL REFERENCES users(id),
 target_type TEXT NOT NULL, target_id INTEGER, submitted_content TEXT DEFAULT '', reason TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending', reviewed_by INTEGER, review_note TEXT DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS audit_logs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER, action TEXT NOT NULL, target TEXT DEFAULT '',
 details TEXT DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

const roles = ['owner', 'admin', 'moderator', 'analyst', 'user'];
const adminEmail = process.env.ADMIN_EMAIL;
const adminPassword = process.env.ADMIN_PASSWORD;
if (adminEmail && adminPassword) {
  const existing = db.prepare('SELECT id, role FROM users WHERE email = ?').get(adminEmail.toLowerCase());
  if (!existing) {
    const hash = bcrypt.hashSync(adminPassword, 12);
    db.prepare('INSERT INTO users (email,password_hash,username,role) VALUES (?,?,?,?)')
      .run(adminEmail.toLowerCase(), hash, 'Administrador', 'owner');
    console.log('Conta owner inicial criada.');
  } else if (existing.role !== 'owner') {
    db.prepare("UPDATE users SET role='owner' WHERE id=?").run(existing.id);
  }
}

app.disable('x-powered-by');
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
const allowedOrigins = (process.env.CORS_ORIGINS || 'http://localhost:3000').split(',').map(x => x.trim()).filter(Boolean);
app.use(cors({ origin(origin, cb) { if (!origin || allowedOrigins.includes('*') || allowedOrigins.includes(origin)) return cb(null, true); return cb(new Error('Origem não permitida pelo CORS')); }, credentials: true }));
app.use(express.json({ limit: '256kb' }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: 'draft-7', legacyHeaders: false }));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: 'draft-7', legacyHeaders: false });

function audit(actorId, action, target = '', details = '') {
  db.prepare('INSERT INTO audit_logs (actor_id,action,target,details) VALUES (?,?,?,?)').run(actorId || null, action, String(target), String(details).slice(0, 1000));
}
function tokenFor(user) { return jwt.sign({ sub: user.id }, JWT_SECRET, { expiresIn: '7d', issuer: 'mirafriends-server' }); }
function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  try {
    const payload = jwt.verify(token, JWT_SECRET, { issuer: 'mirafriends-server' });
    const user = db.prepare('SELECT id,email,username,bio,avatar_url,role,suspended,created_at FROM users WHERE id=?').get(payload.sub);
    if (!user || user.suspended) return res.status(401).json({ error: 'Conta indisponível.' });
    req.user = user; next();
  } catch { return res.status(401).json({ error: 'Autenticação necessária.' }); }
}
function requireStaff(req, res, next) {
  if (!['owner', 'admin', 'moderator', 'analyst'].includes(req.user.role)) return res.status(403).json({ error: 'Acesso restrito.' });
  next();
}
function requireDecisionRole(req, res, next) {
  if (!['owner', 'admin', 'moderator'].includes(req.user.role)) return res.status(403).json({ error: 'Somente equipe de moderação pode decidir denúncias.' });
  next();
}
function requireAdmin(req, res, next) {
  if (!['owner', 'admin'].includes(req.user.role)) return res.status(403).json({ error: 'Ação exclusiva de administradores.' });
  next();
}
const safeUser = u => ({ id: u.id, username: u.username, bio: u.bio, avatar_url: u.avatar_url, role: u.role, created_at: u.created_at });

app.get('/health', (_req, res) => res.json({ ok: true, service: 'MiraFriends + Mira DM', version: '1.3.0' }));
app.post('/api/auth/register', authLimiter, (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const username = String(req.body.username || '').trim().slice(0, 30);
  if (!/^\S+@\S+\.\S+$/.test(email) || password.length < 10 || !username) return res.status(400).json({ error: 'Informe e-mail válido, nome e senha com ao menos 10 caracteres.' });
  try {
    const info = db.prepare('INSERT INTO users (email,password_hash,username) VALUES (?,?,?)').run(email, bcrypt.hashSync(password, 12), username);
    const user = db.prepare('SELECT id,email,username,bio,avatar_url,role,created_at FROM users WHERE id=?').get(info.lastInsertRowid);
    return res.status(201).json({ token: tokenFor(user), user: safeUser(user) });
  } catch (e) { if (String(e.code).includes('SQLITE_CONSTRAINT')) return res.status(409).json({ error: 'E-mail já cadastrado.' }); throw e; }
});
app.post('/api/auth/login', authLimiter, (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!user || !bcrypt.compareSync(String(req.body.password || ''), user.password_hash) || user.suspended) return res.status(401).json({ error: 'E-mail ou senha inválidos.' });
  const publicUser = db.prepare('SELECT id,email,username,bio,avatar_url,role,created_at FROM users WHERE id=?').get(user.id);
  res.json({ token: tokenFor(publicUser), user: safeUser(publicUser) });
});
app.get('/api/me', auth, (req, res) => res.json({ user: safeUser(req.user) }));
app.patch('/api/me', auth, (req, res) => {
  const username = req.body.username === undefined ? req.user.username : String(req.body.username).trim().slice(0, 30);
  const bio = req.body.bio === undefined ? req.user.bio : String(req.body.bio).slice(0, 300);
  const avatar = req.body.avatar_url === undefined ? req.user.avatar_url : String(req.body.avatar_url).slice(0, 500);
  db.prepare('UPDATE users SET username=?,bio=?,avatar_url=? WHERE id=?').run(username, bio, avatar, req.user.id);
  res.json({ user: safeUser(db.prepare('SELECT id,email,username,bio,avatar_url,role,created_at FROM users WHERE id=?').get(req.user.id)) });
});
app.get('/api/posts', auth, (_req, res) => {
  const posts = db.prepare(`SELECT p.id,p.body,p.media_url,p.created_at,u.id AS user_id,u.username,u.avatar_url FROM posts p JOIN users u ON u.id=p.user_id WHERE u.suspended=0 ORDER BY p.id DESC LIMIT 100`).all();
  res.json({ posts });
});
app.post('/api/posts', auth, (req, res) => {
  const body = String(req.body.body || '').trim(); const media = String(req.body.media_url || '').slice(0, 500);
  if (!body && !media) return res.status(400).json({ error: 'A publicação precisa ter texto ou mídia.' });
  if (body.length > 5000) return res.status(400).json({ error: 'Texto muito longo.' });
  const info = db.prepare('INSERT INTO posts (user_id,body,media_url) VALUES (?,?,?)').run(req.user.id, body, media);
  res.status(201).json({ post: db.prepare('SELECT * FROM posts WHERE id=?').get(info.lastInsertRowid) });
});
app.post('/api/reports', auth, (req, res) => {
  const type = String(req.body.target_type || 'post'); const reason = String(req.body.reason || '').trim().slice(0, 300);
  const submitted = String(req.body.submitted_content || '').slice(0, 3000);
  const targetId = Number.isInteger(Number(req.body.target_id)) ? Number(req.body.target_id) : null;
  if (!reason) return res.status(400).json({ error: 'Informe o motivo da denúncia.' });
  const info = db.prepare('INSERT INTO reports (reporter_id,target_type,target_id,submitted_content,reason) VALUES (?,?,?,?,?)').run(req.user.id, type, targetId, submitted, reason);
  res.status(201).json({ id: info.lastInsertRowid, status: 'pending' });
});
app.get('/api/admin/overview', auth, requireStaff, (_req, res) => {
  res.json({ users: db.prepare('SELECT COUNT(*) AS n FROM users').get().n, posts: db.prepare('SELECT COUNT(*) AS n FROM posts').get().n, pending_reports: db.prepare("SELECT COUNT(*) AS n FROM reports WHERE status='pending'").get().n });
});
app.get('/api/admin/reports', auth, requireStaff, (_req, res) => {
  res.json({ reports: db.prepare(`SELECT r.id,r.reporter_id,r.target_type,r.target_id,r.submitted_content,r.reason,r.status,r.review_note,r.created_at,r.updated_at FROM reports r ORDER BY CASE r.status WHEN 'pending' THEN 0 ELSE 1 END,r.id DESC LIMIT 200`).all() });
});
app.patch('/api/admin/reports/:id', auth, requireDecisionRole, (req, res) => {
  const status = String(req.body.status || '');
  if (!['reviewing', 'resolved', 'dismissed'].includes(status)) return res.status(400).json({ error: 'Status inválido.' });
  const id = Number(req.params.id); const report = db.prepare('SELECT id FROM reports WHERE id=?').get(id);
  if (!report) return res.status(404).json({ error: 'Denúncia não encontrada.' });
  db.prepare('UPDATE reports SET status=?,reviewed_by=?,review_note=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(status, req.user.id, String(req.body.review_note || '').slice(0, 1000), id);
  audit(req.user.id, 'report_update', id, status); res.json({ ok: true });
});
app.get('/api/admin/users', auth, requireStaff, (_req, res) => {
  res.json({ users: db.prepare('SELECT id,email,username,role,suspended,created_at FROM users ORDER BY id DESC LIMIT 200').all() });
});
app.patch('/api/admin/users/:id/suspend', auth, requireAdmin, (req, res) => {
  const id = Number(req.params.id); const target = db.prepare('SELECT id,role FROM users WHERE id=?').get(id);
  if (!target) return res.status(404).json({ error: 'Usuário não encontrado.' });
  if (id === req.user.id || target.role === 'owner') return res.status(403).json({ error: 'Não é permitido suspender a própria conta ou a conta owner.' });
  const suspended = req.body.suspended === false ? 0 : 1;
  db.prepare('UPDATE users SET suspended=? WHERE id=?').run(suspended, id);
  audit(req.user.id, suspended ? 'user_suspend' : 'user_unsuspend', id); res.json({ ok: true, suspended: Boolean(suspended) });
});
app.get('/api/admin/audit', auth, requireStaff, (_req, res) => res.json({ logs: db.prepare('SELECT id,actor_id,action,target,details,created_at FROM audit_logs ORDER BY id DESC LIMIT 300').all() }));
app.use((err, _req, res, _next) => { console.error(err); res.status(500).json({ error: 'Erro interno do servidor.' }); });

const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });
const rooms = new Map();
server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname !== '/ws') return socket.destroy();
  const room = (url.searchParams.get('room') || '').slice(0, 80);
  const token = url.searchParams.get('token') || '';
  if (!room || !token) return socket.destroy();
  try {
    const payload = jwt.verify(token, JWT_SECRET, { issuer: 'mirafriends-server' });
    const user = db.prepare('SELECT id,suspended FROM users WHERE id=?').get(payload.sub);
    if (!user || user.suspended) return socket.destroy();
    wss.handleUpgrade(req, socket, head, ws => { ws.room = room; ws.userId = user.id; wss.emit('connection', ws); });
  } catch { socket.destroy(); }
});
wss.on('connection', ws => {
  if (!rooms.has(ws.room)) rooms.set(ws.room, new Set());
  rooms.get(ws.room).add(ws);
  ws.on('message', data => {
    let message; try { message = JSON.parse(data.toString()); } catch { return; }
    const payload = JSON.stringify({ type: String(message.type || 'signal').slice(0, 30), from: ws.userId, data: message.data ?? null });
    for (const peer of rooms.get(ws.room) || []) if (peer !== ws && peer.readyState === 1) peer.send(payload);
  });
  ws.on('close', () => { const room = rooms.get(ws.room); if (room) { room.delete(ws); if (!room.size) rooms.delete(ws.room); } });
});
server.listen(PORT, () => console.log(`MiraFriends server ouvindo na porta ${PORT}`));
