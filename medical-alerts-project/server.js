/**
 * NexoMed - Sistema HUD de Alertas Médicas
 * Backend: Express + WebSockets + SQLite
 *
 * Endpoints principales:
 *   POST   /api/login                  -> login de usuarios
 *   POST   /api/logout                 -> logout
 *   GET    /api/me                     -> sesión actual
 *
 *   GET    /api/alerts                 -> lista de alertas
 *   PATCH  /api/alerts/:id             -> actualizar estado
 *   DELETE /api/alerts/:id             -> eliminar alerta
 *
 *   GET    /api/patients               -> listado/búsqueda de pacientes
 *   GET    /api/patients/:id           -> ficha completa (paciente + casos + alertas)
 *   POST   /api/patients               -> alta manual
 *   PATCH  /api/patients/:id           -> editar ficha
 *
 *   GET    /api/cases                  -> casos clínicos
 *   GET    /api/cases/:id              -> caso + alertas + notas
 *   PATCH  /api/cases/:id              -> cerrar/abrir/resumir caso
 *   POST   /api/cases/:id/notes        -> añadir nota al timeline
 *
 *   GET    /api/staff                  -> staff con disponibilidad
 *   GET    /api/staff/online           -> conectados ahora
 *   POST   /api/staff/heartbeat        -> pulso de presencia
 *   POST   /api/staff/me/available     -> alternar disponibilidad manual
 *   GET    /api/staff/schedule         -> horarios semanales
 *   POST   /api/staff/schedule         -> alta de turno (admin)
 *   DELETE /api/staff/schedule/:id     -> eliminar turno (admin)
 *
 *   POST   /api/webhook/alert          -> endpoint público para n8n (API key)
 *
 *   WS /ws  -> alert_new, alert_updated, alert_deleted,
 *             case_updated, staff_presence
 */

const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const path = require('path');
const http = require('http');
const { WebSocketServer } = require('ws');
const Database = require('better-sqlite3');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const WEBHOOK_API_KEY = process.env.WEBHOOK_API_KEY || 'cambia-esta-clave-n8n-12345';
const IS_PRODUCTION = process.env.NODE_ENV === 'production';
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data.db');

// --------------------------------------------------------------------------
// Base de datos
// --------------------------------------------------------------------------
const dbDir = path.dirname(DB_PATH);
if (!require('fs').existsSync(dbDir)) {
  require('fs').mkdirSync(dbDir, { recursive: true });
}
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT DEFAULT 'medico',
    full_name TEXT,
    specialty TEXT,
    available INTEGER DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS patients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    external_id TEXT UNIQUE,
    name TEXT NOT NULL,
    age TEXT,
    dni TEXT,
    blood_type TEXT,
    allergies TEXT,
    chronic_conditions TEXT,
    contact TEXT,
    notes TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    status TEXT DEFAULT 'abierto',
    severity_max TEXT,
    summary TEXT,
    opened_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    closed_at DATETIME,
    FOREIGN KEY (patient_id) REFERENCES patients(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS case_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    author_id INTEGER,
    author_name TEXT,
    body TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    title TEXT NOT NULL,
    patient_name TEXT,
    patient_age TEXT,
    patient_id INTEGER,
    case_id INTEGER,
    location TEXT,
    description TEXT,
    symptoms TEXT,
    vital_signs TEXT,
    source TEXT DEFAULT 'n8n',
    status TEXT DEFAULT 'pendiente',
    metadata TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (patient_id) REFERENCES patients(id) ON DELETE SET NULL,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS staff_schedule (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    day_of_week INTEGER NOT NULL,
    start_minute INTEGER NOT NULL,
    end_minute INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE INDEX IF NOT EXISTS idx_alerts_patient ON alerts(patient_id);
  CREATE INDEX IF NOT EXISTS idx_alerts_case ON alerts(case_id);
  CREATE INDEX IF NOT EXISTS idx_cases_patient ON cases(patient_id);
  CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
`);

// Migraciones suaves (por si la DB existía antes)
function ensureColumn(table, col, ddl) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
  if (!cols.includes(col)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${ddl}`);
}
ensureColumn('users', 'full_name', 'TEXT');
ensureColumn('users', 'specialty', 'TEXT');
ensureColumn('users', 'available', 'INTEGER DEFAULT 1');
ensureColumn('alerts', 'patient_id', 'INTEGER');
ensureColumn('alerts', 'case_id', 'INTEGER');

// Usuarios por defecto
const userCount = db.prepare('SELECT COUNT(*) as c FROM users').get().c;
if (userCount === 0) {
  const insert = db.prepare('INSERT INTO users (username, password_hash, role, full_name, specialty) VALUES (?, ?, ?, ?, ?)');
  insert.run('admin',      bcrypt.hashSync('admin123', 10),      'admin',      'Administración',         'Sistema');
  insert.run('medico',     bcrypt.hashSync('medico123', 10),     'medico',     'Dra. Laura Ortiz',       'Medicina interna');
  insert.run('enfermeria', bcrypt.hashSync('enfermeria123', 10), 'enfermeria', 'Enf. Marcos Hernández',  'Urgencias');
  insert.run('cardio',     bcrypt.hashSync('cardio123', 10),     'medico',     'Dr. Javier Romero',      'Cardiología');
  insert.run('pediatra',   bcrypt.hashSync('pediatra123', 10),   'medico',     'Dra. Sofía Navarro',     'Pediatría');
  console.log('[DB] Usuarios por defecto creados.');
}

// Horario semanal por defecto (si no hay ninguno)
const schedCount = db.prepare('SELECT COUNT(*) as c FROM staff_schedule').get().c;
if (schedCount === 0) {
  const ins = db.prepare('INSERT INTO staff_schedule (user_id, day_of_week, start_minute, end_minute) VALUES (?, ?, ?, ?)');
  const u = (name) => db.prepare('SELECT id FROM users WHERE username = ?').get(name)?.id;
  // L-V mañanas
  for (let d = 1; d <= 5; d++) {
    if (u('medico'))     ins.run(u('medico'),     d, 8 * 60,  16 * 60);
    if (u('enfermeria')) ins.run(u('enfermeria'), d, 7 * 60,  19 * 60);
    if (u('cardio'))     ins.run(u('cardio'),     d, 9 * 60,  14 * 60);
  }
  // Pediatría L-S tardes
  for (let d = 1; d <= 6; d++) {
    if (u('pediatra'))   ins.run(u('pediatra'),   d, 15 * 60, 22 * 60);
  }
}

// --------------------------------------------------------------------------
// Constantes
// --------------------------------------------------------------------------
// Ordenado de más a menos urgente
const VALID_TYPES = ['reanimacion', 'emergencia', 'urgente', 'atencion_necesaria', 'consultas'];
const SEVERITY = { reanimacion: 5, emergencia: 4, urgente: 3, atencion_necesaria: 2, consultas: 1 };

const HEARTBEAT_TTL_MS = 90 * 1000;
const onlineUsers = new Map(); // user_id -> { username, role, full_name, specialty, last_seen }

function pruneOnline() {
  const cutoff = Date.now() - HEARTBEAT_TTL_MS;
  for (const [id, u] of onlineUsers) {
    if (u.last_seen < cutoff) onlineUsers.delete(id);
  }
}
setInterval(pruneOnline, 30000);

// --------------------------------------------------------------------------
// Express
// --------------------------------------------------------------------------
const app = express();
const server = http.createServer(app);
app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: IS_PRODUCTION,
    sameSite: 'lax',
    maxAge: 1000 * 60 * 60 * 8
  }
}));

function requireAuth(req, res, next) {
  if (req.session && req.session.userId) return next();
  return res.status(401).json({ error: 'No autorizado' });
}
function requireAdmin(req, res, next) {
  if (req.session && req.session.role === 'admin') return next();
  return res.status(403).json({ error: 'Solo admin' });
}

// --------------------------------------------------------------------------
// Auth
// --------------------------------------------------------------------------
app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Faltan credenciales' });
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    return res.status(401).json({ error: 'Credenciales inválidas' });
  }
  req.session.userId = user.id;
  req.session.username = user.username;
  req.session.role = user.role;
  res.json({ ok: true, user: { id: user.id, username: user.username, role: user.role, full_name: user.full_name } });
});

app.post('/api/logout', (req, res) => {
  if (req.session?.userId) onlineUsers.delete(req.session.userId);
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/me', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'No autenticado' });
  const u = db.prepare('SELECT id, username, role, full_name, specialty, available FROM users WHERE id = ?').get(req.session.userId);
  res.json(u);
});

// --------------------------------------------------------------------------
// Alertas
// --------------------------------------------------------------------------
app.get('/api/alerts', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT * FROM alerts ORDER BY created_at DESC LIMIT 500').all();
  res.json(rows.map(decodeAlert));
});

app.patch('/api/alerts/:id', requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const { status } = req.body || {};
  const allowed = ['pendiente', 'en_atencion', 'resuelta'];
  if (!allowed.includes(status)) return res.status(400).json({ error: 'Estado no válido' });
  const r = db.prepare(`UPDATE alerts SET status=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`).run(status, id);
  if (r.changes === 0) return res.status(404).json({ error: 'Alerta no encontrada' });
  const updated = decodeAlert(db.prepare('SELECT * FROM alerts WHERE id = ?').get(id));
  broadcast({ event: 'alert_updated', alert: updated });
  res.json({ ok: true });
});

app.delete('/api/alerts/:id', requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const r = db.prepare('DELETE FROM alerts WHERE id = ?').run(id);
  if (r.changes === 0) return res.status(404).json({ error: 'Alerta no encontrada' });
  broadcast({ event: 'alert_deleted', id });
  res.json({ ok: true });
});

// --------------------------------------------------------------------------
// Pacientes
// --------------------------------------------------------------------------
app.get('/api/patients', requireAuth, (req, res) => {
  const q = (req.query.search || '').toString().trim();
  const limit = Math.min(parseInt(req.query.limit, 10) || 200, 500);
  let rows;
  if (q) {
    const like = `%${q}%`;
    rows = db.prepare(`
      SELECT p.*,
        (SELECT COUNT(*) FROM cases c WHERE c.patient_id = p.id) AS case_count,
        (SELECT COUNT(*) FROM alerts a WHERE a.patient_id = p.id) AS alert_count,
        (SELECT MAX(opened_at) FROM cases c WHERE c.patient_id = p.id) AS last_case_at
      FROM patients p
      WHERE p.name LIKE ? OR p.dni LIKE ? OR p.external_id LIKE ?
      ORDER BY p.updated_at DESC
      LIMIT ?
    `).all(like, like, like, limit);
  } else {
    rows = db.prepare(`
      SELECT p.*,
        (SELECT COUNT(*) FROM cases c WHERE c.patient_id = p.id) AS case_count,
        (SELECT COUNT(*) FROM alerts a WHERE a.patient_id = p.id) AS alert_count,
        (SELECT MAX(opened_at) FROM cases c WHERE c.patient_id = p.id) AS last_case_at
      FROM patients p
      ORDER BY p.updated_at DESC
      LIMIT ?
    `).all(limit);
  }
  res.json(rows);
});

app.get('/api/patients/:id', requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const patient = db.prepare('SELECT * FROM patients WHERE id = ?').get(id);
  if (!patient) return res.status(404).json({ error: 'Paciente no encontrado' });
  const cases = db.prepare(`
    SELECT c.*,
      (SELECT COUNT(*) FROM alerts a WHERE a.case_id = c.id) AS alert_count,
      (SELECT COUNT(*) FROM case_notes n WHERE n.case_id = c.id) AS note_count
    FROM cases c WHERE c.patient_id = ?
    ORDER BY c.opened_at DESC
  `).all(id);
  const alerts = db.prepare('SELECT * FROM alerts WHERE patient_id = ? ORDER BY created_at DESC').all(id).map(decodeAlert);
  res.json({ patient, cases, alerts });
});

app.post('/api/patients', requireAuth, (req, res) => {
  const b = req.body || {};
  if (!b.name) return res.status(400).json({ error: 'Falta name' });
  const r = db.prepare(`
    INSERT INTO patients (external_id, name, age, dni, blood_type, allergies, chronic_conditions, contact, notes)
    VALUES (@external_id, @name, @age, @dni, @blood_type, @allergies, @chronic_conditions, @contact, @notes)
  `).run({
    external_id: b.external_id || null, name: b.name,
    age: b.age || null, dni: b.dni || null,
    blood_type: b.blood_type || null, allergies: b.allergies || null,
    chronic_conditions: b.chronic_conditions || null,
    contact: b.contact || null, notes: b.notes || null
  });
  res.json({ ok: true, id: r.lastInsertRowid });
});

app.patch('/api/patients/:id', requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const fields = ['name','age','dni','blood_type','allergies','chronic_conditions','contact','notes'];
  const updates = [];
  const values = [];
  for (const f of fields) if (req.body[f] !== undefined) { updates.push(`${f} = ?`); values.push(req.body[f]); }
  if (updates.length === 0) return res.json({ ok: true });
  values.push(id);
  const r = db.prepare(`UPDATE patients SET ${updates.join(', ')}, updated_at=CURRENT_TIMESTAMP WHERE id = ?`).run(...values);
  if (r.changes === 0) return res.status(404).json({ error: 'Paciente no encontrado' });
  res.json({ ok: true });
});

// --------------------------------------------------------------------------
// Casos
// --------------------------------------------------------------------------
app.get('/api/cases', requireAuth, (req, res) => {
  const status = req.query.status;
  const where = status === 'abierto' || status === 'cerrado' ? `WHERE c.status = '${status}'` : '';
  const rows = db.prepare(`
    SELECT c.*, p.name AS patient_name, p.age AS patient_age,
      (SELECT COUNT(*) FROM alerts a WHERE a.case_id = c.id) AS alert_count
    FROM cases c
    LEFT JOIN patients p ON p.id = c.patient_id
    ${where}
    ORDER BY c.opened_at DESC
    LIMIT 300
  `).all();
  res.json(rows);
});

app.get('/api/cases/:id', requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const c = db.prepare(`
    SELECT c.*, p.name AS patient_name, p.age AS patient_age, p.dni AS patient_dni
    FROM cases c LEFT JOIN patients p ON p.id = c.patient_id WHERE c.id = ?
  `).get(id);
  if (!c) return res.status(404).json({ error: 'Caso no encontrado' });
  const alerts = db.prepare('SELECT * FROM alerts WHERE case_id = ? ORDER BY created_at ASC').all(id).map(decodeAlert);
  const notes = db.prepare('SELECT * FROM case_notes WHERE case_id = ? ORDER BY created_at ASC').all(id);
  res.json({ case: c, alerts, notes });
});

app.patch('/api/cases/:id', requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const { status, summary, title } = req.body || {};
  const sets = [];
  const vals = [];
  if (status === 'abierto' || status === 'cerrado') {
    sets.push('status = ?'); vals.push(status);
    if (status === 'cerrado') sets.push("closed_at = CURRENT_TIMESTAMP");
    else sets.push("closed_at = NULL");
  }
  if (summary !== undefined) { sets.push('summary = ?'); vals.push(summary); }
  if (title !== undefined) { sets.push('title = ?'); vals.push(title); }
  if (sets.length === 0) return res.json({ ok: true });
  vals.push(id);
  const r = db.prepare(`UPDATE cases SET ${sets.join(', ')} WHERE id = ?`).run(...vals);
  if (r.changes === 0) return res.status(404).json({ error: 'Caso no encontrado' });
  broadcast({ event: 'case_updated', id });
  res.json({ ok: true });
});

app.post('/api/cases/:id/notes', requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const body = (req.body?.body || '').toString().trim();
  if (!body) return res.status(400).json({ error: 'Falta body' });
  const author = db.prepare('SELECT id, full_name, username FROM users WHERE id = ?').get(req.session.userId);
  const r = db.prepare(`INSERT INTO case_notes (case_id, author_id, author_name, body) VALUES (?, ?, ?, ?)`)
    .run(id, author.id, author.full_name || author.username, body);
  res.json({ ok: true, id: r.lastInsertRowid });
});

// --------------------------------------------------------------------------
// Staff / disponibilidad
// --------------------------------------------------------------------------
function currentMinuteOfDay() {
  const d = new Date();
  return d.getHours() * 60 + d.getMinutes();
}
function todayDOW() { return new Date().getDay(); }

function buildStaff() {
  const users = db.prepare(`SELECT id, username, role, full_name, specialty, available FROM users ORDER BY full_name`).all();
  const dow = todayDOW();
  const min = currentMinuteOfDay();
  return users.map(u => {
    const online = onlineUsers.has(u.id);
    const onShift = !!db.prepare(`
      SELECT 1 FROM staff_schedule WHERE user_id = ? AND day_of_week = ? AND start_minute <= ? AND end_minute > ?
    `).get(u.id, dow, min, min);
    const schedule = db.prepare(`
      SELECT id, day_of_week, start_minute, end_minute FROM staff_schedule WHERE user_id = ? ORDER BY day_of_week, start_minute
    `).all(u.id);
    return { ...u, online, onShift, schedule, availableNow: online && u.available === 1 };
  });
}

app.get('/api/staff', requireAuth, (req, res) => {
  pruneOnline();
  res.json(buildStaff());
});

app.get('/api/staff/online', requireAuth, (req, res) => {
  pruneOnline();
  res.json(Array.from(onlineUsers.values()));
});

app.post('/api/staff/heartbeat', requireAuth, (req, res) => {
  const u = db.prepare('SELECT id, username, role, full_name, specialty FROM users WHERE id = ?').get(req.session.userId);
  const prev = onlineUsers.get(u.id);
  onlineUsers.set(u.id, { ...u, last_seen: Date.now() });
  if (!prev) broadcast({ event: 'staff_presence', user_id: u.id, online: true });
  res.json({ ok: true });
});

app.post('/api/staff/me/available', requireAuth, (req, res) => {
  const v = req.body?.available ? 1 : 0;
  db.prepare('UPDATE users SET available = ? WHERE id = ?').run(v, req.session.userId);
  broadcast({ event: 'staff_presence', user_id: req.session.userId, available: !!v });
  res.json({ ok: true, available: !!v });
});

app.get('/api/staff/schedule', requireAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT s.*, u.username, u.full_name, u.specialty
    FROM staff_schedule s JOIN users u ON u.id = s.user_id
    ORDER BY s.day_of_week, s.start_minute
  `).all();
  res.json(rows);
});

app.post('/api/staff/schedule', requireAuth, requireAdmin, (req, res) => {
  const { user_id, day_of_week, start_minute, end_minute } = req.body || {};
  if (user_id == null || day_of_week == null || start_minute == null || end_minute == null) {
    return res.status(400).json({ error: 'Faltan campos' });
  }
  const r = db.prepare(`INSERT INTO staff_schedule (user_id, day_of_week, start_minute, end_minute) VALUES (?, ?, ?, ?)`)
    .run(user_id, day_of_week, start_minute, end_minute);
  res.json({ ok: true, id: r.lastInsertRowid });
});

app.delete('/api/staff/schedule/:id', requireAuth, requireAdmin, (req, res) => {
  db.prepare('DELETE FROM staff_schedule WHERE id = ?').run(parseInt(req.params.id, 10));
  res.json({ ok: true });
});

// --------------------------------------------------------------------------
// Webhook para n8n (vincula a paciente y caso automáticamente)
// --------------------------------------------------------------------------
app.post('/api/webhook/alert', (req, res) => {
  const apiKey = req.headers['x-api-key'] || req.query.api_key;
  if (apiKey !== WEBHOOK_API_KEY) return res.status(401).json({ error: 'API key inválida' });

  const body = req.body || {};
  const rawType = String(body.type || '').toLowerCase()
    .normalize('NFD').replace(/[̀-ͯ]/g, '')
    .replace(/\s+/g, '_');
  const type = VALID_TYPES.includes(rawType) ? rawType : null;
  if (!type) return res.status(400).json({ error: 'Tipo de alerta inválido', valid_types: VALID_TYPES });

  const patient_name = body.patient_name || body.paciente || null;
  const patient_age = body.patient_age || body.edad || null;
  const external_id = body.patient_external_id || body.metadata?.patient_id || null;

  // Buscar o crear paciente
  let patient = null;
  if (external_id) patient = db.prepare('SELECT * FROM patients WHERE external_id = ?').get(external_id);
  if (!patient && patient_name) patient = db.prepare('SELECT * FROM patients WHERE name = ?').get(patient_name);
  if (!patient && patient_name) {
    const r = db.prepare(`INSERT INTO patients (external_id, name, age) VALUES (?, ?, ?)`)
      .run(external_id, patient_name, patient_age);
    patient = db.prepare('SELECT * FROM patients WHERE id = ?').get(r.lastInsertRowid);
  } else if (patient && patient_age && !patient.age) {
    db.prepare('UPDATE patients SET age = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(patient_age, patient.id);
  }

  // Buscar o crear caso abierto (si no hay paciente, alerta queda suelta)
  let caseRow = null;
  if (patient) {
    caseRow = db.prepare(`SELECT * FROM cases WHERE patient_id = ? AND status = 'abierto' ORDER BY opened_at DESC LIMIT 1`).get(patient.id);
    if (!caseRow) {
      const title = body.case_title || body.title || defaultTitle(type);
      const r = db.prepare(`INSERT INTO cases (patient_id, title, severity_max) VALUES (?, ?, ?)`).run(patient.id, title, type);
      caseRow = db.prepare('SELECT * FROM cases WHERE id = ?').get(r.lastInsertRowid);
    } else if (SEVERITY[type] > SEVERITY[caseRow.severity_max || 'consultas']) {
      db.prepare('UPDATE cases SET severity_max = ? WHERE id = ?').run(type, caseRow.id);
      caseRow.severity_max = type;
    }
  }

  const alert = {
    type,
    title: body.title || defaultTitle(type),
    patient_name: patient_name,
    patient_age: patient_age,
    patient_id: patient ? patient.id : null,
    case_id: caseRow ? caseRow.id : null,
    location: body.location || body.ubicacion || null,
    description: body.description || body.descripcion || body.mensaje || '',
    symptoms: body.symptoms || body.sintomas || null,
    vital_signs: body.vital_signs || body.signos_vitales || null,
    source: body.source || 'n8n-chatbot',
    metadata: body.metadata ? JSON.stringify(body.metadata) : null
  };

  const r = db.prepare(`
    INSERT INTO alerts (type, title, patient_name, patient_age, patient_id, case_id, location, description, symptoms, vital_signs, source, metadata)
    VALUES (@type, @title, @patient_name, @patient_age, @patient_id, @case_id, @location, @description, @symptoms, @vital_signs, @source, @metadata)
  `).run(alert);

  const saved = decodeAlert(db.prepare('SELECT * FROM alerts WHERE id = ?').get(r.lastInsertRowid));
  broadcast({ event: 'alert_new', alert: saved });
  if (caseRow) broadcast({ event: 'case_updated', id: caseRow.id });

  res.json({ ok: true, alert: saved, patient_id: patient?.id, case_id: caseRow?.id });
});

// Estáticos
app.use(express.static(path.join(__dirname, 'public')));

// --------------------------------------------------------------------------
// WebSocket
// --------------------------------------------------------------------------
const wss = new WebSocketServer({ server, path: '/ws' });
wss.on('connection', (ws) => {
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
  ws.send(JSON.stringify({ event: 'connected' }));
});
setInterval(() => {
  wss.clients.forEach((ws) => {
    if (!ws.isAlive) return ws.terminate();
    ws.isAlive = false;
    ws.ping();
  });
}, 30000);

function broadcast(payload) {
  const msg = JSON.stringify(payload);
  wss.clients.forEach((ws) => { if (ws.readyState === 1) ws.send(msg); });
}

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------
function safeJSON(s) { if (!s) return null; try { return JSON.parse(s); } catch { return s; } }
function decodeAlert(r) { if (!r) return r; return { ...r, metadata: r.metadata ? safeJSON(r.metadata) : null }; }
function defaultTitle(type) {
  return ({
    reanimacion: 'Reanimación requerida',
    emergencia: 'Emergencia médica',
    urgente: 'Caso urgente',
    atencion_necesaria: 'Atención necesaria',
    consultas: 'Consulta médica'
  })[type] || 'Alerta';
}

// --------------------------------------------------------------------------
// Arranque
// --------------------------------------------------------------------------
server.listen(PORT, () => {
  console.log('');
  console.log('==========================================');
  console.log('  NexoMed · HUD de Alertas Médicas');
  console.log('==========================================');
  console.log(`  Dashboard:  http://localhost:${PORT}`);
  console.log(`  Webhook:    http://localhost:${PORT}/api/webhook/alert`);
  console.log(`  API Key:    ${WEBHOOK_API_KEY}`);
  console.log('==========================================');
  console.log('');
});
