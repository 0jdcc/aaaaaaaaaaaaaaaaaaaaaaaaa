/*
 * 12kk Softwares — servidor de downloads (.exe)
 * Backend 100% Node.js (sem dependencias externas).
 * Rotas:
 *   GET  /                      -> portal publico
 *   GET  /admin                 -> area de administracao
 *   GET  /api/files             -> lista de arquivos (publico)
 *   GET  /api/stats             -> estatisticas (publico: publicas / admin: completas)
 *   POST /api/login             -> login admin -> token
 *   POST /api/logout            -> encerra sessao
 *   GET  /api/logs              -> logs (admin)
 *   POST /api/upload            -> upload .exe (admin, corpo bruto)
 *   PATCH /api/file/:id         -> edita metadados (admin)
 *   DELETE /api/file/:id        -> remove arquivo (admin)
 *   GET  /dl/:id                -> baixa o .exe e registra o download
 *   POST /api/track             -> registra eventos do cliente (visita/tempo)
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT ? Number(process.env.PORT) : 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '06022009';
const MAX_LOGS = 5000;
const SESSION_TTL = 1000 * 60 * 60 * 12; // 12h
const MAX_UPLOAD_BYTES = 1024 * 1024 * 1024; // 1GB

const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
const FILES_DB = path.join(DATA_DIR, 'files.json');
const LOGS_DB = path.join(DATA_DIR, 'logs.json');
const PUBLIC_DIR = path.join(ROOT, 'public');

for (const dir of [DATA_DIR, UPLOAD_DIR]) {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}
if (!fs.existsSync(FILES_DB)) fs.writeFileSync(FILES_DB, '[]');
if (!fs.existsSync(LOGS_DB)) fs.writeFileSync(LOGS_DB, '[]');

/* ----------------------------- persistencia ----------------------------- */

function readJSON(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    return fallback;
  }
}

let files = readJSON(FILES_DB, []);
let logs = readJSON(LOGS_DB, []);

let filesDirty = false;
let logsDirty = false;

function persist() {
  if (filesDirty) {
    filesDirty = false;
    fs.writeFile(FILES_DB, JSON.stringify(files, null, 2), () => {});
  }
  if (logsDirty) {
    logsDirty = false;
    fs.writeFile(LOGS_DB, JSON.stringify(logs, null, 2), () => {});
  }
}
setInterval(persist, 800).unref();

function saveFiles() { filesDirty = true; }
function saveLogs() { logsDirty = true; }

/* ------------------------------- sessoes -------------------------------- */

const sessions = new Map();

function createSession() {
  const token = crypto.randomBytes(24).toString('hex');
  sessions.set(token, Date.now() + SESSION_TTL);
  return token;
}

function validSession(token) {
  if (!token) return false;
  const exp = sessions.get(token);
  if (!exp) return false;
  if (Date.now() > exp) { sessions.delete(token); return false; }
  return true;
}

function tokenFromReq(req) {
  const h = req.headers['authorization'] || '';
  if (h.startsWith('Bearer ')) return h.slice(7);
  return null;
}

/* -------------------------------- logs ---------------------------------- */

function clientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  return (req.socket && req.socket.remoteAddress) || 'desconhecido';
}

function pushLog(entry) {
  logs.unshift(entry);
  if (logs.length > MAX_LOGS) logs.length = MAX_LOGS;
  saveLogs();
}

function logRequest(req, type, detail) {
  pushLog({
    id: crypto.randomUUID(),
    time: Date.now(),
    type,
    ip: clientIp(req),
    method: req.method,
    path: req.url.split('?')[0],
    ua: String(req.headers['user-agent'] || '').slice(0, 220),
    referer: String(req.headers['referer'] || '').slice(0, 220),
    detail: detail || ''
  });
}

/* ------------------------------- helpers -------------------------------- */

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.webp': 'image/webp',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8'
};

function sendJSON(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body)
  });
  res.end(body);
}

function sendText(res, code, text) {
  res.writeHead(code, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end(text);
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        reject(new Error('payload muito grande'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

/* decodifica um valor de header vindo do cliente (URL-encoded) */
function dec(value, fallback) {
  if (value == null || value === '') return fallback;
  try { return decodeURIComponent(String(value)); } catch (e) { return String(value); }
}

function humanSize(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' MB';
  return (n / 1024 / 1024 / 1024).toFixed(2) + ' GB';
}

function publicFile(f) {
  return {
    id: f.id,
    name: f.name,
    version: f.version,
    description: f.description,
    category: f.category,
    size: f.size,
    sizeText: humanSize(f.size),
    downloads: f.downloads,
    uploadedAt: f.uploadedAt,
    color: f.color,
    featured: !!f.featured
  };
}

/* ------------------------------ roteamento ------------------------------ */

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const pathname = decodeURIComponent(url.pathname);

  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, X-File-*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');

  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

  try {
    /* ------------------------------ API ------------------------------ */
    if (pathname.startsWith('/api/') || pathname.startsWith('/dl/')) {
      return await handleApi(req, res, url, pathname);
    }

    /* --------------------------- estaticos --------------------------- */
    return serveStatic(req, res, pathname);
  } catch (err) {
    console.error('[erro]', err);
    if (!res.headersSent) sendJSON(res, 500, { error: 'erro interno do servidor' });
  }
});

async function handleApi(req, res, url, pathname) {
  /* login */
  if (pathname === '/api/login' && req.method === 'POST') {
    const body = JSON.parse((await readBody(req, 1e5)).toString() || '{}');
    if (String(body.password || '') !== ADMIN_PASSWORD) {
      logRequest(req, 'auth', 'falha de login');
      return sendJSON(res, 401, { error: 'senha incorreta' });
    }
    const token = createSession();
    logRequest(req, 'auth', 'login bem-sucedido');
    return sendJSON(res, 200, { token });
  }

  /* logout */
  if (pathname === '/api/logout' && req.method === 'POST') {
    const t = tokenFromReq(req);
    if (t) sessions.delete(t);
    return sendJSON(res, 200, { ok: true });
  }

  /* arquivos (publico) */
  if (pathname === '/api/files' && req.method === 'GET') {
    const list = files.slice().sort((a, b) => {
      if (a.featured !== b.featured) return a.featured ? -1 : 1;
      return b.uploadedAt - a.uploadedAt;
    });
    return sendJSON(res, 200, { files: list.map(publicFile) });
  }

  /* estatisticas */
  if (pathname === '/api/stats' && req.method === 'GET') {
    const totalDownloads = files.reduce((s, f) => s + (f.downloads || 0), 0);
    const uniqueIps = new Set(logs.map((l) => l.ip)).size;
    const totalVisits = logs.filter((l) => l.type === 'page').length;
    const top = files.slice()
      .sort((a, b) => (b.downloads || 0) - (a.downloads || 0))
      .slice(0, 6)
      .map((f) => ({ name: f.name, downloads: f.downloads || 0 }));
    return sendJSON(res, 200, {
      totalFiles: files.length,
      totalDownloads,
      totalVisits,
      uniqueIps,
      logCount: logs.length,
      top
    });
  }

  /* track (cliente) */
  if (pathname === '/api/track' && req.method === 'POST') {
    const body = JSON.parse((await readBody(req, 1e5)).toString() || '{}');
    logRequest(req, 'page', `visualizacao: ${body.page || 'portal'}${body.view ? ' · ' + body.view : ''}`);
    return sendJSON(res, 200, { ok: true });
  }

  /* rota publica de download */
  if (pathname.startsWith('/dl/') && req.method === 'GET') {
    const id = pathname.split('/')[2];
    const file = files.find((f) => f.id === id);
    if (!file) { logRequest(req, 'erro', 'download inexistente: ' + id); return sendText(res, 404, 'arquivo nao encontrado'); }
    const diskPath = path.join(UPLOAD_DIR, file.storedName);
    if (!fs.existsSync(diskPath)) { logRequest(req, 'erro', 'arquivo ausente no disco: ' + file.name); return sendText(res, 404, 'arquivo ausente no disco'); }

    file.downloads = (file.downloads || 0) + 1;
    saveFiles();
    logRequest(req, 'download', `baixou "${file.name}" v${file.version} (${file.sizeText || humanSize(file.size)})`);

    const stat = fs.statSync(diskPath);
    const downloadName = file.name + '.exe';
    const asciiName = downloadName.replace(/[^\x20-\x7E]/g, '_').replace(/["\\]/g, '');
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': `attachment; filename="${asciiName}"; filename*=UTF-8''${encodeURIComponent(downloadName)}`,
      'Content-Length': stat.size,
      'Cache-Control': 'no-store'
    });
    return fs.createReadStream(diskPath).pipe(res);
  }

  /* ------------------------- rotas protegidas ------------------------- */
  const token = tokenFromReq(req);
  const authed = validSession(token);

  if (pathname === '/api/logs' && req.method === 'GET') {
    if (!authed) return sendJSON(res, 401, { error: 'nao autorizado' });
    const type = url.searchParams.get('type');
    const q = (url.searchParams.get('q') || '').toLowerCase();
    const limit = Math.min(Number(url.searchParams.get('limit')) || 300, 2000);
    let out = logs;
    if (type && type !== 'all') out = out.filter((l) => l.type === type);
    if (q) out = out.filter((l) => (l.ip + l.path + l.ua + l.detail).toLowerCase().includes(q));
    return sendJSON(res, 200, { logs: out.slice(0, limit), total: out.length });
  }

  if (pathname === '/api/logs' && req.method === 'DELETE') {
    if (!authed) return sendJSON(res, 401, { error: 'nao autorizado' });
    const cleared = logs.length;
    logs = [];
    saveLogs();
    logRequest(req, 'delete', `limpou ${cleared} registro(s) de log`);
    return sendJSON(res, 200, { ok: true, cleared });
  }

  if (pathname === '/api/upload' && req.method === 'POST') {
    if (!authed) return sendJSON(res, 401, { error: 'nao autorizado' });
    const name = dec(req.headers['x-file-name'], '').trim();
    if (!name) return sendJSON(res, 400, { error: 'nome do arquivo obrigatorio' });
    const buf = await readBody(req, MAX_UPLOAD_BYTES);
    const id = crypto.randomUUID();
    const storedName = id + '.exe';
    fs.writeFileSync(path.join(UPLOAD_DIR, storedName), buf);

    const palettes = ['#3fa9e0,#5bc0eb', '#2f8fd0,#63c8ee', '#4bb7e6,#2f7fb8', '#39a0d8,#6ed0f0', '#2c86c2,#4fbde8'];
    const file = {
      id,
      name: name.replace(/\.exe$/i, ''),
      version: dec(req.headers['x-file-version'], '1.0.0').trim(),
      description: dec(req.headers['x-file-desc'], 'Aplicativo para Windows.'),
      category: dec(req.headers['x-file-category'], 'Aplicativos').trim(),
      color: palettes[Math.floor(Math.random() * palettes.length)],
      size: buf.length,
      sizeText: humanSize(buf.length),
      downloads: 0,
      uploadedAt: Date.now(),
      storedName,
      featured: false
    };
    files.push(file);
    saveFiles();
    logRequest(req, 'upload', `enviou "${file.name}.exe" v${file.version} (${file.sizeText})`);
    return sendJSON(res, 200, { file: publicFile(file) });
  }

  if (pathname.startsWith('/api/file/') && req.method === 'PATCH') {
    if (!authed) return sendJSON(res, 401, { error: 'nao autorizado' });
    const id = pathname.split('/')[3];
    const file = files.find((f) => f.id === id);
    if (!file) return sendJSON(res, 404, { error: 'nao encontrado' });
    const body = JSON.parse((await readBody(req, 1e5)).toString() || '{}');
    if (typeof body.name === 'string') file.name = body.name.trim();
    if (typeof body.version === 'string') file.version = body.version.trim();
    if (typeof body.description === 'string') file.description = body.description.trim();
    if (typeof body.category === 'string') file.category = body.category.trim();
    if (typeof body.featured === 'boolean') file.featured = body.featured;
    saveFiles();
    logRequest(req, 'edit', `editou "${file.name}"`);
    return sendJSON(res, 200, { file: publicFile(file) });
  }

  if (pathname.startsWith('/api/file/') && req.method === 'DELETE') {
    if (!authed) return sendJSON(res, 401, { error: 'nao autorizado' });
    const id = pathname.split('/')[3];
    const idx = files.findIndex((f) => f.id === id);
    if (idx === -1) return sendJSON(res, 404, { error: 'nao encontrado' });
    const [removed] = files.splice(idx, 1);
    const diskPath = path.join(UPLOAD_DIR, removed.storedName);
    if (fs.existsSync(diskPath)) fs.unlinkSync(diskPath);
    saveFiles();
    logRequest(req, 'delete', `removeu "${removed.name}.exe"`);
    return sendJSON(res, 200, { ok: true });
  }

  sendJSON(res, 404, { error: 'rota nao encontrada' });
}

function serveStatic(req, res, pathname) {
  let rel = pathname === '/' ? '/index.html' : pathname;
  if (rel === '/admin' || rel === '/admin/') rel = '/admin.html';
  if (rel === '/drivers' || rel === '/drivers/') rel = '/drivers.html';

  const target = path.join(PUBLIC_DIR, rel);
  if (!target.startsWith(PUBLIC_DIR)) return sendText(res, 403, 'proibido');

  fs.readFile(target, (err, data) => {
    if (err) {
      if (rel === '/index.html') return sendText(res, 404, 'portal nao encontrado');
      return sendText(res, 404, '404');
    }
    if (rel.endsWith('.html')) logRequest(req, 'page', 'abriu ' + rel);
    const ext = path.extname(target).toLowerCase();
    const noCache = ext === '.html' || ext === '.js' || ext === '.css';
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': noCache ? 'no-store' : 'public, max-age=3600'
    });
    res.end(data);
  });
}

server.listen(PORT, () => {
  console.log('');
  console.log('  12KK SOFTWARES  ·  portal de downloads .exe');
  console.log('  -------------------------------------------');
  console.log(`  Portal  : http://localhost:${PORT}`);
  console.log(`  Admin   : http://localhost:${PORT}/admin`);
  console.log(`  Senha   : ${ADMIN_PASSWORD}${process.env.ADMIN_PASSWORD ? '' : '  (padrao — defina ADMIN_PASSWORD para alterar)'}`);
  console.log('');
});
