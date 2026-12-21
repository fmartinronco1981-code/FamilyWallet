// Family Wallet — API segura (Vercel + MongoDB)
// Destino: api/wallet.js  (sustituye y borra las rutas antiguas api/wallet/...)
//
// Variables de entorno en Vercel (nunca en el código):
//   MONGODB_URI                    la que ya usaba el backend
//   MONGODB_DB                     opcional; por defecto family_wallet
//   FAMILY_WALLET_SESSION_SECRET    secreto largo aleatorio (mín. 32 caracteres)
//   FAMILY_WALLET_SETUP_TOKEN       solo para la primera puesta en marcha; borrar después
//   GEMINI_API_KEY                 opcional, clave NUEVA de IA (la antigua estaba expuesta)
//   GEMINI_MODEL                   opcional
//
// El servidor nunca recibe la frase familiar ni la clave de cifrado.
// Solo guarda el texto cifrado que le manda el móvil.
const crypto = require('crypto');
const { MongoClient } = require('mongodb');

const SESSION_COOKIE = 'fw_session';
const SESSION_MAX_AGE = 90 * 24 * 60 * 60; // 90 días por aparato recordado; se renueva al usar la bóveda
const MAX_BODY_BYTES = 4 * 1024 * 1024;
const LOGIN_MAX_FAILS = 5;
const LOGIN_LOCK_MS = 15 * 60 * 1000;
const GEMINI_DAILY_LIMIT = 30;
const GEMINI_PROMPT = `Analiza este documento oficial o tarjeta familiar español/internacional. Devuelve ÚNICAMENTE un JSON válido sin bloques markdown con estas claves exactas:
{
  "category": "una de estas opciones exactas: DNI, Pasaporte, Carnet conducir, Salud, Otros",
  "title": "nombre corto descriptivo (ej: DNI, Pasaporte, Tarjeta Seguridad Social, Seguro Adeslas)",
  "number": "número principal de documento, DNI, pasaporte, SIP, número de afiliación o póliza",
  "expiry": "fecha de caducidad en formato YYYY-MM-DD o cadena vacía si no tiene",
  "phone": "teléfono de asistencia o urgencias si aparece, o cadena vacía",
  "notes": "datos secundarios útiles como número de soporte/IDESP, grupo sanguíneo, clase de permiso o titular"
}`;

let clientPromise = null;
async function getDb() {
  const uri = process.env.MONGODB_URI || process.env.MONGO_URI || process.env.DATABASE_URL;
  if (!uri) throw Object.assign(new Error('Falta MONGODB_URI en el servidor'), { status: 503 });
  if (!clientPromise) clientPromise = new MongoClient(uri).connect();
  const client = await clientPromise;
  return client.db(process.env.MONGODB_DB || 'family_wallet');
}
function sessionSecret() {
  const secret = process.env.FAMILY_WALLET_SESSION_SECRET || '';
  if (secret.length < 32) throw Object.assign(new Error('Falta FAMILY_WALLET_SESSION_SECRET (mínimo 32 caracteres)'), { status: 503 });
  return secret;
}
function send(res, status, obj, extraHeaders) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (extraHeaders) Object.entries(extraHeaders).forEach(([k, v]) => res.setHeader(k, v));
  res.end(JSON.stringify(obj));
}
async function readBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string') return req.body ? JSON.parse(req.body) : {};
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw Object.assign(new Error('Datos demasiado grandes'), { status: 413 });
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  return text ? JSON.parse(text) : {};
}
function sha256Hex(buffer) { return crypto.createHash('sha256').update(buffer).digest('hex'); }
function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}
function b64Bytes(value, min, max) {
  if (typeof value !== 'string' || value.length > Math.ceil(max * 4 / 3) + 8) return null;
  try {
    const buf = Buffer.from(value, 'base64');
    return buf.length >= min && buf.length <= max ? buf : null;
  } catch (e) { return null; }
}
function validBlob(blob, expectedSalt, expectedIterations) {
  if (!blob || blob.v !== 1 || blob.alg !== 'AES-GCM-256' || blob.kdf !== 'PBKDF2-SHA256') return false;
  if (expectedSalt && blob.salt !== expectedSalt) return false;
  if (expectedIterations && blob.iterations !== expectedIterations) return false;
  if (!b64Bytes(blob.salt, 16, 32)) return false;
  if (!b64Bytes(blob.iv, 12, 12)) return false;
  if (!Number.isInteger(blob.iterations) || blob.iterations < 100000 || blob.iterations > 2000000) return false;
  return !!b64Bytes(blob.ciphertext, 16, MAX_BODY_BYTES);
}
function signSession(sessionVersion) {
  const payload = Buffer.from(JSON.stringify({ sv: sessionVersion, exp: Date.now() + SESSION_MAX_AGE * 1000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', sessionSecret()).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}
function renewedSessionCookie(config) {
  return sessionCookie(signSession(config.sessionVersion), SESSION_MAX_AGE);
}
function sessionCookie(value, maxAge) {
  return `${SESSION_COOKIE}=${value}; Path=/api/wallet; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}
function readSession(req) {
  const header = req.headers.cookie || '';
  const match = header.split(';').map(s => s.trim()).find(s => s.startsWith(SESSION_COOKIE + '='));
  if (!match) return null;
  const value = match.slice(SESSION_COOKIE.length + 1);
  const [payload, sig] = value.split('.');
  if (!payload || !sig) return null;
  const expected = crypto.createHmac('sha256', sessionSecret()).update(payload).digest('base64url');
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return data.exp > Date.now() ? data : null;
  } catch (e) { return null; }
}
function clientIp(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return forwarded || (req.socket && req.socket.remoteAddress) || 'unknown';
}
function ipHash(req) {
  return crypto.createHmac('sha256', sessionSecret()).update(clientIp(req)).digest('hex');
}
async function getConfig(db) {
  return db.collection('vault').findOne({ _id: 'main' });
}
async function requireAuth(req, res, db) {
  const config = await getConfig(db);
  if (!config) { send(res, 409, { error: 'La bóveda aún no está creada' }); return null; }
  const session = readSession(req);
  if (!session || session.sv !== config.sessionVersion) {
    send(res, 401, { error: 'No autorizado' });
    return null;
  }
  return config;
}
function checkMutationHeaders(req, res) {
  if (req.headers['x-family-wallet'] !== '1') { send(res, 403, { error: 'Petición no válida' }); return false; }
  const origin = req.headers.origin;
  const host = req.headers.host;
  if (origin && host) {
    try {
      if (new URL(origin).host !== host) { send(res, 403, { error: 'Origen no válido' }); return false; }
    } catch (e) { send(res, 403, { error: 'Origen no válido' }); return false; }
  }
  return true;
}

async function handler(req, res) {
  try {
    sessionSecret();
    const url = new URL(req.url, 'https://family-wallet.local');
    const action = url.searchParams.get('action') || '';
    const db = await getDb();
    const vault = db.collection('vault');

    if (action === 'auth-params' && req.method === 'GET') {
      const config = await getConfig(db);
      if (!config) return send(res, 200, { setupRequired: true });
      return send(res, 200, { setupRequired: false, salt: config.salt, iterations: config.iterations });
    }

    if (req.method !== 'GET' && !checkMutationHeaders(req, res)) return;
    const body = req.method === 'GET' ? {} : await readBody(req);

    if (action === 'setup' && req.method === 'POST') {
      const setupToken = process.env.FAMILY_WALLET_SETUP_TOKEN || '';
      if (setupToken.length < 16) return send(res, 503, { error: 'Falta el código de instalación en el servidor' });
      const given = crypto.createHash('sha256').update(String(body.setupToken || '')).digest('hex');
      const expected = crypto.createHash('sha256').update(setupToken).digest('hex');
      if (!safeEqualHex(given, expected)) return send(res, 401, { error: 'Código de instalación incorrecto' });
      if (await getConfig(db)) return send(res, 409, { error: 'La bóveda ya está creada' });
      if (!b64Bytes(body.salt, 16, 32) || !/^[0-9a-f]{64}$/.test(body.authHash || '') ||
          !validBlob(body.blob, body.salt, body.iterations)) {
        return send(res, 400, { error: 'Datos de instalación no válidos' });
      }
      const doc = {
        _id: 'main', salt: body.salt, iterations: body.iterations, authHash: body.authHash,
        blob: body.blob, version: 1, sessionVersion: 1,
        createdAt: new Date(), updatedAt: new Date()
      };
      try { await vault.insertOne(doc); }
      catch (e) { return send(res, 409, { error: 'La bóveda ya está creada' }); }
      return send(res, 200, { version: 1 }, { 'Set-Cookie': sessionCookie(signSession(1), SESSION_MAX_AGE) });
    }

    if (action === 'login' && req.method === 'POST') {
      const config = await getConfig(db);
      if (!config) return send(res, 409, { error: 'La bóveda aún no está creada' });
      const attempts = db.collection('login_attempts');
      const key = ipHash(req);
      const record = await attempts.findOne({ _id: key });
      if (record && record.lockedUntil && record.lockedUntil > Date.now()) {
        return send(res, 429, { error: 'Demasiados intentos. Espera unos minutos.' });
      }
      const authKey = b64Bytes(body.authKey, 32, 32);
      const ok = authKey && safeEqualHex(sha256Hex(authKey), config.authHash);
      if (!ok) {
        const count = ((record && record.lockedUntil && record.lockedUntil <= Date.now()) ? 0 : (record ? record.count || 0 : 0)) + 1;
        await attempts.updateOne(
          { _id: key },
          { $set: { count, lockedUntil: count >= LOGIN_MAX_FAILS ? Date.now() + LOGIN_LOCK_MS : 0, updatedAt: new Date() } },
          { upsert: true }
        );
        return send(res, 401, { error: 'Frase incorrecta' });
      }
      await attempts.deleteOne({ _id: key });
      return send(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie(signSession(config.sessionVersion), SESSION_MAX_AGE) });
    }

    if (action === 'logout' && req.method === 'POST') {
      return send(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie('', 0) });
    }

    if (action === 'vault' && req.method === 'GET') {
      const config = await requireAuth(req, res, db);
      if (!config) return;
      return send(res, 200, { blob: config.blob || null, version: config.version }, { 'Set-Cookie': renewedSessionCookie(config) });
    }

    if (action === 'vault' && req.method === 'PUT') {
      const config = await requireAuth(req, res, db);
      if (!config) return;
      if (!validBlob(body.blob, config.salt, config.iterations)) {
        return send(res, 400, { error: 'Datos cifrados no válidos' });
      }
      if (!Number.isInteger(body.baseVersion)) return send(res, 400, { error: 'Versión no válida' });
      const updated = await vault.findOneAndUpdate(
        { _id: 'main', version: body.baseVersion },
        { $set: { blob: body.blob, updatedAt: new Date() }, $inc: { version: 1 } },
        { returnDocument: 'after' }
      );
      const doc = updated && (updated.value || updated);
      if (!doc || doc.version !== body.baseVersion + 1) {
        return send(res, 409, { error: 'Otro dispositivo guardó antes' });
      }
      return send(res, 200, { version: doc.version }, { 'Set-Cookie': renewedSessionCookie(config) });
    }

    if (action === 'change-passphrase' && req.method === 'POST') {
      const config = await requireAuth(req, res, db);
      if (!config) return;
      if (!b64Bytes(body.salt, 16, 32) || !/^[0-9a-f]{64}$/.test(body.authHash || '') ||
          !validBlob(body.blob, body.salt, body.iterations) || !Number.isInteger(body.baseVersion)) {
        return send(res, 400, { error: 'Datos no válidos' });
      }
      const newSessionVersion = config.sessionVersion + 1;
      const updated = await vault.findOneAndUpdate(
        { _id: 'main', version: body.baseVersion, sessionVersion: config.sessionVersion },
        {
          $set: {
            salt: body.salt, iterations: body.iterations, authHash: body.authHash,
            blob: body.blob, sessionVersion: newSessionVersion, updatedAt: new Date()
          },
          $inc: { version: 1 }
        },
        { returnDocument: 'after' }
      );
      const doc = updated && (updated.value || updated);
      if (!doc || doc.version !== body.baseVersion + 1) {
        return send(res, 409, { error: 'Otro dispositivo guardó antes' });
      }
      return send(res, 200, { version: doc.version }, { 'Set-Cookie': sessionCookie(signSession(newSessionVersion), SESSION_MAX_AGE) });
    }

    if (action === 'gemini' && req.method === 'POST') {
      const config = await requireAuth(req, res, db);
      if (!config) return;
      const apiKey = process.env.GEMINI_API_KEY || '';
      if (!apiKey) return send(res, 503, { error: 'La lectura con IA no está configurada en el servidor' });
      const mime = String(body.mimeType || '');
      if (!['image/jpeg', 'image/png', 'image/webp'].includes(mime)) {
        return send(res, 400, { error: 'Formato de imagen no válido' });
      }
      if (!b64Bytes(body.base64Data, 100, 1500000)) {
        return send(res, 400, { error: 'Imagen no válida o demasiado grande' });
      }
      const day = new Date().toISOString().slice(0, 10);
      const limitKey = `gemini:${day}:${ipHash(req)}`;
      const limits = db.collection('rate_limits');
      const counter = await limits.findOneAndUpdate(
        { _id: limitKey }, { $inc: { count: 1 }, $set: { updatedAt: new Date() } },
        { upsert: true, returnDocument: 'after' }
      );
      const counterDoc = counter && (counter.value || counter);
      if (counterDoc && counterDoc.count > GEMINI_DAILY_LIMIT) {
        return send(res, 429, { error: 'Límite diario de lectura con IA alcanzado' });
      }
      const model = process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite';
      const upstream = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-goog-api-key': apiKey },
          body: JSON.stringify({
            contents: [{ parts: [{ text: GEMINI_PROMPT }, { inline_data: { mime_type: mime, data: body.base64Data } }] }],
            generationConfig: { temperature: 0.1, responseMimeType: 'application/json' }
          })
        }
      );
      const data = await upstream.json().catch(() => ({}));
      if (!upstream.ok) return send(res, 502, { error: 'El servicio de IA no respondió bien' });
      const rawText = (((data.candidates || [])[0] || {}).content || {}).parts?.[0]?.text || '';
      let result;
      try { result = JSON.parse(rawText.replace(/^```json\s*/i, '').replace(/```$/i, '').trim()); }
      catch (e) { return send(res, 502, { error: 'La IA devolvió datos no válidos' }); }
      return send(res, 200, { result });
    }

    return send(res, 404, { error: 'Ruta no encontrada' });
  } catch (err) {
    const status = err && err.status ? err.status : 500;
    return send(res, status, { error: status === 500 ? 'Error del servidor' : err.message });
  }
}

handler.config = { api: { bodyParser: { sizeLimit: '4mb' } } };
module.exports = handler;
