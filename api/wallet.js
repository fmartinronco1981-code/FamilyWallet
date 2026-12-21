// Family Wallet v2.2 — API segura + recuperación de documentos antiguos de Mongo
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
const MAX_VAULT_BYTES = 24 * 1024 * 1024;
const MAX_CHUNKS = 64;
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
async function getClient() {
  const uri = process.env.MONGODB_URI || process.env.MONGO_URI || process.env.DATABASE_URL;
  if (!uri) throw Object.assign(new Error('Falta MONGODB_URI en el servidor'), { status: 503 });
  if (!clientPromise) clientPromise = new MongoClient(uri).connect();
  return clientPromise;
}
function currentDbName() { return process.env.MONGODB_DB || 'family_wallet'; }
async function getDb() {
  const client = await getClient();
  return client.db(currentDbName());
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
  return !!b64Bytes(blob.ciphertext, 16, MAX_VAULT_BYTES);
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


// ===== Recuperación v2.2 de la colección antigua en claro =====
// Solo con sesión válida. Busca formas conocidas de la versión anterior en
// las bases/colecciones accesibles con el mismo MONGODB_URI, excluyendo la
// bóveda cifrada actual. No borra nada al buscar ni al importar: el borrado
// antiguo es una acción separada que el cliente pide tras verificar.
const LEGACY_PROTECTED_COLLECTIONS = new Set(['vault', 'login_attempts', 'rate_limits']);
const LEGACY_SECRET_KEYS = /pin|password|passwd|secret|token|api[-_]?key|gemini|authhash/i;

function legacyText(value, max = 2000) {
  if (value === null || value === undefined) return '';
  if (value instanceof Date) return value.toISOString().slice(0, 10);
  if (typeof value === 'object') {
    if (value.$oid) return String(value.$oid);
    if (value.$date) return String(value.$date).slice(0, 10);
    return '';
  }
  return String(value).slice(0, max);
}
function legacyAttachment(value, fallbackName) {
  if (!value) return null;
  let data = '';
  let name = fallbackName;
  let isPdf = false;
  if (typeof value === 'string') {
    data = value;
  } else if (typeof value === 'object') {
    data = value.data || value.dataUrl || value.url || value.base64 || '';
    name = legacyText(value.name || value.filename || fallbackName, 120) || fallbackName;
    isPdf = !!(value.isPdf || /pdf/i.test(String(value.mimeType || value.type || name)));
    if (data && !data.startsWith('data:') && /^[A-Za-z0-9+/=\s]+$/.test(data)) {
      const mime = value.mimeType || value.type || (isPdf ? 'application/pdf' : 'image/jpeg');
      data = `data:${mime};base64,${data.replace(/\s/g, '')}`;
    }
  }
  if (!/^data:(application\/pdf|image\/(jpeg|png|webp|gif));base64,[A-Za-z0-9+/=]+$/.test(data)) return null;
  isPdf = data.startsWith('data:application/pdf');
  return { isPdf, name: name || (isPdf ? 'documento.pdf' : 'foto.jpg'), data };
}
function legacyDocId(doc, sourceKey, index) {
  const raw = legacyText(doc.id || doc.docId || doc._id, 80);
  if (/^[A-Za-z0-9_-]{1,80}$/.test(raw)) return raw;
  const seed = [sourceKey, index, doc.title || doc.name || '', doc.number || doc.docNumber || '', doc.member || doc.owner || ''].join('|');
  return 'legacy_' + crypto.createHash('sha256').update(seed).digest('hex').slice(0, 32);
}
function normalizeLegacyDoc(doc, sourceKey, index) {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return null;
  if (doc.blob && doc.authHash) return null; // bóveda cifrada actual, nunca antigua
  const title = legacyText(doc.title || doc.name || doc.documentName, 120);
  const member = legacyText(doc.member || doc.owner || doc.person || doc.holder, 60);
  const category = legacyText(doc.category || doc.type || doc.kind, 60);
  const number = legacyText(doc.number || doc.docNumber || doc.documentNumber || doc.idNumber, 80);
  const front = legacyAttachment(doc.front || doc.frontImage || doc.image || doc.photo || doc.file || doc.attachment, 'frente.jpg');
  const back = legacyAttachment(doc.back || doc.backImage || doc.reverse, 'reverso.jpg');
  const looksLikeDoc = !!front || !!back || (!!title && !!(member || category || number || doc.expiry || doc.expirationDate));
  if (!looksLikeDoc) return null;
  let expiry = legacyText(doc.expiry || doc.expirationDate || doc.validUntil || doc.expiresAt, 30);
  const dateMatch = expiry.match(/\d{4}-\d{2}-\d{2}/);
  expiry = dateMatch ? dateMatch[0] : '';
  const updatedRaw = doc.updatedAt || doc.modifiedAt || doc.createdAt;
  const updatedAt = typeof updatedRaw === 'number' ? updatedRaw : (Date.parse(updatedRaw || '') || 0);
  return {
    id: legacyDocId(doc, sourceKey, index),
    member: member || 'Papá',
    category: ['DNI', 'Pasaporte', 'Carnet conducir', 'Salud', 'Otros'].includes(category) ? category : 'Otros',
    title: title || 'Documento recuperado',
    number,
    expiry,
    phone: legacyText(doc.phone || doc.telephone, 30).replace(/[^0-9+ ]/g, ''),
    notes: legacyText(doc.notes || doc.note || doc.description, 2000),
    front,
    back,
    updatedAt
  };
}
function collectLegacyValue(value, out, sourceKey, depth = 0) {
  if (!value || depth > 5) return;
  if (Array.isArray(value)) {
    value.forEach((item, i) => collectLegacyValue(item, out, sourceKey, depth + 1));
    return;
  }
  if (typeof value !== 'object') return;
  if (value.blob && value.authHash) return;

  const docArrays = [value.documents, value.docs, value.items, value.walletDocuments];
  let foundArray = false;
  docArrays.forEach(arr => {
    if (!Array.isArray(arr)) return;
    foundArray = true;
    arr.forEach((doc, i) => {
      const normalized = normalizeLegacyDoc(doc, sourceKey, out.documents.length + i);
      if (normalized) out.documents.push(normalized);
    });
  });
  const memberArrays = [value.members, value.familyMembers, value.people];
  memberArrays.forEach(arr => {
    if (!Array.isArray(arr)) return;
    arr.forEach(m => {
      const name = typeof m === 'string' ? m : legacyText(m && (m.name || m.title), 60);
      if (name && !out.members.includes(name)) out.members.push(name.slice(0, 60));
    });
  });
  [value.deletedIds, value.deleted, value.tombstones].forEach(arr => {
    if (!Array.isArray(arr)) return;
    arr.forEach(id => {
      const clean = legacyText(typeof id === 'object' ? (id.id || id._id) : id, 80);
      if (/^[A-Za-z0-9_-]{1,80}$/.test(clean) && !out.deletedIds.includes(clean)) out.deletedIds.push(clean);
    });
  });
  if (!foundArray) {
    const normalized = normalizeLegacyDoc(value, sourceKey, out.documents.length);
    if (normalized) out.documents.push(normalized);
  }
  ['data', 'payload', 'state', 'wallet', 'value', 'config', 'settings'].forEach(key => {
    if (value[key] && typeof value[key] === 'object' && !LEGACY_SECRET_KEYS.test(key)) {
      collectLegacyValue(value[key], out, sourceKey, depth + 1);
    }
  });
}
async function scanLegacyMongo() {
  const client = await getClient();
  const forcedDb = process.env.FAMILY_WALLET_LEGACY_DB || '';
  const forcedCollection = process.env.FAMILY_WALLET_LEGACY_COLLECTION || '';
  let dbNames = [];
  if (forcedDb) {
    dbNames = [forcedDb];
  } else {
    try {
      const listed = await client.db('admin').admin().listDatabases({ nameOnly: true });
      dbNames = (listed.databases || []).map(d => d.name)
        .filter(name => !['admin', 'local', 'config'].includes(name))
        .sort();
    } catch (e) {
      dbNames = [currentDbName()];
    }
    if (!dbNames.includes(currentDbName())) dbNames.unshift(currentDbName());
    // Red de seguridad si Atlas no deja listar todas las bases: nombres
    // habituales y la base que venga en la propia URI (sin exponerla).
    const uri = process.env.MONGODB_URI || process.env.MONGO_URI || process.env.DATABASE_URL || '';
    const uriDb = (uri.match(/\.net\/([^?]+)/) || uri.match(/mongodb(?:\+srv)?:\/\/[^/]+\/([^?]+)/) || [])[1];
    [uriDb && decodeURIComponent(uriDb), 'familywallet', 'family-wallet', 'test'].forEach(name => {
      if (name && !dbNames.includes(name)) dbNames.push(name);
    });
  }

  const all = { documents: [], members: [], deletedIds: [] };
  const sources = [];
  let scannedCollections = 0;
  let scannedRecords = 0;

  for (const dbName of dbNames.slice(0, 20)) {
    const database = client.db(dbName);
    let collections = [];
    try {
      collections = forcedCollection
        ? [{ name: forcedCollection }]
        : await database.listCollections({}, { nameOnly: true }).toArray();
    } catch (e) {
      collections = ['wallets', 'wallet', 'documents', 'documentos', 'family_wallet', 'familia-martin']
        .map(name => ({ name }));
    }
    collections = collections.map(c => c.name).filter(Boolean).sort().slice(0, 100);

    for (const collectionName of collections) {
      if (collectionName.startsWith('system.')) continue;
      if (dbName === currentDbName() && LEGACY_PROTECTED_COLLECTIONS.has(collectionName)) continue;
      scannedCollections += 1;
      let records = [];
      try {
        records = await database.collection(collectionName).find({}).limit(500).toArray();
      } catch (e) { continue; }
      scannedRecords += records.length;
      const found = { documents: [], members: [], deletedIds: [] };
      const recordIds = [];
      records.forEach(record => {
        const beforeDocs = found.documents.length;
        const beforeMembers = found.members.length;
        collectLegacyValue(record, found, `${dbName}.${collectionName}`);
        if (found.documents.length > beforeDocs || found.members.length > beforeMembers) {
          recordIds.push(record._id);
        }
      });
      if (!found.documents.length && !found.members.length) continue;
      found.documents.forEach(doc => {
        const existing = all.documents.findIndex(d => d.id === doc.id);
        if (existing >= 0) {
          if ((doc.updatedAt || 0) >= (all.documents[existing].updatedAt || 0)) all.documents[existing] = doc;
        } else all.documents.push(doc);
      });
      found.members.forEach(m => { if (!all.members.includes(m)) all.members.push(m); });
      found.deletedIds.forEach(id => { if (!all.deletedIds.includes(id)) all.deletedIds.push(id); });
      sources.push({
        database: dbName,
        collection: collectionName,
        documents: found.documents.length,
        members: found.members.length,
        recordIds
      });
      if (scannedRecords >= 2000) break;
    }
    if (scannedRecords >= 2000) break;
  }
  return { ...all, sources, scannedCollections, scannedRecords };
}
function legacyObjectIdVariants(id) {
  const variants = [id];
  try {
    const { ObjectId } = require('mongodb');
    if (typeof id === 'string' && /^[0-9a-fA-F]{24}$/.test(id)) variants.push(new ObjectId(id));
    if (id && typeof id === 'object' && id.$oid) variants.push(new ObjectId(id.$oid));
  } catch (e) { /* se intenta con el valor tal cual */ }
  return variants;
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


    if (action === 'vault-chunk' && req.method === 'GET') {
      const config = await requireAuth(req, res, db);
      if (!config) return;
      const index = Number(url.searchParams.get('index'));
      if (!config.chunkUploadId || !Number.isInteger(index) || index < 0 || index >= config.chunkTotal) {
        return send(res, 404, { error: 'Parte de la bóveda no encontrada' });
      }
      const part = await db.collection('vault_chunks').findOne({ _id: `${config.chunkUploadId}:${index}` });
      if (!part) return send(res, 404, { error: 'Parte de la bóveda no encontrada' });
      return send(res, 200, { index, chunk: part.chunk }, { 'Set-Cookie': renewedSessionCookie(config) });
    }

    if (action === 'vault-chunk' && req.method === 'PUT') {
      const config = await requireAuth(req, res, db);
      if (!config) return;
      const { uploadId, index, total, chunk } = body;
      if (!/^[0-9a-f]{32}$/.test(uploadId || '') || !Number.isInteger(index) || !Number.isInteger(total) ||
          total < 1 || total > MAX_CHUNKS || index < 0 || index >= total ||
          typeof chunk !== 'string' || chunk.length > 800000 || !/^[A-Za-z0-9+/=]+$/.test(chunk)) {
        return send(res, 400, { error: 'Parte de la bóveda no válida' });
      }
      await db.collection('vault_chunks').updateOne(
        { _id: `${uploadId}:${index}` },
        { $set: { uploadId, index, total, chunk, sessionVersion: config.sessionVersion, createdAt: new Date() } },
        { upsert: true }
      );
      return send(res, 200, { ok: true, index });
    }

    if (action === 'vault-commit' && req.method === 'POST') {
      const config = await requireAuth(req, res, db);
      if (!config) return;
      const { uploadId, total, blobMeta, baseVersion } = body;
      if (!/^[0-9a-f]{32}$/.test(uploadId || '') || !Number.isInteger(total) || total < 1 || total > MAX_CHUNKS ||
          !Number.isInteger(baseVersion) || !blobMeta || typeof blobMeta !== 'object') {
        return send(res, 400, { error: 'Datos de la bóveda no válidos' });
      }
      const parts = await db.collection('vault_chunks').find({ uploadId }).sort({ index: 1 }).toArray();
      if (parts.length !== total || parts.some((part, i) => part.index !== i || part.total !== total)) {
        return send(res, 409, { error: 'Faltan partes de la bóveda; vuelve a sincronizar' });
      }
      const blob = { ...blobMeta, ciphertext: parts.map(part => part.chunk).join('') };
      if (!validBlob(blob, config.salt, config.iterations)) {
        return send(res, 400, { error: 'Datos cifrados no válidos' });
      }
      const oldUploadId = config.chunkUploadId || null;
      const updated = await vault.findOneAndUpdate(
        { _id: 'main', version: baseVersion },
        { $set: { blob: null, blobMeta, chunkUploadId: uploadId, chunkTotal: total, updatedAt: new Date() }, $inc: { version: 1 } },
        { returnDocument: 'after' }
      );
      const doc = updated && (updated.value || updated);
      if (!doc || doc.version !== baseVersion + 1) {
        return send(res, 409, { error: 'Otro dispositivo guardó antes' });
      }
      if (oldUploadId && oldUploadId !== uploadId) {
        await db.collection('vault_chunks').deleteMany({ uploadId: oldUploadId });
      }
      return send(res, 200, { version: doc.version }, { 'Set-Cookie': renewedSessionCookie(config) });
    }

    if (action === 'vault' && req.method === 'GET') {
      const config = await requireAuth(req, res, db);
      if (!config) return;
      return send(res, 200, config.chunkUploadId ? { blob: null, chunked: true, chunks: config.chunkTotal, blobMeta: config.blobMeta, version: config.version } : { blob: config.blob || null, version: config.version }, { 'Set-Cookie': renewedSessionCookie(config) });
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
        { $set: { blob: body.blob, blobMeta: null, chunkUploadId: null, chunkTotal: 0, updatedAt: new Date() }, $inc: { version: 1 } },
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
            blob: body.blob, blobMeta: null, chunkUploadId: null, chunkTotal: 0, sessionVersion: newSessionVersion, updatedAt: new Date()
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


    if (action === 'legacy-preview' && req.method === 'POST') {
      const config = await requireAuth(req, res, db);
      if (!config) return;
      const legacy = await scanLegacyMongo();
      return send(res, 200, {
        documents: legacy.documents.length,
        members: legacy.members.length,
        sources: legacy.sources.map(s => ({
          database: s.database, collection: s.collection,
          documents: s.documents, members: s.members
        })),
        scannedCollections: legacy.scannedCollections,
        scannedRecords: legacy.scannedRecords
      }, { 'Set-Cookie': renewedSessionCookie(config) });
    }

    if (action === 'legacy-import' && req.method === 'POST') {
      const config = await requireAuth(req, res, db);
      if (!config) return;
      const legacy = await scanLegacyMongo();
      const offset = Math.max(0, Number(body.offset) || 0);
      const batch = [];
      let approxBytes = 0;
      for (let i = offset; i < legacy.documents.length && batch.length < 20; i += 1) {
        const size = JSON.stringify(legacy.documents[i]).length;
        if (batch.length && approxBytes + size > 2500000) break;
        batch.push(legacy.documents[i]);
        approxBytes += size;
      }
      const nextOffset = offset + batch.length;
      return send(res, 200, {
        documents: batch,
        members: offset === 0 ? legacy.members : [],
        deletedIds: offset === 0 ? legacy.deletedIds : [],
        total: legacy.documents.length,
        nextOffset,
        done: nextOffset >= legacy.documents.length,
        sources: legacy.sources
      }, { 'Set-Cookie': renewedSessionCookie(config) });
    }

    if (action === 'legacy-delete' && req.method === 'POST') {
      const config = await requireAuth(req, res, db);
      if (!config) return;
      if (body.confirm !== 'BORRAR_ANTIGUOS') {
        return send(res, 400, { error: 'Falta la confirmación de borrado' });
      }
      if (!Array.isArray(body.sources) || !body.sources.length || body.sources.length > 50) {
        return send(res, 400, { error: 'Fuentes antiguas no válidas' });
      }
      const client = await getClient();
      let deleted = 0;
      for (const source of body.sources) {
        const dbName = String(source.database || '');
        const collectionName = String(source.collection || '');
        if (!/^[A-Za-z0-9_.-]{1,80}$/.test(dbName) || !/^[A-Za-z0-9_.-]{1,120}$/.test(collectionName)) continue;
        if (['admin', 'local', 'config'].includes(dbName) || collectionName.startsWith('system.')) continue;
        if (dbName === currentDbName() && LEGACY_PROTECTED_COLLECTIONS.has(collectionName)) continue;
        const ids = Array.isArray(source.recordIds) ? source.recordIds.slice(0, 500) : [];
        if (!ids.length) continue;
        const variants = ids.flatMap(legacyObjectIdVariants);
        const result = await client.db(dbName).collection(collectionName)
          .deleteMany({ _id: { $in: variants } });
        deleted += result.deletedCount || 0;
      }
      return send(res, 200, { deleted }, { 'Set-Cookie': renewedSessionCookie(config) });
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
