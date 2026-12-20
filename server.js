// Family Wallet v2.0 segura — server.js
// Destino: server.js en la RAÍZ del repo (junto a package.json).
//
// Para qué sirve: ejecutar la app fuera de Vercel (en tu ordenador con
// "node server.js" o en un hosting que arranque server.js).
// En Vercel NO hace falta: Vercel sirve public/index.html y ejecuta
// api/wallet.js directamente. Este archivo puede quedarse en el repo
// sin estorbar, pero NO añadas en vercel.json rutas/builds que manden
// todo a server.js: el vercel.json nuevo solo lleva cabeceras.
//
// Seguridad:
// - La única ruta de datos es /api/wallet y la atiende el MISMO handler
//   seguro de api/wallet.js (login en servidor, sesión, bloqueo).
// - Las rutas antiguas abiertas (/api/wallet/familia-martin/...) NO
//   existen aquí: responden 404. No las resucites.
// - Solo se sirve public/index.html (o index.html en la raíz si no hay
//   carpeta public). Nada de listar carpetas ni servir otros archivos:
//   server.js, package.json y api/ no se pueden descargar por la web.
// - Sin dependencias nuevas: solo Node y la dependencia "mongodb" que
//   ya usa api/wallet.js. Comprueba en package.json que existe:
//     "mongodb": "^6.0.0"
//   y, si quieres arrancarlo con npm start, añade en scripts:
//     "start": "node server.js"
//
// Variables de entorno (las mismas que en Vercel, nunca en el código):
//   MONGODB_URI, FAMILY_WALLET_SESSION_SECRET (mín. 32 caracteres),
//   FAMILY_WALLET_SETUP_TOKEN (solo primera vez), GEMINI_API_KEY (opcional).
// Ojo en local: la cookie de sesión es Secure; en http://localhost Chrome
// la acepta, otros navegadores pueden no guardarla. En producción, HTTPS.
const http = require('http');
const fs = require('fs');
const path = require('path');

const walletHandler = require('./api/wallet.js');

const PORT = process.env.PORT || 3000;
const INDEX_CANDIDATES = [
  path.join(__dirname, 'public', 'index.html'),
  path.join(__dirname, 'index.html')
];

const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cache-Control': 'no-store'
};

function sendJson(res, status, obj) {
  res.writeHead(status, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}

function serveIndex(req, res) {
  const file = INDEX_CANDIDATES.find((candidate) => fs.existsSync(candidate));
  if (!file) return sendJson(res, 500, { error: 'Falta public/index.html' });
  fs.readFile(file, (err, data) => {
    if (err) return sendJson(res, 500, { error: 'No se pudo leer el index' });
    res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': 'text/html; charset=utf-8' });
    res.end(req.method === 'HEAD' ? undefined : data);
  });
}

const server = http.createServer((req, res) => {
  let pathname;
  try {
    pathname = new URL(req.url, 'http://family-wallet.local').pathname;
  } catch (e) {
    return sendJson(res, 400, { error: 'Petición no válida' });
  }

  // Única ruta de datos: el handler seguro. Cualquier /api/wallet/... con
  // algo detrás (las rutas antiguas por nombre de bóveda) cae en 404.
  if (pathname === '/api/wallet') {
    Promise.resolve(walletHandler(req, res)).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { error: 'Error del servidor' });
    });
    return;
  }

  if ((pathname === '/' || pathname === '/index.html') && (req.method === 'GET' || req.method === 'HEAD')) {
    return serveIndex(req, res);
  }

  return sendJson(res, 404, { error: 'Ruta no encontrada' });
});

server.listen(PORT, () => {
  console.log(`Family Wallet segura en http://localhost:${PORT}`);
});
