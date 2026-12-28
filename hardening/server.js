// Minimal training API used to exercise the hardened container and proxy.
const http = require('node:http');

const server = http.createServer((req, res) => {
  const send = (code, body) => {
    res.writeHead(code, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  };
  if (req.url === '/health') return send(200, { status: 'ok' });
  if (req.url.startsWith('/api/auth/')) return send(401, { error: 'invalid credentials' });
  return send(200, { service: 'training-api' });
});

server.listen(3000, '0.0.0.0');
process.on('SIGTERM', () => server.close(() => process.exit(0)));
