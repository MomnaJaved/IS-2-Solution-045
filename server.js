const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { processRequest } = require("./crypto-service");

const PUBLIC_DIR = path.join(__dirname, "public");

const preferPort = parseInt(process.env.PORT, 10);
const startPort = Number.isFinite(preferPort) && preferPort > 0 ? preferPort : 3000;
/** If PORT is unset, try startPort … startPort + PORT_FALLBACK_RANGE when busy */
const PORT_FALLBACK_RANGE = 15;
const maxPort =
  Number.isFinite(preferPort) && preferPort > 0 ? startPort : startPort + PORT_FALLBACK_RANGE;

const rsaKeys = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".ico": "image/x-icon",
};

function send(res, status, body, headers = {}) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", ...headers });
  res.end(JSON.stringify(body));
}

function serveStatic(req, res) {
  let urlPath = req.url.split("?")[0];
  if (urlPath === "/") urlPath = "/index.html";
  const filePath = path.join(PUBLIC_DIR, path.normalize(urlPath).replace(/^(\.\.(\/|\\|$))+/, ""));
  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end();
    return;
  }
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("Not found");
      return;
    }
    const ext = path.extname(filePath);
    res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
    res.end(data);
  });
}

const server = http.createServer((req, res) => {
  if (req.method === "OPTIONS" && req.url === "/api/crypto") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
    });
    res.end();
    return;
  }

  if (req.method === "POST" && req.url === "/api/crypto") {
    let raw = "";
    req.on("data", (c) => {
      raw += c;
      if (raw.length > 2_000_000) req.destroy();
    });
    req.on("end", () => {
      try {
        const body = raw ? JSON.parse(raw) : {};
        const result = processRequest(body, rsaKeys);
        send(res, 200, { ok: true, result }, { "Access-Control-Allow-Origin": "*" });
      } catch (e) {
        send(res, 400, { ok: false, error: e.message || "Bad request" }, { "Access-Control-Allow-Origin": "*" });
      }
    });
    return;
  }

  if (req.method === "GET" && req.url === "/api/rsa-public") {
    res.writeHead(200, {
      "Content-Type": "text/plain; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
    });
    res.end(rsaKeys.publicKey);
    return;
  }

  if (req.method === "GET") {
    serveStatic(req, res);
    return;
  }

  res.writeHead(405, { "Content-Type": "text/plain" });
  res.end("Method not allowed");
});

function tryListen(port) {
  const onError = (err) => {
    server.removeListener("error", onError);
    if (err.code === "EADDRINUSE") {
      if (port >= maxPort) {
        console.error(
          `No free port in range ${startPort}–${maxPort}. Another process is using port ${startPort} (or your PORT). Try:\n` +
            `  lsof -i TCP:${startPort} -s TCP:LISTEN\n` +
            `  kill <PID>     # or use another port:\n` +
            `  PORT=3001 npm start`
        );
        process.exit(1);
      }
      if (port === startPort && maxPort > startPort) {
        console.warn(`Port ${port} busy, trying ${port + 1}…`);
      }
      tryListen(port + 1);
      return;
    }
    console.error(err);
    process.exit(1);
  };

  server.on("error", onError);
  server.listen(port, () => {
    server.removeListener("error", onError);
    if (port !== startPort) {
      console.warn(`(Using port ${port} because ${startPort} was in use.)`);
    }
    console.log(`Encryption tool running at http://localhost:${port}`);
  });
}

tryListen(startPort);
