// DNS-pinned JSON-RPC transport for the WalletConnect signer.
//
// Every RPC request the signer makes (chain check, code, simulation,
// gas/fee reads, conduit proof, broadcast, receipt polling) goes
// through an ethers FetchRequest whose getUrlFunc is replaced with
// the pinned transport below: the hostname is resolved ONCE,
// every answer must be a public IP, the socket connects to a
// validated IP, and TLS still verifies the original hostname
// (SNI + certificate). A second, rebinding DNS answer can never
// steer the connection internal, and redirects are never followed
// (a 3xx is returned to ethers as-is and fails there).
//
// A cached pinned IP can die before the TTL expires. Connection
// failures try the other validated IPs, then evict the cache,
// resolve+validate once more, and retry once. TLS certificate
// failures fail closed immediately (never hunt for another IP
// that might be an attacker). There is no silent fallback to an
// unpinned hostname connection.
const https = require('https');
const validate = require('./validate');

const MAX_BODY = 8 * 1024 * 1024; // JSON-RPC replies are small
const PIN_TTL_MS = 120000; // re-resolve+revalidate every 2 minutes
const TLS_ERROR = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|DEPTH_ZERO|HOSTNAME/i;

function isTlsError(err) {
  return TLS_ERROR.test(String((err && (err.code || err.message)) || ''));
}

function attemptPinned(url, req, deps, pinned) {
  const u = new URL(url);
  const body = req.body ? Buffer.from(req.body) : null;
  const headers = { ...(req.headers || {}) };
  if (body) headers['Content-Length'] = body.length;
  const request = deps.httpsRequest || https.request;
  return new Promise((resolve, reject) => {
    const r = request({
      protocol: 'https:', hostname: u.hostname, port: 443,
      path: u.pathname || '/', method: req.method || 'POST',
      headers,
      servername: u.hostname, rejectUnauthorized: true,
      lookup: validate.pinnedLookup(pinned),
      timeout: deps.timeoutMs || 15000,
    }, res => {
      const chunks = [];
      let size = 0;
      res.on('data', c => {
        size += c.length;
        if (size > MAX_BODY) {
          r.destroy(new Error('STOP respons RPC terlalu besar'));
          return;
        }
        chunks.push(c);
      });
      res.on('end', () => resolve({
        statusCode: res.statusCode,
        statusMessage: res.statusMessage || '',
        headers: res.headers || {},
        body: Buffer.concat(chunks),
      }));
      res.on('error', reject);
    });
    r.on('timeout', () => r.destroy(
      new Error('STOP RPC timeout (pinned transport)')));
    r.on('error', reject);
    if (body) r.write(body);
    r.end();
  });
}

// One pinned HTTPS request. deps are injectable for offline tests:
// lookupAll (DNS), httpsRequest, now.
async function pinnedHttpsRequest(url, req, deps = {}, pinCache) {
  const clean = validate.validateRpcUrl(url);
  const u = new URL(clean);
  const now = deps.now || Date.now;
  let lastErr = null;
  // Pass 0 uses the cache when fresh; pass 1 is the single
  // re-resolve retry after every cached IP failed to connect.
  for (let pass = 0; pass < 2; pass++) {
    let pinned = pass === 0 && pinCache && pinCache.get(u.hostname);
    if (!pinned || now() - pinned.at > PIN_TTL_MS) {
      const addrs = await validate.resolvePinnedHosts(
        u.hostname, deps.lookupAll);
      pinned = { addrs, at: now() };
      if (pinCache) pinCache.set(u.hostname, pinned);
    }
    // Back-compat: a cache entry from an older shape has one addr.
    const addrs = pinned.addrs || [pinned];
    for (const addr of addrs) {
      try {
        return await attemptPinned(clean, req, deps, addr);
      } catch (err) {
        if (isTlsError(err) ||
            /terlalu besar/.test(String(err && err.message))) {
          throw new Error(
            'STOP RPC pinned gagal, tidak fallback ke hostname ' +
            'biasa: ' + err.message);
        }
        lastErr = err;
      }
    }
    if (pinCache) pinCache.delete(u.hostname);
  }
  throw new Error(
    'STOP RPC pinned gagal sesudah resolve ulang, tidak fallback ' +
    'ke hostname biasa: ' + (lastErr && lastErr.message));
}

// Build an ethers JsonRpcProvider whose entire transport is the
// pinned request above. ethers is injectable for offline tests.
function createPinnedProvider(ethers, url, chainId, deps = {}) {
  const clean = validate.validateRpcUrl(url);
  const fetchReq = new ethers.FetchRequest(clean);
  const pinCache = new Map();
  fetchReq.getUrlFunc = async (req /*, signal */) => {
    const out = await pinnedHttpsRequest(clean, {
      method: req.method, headers: req.headers, body: req.body,
    }, deps, pinCache);
    return new ethers.FetchResponse(out.statusCode,
      out.statusMessage, out.headers, out.body, fetchReq);
  };
  return new ethers.JsonRpcProvider(fetchReq, Number(chainId),
    { staticNetwork: true });
}

module.exports = { createPinnedProvider, pinnedHttpsRequest,
  PIN_TTL_MS, MAX_BODY };
