const crypto = require('crypto');

const PROJECT_ID = 'mada-invest';
const API_KEY = process.env.FIREBASE_API_KEY;
const SERVICE_ACCOUNT_RAW = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;

function b64url(value) {
  return Buffer.from(value).toString('base64url');
}

async function getGoogleAccessToken() {
  if (!SERVICE_ACCOUNT_RAW) throw new Error('FIREBASE_SERVICE_ACCOUNT_JSON manquant dans Vercel.');
  const sa = JSON.parse(SERVICE_ACCOUNT_RAW);
  if (sa.project_id !== PROJECT_ID || !sa.client_email || !sa.private_key) {
    throw new Error('Service account Firebase invalide ou mauvais projet.');
  }
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = b64url(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/datastore',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600
  }));
  const unsigned = `${header}.${claim}`;
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(unsigned);
  signer.end();
  const assertion = `${unsigned}.${signer.sign(sa.private_key, 'base64url')}`;
  const response = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion })
  });
  const data = await response.json();
  if (!response.ok || !data.access_token) throw new Error('Google OAuth: ' + (data.error_description || data.error || 'échec'));
  return data.access_token;
}

async function verifyFirebaseUser(idToken) {
  if (!API_KEY) throw new Error('FIREBASE_API_KEY manquant dans Vercel.');
  const response = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${API_KEY}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ idToken })
  });
  const data = await response.json();
  if (!response.ok || !data.users?.[0]?.localId) throw new Error('Session Firebase invalide.');
  return data.users[0].localId;
}

const docName = path => `projects/${PROJECT_ID}/databases/(default)/documents/${path}`;
function decode(v) {
  if (!v) return null;
  if ('stringValue' in v) return v.stringValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return Number(v.doubleValue);
  if ('booleanValue' in v) return v.booleanValue;
  if ('nullValue' in v) return null;
  if ('timestampValue' in v) return v.timestampValue;
  if ('arrayValue' in v) return (v.arrayValue.values || []).map(decode);
  if ('mapValue' in v) return decodeFields(v.mapValue.fields || {});
  return null;
}
function decodeFields(fields) {
  const out = {};
  for (const [key, value] of Object.entries(fields || {})) out[key] = decode(value);
  return out;
}
function encode(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === 'string') return { stringValue: v };
  if (typeof v === 'boolean') return { booleanValue: v };
  if (typeof v === 'number') return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  if (Array.isArray(v)) return { arrayValue: { values: v.map(encode) } };
  if (typeof v === 'object') return { mapValue: { fields: encodeFields(v) } };
  return { stringValue: String(v) };
}
function encodeFields(obj) {
  const fields = {};
  for (const [key, value] of Object.entries(obj)) fields[key] = encode(value);
  return fields;
}

async function firestoreRequest(url, token, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', ...(options.headers || {}) }
  });
  const raw = await response.text();
  let data = null;
  try { data = raw ? JSON.parse(raw) : null; } catch (_) {}
  if (!response.ok) throw new Error(data?.error?.message || `Firestore HTTP ${response.status}`);
  return data;
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Méthode non autorisée.' });
  try {
    const authHeader = req.headers.authorization || '';
    const idToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
    if (!idToken) return res.status(401).json({ ok: false, error: 'Connexion requise.' });
    const uid = await verifyFirebaseUser(idToken);
    const { planCode, purchaseId } = req.body || {};
    if (!/^V(?:[1-9]|10)$/.test(String(planCode || '')) || !/^\d+_V(?:[1-9]|10)$/.test(String(purchaseId || ''))) {
      return res.status(400).json({ ok: false, error: 'Achat VIP invalide.' });
    }

    const token = await getGoogleAccessToken();
    const root = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents`;
    const buyerPath = `users/${uid}`;
    const first = await firestoreRequest(`${root}/${buyerPath}`, token);
    const buyer = decodeFields(first.fields || {});
    const purchase = buyer.activePlansData?.[planCode];
    if (!purchase || purchase.status !== 'Actif' || purchase.purchaseId !== purchaseId || Number(purchase.price) <= 0) {
      return res.status(403).json({ ok: false, error: 'Achat VIP non confirmé dans le profil membre.' });
    }

    const purchasePrice = Number(purchase.price);
    const rates = [0.10, 0.02, 0.01];
    const uplines = [];
    let nextUid = buyer.referredByUid;
    const seen = new Set([uid]);
    for (let level = 1; level <= 3 && nextUid; level++) {
      if (typeof nextUid !== 'string' || seen.has(nextUid)) break;
      seen.add(nextUid);
      const path = `users/${nextUid}`;
      let profile = {};
      try {
        const doc = await firestoreRequest(`${root}/${path}`, token);
        profile = decodeFields(doc.fields || {});
      } catch (_) { break; }
      const amount = Math.floor(purchasePrice * rates[level - 1]);
      if (amount > 0) uplines.push({ uid: nextUid, level, amount, profile });
      nextUid = profile.referredByUid;
    }
    if (!uplines.length) return res.status(200).json({ ok: true, credited: 0, message: 'Tsy misy parrain N1–N3 voafaritra.' });

    const markerId = crypto.createHash('sha256').update(`${uid}|${purchaseId}`).digest('hex');
    const markerPath = `referralBonuses/${markerId}`;
    const transactionResult = await firestoreRequest(`${root}:beginTransaction`, token, {
      method: 'POST', body: JSON.stringify({ options: { readWrite: {} } })
    });
    const transaction = transactionResult.transaction;
    const readPaths = [...new Set([...uplines.map(x => `users/${x.uid}`), markerPath])];
    const batch = await firestoreRequest(`${root}:documents:batchGet`, token, {
      method: 'POST', body: JSON.stringify({ documents: readPaths.map(docName), transaction })
    });
    const docs = new Map();
    for (const item of batch || []) {
      if (item.found) docs.set(item.found.name, item.found);
      if (item.missing) docs.set(item.missing, null);
    }
    const markerName = docName(markerPath);
    if (docs.get(markerName)) {
      await firestoreRequest(`${root}:rollback`, token, { method: 'POST', body: JSON.stringify({ transaction }) }).catch(() => {});
      return res.status(200).json({ ok: true, credited: 0, duplicate: true });
    }

    const writes = [];
    const credited = [];
    for (const upline of uplines) {
      const name = docName(`users/${upline.uid}`);
      const existing = docs.get(name);
      if (!existing) continue;
      const data = decodeFields(existing.fields || {});
      const ledger = Array.isArray(data.ledger) ? data.ledger.slice(-99) : [];
      ledger.push({
        type: 'Bonus équipe', amount: upline.amount, direction: 'credit',
        note: `Bonus N${upline.level} après achat ${planCode}`,
        level: upline.level, sourceUid: uid, plan: planCode, purchaseId,
        createdAt: new Date().toISOString()
      });
      writes.push({ update: { name, fields: encodeFields({ balance: Math.max(0, Number(data.balance || 0)) + upline.amount, ledger }) }, updateMask: { fieldPaths: ['balance', 'ledger'] } });
      credited.push({ level: upline.level, amount: upline.amount });
    }
    writes.push({
      update: { name: markerName, fields: encodeFields({ buyerUid: uid, planCode, purchaseId, purchasePrice, credited, createdAt: new Date().toISOString() }) },
      currentDocument: { exists: false }
    });
    await firestoreRequest(`${root}:commit`, token, {
      method: 'POST', body: JSON.stringify({ transaction, writes })
    });
    return res.status(200).json({ ok: true, credited: credited.reduce((sum, x) => sum + x.amount, 0), levels: credited });
  } catch (error) {
    console.error('credit-referral error:', error);
    return res.status(500).json({ ok: false, error: error.message || 'Erreur serveur.' });
  }
};
