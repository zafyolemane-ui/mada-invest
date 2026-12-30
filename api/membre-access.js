const crypto = require('crypto');

const PROJECT_ID = 'mada-invest';
const ADMIN_UID = 'RX9Qq7W8eaa3CA4ztjByzPEcBR43';
const API_KEY = process.env.FIREBASE_API_KEY;
const SERVICE_ACCOUNT_RAW = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;

function b64url(value) {
  return Buffer.from(value).toString('base64url');
}

async function getGoogleAccessToken() {
  if (!SERVICE_ACCOUNT_RAW) {
    throw new Error('FIREBASE_SERVICE_ACCOUNT_JSON manquant dans Vercel.');
  }

  const sa = JSON.parse(SERVICE_ACCOUNT_RAW);
  const now = Math.floor(Date.now() / 1000);

  const header = b64url(JSON.stringify({
    alg: 'RS256',
    typ: 'JWT'
  }));

  const claim = b64url(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/cloud-platform',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600
  }));

  const unsigned = `${header}.${claim}`;

  const signature = crypto
    .createSign('RSA-SHA256')
    .update(unsigned)
    .sign(sa.private_key, 'base64url');

  const assertion = `${unsigned}.${signature}`;

  const response = await fetch(
    'https://oauth2.googleapis.com/token',
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        assertion
      })
    }
  );

  const data = await response.json();

  if (!response.ok || !data.access_token) {
    throw new Error(
      data.error_description || data.error ||
      'Google access token failed.'
    );
  }

  return data.access_token;
}

async function verifyAdmin(req) {
  const auth = req.headers.authorization || '';
  const idToken = auth.startsWith('Bearer ')
    ? auth.slice(7)
    : '';

  if (!idToken) {
    throw new Error('Connexion administrateur requise.');
  }

  if (!API_KEY) {
    throw new Error('FIREBASE_API_KEY manquant dans Vercel.');
  }

  const response = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${API_KEY}`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ idToken })
    }
  );

  const data = await response.json();

  if (!response.ok || !data.users || !data.users[0]) {
    throw new Error('Session invalide. Reconnectez-vous.');
  }

  if (data.users[0].localId !== ADMIN_UID) {
    throw new Error('Action réservée à l’administrateur.');
  }
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({
      ok: false,
      error: 'Méthode non autorisée.'
    });
  }

  try {
    await verifyAdmin(req);

    const { uid, action } = req.body || {};

    if (
      typeof uid !== 'string' ||
      !uid ||
      uid === ADMIN_UID
    ) {
      return res.status(400).json({
        ok: false,
        error: 'UID membre invalide.'
      });
    }

    if (action !== 'block' && action !== 'unblock') {
      return res.status(400).json({
        ok: false,
        error: 'Action invalide.'
      });
    }

    const accessToken = await getGoogleAccessToken();

    const authResponse = await fetch(
      `https://identitytoolkit.googleapis.com/v1/projects/${PROJECT_ID}/accounts:update`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          localId: uid,
          disable: action === 'block'
        })
      }
    );

    const authData = await authResponse.json();

    if (!authResponse.ok) {
      throw new Error(
        authData.error?.message ||
        'Firebase Auth tsy nanaiky ny fanovana.'
      );
    }

    const status = action === 'block'
      ? 'BLOQUE'
      : 'ACTIF';

    const firestoreUrl =
      `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/users/${encodeURIComponent(uid)}?updateMask.fieldPaths=accessStatus`;

    const dbResponse = await fetch(firestoreUrl, {
      method: 'PATCH',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        fields: {
          accessStatus: {
            stringValue: status
          }
        }
      })
    });

    const dbData = await dbResponse.json().catch(() => ({}));

    if (!dbResponse.ok) {
      return res.status(502).json({
        ok: false,
        error:
          'Niova ny fidirana Firebase Auth, saingy tsy voatahiry ny sata ao amin’ny profil Firestore. Jereo ny permission an’ny service account. ' +
          (dbData.error?.message || '')
      });
    }

    return res.status(200).json({
      ok: true,
      uid,
      accessStatus: status
    });

  } catch (error) {
    return res.status(400).json({
      ok: false,
      error: error.message || 'Erreur serveur.'
    });
  }
};
