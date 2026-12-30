const crypto = require("crypto");

const PROJECT_ID = "mada-invest";
const ADMIN_UID = "RX9Qq7W8eaa3CA4ztjByzPEcBR43";

const API_KEY = process.env.FIREBASE_API_KEY;
const SERVICE_ACCOUNT_RAW = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;

function b64url(value) {
  return Buffer.from(value).toString("base64url");
}

async function getGoogleAccessToken() {
  if (!SERVICE_ACCOUNT_RAW) {
    throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON manquant.");
  }

  const sa = JSON.parse(SERVICE_ACCOUNT_RAW);
  const now = Math.floor(Date.now() / 1000);

  const header = b64url(JSON.stringify({
    alg: "RS256",
    typ: "JWT"
  }));

  const payload = b64url(JSON.stringify({
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/cloud-platform",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  }));

  const unsigned = `${header}.${payload}`;

  const signer = crypto.createSign("RSA-SHA256");
  signer.update(unsigned);
  signer.end();

  const signature = signer.sign(sa.private_key, "base64url");
  const assertion = `${unsigned}.${signature}`;

  const response = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion
      })
    }
  );

  const data = await response.json();

  if (!response.ok || !data.access_token) {
    throw new Error("Tsy nahazo Google access token.");
  }

  return data.access_token;
}

async function verifyAdmin(idToken) {
  const response = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${API_KEY}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ idToken })
    }
  );

  const data = await response.json();

  if (!response.ok || !data.users || !data.users.length) {
    return false;
  }

  return data.users[0].localId === ADMIN_UID;
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      message: "Méthode non autorisée."
    });
  }

  try {
    if (!API_KEY || !SERVICE_ACCOUNT_RAW) {
      return res.status(500).json({
        success: false,
        message: "Configuration Firebase manquante."
      });
    }

    const authHeader = req.headers.authorization || "";
    const idToken = authHeader.startsWith("Bearer ")
      ? authHeader.slice(7)
      : "";

    if (!idToken) {
      return res.status(401).json({
        success: false,
        message: "Connexion Admin requise."
      });
    }

    const isAdmin = await verifyAdmin(idToken);

    if (!isAdmin) {
      return res.status(403).json({
        success: false,
        message: "Accès réservé à l'Admin."
      });
    }

    const { uid, action } = req.body || {};

    if (
      typeof uid !== "string" ||
      !uid.trim() ||
      uid === ADMIN_UID
    ) {
      return res.status(400).json({
        success: false,
        message: "UID membre invalide."
      });
    }

    if (!["block", "unblock"].includes(action)) {
      return res.status(400).json({
        success: false,
        message: "Action invalide."
      });
    }

    const accessToken = await getGoogleAccessToken();

    const response = await fetch(
      `https://identitytoolkit.googleapis.com/v1/projects/${PROJECT_ID}/accounts:update`,
      {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${accessToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          localId: uid,
          disable: action === "block"
        })
      }
    );

    const result = await response.json();

    if (!response.ok) {
      return res.status(400).json({
        success: false,
        message: result.error?.message || "Tsy nahomby ny fanovana."
      });
    }

    return res.status(200).json({
      success: true,
      status: action === "block" ? "BLOQUE" : "ACTIF",
      message: action === "block"
        ? "Kaonty voasakana."
        : "Kaonty navela hiditra indray."
    });

  } catch (error) {
    return res.status(500).json({
      success: false,
      message: error.message || "Erreur serveur."
    });
  }
};
