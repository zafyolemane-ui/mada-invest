
const crypto = require("crypto");

const PROJECT_ID = "mada-invest";
const API_KEY = process.env.FIREBASE_API_KEY;
const SERVICE_ACCOUNT_RAW = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;

const ADMIN_UID = "RX9Qq7W8eaa3CA4ztjByzPEcBR43";

const PLANS = {
  V1: { daily: 400, perTask: 40 },
  V2: { daily: 2400, perTask: 240 },
  V3: { daily: 4800, perTask: 480 },
  V4: { daily: 9600, perTask: 960 },
  V5: { daily: 20000, perTask: 2000 },
  V6: { daily: 36000, perTask: 3600 }
};

const MAX_TASKS_PER_DAY = 10;

function send(res, status, data) {
  return res.status(status).json(data);
}

function base64url(value) {
  return Buffer.from(value)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function getToday() {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Indian/Antananarivo",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(new Date());

  const values = {};
  for (const part of parts) {
    values[part.type] = part.value;
  }

  return `${values.year}-${values.month}-${values.day}`;
}

function decodeFirestoreValue(value) {
  if (!value) return null;

  if (value.stringValue !== undefined) return value.stringValue;
  if (value.integerValue !== undefined) return Number(value.integerValue);
  if (value.doubleValue !== undefined) return Number(value.doubleValue);
  if (value.booleanValue !== undefined) return value.booleanValue;
  if (value.timestampValue !== undefined) return value.timestampValue;

  if (value.mapValue) {
    const result = {};
    for (const [key, val] of Object.entries(
      value.mapValue.fields || {}
    )) {
      result[key] = decodeFirestoreValue(val);
    }
    return result;
  }

  if (value.arrayValue) {
    return (value.arrayValue.values || []).map(decodeFirestoreValue);
  }

  return null;
}

function encodeFirestoreValue(value) {
  if (value === null || value === undefined) {
    return { nullValue: null };
  }

  if (typeof value === "string") {
    return { stringValue: value };
  }

  if (typeof value === "boolean") {
    return { booleanValue: value };
  }

  if (typeof value === "number") {
    return Number.isInteger(value)
      ? { integerValue: String(value) }
      : { doubleValue: value };
  }

  if (Array.isArray(value)) {
    return {
      arrayValue: {
        values: value.map(encodeFirestoreValue)
      }
    };
  }

  if (typeof value === "object") {
    const fields = {};
    for (const [key, val] of Object.entries(value)) {
      fields[key] = encodeFirestoreValue(val);
    }
    return { mapValue: { fields } };
  }

  return { nullValue: null };
}

function decodeDocument(doc) {
  const result = {};
  for (const [key, value] of Object.entries(doc.fields || {})) {
    result[key] = decodeFirestoreValue(value);
  }
  return result;
}

function encodeDocument(data) {
  const fields = {};
  for (const [key, value] of Object.entries(data)) {
    fields[key] = encodeFirestoreValue(value);
  }
  return { fields };
}

async function verifyUserToken(idToken) {
  const response = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${API_KEY}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ idToken })
    }
  );

  const data = await response.json();

  if (
    !response.ok ||
    !data.users ||
    !data.users[0] ||
    !data.users[0].localId
  ) {
    throw new Error("TOKEN_INVALID");
  }

  return data.users[0].localId;
}

async function getAccessToken() {
  const serviceAccount = JSON.parse(SERVICE_ACCOUNT_RAW);

  if (serviceAccount.project_id !== PROJECT_ID) {
    throw new Error("PROJECT_ID_INCORRECT");
  }

  const now = Math.floor(Date.now() / 1000);

  const header = base64url(
    JSON.stringify({ alg: "RS256", typ: "JWT" })
  );

  const claim = base64url(
    JSON.stringify({
      iss: serviceAccount.client_email,
      scope: "https://www.googleapis.com/auth/datastore",
      aud: "https://oauth2.googleapis.com/token",
      iat: now,
      exp: now + 3600
    })
  );

  const unsignedToken = `${header}.${claim}`;

  const signer = crypto.createSign("RSA-SHA256");
  signer.update(unsignedToken);
  signer.end();

  const signature = signer.sign(serviceAccount.private_key, "base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");

  const jwt = `${unsignedToken}.${signature}`;

  const response = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion: jwt
      })
    }
  );

  const data = await response.json();

  if (!response.ok || !data.access_token) {
    throw new Error("SERVICE_ACCOUNT_TOKEN_FAILED");
  }

  return data.access_token;
}

async function firestoreRequest(url, token, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      ...(options.headers || {})
    }
  });

  const text = await response.text();
  let data = {};

  try {
    data = text ? JSON.parse(text) : {};
  } catch (_) {}

  if (!response.ok) {
    const error = new Error("FIRESTORE_REQUEST_FAILED");
    error.status = response.status;
    error.details = data;
    throw error;
  }

  return data;
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return send(res, 405, {
      ok: false,
      message: "Méthode non autorisée"
    });
  }

  try {
    if (!API_KEY || !SERVICE_ACCOUNT_RAW) {
      return send(res, 500, {
        ok: false,
        message: "Configuration serveur manquante"
      });
    }

    const authorization = req.headers.authorization || "";
    const idToken = authorization.startsWith("Bearer ")
      ? authorization.slice(7)
      : "";

    if (!idToken) {
      return send(res, 401, {
        ok: false,
        message: "Connexion requise"
      });
    }

    const uid = await verifyUserToken(idToken);

    if (uid === ADMIN_UID) {
      return send(res, 403, {
        ok: false,
        message: "Action réservée aux membres"
      });
    }

    const taskId = String(req.body?.taskId || "");

    if (!/^task(0[1-9]|10)$/.test(taskId)) {
      return send(res, 400, {
        ok: false,
        message: "Tâche invalide"
      });
    }

    const today = getToday();
    const accessToken = await getAccessToken();

    const baseUrl =
      `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}` +
      `/databases/(default)/documents`;

    const userUrl = `${baseUrl}/users/${uid}`;

    const userDoc = await firestoreRequest(
      userUrl,
      accessToken
    );

    const profile = decodeDocument(userDoc);

    const activePlan = profile.activePlan || {};
    const planCode = activePlan.code || activePlan.planCode;
    const plan = PLANS[planCode];

    if (
      activePlan.status !== "Actif" ||
      !plan
    ) {
      return send(res, 403, {
        ok: false,
        message: "Mila Plan VIP actif aloha"
      });
    }

    const oldDate = profile.simulationTasksDate || "";
    const completedToday = oldDate === today
      ? Number(profile.simulationTasksDone || 0)
      : 0;

    const oldEvents = Array.isArray(profile.simulationTaskEvents)
      ? profile.simulationTaskEvents
      : [];

    if (completedToday >= MAX_TASKS_PER_DAY) {
      return send(res, 400, {
        ok: false,
        message: "Vita ny tâches 10 androany"
      });
    }

    const alreadyDone = oldDate === today &&
      oldEvents.some(event =>
        event &&
        event.date === today &&
        event.taskId === taskId
      );

    if (alreadyDone) {
      return send(res, 409, {
        ok: false,
        message: "Efa nahazo crédit tamin'ity tâche ity ianao"
      });
    }

    const currentCredits = Number(profile.simulationCredits || 0);
    const newCredits = currentCredits + plan.perTask;
    const newDone = completedToday + 1;

    const newEvents = [
      ...oldEvents,
      {
        date: today,
        taskId,
        plan: planCode,
        amount: plan.perTask,
        createdAt: new Date().toISOString()
      }
    ].slice(-300);

    const markerId = `${uid}_${today}_${taskId}`;
    const markerUrl = `${baseUrl}/taskCredits/${markerId}`;

    const commitUrl =
      `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}` +
      `/databases/(default)/documents:commit`;

    const commitBody = {
      writes: [
        {
          update: {
            name: userUrl,
            fields: encodeDocument({
              ...profile,
              simulationCredits: newCredits,
              simulationTasksDate: today,
              simulationTasksDone: newDone,
              simulationTaskEvents: newEvents
            }).fields
          },
          updateTime: userDoc.updateTime
        },
        {
          update: {
            name: markerUrl,
            fields: encodeDocument({
              uid,
              date: today,
              taskId,
              credited: plan.perTask,
              createdAt: new Date().toISOString()
            }).fields
          },
          currentDocument: { exists: false }
        }
      ]
    };

    await firestoreRequest(commitUrl, accessToken, {
      method: "POST",
      body: JSON.stringify(commitBody)
    });

    return send(res, 200, {
      ok: true,
      taskId,
      plan: planCode,
      credited: plan.perTask,
      simulationCredits: newCredits,
      completedToday: newDone,
      day: today
    });

  } catch (error) {
    console.error("COMPLETE_TASK_ERROR", error);

    if (error.message === "TOKEN_INVALID") {
      return send(res, 401, {
        ok: false,
        message: "Firebase login token invalide"
      });
    }

    if (error.status === 409) {
      return send(res, 409, {
        ok: false,
        message: "Efa voaray ny crédit amin'ity tâche ity"
      });
    }

    return send(res, 500, {
      ok: false,
      message: "Tsy afaka nanampy crédit. Andramo indray."
    });
  }
};
