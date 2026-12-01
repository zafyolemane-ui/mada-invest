
import { createSign } from "node:crypto";

const PROJECT = "mada-invest";
const BASE = `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents`;

const RATES = {
  V1: 40,
  V2: 240,
  V3: 480,
  V4: 960,
  V5: 2000,
  V6: 3600
};

const TASKS = Array.from(
  { length: 10 },
  (_, i) => `task${String(i + 1).padStart(2, "0")}`
);

function json(res, status, data) {
  return res.status(status).json(data);
}

function b64url(value) {
  return Buffer.from(value).toString("base64url");
}

function toValue(value) {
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
    return { arrayValue: { values: value.map(toValue) } };
  }
  return { mapValue: { fields: toFields(value) } };
}

function toFields(object) {
  return Object.fromEntries(
    Object.entries(object).map(([key, value]) => [key, toValue(value)])
  );
}

function fromValue(value) {
  if (value.stringValue !== undefined) return value.stringValue;
  if (value.integerValue !== undefined) return Number(value.integerValue);
  if (value.doubleValue !== undefined) return Number(value.doubleValue);
  if (value.booleanValue !== undefined) return value.booleanValue;
  if (value.nullValue !== undefined) return null;
  if (value.timestampValue !== undefined) return value.timestampValue;
  if (value.arrayValue) {
    return (value.arrayValue.values || []).map(fromValue);
  }
  if (value.mapValue) {
    return fromFields(value.mapValue.fields || {});
  }
  return null;
}

function fromFields(fields) {
  return Object.fromEntries(
    Object.entries(fields).map(([key, value]) => [key, fromValue(value)])
  );
}

function madagascarDay() {
  const parts = new Intl.DateTimeFormat("en", {
    timeZone: "Indian/Antananarivo",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(new Date());

  const values = Object.fromEntries(
    parts.map(part => [part.type, part.value])
  );

  return `${values.year}-${values.month}-${values.day}`;
}

async function verifyFirebaseUser(idToken) {
  const url =
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${process.env.FIREBASE_API_KEY}`;

  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ idToken })
  });

  const data = await response.json();

  if (!response.ok || !data.users?.[0]?.localId) {
    throw new Error("Firebase login token invalide.");
  }

  return data.users[0].localId;
}

async function getGoogleAccessToken(serviceAccount) {
  const now = Math.floor(Date.now() / 1000);

  const header = b64url(JSON.stringify({
    alg: "RS256",
    typ: "JWT"
  }));

  const payload = b64url(JSON.stringify({
    iss: serviceAccount.client_email,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  }));

  const unsigned = `${header}.${payload}`;

  const signer = createSign("RSA-SHA256");
  signer.update(unsigned);
  signer.end();

  const signature = signer.sign(serviceAccount.private_key, "base64url");
  const assertion = `${unsigned}.${signature}`;

  const response = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        grant_type:
          "urn:ietf:params:oauth:grant-type:jwt-bearer",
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

async function completeTask(req, res) {
  const authorization = req.headers.authorization || "";

  if (!authorization.startsWith("Bearer ")) {
    return json(res, 401, {
      ok: false,
      error: "Firebase ID Token ilaina."
    });
  }

  const taskId = req.body?.taskId;

  if (!TASKS.includes(taskId)) {
    return json(res, 400, {
      ok: false,
      error: "Tâche tsy fantatra."
    });
  }

  let serviceAccount;

  try {
    if (
      !process.env.FIREBASE_API_KEY ||
      !process.env.FIREBASE_SERVICE_ACCOUNT_JSON
    ) {
      throw new Error("Secrets Firebase tsy mbola napetraka ao Vercel.");
    }

    serviceAccount = JSON.parse(
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON
    );

    if (serviceAccount.project_id !== PROJECT) {
      throw new Error("Service account project_id tsy mifanaraka.");
    }
  } catch (error) {
    return json(res, 500, {
      ok: false,
      error: error.message
    });
  }

  let uid;
  let accessToken;

  try {
    uid = await verifyFirebaseUser(authorization.slice(7));
    accessToken = await getGoogleAccessToken(serviceAccount);
  } catch (error) {
    return json(res, 401, {
      ok: false,
      error: error.message
    });
  }

  const userUrl = `${BASE}/users/${encodeURIComponent(uid)}`;

  const userResponse = await fetch(userUrl, {
    headers: {
      Authorization: `Bearer ${accessToken}`
    }
  });

  if (!userResponse.ok) {
    return json(res, userResponse.status === 404 ? 404 : 502, {
      ok: false,
      error: userResponse.status === 404
        ? "Tsy hita ny profil membre ao Firestore."
        : "Tsy afaka mamaky ny profil Firestore."
    });
  }

  const document = await userResponse.json();
  const user = fromFields(document.fields || {});

  const plan = user.activePlan?.code;
  const gain = RATES[plan];

  if (!gain) {
    return json(res, 403, {
      ok: false,
      error: "Plan tsy tohanan'ny gain automatique. V1 hatramin'ny V6 ihany."
    });
  }

  const day = madagascarDay();

  const done =
    user.dailyTasksDate === day &&
    Array.isArray(user.dailyTasksDone)
      ? user.dailyTasksDone
      : [];

  if (done.includes(taskId)) {
    return json(res, 409, {
      ok: false,
      error: "Efa voamarina io tâche io androany."
    });
  }

  if (done.length >= 10) {
    return json(res, 409, {
      ok: false,
      error: "Efa vita ny tâches 10 androany."
    });
  }

  const balance = Number(user.balance || 0);

  if (!Number.isFinite(balance) || balance < 0) {
    return json(res, 400, {
      ok: false,
      error: "Solde membre tsy marina."
    });
  }

  const now = new Date().toISOString();
  const newDone = [...done, taskId];

  const oldTimes =
    user.dailyTasksDate === day &&
    user.dailyTasksCompletedAt &&
    typeof user.dailyTasksCompletedAt === "object"
      ? user.dailyTasksCompletedAt
      : {};

  const ledger = Array.isArray(user.ledger)
    ? user.ledger.slice(-99)
    : [];

  ledger.push({
    type: "Gain de tâche",
    amount: gain,
    direction: "credit",
    note: `Gain ${taskId} — ${plan}`,
    taskId,
    createdAt: now
  });

  const events = Array.isArray(user.taskEvents)
    ? user.taskEvents.slice(-99)
    : [];

  events.push({
    type: "Gain de tâche",
    taskId,
    plan,
    amount: gain,
    date: now,
    createdAt: now
  });

  const marker = `${uid}_${day}_${taskId}`;

  const writes = [
    {
      update: {
        name: userUrl,
        fields: toFields({
          balance: balance + gain,
          dailyTasksDate: day,
          dailyTasksDone: newDone,
          dailyTasksCompletedAt: {
            ...oldTimes,
            [taskId]: now
          },
          ledger,
          taskEvents: events
        })
      },
      updateMask: {
        fieldPaths: [
          "balance",
          "dailyTasksDate",
          "dailyTasksDone",
          "dailyTasksCompletedAt",
          "ledger",
          "taskEvents"
        ]
      },
      currentDocument: {
        updateTime: document.updateTime
      }
    },
    {
      update: {
        name: `${BASE}/taskCredits/${marker}`,
        fields: toFields({
          uid,
          taskId,
          day,
          amount: gain,
          plan,
          createdAt: now
        })
      },
      currentDocument: {
        exists: false
      }
    }
  ];

  const commit = await fetch(`${BASE}:commit`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ writes })
  });

  if (!commit.ok) {
    return json(res, 409, {
      ok: false,
      error: "Tsy voatahiry ny gain. Mety efa nisy fanamarinana mitovy na fanovana niaraka. Havaozy ny profil ary andramo indray."
    });
  }

  return json(res, 200, {
    ok: true,
    taskId,
    plan,
    credited: gain,
    balance: balance + gain,
    completedToday: newDone.length,
    day
  });
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return json(res, 405, {
      ok: false,
      error: "POST method ihany no ekena."
    });
  }

  try {
    return await completeTask(req, res);
  } catch (error) {
    return json(res, 500, {
      ok: false,
      error: "Erreur serveur: " + (error.message || "inconnue")
    });
  }
      }
      
