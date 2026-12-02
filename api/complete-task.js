
const crypto = require("crypto");

const PROJECT = "mada-invest";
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

const BASE =
  `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents`;

function b64url(value) {
  return Buffer.from(value).toString("base64url");
}

function fromValue(v) {
  if (v.stringValue !== undefined) return v.stringValue;
  if (v.integerValue !== undefined) return Number(v.integerValue);
  if (v.doubleValue !== undefined) return Number(v.doubleValue);
  if (v.booleanValue !== undefined) return v.booleanValue;
  if (v.nullValue !== undefined) return null;
  if (v.timestampValue !== undefined) return v.timestampValue;
  if (v.arrayValue) {
    return (v.arrayValue.values || []).map(fromValue);
  }
  if (v.mapValue) {
    return fromFields(v.mapValue.fields || {});
  }
  return null;
}

function fromFields(fields) {
  return Object.fromEntries(
    Object.entries(fields).map(([k, v]) => [k, fromValue(v)])
  );
}

function toValue(v) {
  if (v === null || v === undefined) {
    return { nullValue: null };
  }
  if (typeof v === "string") {
    return { stringValue: v };
  }
  if (typeof v === "boolean") {
    return { booleanValue: v };
  }
  if (typeof v === "number") {
    return Number.isInteger(v)
      ? { integerValue: String(v) }
      : { doubleValue: v };
  }
  if (Array.isArray(v)) {
    return { arrayValue: { values: v.map(toValue) } };
  }
  return { mapValue: { fields: toFields(v) } };
}

function toFields(obj) {
  return Object.fromEntries(
    Object.entries(obj).map(([k, v]) => [k, toValue(v)])
  );
}

function mgDay() {
  const parts = new Intl.DateTimeFormat("en", {
    timeZone: "Indian/Antananarivo",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(new Date());

  const p = Object.fromEntries(parts.map(x => [x.type, x.value]));
  return `${p.year}-${p.month}-${p.day}`;
}

async function verifyUser(idToken) {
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

async function googleToken(serviceAccount) {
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

  const signer = crypto.createSign("RSA-SHA256");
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
    throw new Error("Google OAuth: " + (data.error_description || data.error || response.status));
  }

  return data.access_token;
}

async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Authorization, Content-Type"
  );

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  if (req.method !== "POST") {
    return res.status(405).json({
      ok: false,
      error: "Ampiasao POST."
    });
  }

  if (
    !process.env.FIREBASE_API_KEY ||
    !process.env.FIREBASE_SERVICE_ACCOUNT_JSON
  ) {
    return res.status(500).json({
      ok: false,
      error: "Tsy mbola napetraka ao Vercel ny Firebase Environment Variables."
    });
  }

  try {
    const auth = req.headers.authorization || "";

    if (!auth.startsWith("Bearer ")) {
      return res.status(401).json({
        ok: false,
        error: "Tsy nahazo Firebase ID Token."
      });
    }

    const taskId = req.body?.taskId;

    if (!TASKS.includes(taskId)) {
      return res.status(400).json({
        ok: false,
        error: "Tâche tsy fantatra."
      });
    }

    const uid = await verifyUser(auth.slice(7));

    const serviceAccount = JSON.parse(
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON
    );

    if (serviceAccount.project_id !== PROJECT) {
      throw new Error("Service account project_id tsy mifanaraka.");
    }

    const access = await googleToken(serviceAccount);

    const userResponse = await fetch(
      `${BASE}/users/${uid}`,
      {
        headers: {
          Authorization: `Bearer ${access}`
        }
      }
    );

    if (!userResponse.ok) {
      return res.status(
        userResponse.status === 404 ? 404 : 502
      ).json({
        ok: false,
        error: userResponse.status === 404
          ? "Tsy hita ny profil membre ao users."
          : "Tsy afaka mamaky ny profil Firestore."
      });
    }

    const doc = await userResponse.json();
    const user = fromFields(doc.fields || {});

    const plan = user.activePlan?.code;
    const gain = RATES[plan];

    if (!gain) {
      return res.status(403).json({
        ok: false,
        error: "Plan tsy tohanan'ny gain automatique (V1 hatramin'ny V6)."
      });
    }

    const day = mgDay();

    const done =
      user.dailyTasksDate === day &&
      Array.isArray(user.dailyTasksDone)
        ? user.dailyTasksDone.filter(id => TASKS.includes(id))
        : [];

    if (done.includes(taskId)) {
      return res.status(409).json({
        ok: false,
        error: "Efa voamarina io asa io androany."
      });
    }

    if (done.length >= 10) {
      return res.status(409).json({
        ok: false,
        error: "Efa vita ny asa 10 androany."
      });
    }

    const balance = Number(user.balance || 0);

    if (!Number.isFinite(balance) || balance < 0) {
      return res.status(400).json({
        ok: false,
        error: "Solde membre tsy marina."
      });
    }

    const now = new Date().toISOString();
    const newDone = [...done, taskId];

    const times =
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
          name: `${BASE}/users/${uid}`,
          fields: toFields({
            balance: balance + gain,
            dailyTasksDate: day,
            dailyTasksDone: newDone,
            dailyTasksCompletedAt: {
              ...times,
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
          updateTime: doc.updateTime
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
        Authorization: `Bearer ${access}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ writes })
    });

    if (!commit.ok) {
      const detail = await commit.text();

      return res.status(409).json({
        ok: false,
        error: "Tsy voatahiry ny gain. Havaozy ny profil dia andramo indray.",
        detail: detail.slice(0, 300)
      });
    }

    return res.status(200).json({
      ok: true,
      taskId,
      plan,
      credited: gain,
      balance: balance + gain,
      completedToday: newDone.length,
      day
    });

  } catch (error) {
    console.error("MADA INVEST task error:", error);

    return res.status(500).json({
      ok: false,
      error: error.message || "Erreur interne serveur."
    });
  }
}

module.exports = handler;
