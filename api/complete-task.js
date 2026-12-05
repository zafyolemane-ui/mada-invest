
const crypto = require("crypto");

const PROJECT = "mada-invest";
const DATABASE = "(default)";
const RATES = Object.freeze({
  V1: 40,
  V2: 240,
  V3: 480,
  V4: 960,
  V5: 2000,
  V6: 3600
});

const TASKS = new Set(
  Array.from({ length: 10 }, (_, i) =>
    `task${String(i + 1).padStart(2, "0")}`
  )
);

const BASE =
  `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/${DATABASE}/documents`;

const COOLDOWN_MS = 24 * 60 * 60 * 1000;

function send(res, status, body) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  return res.end(JSON.stringify(body));
}

function b64url(value) {
  return Buffer.from(value)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function fromValue(v) {
  if (!v) return null;
  if ("nullValue" in v) return null;
  if ("stringValue" in v) return v.stringValue;
  if ("integerValue" in v) return Number(v.integerValue);
  if ("doubleValue" in v) return Number(v.doubleValue);
  if ("booleanValue" in v) return v.booleanValue;
  if ("timestampValue" in v) return v.timestampValue;

  if ("arrayValue" in v) {
    return (v.arrayValue.values || []).map(fromValue);
  }

  if ("mapValue" in v) {
    return fromFields(v.mapValue.fields || {});
  }

  return null;
}

function fromFields(fields) {
  const out = {};
  for (const [key, value] of Object.entries(fields || {})) {
    out[key] = fromValue(value);
  }
  return out;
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
    return {
      arrayValue: {
        values: v.map(toValue)
      }
    };
  }

  if (typeof v === "object") {
    if (v instanceof Date) {
      return { timestampValue: v.toISOString() };
    }

    return {
      mapValue: {
        fields: toFields(v)
      }
    };
  }

  throw new Error("Valeur Firestore non prise en charge.");
}

function toFields(obj) {
  const fields = {};

  for (const [key, value] of Object.entries(obj)) {
    fields[key] = toValue(value);
  }

  return fields;
}

function mgDay(date = new Date()) {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Indian/Antananarivo",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(date);

  const p = Object.fromEntries(
    parts.map(x => [x.type, x.value])
  );

  return `${p.year}-${p.month}-${p.day}`;
}

async function verifyUser(idToken, apiKey) {
  const response = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(apiKey)}`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ idToken })
    }
  );

  const data = await response.json().catch(() => ({}));

  if (
    !response.ok ||
    !data.users ||
    !data.users[0] ||
    !data.users[0].localId
  ) {
    throw new Error(
      "Session Firebase invalide. Reconnectez-vous puis réessayez."
    );
  }

  return data.users[0].localId;
}

async function googleToken(serviceAccount) {
  const now = Math.floor(Date.now() / 1000);

  const header = b64url(
    JSON.stringify({
      alg: "RS256",
      typ: "JWT"
    })
  );

  const claim = b64url(
    JSON.stringify({
      iss: serviceAccount.client_email,
      scope: "https://www.googleapis.com/auth/datastore",
      aud:
        serviceAccount.token_uri ||
        "https://oauth2.googleapis.com/token",
      iat: now,
      exp: now + 3600
    })
  );

  const unsigned = `${header}.${claim}`;
  const signer = crypto.createSign("RSA-SHA256");

  signer.update(unsigned);

  const assertion =
    `${unsigned}.${signer.sign(serviceAccount.private_key, "base64url")}`;

  const response = await fetch(
    serviceAccount.token_uri ||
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

  const data = await response.json().catch(() => ({}));

  if (!response.ok || !data.access_token) {
    throw new Error(
      "Impossible d’obtenir l’accès sécurisé à Firestore."
    );
  }

  return data.access_token;
}

async function firestoreGet(path, token) {
  const response = await fetch(`${BASE}/${path}`, {
    headers: {
      Authorization: `Bearer ${token}`
    }
  });

  const data = await response.json().catch(() => ({}));

  if (response.status === 404) return null;

  if (!response.ok) {
    throw new Error(
      data.error?.message || "Lecture Firestore impossible."
    );
  }

  return data;
}

function getTaskCompletionTime(times, taskId) {
  const value = times && times[taskId];

  if (!value) return null;

  const timestamp = Date.parse(value);

  return Number.isFinite(timestamp) ? timestamp : null;
}

function successResponse(user, taskId, rate, plan, day, alreadyCredited = false) {
  const done =
    user.simulationTasksDate === day &&
    Array.isArray(user.simulationTasksDone)
      ? user.simulationTasksDone
      : [];

  return {
    ok: true,
    taskId,
    plan,
    credited: rate,
    simulationCredits: Number(user.simulationCredits || 0),
    completedToday: done.length,
    day,
    alreadyCredited
  };
}

module.exports = async function handler(req, res) {
  if (req.method === "OPTIONS") {
    res.setHeader("Allow", "POST, OPTIONS");
    res.statusCode = 204;
    return res.end();
  }

  if (req.method !== "POST") {
    return send(res, 405, {
      ok: false,
      error: "Méthode non autorisée."
    });
  }

  try {
    const apiKey = process.env.FIREBASE_API_KEY;
    const serviceJson = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;

    if (!apiKey || !serviceJson) {
      throw new Error(
        "Configuration serveur manquante: FIREBASE_API_KEY / FIREBASE_SERVICE_ACCOUNT_JSON."
      );
    }

    const authHeader = req.headers.authorization || "";
    const match = authHeader.match(/^Bearer\s+(.+)$/i);

    if (!match) {
      return send(res, 401, {
        ok: false,
        error: "Connexion requise."
      });
    }

    const uid = await verifyUser(match[1], apiKey);

    const taskId = req.body?.taskId;

    if (typeof taskId !== "string" || !TASKS.has(taskId)) {
      return send(res, 400, {
        ok: false,
        error: "Tâche inconnue."
      });
    }

    const serviceAccount = JSON.parse(serviceJson);

    if (
      serviceAccount.project_id !== PROJECT ||
      !serviceAccount.client_email ||
      !serviceAccount.private_key
    ) {
      throw new Error(
        "Le compte de service ne correspond pas au projet mada-invest."
      );
    }

    const accessToken = await googleToken(serviceAccount);

    const userPath =
      `users/${encodeURIComponent(uid)}`;

    const document = await firestoreGet(
      userPath,
      accessToken
    );

    if (!document) {
      return send(res, 404, {
        ok: false,
        error: "Profil membre introuvable dans Firestore."
      });
    }

    const user = fromFields(document.fields || {});
    const plan = user.activePlan;

    const rate =
      plan && plan.status === "Actif"
        ? RATES[plan.code]
        : 0;

    if (!rate) {
      return send(res, 403, {
        ok: false,
        error: "Un plan VIP actif V1 à V6 est requis."
      });
    }

    const now = new Date();
    const nowMs = now.getTime();
    const nowISO = now.toISOString();
    const day = mgDay(now);

    const completedTimes =
      user.simulationTaskCompletedAt &&
      typeof user.simulationTaskCompletedAt === "object"
        ? { ...user.simulationTaskCompletedAt }
        : {};

    const lastCompletion = getTaskCompletionTime(
      completedTimes,
      taskId
    );

    // Une tâche déjà validée reste bloquée pendant 24 heures.
    if (
      lastCompletion !== null &&
      nowMs < lastCompletion + COOLDOWN_MS
    ) {
      const remainingMs =
        lastCompletion + COOLDOWN_MS - nowMs;

      return send(res, 409, {
        ok: false,
        alreadyCompleted: true,
        error: "Cette tâche est déjà validée. Revenez après 24 heures.",
        remainingMs,
        simulationCredits: Number(user.simulationCredits || 0)
      });
    }

    // Limite de 10 tâches par jour à Madagascar.
    const done =
      user.simulationTasksDate === day &&
      Array.isArray(user.simulationTasksDone)
        ? user.simulationTasksDone.filter(
            x => typeof x === "string" && TASKS.has(x)
          )
        : [];

    if (done.length >= 10 && !done.includes(taskId)) {
      return send(res, 409, {
        ok: false,
        error: "Les 10 tâches du jour sont déjà terminées."
      });
    }

    const oldCredits = Number(user.simulationCredits || 0);

    if (!Number.isFinite(oldCredits) || oldCredits < 0) {
      throw new Error(
        "Valeur de crédit invalide dans le profil."
      );
    }

    const nextDone = done.includes(taskId)
      ? done
      : [...done, taskId];

    completedTimes[taskId] = nowISO;

    const oldEvents = Array.isArray(user.simulationTaskEvents)
      ? user.simulationTaskEvents
      : [];

    const event = {
      type: "Crédit tâche",
      direction: "credit",
      amount: rate,
      taskId,
      plan: plan.code,
      status: "VALIDÉ · TERMINÉ",
      createdAt: nowISO,
      day
    };

    const nextEvents = [
      ...oldEvents.slice(-199),
      event
    ];

    const markerId = `${uid}_${day}_${taskId}`;

    const markerName =
      `${BASE}/taskCredits/${encodeURIComponent(markerId)}`;

    const userName =
      `${BASE}/users/${encodeURIComponent(uid)}`;

    // Une seule écriture atomique: profil + marqueur anti-doublon.
    const writes = [
      {
        update: {
          name: userName,
          fields: toFields({
            simulationCredits: oldCredits + rate,
            simulationTasksDate: day,
            simulationTasksDone: nextDone,
            simulationTaskCompletedAt: completedTimes,
            simulationTaskEvents: nextEvents
          })
        },
        updateMask: {
          fieldPaths: [
            "simulationCredits",
            "simulationTasksDate",
            "simulationTasksDone",
            "simulationTaskCompletedAt",
            "simulationTaskEvents"
          ]
        },
        currentDocument: {
          updateTime: document.updateTime
        }
      },
      {
        update: {
          name: markerName,
          fields: toFields({
            uid,
            day,
            taskId,
            credited: rate,
            createdAt: nowISO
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

    const commitData = await commit.json().catch(() => ({}));

    if (!commit.ok) {
      const message =
        commitData.error?.message ||
        "Écriture Firestore refusée.";

      if (/ALREADY_EXISTS|FAILED_PRECONDITION|ABORTED/i.test(message)) {
        // Vérifier si une première requête a déjà enregistré le gain.
        const freshDocument = await firestoreGet(
          userPath,
          accessToken
        );

        if (freshDocument) {
          const freshUser = fromFields(
            freshDocument.fields || {}
          );

          const freshTimes =
            freshUser.simulationTaskCompletedAt || {};

          if (getTaskCompletionTime(freshTimes, taskId) !== null) {
            return send(
              res,
              200,
              successResponse(
                freshUser,
                taskId,
                rate,
                plan.code,
                day,
                true
              )
            );
          }
        }

        return send(res, 409, {
          ok: false,
          error:
            "Cette tâche n’a pas pu être confirmée. Actualisez votre profil avant de réessayer."
        });
      }

      throw new Error(message);
    }

    return send(res, 200, {
      ok: true,
      taskId,
      plan: plan.code,
      credited: rate,
      simulationCredits: oldCredits + rate,
      completedToday: nextDone.length,
      day,
      completedAt: nowISO,
      nextAvailableAt: new Date(
        nowMs + COOLDOWN_MS
      ).toISOString(),
      alreadyCredited: false
    });

  } catch (error) {
    console.error("complete-task:", error);

    return send(res, 500, {
      ok: false,
      error:
        error.message ||
        "Erreur serveur pendant la validation."
    });
  }
};
