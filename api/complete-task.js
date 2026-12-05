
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

function send(res, status, body) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(body));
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

  for (const [k, v] of Object.entries(fields || {})) {
    out[k] = fromValue(v);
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

  for (const [k, v] of Object.entries(obj)) {
    fields[k] = toValue(v);
  }

  return fields;
}

function mgDay() {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Indian/Antananarivo",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(new Date());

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
    const serviceJson =
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON;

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

    const idToken = match[1];
    const uid = await verifyUser(idToken, apiKey);

    const taskId = req.body?.taskId;

    if (
      typeof taskId !== "string" ||
      !TASKS.has(taskId)
    ) {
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

    const document = await firestoreGet(
      `users/${encodeURIComponent(uid)}`,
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

    const day = mgDay();
    const markerId = `${uid}_${day}_${taskId}`;
    const markerPath =
      `taskCredits/${encodeURIComponent(markerId)}`;

    const priorMarker = await firestoreGet(
      markerPath,
      accessToken
    );

    if (priorMarker) {
      const latestUser = await firestoreGet(
        `users/${encodeURIComponent(uid)}`,
        accessToken
      );

      const latestFields = fromFields(
        latestUser?.fields || {}
      );

      const markerFields = fromFields(
        priorMarker.fields || {}
      );

      return send(res, 200, {
        ok: true,
        alreadyCredited: true,
        taskId,
        credited: Number(markerFields.credited || 0),
        simulationCredits: Number(
          latestFields.simulationCredits || 0
        ),
        completedToday:
          latestFields.simulationTasksDate === day &&
          Array.isArray(latestFields.simulationTasksDone)
            ? latestFields.simulationTasksDone.length
            : 0,
        simulationTasksDone:
          latestFields.simulationTasksDate === day &&
          Array.isArray(latestFields.simulationTasksDone)
            ? latestFields.simulationTasksDone
            : [],
        simulationTaskCompletedAt:
          latestFields.simulationTaskCompletedAt || {},
        day,
        completedAt: markerFields.createdAt || null
      });
    }

    const now = Date.now();

    const completedAt =
      user.simulationTaskCompletedAt &&
      typeof user.simulationTaskCompletedAt === "object"
        ? user.simulationTaskCompletedAt
        : {};

    const lastDone = completedAt[taskId]
      ? Date.parse(completedAt[taskId])
      : NaN;

    const cooldownMs = 24 * 60 * 60 * 1000;

    if (
      Number.isFinite(lastDone) &&
      now - lastDone < cooldownMs
    ) {
      const remainingMs =
        cooldownMs - (now - lastDone);

      return send(res, 409, {
        ok: false,
        cooldown: true,
        remainingMs,
        error:
          "Efa voamarina ity tâche ity. Afaka averina rehefa afaka 24 ora."
      });
    }

    const done =
      user.simulationTasksDate === day &&
      Array.isArray(user.simulationTasksDone)
        ? user.simulationTasksDone.filter(
            x => typeof x === "string"
          )
        : [];

    if (done.includes(taskId)) {
      return send(res, 409, {
        ok: false,
        error:
          "Cette tâche est déjà validée aujourd’hui."
      });
    }

    if (done.length >= 10) {
      return send(res, 409, {
        ok: false,
        error:
          "Les 10 tâches du jour sont déjà terminées."
      });
    }

    const oldCredits = Number(
      user.simulationCredits || 0
    );

    if (
      !Number.isFinite(oldCredits) ||
      oldCredits < 0
    ) {
      throw new Error(
        "Valeur de crédit invalide dans le profil."
      );
    }

    const nextDone = [...done, taskId];

    const oldEvents = Array.isArray(
      user.simulationTaskEvents
    )
      ? user.simulationTaskEvents
      : [];

    const completedAtIso =
      new Date(now).toISOString();

    const nextCompletedAt = {
      ...completedAt,
      [taskId]: completedAtIso
    };

    const event = {
      type: "Crédit tâche",
      direction: "credit",
      amount: rate,
      taskId,
      plan: plan.code,
      status: "VALIDÉ · TERMINÉ",
      createdAt: completedAtIso,
      day
    };

    const nextEvents = [
      ...oldEvents.slice(-199),
      event
    ];

    const markerName =
      `${BASE}/taskCredits/${encodeURIComponent(markerId)}`;

    const userName =
      `${BASE}/users/${encodeURIComponent(uid)}`;

    const writes = [
      {
        update: {
          name: userName,
          fields: toFields({
            simulationCredits: oldCredits + rate,
            simulationTasksDate: day,
            simulationTasksDone: nextDone,
            simulationTaskCompletedAt: nextCompletedAt,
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
            createdAt: new Date().toISOString()
          })
        },
        currentDocument: {
          exists: false
        }
      }
    ];

    const commit = await fetch(
      `${BASE}:commit`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ writes })
      }
    );

    const commitData = await commit
      .json()
      .catch(() => ({}));

    if (!commit.ok) {
      const msg =
        commitData.error?.message ||
        "Écriture Firestore refusée.";

      if (
        /ALREADY_EXISTS|FAILED_PRECONDITION|ABORTED/i.test(msg)
      ) {
        const confirmedMarker = await firestoreGet(
          markerPath,
          accessToken
        );

        if (confirmedMarker) {
          const latestUser = await firestoreGet(
            `users/${encodeURIComponent(uid)}`,
            accessToken
          );

          const latestFields = fromFields(
            latestUser?.fields || {}
          );

          const markerFields = fromFields(
            confirmedMarker.fields || {}
          );

          return send(res, 200, {
            ok: true,
            alreadyCredited: true,
            taskId,
            credited: Number(
              markerFields.credited || 0
            ),
            simulationCredits: Number(
              latestFields.simulationCredits || 0
            ),
            completedToday:
              latestFields.simulationTasksDate === day &&
              Array.isArray(
                latestFields.simulationTasksDone
              )
                ? latestFields.simulationTasksDone.length
                : 0,
            simulationTasksDone:
              latestFields.simulationTasksDate === day &&
              Array.isArray(
                latestFields.simulationTasksDone
              )
                ? latestFields.simulationTasksDone
                : [],
            simulationTaskCompletedAt:
              latestFields.simulationTaskCompletedAt || {},
            day,
            completedAt: markerFields.createdAt || null
          });
        }

        return send(res, 409, {
          ok: false,
          error:
            "Validation en cours. Actualisez votre profil avant de réessayer."
        });
      }

      throw new Error(msg);
    }

    return send(res, 200, {
      ok: true,
      taskId,
      plan: plan.code,
      credited: rate,
      simulationCredits: oldCredits + rate,
      completedToday: nextDone.length,
      simulationTasksDone: nextDone,
      simulationTaskCompletedAt: nextCompletedAt,
      day,
      completedAt: completedAtIso,
      nextAvailableAt:
        new Date(now + cooldownMs).toISOString()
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
