// Cloudflare Worker: Smart Contact Suite -> client sheets
// Reads the client list from the master "Employees" tab, so adding a client is
// just a new row (no redeploy, no per-client secret).
//
// Required secrets:
//   API_KEY           long random string (letters/numbers), also used as ?key= in the extension URL
//   MASTER_SHEET_ID   11cdwSqtgrE1OZNoKpXtTAC6oXqp0BddO8VirYOV3ol0
//   CLIENT_EMAIL      service account email
//   PRIVATE_KEY       service account private key (full PEM)
//
// Optional variables:
//   MASTER_TAB_NAME     default "Employees"
//   DEFAULT_SHEET_NAME  default "Leads" (used when the master row has no tab column)
//
// Optional KV binding:
//   SCS_KV              caches the Google token and the client list

const TOKEN_URL = "https://oauth2.googleapis.com/token";
const SCOPE = "https://www.googleapis.com/auth/spreadsheets";
const SHEETS_API = "https://sheets.googleapis.com/v4/spreadsheets";
const MAX_BODY_BYTES = 100000;
const CLIENT_CACHE_MS = 5 * 60 * 1000;

let cachedToken = null; // { accessToken, expiresAt }
let cachedClients = { at: 0, list: null, byKey: null };

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Idempotency-Key, X-Api-Key",
  "Access-Control-Max-Age": "86400"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS }
  });
}

function base64url(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64urlFromString(value) {
  return base64url(new TextEncoder().encode(value));
}

function pemToArrayBuffer(pem) {
  const normalized = String(pem || "")
    .replace(/\\n/g, "\n")
    .replace(/-----[^-]+-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(normalized);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

async function getAccessToken(env) {
  const now = Math.floor(Date.now() / 1000);
  if (cachedToken && cachedToken.expiresAt - 90 > now) {
    return cachedToken.accessToken;
  }

  if (env.SCS_KV) {
    try {
      const stored = await env.SCS_KV.get("google_token", "json");
      if (stored && stored.expiresAt - 90 > now && stored.accessToken) {
        cachedToken = stored;
        return stored.accessToken;
      }
    } catch (_error) {
      // Cache is best-effort.
    }
  }

  const header = { alg: "RS256", typ: "JWT" };
  const claims = {
    iss: env.CLIENT_EMAIL,
    scope: SCOPE,
    aud: TOKEN_URL,
    iat: now,
    exp: now + 3600
  };

  const unsigned = `${base64urlFromString(JSON.stringify(header))}.${base64urlFromString(JSON.stringify(claims))}`;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(env.PRIVATE_KEY),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign(
    { name: "RSASSA-PKCS1-v1_5" },
    key,
    new TextEncoder().encode(unsigned)
  );
  const jwt = `${unsigned}.${base64url(new Uint8Array(signature))}`;

  const response = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: jwt
    })
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`Token exchange failed (${response.status}): ${text.slice(0, 300)}`);
  }

  const data = await response.json();
  cachedToken = {
    accessToken: data.access_token,
    expiresAt: now + Number(data.expires_in || 3600)
  };

  if (env.SCS_KV) {
    try {
      await env.SCS_KV.put("google_token", JSON.stringify(cachedToken), { expirationTtl: 3000 });
    } catch (_error) {
      // Cache is best-effort.
    }
  }

  return cachedToken.accessToken;
}

function normalizeRootDomain(value) {
  let input = String(value || "").trim().toLowerCase();
  if (!input) return "";
  input = input.replace(/^https?:\/\//, "");
  input = input.replace(/^www\./, "");
  input = input.split(/[/?#]/)[0];
  input = input.replace(/:\d+$/, "");
  return input;
}

function slugify(value) {
  return String(value || "")
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function extractSpreadsheetId(value) {
  const match = String(value || "").match(/\/spreadsheets\/d\/([a-zA-Z0-9-_]+)/);
  return match ? match[1] : String(value || "").trim();
}

function normalizeHeader(value) {
  return String(value || "").toLowerCase().replace(/[^a-z0-9]+/g, "");
}

function buildIndex(list) {
  const byKey = new Map();
  for (const client of list) {
    byKey.set(client.key, client);
    byKey.set(client.name.toLowerCase(), client);
  }
  return byKey;
}

async function loadClients(env, force = false) {
  const now = Date.now();
  if (!force && cachedClients.list && now - cachedClients.at < CLIENT_CACHE_MS) {
    return cachedClients;
  }

  if (!force && env.SCS_KV) {
    try {
      const stored = await env.SCS_KV.get("clients", "json");
      if (stored && stored.at && now - stored.at < CLIENT_CACHE_MS && Array.isArray(stored.list)) {
        cachedClients = { at: stored.at, list: stored.list, byKey: buildIndex(stored.list) };
        return cachedClients;
      }
    } catch (_error) {
      // Cache is best-effort.
    }
  }

  const masterId = String(env.MASTER_SHEET_ID || "").trim();
  if (!masterId) {
    throw new Error("MASTER_SHEET_ID is not set");
  }
  const tab = String(env.MASTER_TAB_NAME || "Employees").trim() || "Employees";
  const defaultSheet = String(env.DEFAULT_SHEET_NAME || "Leads").trim() || "Leads";
  const token = await getAccessToken(env);

  const range = `${tab}!A:Z`;
  const readURL = `${SHEETS_API}/${encodeURIComponent(masterId)}/values/${encodeURIComponent(range)}?majorDimension=ROWS`;
  const response = await fetch(readURL, { headers: { Authorization: `Bearer ${token}` } });
  if (!response.ok) {
    const text = await response.text();
    throw new Error(`Master sheet read failed (${response.status}): ${text.slice(0, 300)}`);
  }

  const data = await response.json();
  const rows = Array.isArray(data.values) ? data.values : [];
  if (rows.length === 0) {
    throw new Error("Master Employees tab is empty");
  }

  const headers = rows[0].map(normalizeHeader);
  const find = (...names) => headers.findIndex((header) => names.includes(header));
  const iEmployer = find("employername", "employer", "clientname", "client", "company");
  const iEmployee = find("employeename", "employee", "recruiter");
  const iUrl = find("employeesheeturl", "sheeturl", "spreadsheeturl", "spreadsheet", "sheetlink", "sheet");
  const iTab = find("sheetname", "tabname", "tab", "targetsheet");
  const iDoc = find("clientdocurl", "docurl", "documenturl", "doc", "googledoc");
  const iEmail = find("email", "clientemail");
  const iEntries = find("entriescompleted", "completed", "totalcompleted");
  const iStatus = find("status");

  if (iEmployer < 0 || iUrl < 0) {
    throw new Error("Employees tab needs 'Employer Name' and 'Employee Sheet URL' columns");
  }

  const duplicateCounts = new Map();
  const list = [];

  for (let rowIndex = 1; rowIndex < rows.length; rowIndex += 1) {
    const row = rows[rowIndex] || [];
    const employer = String(row[iEmployer] || "").trim();
    const sheetURL = String(row[iUrl] || "").trim();
    if (!employer || !sheetURL) continue;

    const spreadsheetId = extractSpreadsheetId(sheetURL);
    if (!spreadsheetId) continue;

    let key = slugify(employer) || `client-${rowIndex}`;
    const seen = duplicateCounts.get(key) || 0;
    duplicateCounts.set(key, seen + 1);
    if (seen > 0) {
      key = `${key}-${seen + 1}`;
    }

    const tabName = iTab >= 0 ? String(row[iTab] || "").trim() : "";
    list.push({
      key,
      name: employer,
      employer,
      employee: iEmployee >= 0 ? String(row[iEmployee] || "").trim() : "",
      spreadsheetId,
      sheetName: tabName || defaultSheet,
      docUrl: iDoc >= 0 ? String(row[iDoc] || "").trim() : "",
      email: iEmail >= 0 ? String(row[iEmail] || "").trim() : "",
      entriesCompleted: iEntries >= 0 ? String(row[iEntries] || "").trim() : "",
      status: iStatus >= 0 ? String(row[iStatus] || "").trim() : ""
    });
  }

  cachedClients = { at: now, list, byKey: buildIndex(list) };
  if (env.SCS_KV) {
    try {
      await env.SCS_KV.put("clients", JSON.stringify({ at: now, list }), { expirationTtl: 900 });
    } catch (_error) {
      // Cache is best-effort.
    }
  }
  return cachedClients;
}

function findClient(cache, query) {
  if (!query) return null;
  const raw = String(query).trim();
  return cache.byKey.get(raw) ||
    cache.byKey.get(raw.toLowerCase()) ||
    cache.byKey.get(slugify(raw)) ||
    null;
}

function publicClient(client) {
  const docUrls = String(client.docUrl || "")
    .split(/[|\n]+/)
    .map((value) => value.trim())
    .filter(Boolean);
  return {
    key: client.key,
    name: client.name,
    employee: client.employee,
    sheetName: client.sheetName,
    docUrl: client.docUrl,
    docUrls,
    email: client.email,
    entriesCompleted: client.entriesCompleted,
    status: client.status
  };
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS });
    }

    const url = new URL(request.url);

    if (request.method === "GET") {
      const wantsClients = url.searchParams.get("clients") === "1" || url.searchParams.get("list") === "1";
      if (!wantsClients) {
        return json({ ok: true, status: "ready" });
      }

      const apiKey = url.searchParams.get("key") || request.headers.get("X-Api-Key") || "";
      if (!env.API_KEY || apiKey !== env.API_KEY) {
        return json({ ok: false, status: "error", message: "Unauthorized" }, 401);
      }

      try {
        const force = url.searchParams.get("refresh") === "1";
        const cache = await loadClients(env, force);
        return json({ ok: true, count: cache.list.length, clients: cache.list.map(publicClient) });
      } catch (error) {
        return json({
          ok: false,
          status: "error",
          message: String((error && error.message) || error).slice(0, 400)
        }, 500);
      }
    }

    if (request.method !== "POST") {
      return json({ ok: false, status: "error", message: "POST required" }, 405);
    }

    try {
      const apiKey = url.searchParams.get("key") || request.headers.get("X-Api-Key") || "";
      if (!env.API_KEY || apiKey !== env.API_KEY) {
        return json({ ok: false, status: "error", message: "Unauthorized" }, 401);
      }

      const raw = await request.text();
      if (!raw) {
        return json({ ok: false, status: "error", message: "Missing POST body" }, 400);
      }
      if (raw.length > MAX_BODY_BYTES) {
        return json({ ok: false, status: "error", message: "Body too large" }, 413);
      }

      let body;
      try {
        body = JSON.parse(raw);
      } catch (_error) {
        return json({ ok: false, status: "error", message: "Invalid JSON" }, 400);
      }

      const requested = url.searchParams.get("client") || body.client || "";
      if (!requested) {
        return json({ ok: false, status: "error", message: "client is required" }, 400);
      }

      let cache = await loadClients(env, false);
      let client = findClient(cache, requested);
      if (!client) {
        cache = await loadClients(env, true);
        client = findClient(cache, requested);
      }
      if (!client) {
        return json({ ok: false, status: "error", message: "Unknown client" }, 400);
      }

      const originalURL = normalizeRootDomain(body.originalURL);
      if (!originalURL) {
        return json({ ok: false, status: "error", message: "originalURL is required" }, 400);
      }

      const confirmationNumber = crypto.randomUUID();
      const row = [
        confirmationNumber,
        String(body.businessName || "").trim(),
        originalURL,
        String(body.contactURL || "").trim(),
        String(body.timestamp || new Date().toISOString()),
        String(body.phones || "").trim()
      ];
      if (Array.isArray(body.emails)) {
        for (const email of body.emails) {
          row.push(String(email || "").trim());
        }
      }

      const idempotencyKey = request.headers.get("Idempotency-Key") || body.submissionId || "";
      if (env.SCS_KV && idempotencyKey) {
        const cacheKey = `idem:${client.key}:${idempotencyKey}`;
        const seen = await env.SCS_KV.get(cacheKey);
        if (seen) {
          return json({
            ok: true,
            status: "duplicate",
            duplicate: true,
            client: client.name,
            confirmationNumber: seen
          });
        }
        await env.SCS_KV.put(cacheKey, confirmationNumber, { expirationTtl: 86400 });
      }

      const token = await getAccessToken(env);
      const escapedSheet = `'${client.sheetName.replace(/'/g, "''")}'!A:G`;
      const appendURL = `${SHEETS_API}/${encodeURIComponent(client.spreadsheetId)}/values/${encodeURIComponent(escapedSheet)}:append?valueInputOption=RAW&insertDataOption=INSERT_ROWS`;

      const response = await fetch(appendURL, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ values: [row] })
      });

      const text = await response.text();
      if (!response.ok) {
        return json({
          ok: false,
          status: "error",
          message: `Sheets API ${response.status}: ${text.slice(0, 300)}`
        }, 502);
      }

      let updatedRange = "";
      try {
        const parsed = JSON.parse(text);
        updatedRange = (parsed.updates && parsed.updates.updatedRange) || "";
      } catch (_error) {
        // Response body is optional.
      }

      return json({
        ok: true,
        status: "success",
        client: client.name,
        confirmationNumber,
        updatedRange
      });
    } catch (error) {
      return json({
        ok: false,
        status: "error",
        message: String((error && error.message) || error || "Unknown error").slice(0, 400)
      }, 500);
    }
  }
};
