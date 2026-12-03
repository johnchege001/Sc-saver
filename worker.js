// Cloudflare Worker: Smart Contact Suite -> client sheets
// Client list comes from Supabase (scs_clients). The Google Sheet Employees tab
// is used only as a fallback when Supabase is empty or unavailable.
//
// Required secrets:
//   API_KEY             long random string (letters/numbers), also used as ?key= in the extension URL
//   CLIENT_EMAIL        service account email
//   PRIVATE_KEY         service account private key (full PEM)
//   SUPABASE_ANON_KEY   Supabase publishable / anon key (read-only)
//
// Required variables:
//   MASTER_SHEET_ID     fallback master sheet ID
//   SUPABASE_URL        https://YOUR-PROJECT.supabase.co
//   SUPABASE_TABLE      scs_clients
//   CLIENTS_SOURCE      supabase
//
// Optional variables:
//   MASTER_TAB_NAME     default "Employees"
//   DEFAULT_SHEET_NAME  default "Leads"
//
// Optional KV binding:
//   SCS_KV              caches the Google token and the client list

const TOKEN_URL = "https://oauth2.googleapis.com/token";
const SCOPE = "https://www.googleapis.com/auth/spreadsheets";
const SHEETS_API = "https://sheets.googleapis.com/v4/spreadsheets";
const MAX_BODY_BYTES = 100000;
const CLIENT_CACHE_MS = 5 * 60 * 1000;
// A save that references an unknown client used to re-read Supabase on every
// single request. That doubled save latency whenever a key went stale, so the
// forced refresh is now rate limited.
const FORCE_RELOAD_MIN_MS = 60 * 1000;

let cachedToken = null; // { accessToken, expiresAt }
let cachedClients = { at: 0, source: "", list: null, byKey: null };
let lastForcedReloadAt = 0;

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Idempotency-Key, X-Api-Key",
  "Access-Control-Max-Age": "86400"
};

function json(data, status = 200, extraHeaders = null) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS,
      ...(extraHeaders || {})
    }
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

async function getAccessToken(env, forceRefresh = false) {
  const now = Math.floor(Date.now() / 1000);
  if (!forceRefresh && cachedToken && cachedToken.expiresAt - 90 > now) {
    return cachedToken.accessToken;
  }

  if (!forceRefresh && env.SCS_KV) {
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
  const add = (candidate, client) => {
    const key = String(candidate || "").trim().toLowerCase();
    if (key && !byKey.has(key)) byKey.set(key, client);
  };
  for (const client of list) {
    const uuid = String(client.key || "").trim();
    add(uuid, client);
    // Allow short uuid prefixes so a truncated ?client= value still resolves.
    if (uuid.length >= 8) add(uuid.slice(0, 8), client);
    const name = String(client.name || "").trim();
    add(name, client);
    add(slugify(name), client);
    add(slugify(name).replace(/-/g, ""), client);
    if (client.email) add(client.email, client);
  }
  return byKey;
}

async function loadSupabaseClients(env) {
  const baseURL = String(env.SUPABASE_URL || "").replace(/\/+$/, "");
  const anonKey = String(env.SUPABASE_ANON_KEY || "");
  const table = String(env.SUPABASE_TABLE || "scs_clients").trim() || "scs_clients";
  if (!baseURL || !anonKey) {
    throw new Error("Supabase is not configured");
  }

  const endpoint = `${baseURL}/rest/v1/${encodeURIComponent(table)}?select=*&is_active=eq.true&order=client_name.asc`;
  const response = await fetch(endpoint, {
    headers: {
      apikey: anonKey,
      Authorization: `Bearer ${anonKey}`
    }
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`Supabase read failed (${response.status}): ${text.slice(0, 300)}`);
  }

  const rows = await response.json();
  if (!Array.isArray(rows)) {
    return [];
  }

  const defaultSheet = String(env.DEFAULT_SHEET_NAME || "Leads").trim() || "Leads";
  return rows.map((row) => {
    const sheetRaw = String(row["sheet_ID"] || row.sheet_id || row.sheet_url || "").trim();
    return {
      key: String(row.id || ""),
      name: String(row.client_name || "").trim(),
      employer: String(row.client_name || "").trim(),
      employee: "",
      spreadsheetId: extractSpreadsheetId(sheetRaw),
      sheetName: String(row.sheet_name || "").trim() || defaultSheet,
      docUrl: "",
      docUrls: [],
      email: String(row.email || "").trim(),
      phone: String(row.phone || "").trim(),
      companyName: String(row.company_name || "").trim(),
      website: String(row.website || "").trim(),
      fullName: String(row.full_name || "").trim(),
      firstName: String(row.first_name || "").trim(),
      lastName: String(row.last_name || "").trim(),
      howDidYouHearAboutUs: String(row.how_did_you_hear_about_us || "").trim(),
      subject: String(row.subject || "").trim(),
      message: String(row.message || "").trim(),
      fullAddress: String(row.full_address || "").trim(),
      country: String(row.country || "").trim(),
      entriesCompleted: "",
      status: ""
    };
  }).filter((client) => client.name && client.spreadsheetId);
}

async function loadClients(env, force = false) {
  const now = Date.now();

  // Forced refreshes are rate limited. A stale ?client= value used to trigger a
  // full Supabase round trip on every save; now at most one per minute.
  if (force) {
    if (cachedClients.list && now - lastForcedReloadAt < FORCE_RELOAD_MIN_MS) {
      force = false;
    } else {
      lastForcedReloadAt = now;
    }
  }

  const source = String(env.CLIENTS_SOURCE || (env.SUPABASE_URL ? "supabase" : "sheets")).toLowerCase();

  if (!force && cachedClients.list && cachedClients.source === source && now - cachedClients.at < CLIENT_CACHE_MS) {
    return cachedClients;
  }

  if (!force && env.SCS_KV) {
    try {
      const stored = await env.SCS_KV.get("clients", "json");
      if (stored && stored.source === source && stored.at && now - stored.at < CLIENT_CACHE_MS && Array.isArray(stored.list)) {
        cachedClients = { at: stored.at, source, list: stored.list, byKey: buildIndex(stored.list) };
        return cachedClients;
      }
    } catch (_error) {
      // Cache is best-effort.
    }
  }

  if (source === "supabase" && env.SUPABASE_URL && env.SUPABASE_ANON_KEY) {
    try {
      const supabaseList = await loadSupabaseClients(env);
      // Trust Supabase even when it returns zero active clients. The Google
      // Sheet fallback is only used when the Supabase request itself fails.
      cachedClients = { at: now, source, list: supabaseList, byKey: buildIndex(supabaseList) };
      if (env.SCS_KV) {
        try {
          await env.SCS_KV.put("clients", JSON.stringify({ at: now, source, list: supabaseList }), { expirationTtl: 900 });
        } catch (_error) {
          // Cache is best-effort.
        }
      }
      return cachedClients;
    } catch (_error) {
      // Fall back to the Google Sheet below.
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

  cachedClients = { at: now, source: "sheets", list, byKey: buildIndex(list) };
  if (env.SCS_KV) {
    try {
      await env.SCS_KV.put("clients", JSON.stringify({ at: now, source: "sheets", list }), { expirationTtl: 900 });
    } catch (_error) {
      // Cache is best-effort.
    }
  }
  return cachedClients;
}

function findClient(cache, query) {
  if (!query || !cache || !cache.byKey) return null;
  const raw = String(query).trim().toLowerCase();
  const direct = cache.byKey.get(raw);
  if (direct) return direct;

  const slug = slugify(raw);
  return cache.byKey.get(slug) ||
    cache.byKey.get(slug.replace(/-/g, "")) ||
    cache.byKey.get(raw.replace(/-/g, " ")) ||
    null;
}

function publicClient(client) {
  const docUrls = Array.isArray(client.docUrls) && client.docUrls.length > 0
    ? client.docUrls
    : String(client.docUrl || "")
      .split(/[|\n]+/)
      .map((value) => value.trim())
      .filter(Boolean);
  return {
    key: client.key,
    name: client.name,
    employee: client.employee || "",
    sheetName: client.sheetName,
    docUrl: client.docUrl || "",
    docUrls,
    email: client.email || "",
    phone: client.phone || "",
    companyName: client.companyName || "",
    website: client.website || "",
    fullName: client.fullName || "",
    firstName: client.firstName || "",
    lastName: client.lastName || "",
    howDidYouHearAboutUs: client.howDidYouHearAboutUs || "",
    subject: client.subject || "",
    message: client.message || "",
    fullAddress: client.fullAddress || "",
    country: client.country || "",
    entriesCompleted: client.entriesCompleted || "",
    status: client.status || ""
  };
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS });
    }

    const url = new URL(request.url);

    if (request.method === "GET") {
      const pathName = url.pathname.replace(/\/+$/, "").toLowerCase();
      const wantsClients = url.searchParams.get("clients") === "1" ||
        url.searchParams.get("list") === "1" ||
        pathName === "/clients";
      const apiKey = url.searchParams.get("key") || request.headers.get("X-Api-Key") || "";
      const authorized = Boolean(env.API_KEY && apiKey === env.API_KEY);

      const warm = (() => {
        if (!authorized) return null;
        // Warm both the Google token and the Supabase client list so the first
        // real save does not pay for either cold path.
        return Promise.all([
          getAccessToken(env).catch(() => {}),
          loadClients(env, false).catch(() => {})
        ]);
      })();
      if (warm && ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(warm);

      if (!wantsClients) {
        return json({ ok: true, status: "ready", clients: Boolean(cachedClients.list) });
      }

      if (!authorized) {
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
        // Strip a stray UTF-8 BOM; some tools prepend one when posting JSON.
        body = JSON.parse(raw.replace(/^\uFEFF+/, ""));
      } catch (_error) {
        return json({ ok: false, status: "error", message: "Invalid JSON" }, 400);
      }

      const requested = url.searchParams.get("client") || body.client || "";
      if (!requested) {
        return json({ ok: false, status: "error", message: "client is required" }, 400);
      }

      // Start the token exchange while the client list loads so the two slow
      // calls overlap instead of running back to back.
      const tokenPromise = getAccessToken(env).then(
        (value) => ({ token: value }),
        (error) => ({ error })
      );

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
        String(Array.isArray(body.phones) ? body.phones.join(", ") : (body.phones || "")).replace(/\+/g, "").trim()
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

      const ready = await tokenPromise;
      let token = ready && ready.token ? ready.token : await getAccessToken(env);
      const sheetsStartedAt = Date.now();

      const escapedSheet = `'${client.sheetName.replace(/'/g, "''")}'!A:G`;
      // INSERT_ROWS is the safe default: it inserts new rows instead of writing
      // over the first row below the table, so a trailing gap in the tab can
      // never clobber existing data. `?insert=0` / INSERT_ROWS="0" switches to
      // plain OVERWRITE append for benchmarking.
      const insertRows = String(env.INSERT_ROWS || "1") !== "0" && url.searchParams.get("insert") !== "0";
      const appendURL = `${SHEETS_API}/${encodeURIComponent(client.spreadsheetId)}/values/${encodeURIComponent(escapedSheet)}:append` +
        "?valueInputOption=RAW&fields=updates%28updatedRange%2CupdatedRows%29" +
        (insertRows ? "&insertDataOption=INSERT_ROWS" : "");

      const sendAppend = (accessToken) => fetch(appendURL, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ values: [row] })
      });

      let response = await sendAppend(token);
      if (response.status === 401) {
        // The cached token was rejected. Drop it and retry once with a fresh one
        // instead of failing the save.
        cachedToken = null;
        if (env.SCS_KV) {
          try {
            await env.SCS_KV.delete("google_token");
          } catch (_error) {
            // Best effort.
          }
        }
        token = await getAccessToken(env, true);
        response = await sendAppend(token);
      }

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

      const sheetsMs = Date.now() - sheetsStartedAt;
      return json({
        ok: true,
        status: "success",
        client: client.name,
        confirmationNumber,
        updatedRange,
        elapsedMs: sheetsMs
      }, 200, { "Server-Timing": `sheets;dur=${sheetsMs}` });
    } catch (error) {
      return json({
        ok: false,
        status: "error",
        message: String((error && error.message) || error || "Unknown error").slice(0, 400)
      }, 500);
    }
  }
};
