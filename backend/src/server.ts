import express from "express";
import oracledb from "oracledb";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";
import { randomBytes, randomUUID } from "node:crypto";
import { z } from "zod";
import { loadConfig } from "./config.js";
import { checkDatabase, closeDatabase, initializeDatabase, withConnection } from "./database.js";
import { createCsrfToken, createSessionToken, hashPassword, hashSessionToken, safeEqual, verifyPassword } from "./security.js";
import { requirePasswordChanged, requireRoles, requireSession, USER_ROLES, type UserRole } from "./users.js";

const config = loadConfig();
const app = express();
const SESSION_TTL_SECONDS = 8 * 60 * 60;
const sessionCookieName = config.NODE_ENV === "production"
  ? "__Host-procurement_session"
  : "procurement_session";
const allowedCollections = new Set([
  "requisitions",
  "tenders",
  "vendors",
  "gem-bids",
  "evaluations",
  "contracts",
  "purchase-orders",
  "payments",
  "compliance",
  "sla",
  "prebid-queries",
  "timeline",
]);
const loginSchema = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(1).max(256),
});
const changePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(256),
  newPassword: z.string().min(14).max(256),
});
const createUserSchema = z.object({
  email: z.string().trim().email().max(254),
  displayName: z.string().trim().min(1).max(120),
  role: z.enum(["PROCUREMENT_USER", "APPROVER", "AUDITOR", "VENDOR"]),
});
const recordSchema = z.record(z.string(), z.unknown()).refine(
  (record) => Buffer.byteLength(JSON.stringify(record), "utf8") <= 64 * 1024,
  "Record must be at most 64 KiB.",
);
const aiRequestSchema = z.object({
  max_tokens: z.number().int().min(1).max(6000),
  system: z.string().max(20_000),
  messages: z.array(z.object({
    role: z.enum(["user", "assistant"]),
    content: z.union([z.string().max(20_000), z.array(z.unknown()).max(100)]),
  })).min(1).max(30),
  tools: z.array(z.object({
    type: z.literal("web_search_20250305"),
    name: z.literal("web_search"),
  })).max(1).optional(),
}).strict();

function getPathParam(value: string | string[] | undefined): string | undefined {
  return typeof value === "string" ? value : undefined;
}

app.disable("x-powered-by");
app.set("trust proxy", config.NODE_ENV === "production" ? 1 : false);
app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false,
  referrerPolicy: { policy: "strict-origin-when-cross-origin" },
}));
app.use(express.json({ limit: "64kb", strict: true }));
app.use("/api", (_request, response, next) => {
  response.setHeader("Cache-Control", "no-store");
  next();
});

app.use((request, response, next) => {
  if (!["POST", "PUT", "PATCH", "DELETE"].includes(request.method)) {
    next();
    return;
  }
  const origin = request.get("origin");
  if (!origin) {
    response.status(403).json({ error: "A same-origin request is required." });
    return;
  }
  try {
    const parsedOrigin = new URL(origin);
    if (parsedOrigin.host !== request.get("host") ||
        (config.NODE_ENV === "production" && parsedOrigin.protocol !== "https:")) {
      response.status(403).json({ error: "Cross-origin requests are not allowed." });
      return;
    }
  } catch {
    response.status(403).json({ error: "Invalid request origin." });
    return;
  }
  next();
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "Too many sign-in attempts. Try again later." },
});

app.get("/healthz", (_request, response) => response.status(200).send("ok"));
app.get("/readyz", async (_request, response, next) => {
  try {
    await checkDatabase();
    response.status(200).send("ready");
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/login", loginLimiter, async (request, response, next) => {
  const parsed = loginSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Enter a valid email address and password." });
    return;
  }
  try {
    const user = await withConnection(async (connection) => {
      const result = await connection.execute<{
        ID: string;
        EMAIL: string;
        DISPLAY_NAME: string;
        ROLE: UserRole;
        PASSWORD_HASH: string;
        MUST_CHANGE_PASSWORD: number;
      }>(
        `SELECT id, email, display_name, role, password_hash, must_change_password
         FROM app_users
         WHERE email = :email AND account_status = 'ACTIVE'`,
        { email: parsed.data.email.toLowerCase() },
        { outFormat: oracledb.OUT_FORMAT_OBJECT },
      );
      return result.rows?.[0];
    });
    const valid = user && await verifyPassword(parsed.data.password, user.PASSWORD_HASH);
    if (!valid || !user) {
      response.status(401).json({ error: "Invalid email or password." });
      return;
    }
    const token = createSessionToken();
    await withConnection(async (connection) => {
      await connection.execute(
        "DELETE FROM app_sessions WHERE expires_at <= SYSTIMESTAMP",
      );
      await connection.execute(
        `INSERT INTO app_sessions (token_hash, user_id, expires_at)
         VALUES (:tokenHash, :userId, SYSTIMESTAMP + NUMTODSINTERVAL(:ttl, 'SECOND'))`,
        {
          tokenHash: hashSessionToken(token),
          userId: user.ID,
          ttl: SESSION_TTL_SECONDS,
        },
      );
      await connection.commit();
    });
    const secure = config.NODE_ENV === "production" ? "; Secure" : "";
    response.setHeader("Set-Cookie",
      `${sessionCookieName}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_TTL_SECONDS}${secure}`);
    response.status(200).json({
      user: {
        id: user.ID,
        email: user.EMAIL,
        displayName: user.DISPLAY_NAME,
        role: user.ROLE,
        mustChangePassword: user.MUST_CHANGE_PASSWORD === 1,
      },
      csrfToken: createCsrfToken(token, config.SESSION_SECRET),
    });
  } catch (error) {
    next(error);
  }
});

app.use("/api", requireSession);

app.get("/api/auth/me", async (request, response, next) => {
  try {
    response.json({
      user: request.user,
      csrfToken: createCsrfToken(request.sessionToken!, config.SESSION_SECRET),
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/auth/access", requirePasswordChanged, (_request, response) => {
  response.status(204).end();
});

app.post("/api/auth/logout", async (request, response, next) => {
  try {
    const csrf = request.get("x-csrf-token");
    const expected = createCsrfToken(request.sessionToken!, config.SESSION_SECRET);
    if (!csrf || !safeEqual(csrf, expected)) {
      response.status(403).json({ error: "Invalid CSRF token." });
      return;
    }
    await withConnection(async (connection) => {
      await connection.execute(
        "DELETE FROM app_sessions WHERE token_hash = :tokenHash",
        { tokenHash: hashSessionToken(request.sessionToken!) },
      );
      await connection.commit();
    });
    const secure = config.NODE_ENV === "production" ? "; Secure" : "";
    response.setHeader("Set-Cookie", `${sessionCookieName}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure}`);
    response.status(204).end();
  } catch (error) {
    next(error);
  }
});

app.use("/api", requirePasswordChanged);

const aiLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "AI request limit reached. Try again shortly." },
});

app.post("/api/ai/messages", requireRoles("ADMIN", "PROCUREMENT_USER", "APPROVER", "AUDITOR"), aiLimiter, async (request, response) => {
  if (!config.ANTHROPIC_API_KEY) {
    response.status(503).json({ error: "AI assistance is not configured." });
    return;
  }
  const parsed = aiRequestSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Invalid AI request." });
    return;
  }
  try {
    const upstream = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": config.ANTHROPIC_API_KEY,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify({ ...parsed.data, model: config.ANTHROPIC_MODEL }),
      signal: AbortSignal.timeout(30_000),
    });
    if (!upstream.ok) {
      response.status(502).json({ error: "AI service request failed." });
      return;
    }
    response.status(200).json(await upstream.json());
  } catch {
    response.status(502).json({ error: "AI service is unavailable." });
  }
});

app.post("/api/auth/change-password", async (request, response, next) => {
  const parsed = changePasswordSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "The new password must be at least 14 characters." });
    return;
  }
  const csrf = request.get("x-csrf-token");
  if (!csrf || !safeEqual(csrf, createCsrfToken(request.sessionToken!, config.SESSION_SECRET))) {
    response.status(403).json({ error: "Invalid CSRF token." });
    return;
  }
  try {
    const userRow = await withConnection(async (connection) => {
      const result = await connection.execute<{ PASSWORD_HASH: string }>(
        "SELECT password_hash FROM app_users WHERE id = :id AND account_status = 'ACTIVE'",
        { id: request.user!.id },
        { outFormat: oracledb.OUT_FORMAT_OBJECT },
      );
      return result.rows?.[0];
    });
    if (!userRow || !(await verifyPassword(parsed.data.currentPassword, userRow.PASSWORD_HASH))) {
      response.status(401).json({ error: "Current password is incorrect." });
      return;
    }
    await withConnection(async (connection) => {
      await connection.execute(
        `UPDATE app_users
         SET password_hash = :passwordHash, must_change_password = 0, updated_at = SYSTIMESTAMP
         WHERE id = :id`,
        { passwordHash: await hashPassword(parsed.data.newPassword), id: request.user!.id },
      );
      await connection.commit();
    });
    response.status(204).end();
  } catch (error) {
    next(error);
  }
});

app.get("/api/records/:collection", requireRoles("ADMIN", "PROCUREMENT_USER", "APPROVER", "AUDITOR"), async (request, response, next) => {
  const collection = getPathParam(request.params.collection);
  if (!collection || !allowedCollections.has(collection)) {
    response.status(404).json({ error: "Unknown record collection." });
    return;
  }
  try {
    const limit = Math.min(100, Math.max(1, Number(request.query.limit) || 100));
    const records = await withConnection(async (connection) => {
      const result = await connection.execute<{
        ID: string;
        VERSION: number;
        PAYLOAD: string;
        CREATED_AT: Date;
        UPDATED_AT: Date;
      }>(
        `SELECT id, version, payload, created_at, updated_at
         FROM procurement_records
         WHERE collection_name = :collection
         ORDER BY created_at DESC
         FETCH FIRST :limit ROWS ONLY`,
        { collection, limit },
        { outFormat: oracledb.OUT_FORMAT_OBJECT },
      );
      return (result.rows ?? []).map((row) => ({
        id: row.ID,
        version: row.VERSION,
        data: JSON.parse(row.PAYLOAD),
        createdAt: row.CREATED_AT,
        updatedAt: row.UPDATED_AT,
      }));
    });
    response.json({ records });
  } catch (error) {
    next(error);
  }
});

app.get("/api/records/:collection/:id", requireRoles("ADMIN", "PROCUREMENT_USER", "APPROVER", "AUDITOR"), async (request, response, next) => {
  const collection = getPathParam(request.params.collection);
  const id = getPathParam(request.params.id);
  if (!collection || !id || !allowedCollections.has(collection)) {
    response.status(404).json({ error: "Unknown record collection." });
    return;
  }
  try {
    const record = await withConnection(async (connection) => {
      const result = await connection.execute<{
        ID: string;
        VERSION: number;
        PAYLOAD: string;
        CREATED_AT: Date;
        UPDATED_AT: Date;
      }>(
        `SELECT id, version, payload, created_at, updated_at
         FROM procurement_records
         WHERE collection_name = :collection AND id = :id`,
        { collection, id },
        { outFormat: oracledb.OUT_FORMAT_OBJECT },
      );
      const row = result.rows?.[0];
      return row && {
        id: row.ID,
        version: row.VERSION,
        data: JSON.parse(row.PAYLOAD),
        createdAt: row.CREATED_AT,
        updatedAt: row.UPDATED_AT,
      };
    });
    if (!record) {
      response.status(404).json({ error: "Record not found." });
      return;
    }
    response.setHeader("ETag", `"${record.version}"`);
    response.json({ record });
  } catch (error) {
    next(error);
  }
});

app.post("/api/records/:collection", requireRoles("ADMIN", "PROCUREMENT_USER"), async (request, response, next) => {
  const collection = getPathParam(request.params.collection);
  if (!collection || !allowedCollections.has(collection)) {
    response.status(404).json({ error: "Unknown record collection." });
    return;
  }
  const parsed = recordSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Expected a JSON record no larger than 64 KiB." });
    return;
  }
  try {
    const id = randomUUID();
    const payload = JSON.stringify(parsed.data);
    await withConnection(async (connection) => {
      await connection.execute(
        `INSERT INTO procurement_records (id, collection_name, payload, created_by)
         VALUES (:id, :collection, :payload, :userId)`,
        { id, collection, payload: { val: payload, type: oracledb.CLOB }, userId: request.user!.id },
      );
      await connection.execute(
        `INSERT INTO app_audit_events (actor_user_id, action, collection_name, record_id)
         VALUES (:actorId, 'CREATE', :collection, :recordId)`,
        { actorId: request.user!.id, collection, recordId: id },
      );
      await connection.commit();
    });
    response.status(201).setHeader("ETag", '"1"').json({
      record: { id, version: 1, data: parsed.data },
    });
  } catch (error) {
    next(error);
  }
});

app.put("/api/records/:collection/:id", requireRoles("ADMIN", "PROCUREMENT_USER"), async (request, response, next) => {
  const collection = getPathParam(request.params.collection);
  const id = getPathParam(request.params.id);
  if (!collection || !id || !allowedCollections.has(collection)) {
    response.status(404).json({ error: "Unknown record collection." });
    return;
  }
  const parsed = recordSchema.safeParse(request.body);
  const expectedVersion = Number(request.get("if-match")?.replaceAll('"', ""));
  if (!parsed.success || !Number.isSafeInteger(expectedVersion) || expectedVersion < 1) {
    response.status(400).json({ error: "Provide a JSON record and its current version in the If-Match header." });
    return;
  }
  try {
    const payload = JSON.stringify(parsed.data);
    let updated = false;
    await withConnection(async (connection) => {
      const result = await connection.execute(
        `UPDATE procurement_records
         SET payload = :payload, version = version + 1, updated_at = SYSTIMESTAMP,
             updated_by = :userId
         WHERE collection_name = :collection AND id = :id AND version = :version`,
        {
          payload: { val: payload, type: oracledb.CLOB },
          userId: request.user!.id,
          collection,
          id,
          version: expectedVersion,
        },
      );
      updated = result.rowsAffected === 1;
      if (updated) {
        await connection.execute(
          `INSERT INTO app_audit_events (actor_user_id, action, collection_name, record_id)
           VALUES (:actorId, 'UPDATE', :collection, :recordId)`,
          { actorId: request.user!.id, collection, recordId: id },
        );
      }
      await connection.commit();
    });
    if (!updated) {
      response.status(409).json({ error: "Record was changed or removed; reload it before retrying." });
      return;
    }
    response.setHeader("ETag", `"${expectedVersion + 1}"`);
    response.json({
      record: { id, version: expectedVersion + 1, data: parsed.data },
    });
  } catch (error) {
    next(error);
  }
});

app.delete("/api/records/:collection/:id", requireRoles("ADMIN", "PROCUREMENT_USER"), async (request, response, next) => {
  const collection = getPathParam(request.params.collection);
  const id = getPathParam(request.params.id);
  if (!collection || !id || !allowedCollections.has(collection)) {
    response.status(404).json({ error: "Unknown record collection." });
    return;
  }
  const expectedVersion = Number(request.get("if-match")?.replaceAll('"', ""));
  if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 1) {
    response.status(400).json({ error: "Provide the current record version in the If-Match header." });
    return;
  }
  try {
    let deleted = false;
    await withConnection(async (connection) => {
      const result = await connection.execute(
        `DELETE FROM procurement_records
         WHERE collection_name = :collection AND id = :id AND version = :version`,
        { collection, id, version: expectedVersion },
      );
      deleted = result.rowsAffected === 1;
      if (deleted) {
        await connection.execute(
          `INSERT INTO app_audit_events (actor_user_id, action, collection_name, record_id)
           VALUES (:actorId, 'DELETE', :collection, :recordId)`,
          { actorId: request.user!.id, collection, recordId: id },
        );
      }
      await connection.commit();
    });
    if (!deleted) {
      response.status(409).json({ error: "Record was changed or removed; reload it before retrying." });
      return;
    }
    response.status(204).end();
  } catch (error) {
    next(error);
  }
});

app.get("/api/admin/users", requireRoles("ADMIN"), async (_request, response, next) => {
  try {
    const users = await withConnection(async (connection) => {
      const result = await connection.execute<{
        ID: string;
        EMAIL: string;
        DISPLAY_NAME: string;
        ROLE: UserRole;
        ACCOUNT_STATUS: string;
        MUST_CHANGE_PASSWORD: number;
        CREATED_AT: Date;
      }>(
        `SELECT id, email, display_name, role, account_status,
                must_change_password, created_at
         FROM app_users ORDER BY created_at DESC`,
        [],
        { outFormat: oracledb.OUT_FORMAT_OBJECT },
      );
      return (result.rows ?? []).map((row) => ({
        id: row.ID,
        email: row.EMAIL,
        displayName: row.DISPLAY_NAME,
        role: row.ROLE,
        status: row.ACCOUNT_STATUS,
        mustChangePassword: row.MUST_CHANGE_PASSWORD === 1,
        createdAt: row.CREATED_AT,
      }));
    });
    response.json({ users });
  } catch (error) {
    next(error);
  }
});

app.post("/api/admin/users", requireRoles("ADMIN"), async (request, response, next) => {
  const parsed = createUserSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Provide a valid email, display name, and supported non-admin role." });
    return;
  }
  try {
    const temporaryPassword = randomBytes(18).toString("base64url");
    const id = randomUUID();
    await withConnection(async (connection) => {
      await connection.execute(
        `INSERT INTO app_users (id, email, display_name, role, password_hash, must_change_password)
         VALUES (:id, :email, :displayName, :role, :passwordHash, 1)`,
        {
          id,
          email: parsed.data.email.toLowerCase(),
          displayName: parsed.data.displayName,
          role: parsed.data.role,
          passwordHash: await hashPassword(temporaryPassword),
        },
      );
      await connection.execute(
        `INSERT INTO app_audit_events (actor_user_id, action, collection_name, record_id)
         VALUES (:actorId, 'INVITE_USER', 'users', :recordId)`,
        { actorId: request.user!.id, recordId: id },
      );
      await connection.commit();
    });
    response.status(201).json({
      user: { id, email: parsed.data.email.toLowerCase(), displayName: parsed.data.displayName, role: parsed.data.role },
      temporaryPassword,
      delivery: "Share this password with the user through an approved out-of-band channel. It is shown only once.",
    });
  } catch (error) {
    next(error);
  }
});

app.patch("/api/admin/users/:id/disable", requireRoles("ADMIN"), async (request, response, next) => {
  const id = getPathParam(request.params.id);
  if (!id) {
    response.status(400).json({ error: "Invalid user ID." });
    return;
  }
  if (id === request.user!.id) {
    response.status(400).json({ error: "Administrators cannot disable their own account." });
    return;
  }
  try {
    await withConnection(async (connection) => {
      const result = await connection.execute(
        `UPDATE app_users SET account_status = 'DISABLED', updated_at = SYSTIMESTAMP
         WHERE id = :id AND account_status = 'ACTIVE'`,
        { id },
      );
      if (result.rowsAffected === 1) {
        await connection.execute(
          "DELETE FROM app_sessions WHERE user_id = :id",
          { id },
        );
        await connection.execute(
          `INSERT INTO app_audit_events (actor_user_id, action, collection_name, record_id)
           VALUES (:actorId, 'DISABLE_USER', 'users', :recordId)`,
          { actorId: request.user!.id, recordId: id },
        );
      }
      await connection.commit();
      if (result.rowsAffected !== 1) {
        response.status(404).json({ error: "Active user not found." });
      } else {
        response.status(204).end();
      }
    });
  } catch (error) {
    next(error);
  }
});

app.use((_request, response) => response.status(404).json({ error: "Not found." }));

app.use((error: unknown, _request: express.Request, response: express.Response, _next: express.NextFunction) => {
  const oracleCode = typeof error === "object" && error !== null && "errorNum" in error
    ? (error as { errorNum?: number }).errorNum
    : undefined;
  if (oracleCode === 1) {
    response.status(409).json({ error: "A record with that unique value already exists." });
    return;
  }
  console.error("Request failed", error instanceof Error ? error.message : "Unknown error");
  response.status(500).json({ error: "The request could not be completed." });
});

await initializeDatabase(config);
const server = app.listen(config.PORT, "0.0.0.0", () => {
  console.log(`Procurement API listening on port ${config.PORT}`);
});

async function shutdown(): Promise<void> {
  server.close(async () => {
    await closeDatabase();
    process.exit(0);
  });
}

process.once("SIGTERM", shutdown);
process.once("SIGINT", shutdown);
