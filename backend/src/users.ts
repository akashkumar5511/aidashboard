import type { Request, Response, NextFunction } from "express";
import { withConnection } from "./database.js";
import { hashSessionToken } from "./security.js";

export const USER_ROLES = [
  "ADMIN",
  "PROCUREMENT_USER",
  "APPROVER",
  "AUDITOR",
  "VENDOR",
] as const;

export type UserRole = (typeof USER_ROLES)[number];

export interface SessionUser {
  id: string;
  email: string;
  displayName: string;
  role: UserRole;
  mustChangePassword: boolean;
}

interface UserRow {
  ID: string;
  EMAIL: string;
  DISPLAY_NAME: string;
  ROLE: UserRole;
  MUST_CHANGE_PASSWORD: number;
}

export function readCookie(request: Request, name: string): string | undefined {
  const cookieHeader = request.headers.cookie;
  if (!cookieHeader) return undefined;
  for (const part of cookieHeader.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0 || part.slice(0, separator).trim() !== name) continue;
    return decodeURIComponent(part.slice(separator + 1).trim());
  }
  return undefined;
}

export async function loadSessionUser(token: string): Promise<SessionUser | undefined> {
  return withConnection(async (connection) => {
    const result = await connection.execute<UserRow>(
      `SELECT u.id, u.email, u.display_name, u.role, u.must_change_password
       FROM app_sessions s
       JOIN app_users u ON u.id = s.user_id
       WHERE s.token_hash = :tokenHash
         AND s.expires_at > SYSTIMESTAMP
         AND u.account_status = 'ACTIVE'`,
      { tokenHash: hashSessionToken(token) },
      { outFormat: 4002 },
    );
    const row = result.rows?.[0];
    if (!row) return undefined;
    return {
      id: row.ID,
      email: row.EMAIL,
      displayName: row.DISPLAY_NAME,
      role: row.ROLE,
      mustChangePassword: row.MUST_CHANGE_PASSWORD === 1,
    };
  });
}

export async function requireSession(
  request: Request,
  response: Response,
  next: NextFunction,
): Promise<void> {
  const token = readCookie(request, process.env.NODE_ENV === "production"
    ? "__Host-procurement_session"
    : "procurement_session");
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  try {
    const user = await loadSessionUser(token);
    if (!user) {
      response.status(401).json({ error: "Session expired. Sign in again." });
      return;
    }
    request.sessionToken = token;
    request.user = user;
    next();
  } catch (error) {
    next(error);
  }
}

export function requireRoles(...roles: UserRole[]) {
  return (request: Request, response: Response, next: NextFunction): void => {
    if (!request.user || !roles.includes(request.user.role)) {
      response.status(403).json({ error: "You do not have permission to perform this action." });
      return;
    }
    next();
  };
}

export function requirePasswordChanged(
  request: Request,
  response: Response,
  next: NextFunction,
): void {
  if (request.user?.mustChangePassword &&
      request.path !== "/auth/change-password" &&
      request.path !== "/auth/logout" &&
      request.path !== "/auth/me") {
    response.status(403).json({ error: "Change your temporary password before continuing." });
    return;
  }
  next();
}
