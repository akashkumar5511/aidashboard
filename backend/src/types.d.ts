import type { SessionUser } from "./users.js";

declare global {
  namespace Express {
    interface Request {
      sessionToken?: string;
      user?: SessionUser;
    }
  }
}

export {};
