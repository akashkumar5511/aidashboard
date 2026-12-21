import { randomUUID } from "node:crypto";
import oracledb from "oracledb";
import { loadConfig } from "./config.js";
import { closeDatabase, initializeDatabase, withConnection } from "./database.js";
import { hashPassword } from "./security.js";

const config = loadConfig();
const email = process.env.BOOTSTRAP_ADMIN_EMAIL?.trim().toLowerCase();
const password = process.env.BOOTSTRAP_ADMIN_PASSWORD;
const displayName = process.env.BOOTSTRAP_ADMIN_NAME?.trim();

if (!email || !password || !displayName) {
  throw new Error("Set BOOTSTRAP_ADMIN_EMAIL, BOOTSTRAP_ADMIN_NAME, and BOOTSTRAP_ADMIN_PASSWORD.");
}
if (password.length < 14) {
  throw new Error("The bootstrap administrator password must be at least 14 characters.");
}

try {
  await initializeDatabase(config);
  await withConnection(async (connection) => {
    const countResult = await connection.execute<{ COUNT: number }>(
      "SELECT COUNT(*) AS count FROM app_users WHERE role = 'ADMIN'",
      [],
      { outFormat: oracledb.OUT_FORMAT_OBJECT },
    );
    if ((countResult.rows?.[0]?.COUNT ?? 0) > 0) {
      throw new Error("An administrator already exists; bootstrap is only allowed once.");
    }
    await connection.execute(
      `INSERT INTO app_users (id, email, display_name, role, password_hash, must_change_password)
       VALUES (:id, :email, :displayName, 'ADMIN', :passwordHash, 0)`,
      {
        id: randomUUID(),
        email,
        displayName,
        passwordHash: await hashPassword(password),
      },
    );
    await connection.commit();
  });
  console.log("Bootstrap administrator created.");
} finally {
  await closeDatabase();
}
