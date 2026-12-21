import oracledb from "oracledb";
import type { AppConfig } from "./config.js";

let pool: oracledb.Pool | undefined;

export async function initializeDatabase(config: AppConfig): Promise<void> {
  oracledb.fetchAsString = [oracledb.CLOB];
  const walletDir = config.ORACLE_WALLET_DIR ?? config.TNS_ADMIN;
  const poolOptions: oracledb.PoolAttributes = {
    user: config.ORACLE_USER,
    password: config.ORACLE_PASSWORD,
    connectString: config.ORACLE_CONNECT_STRING,
    poolMin: 1,
    poolMax: 5,
    poolIncrement: 1,
    queueTimeout: 10_000,
    ...(walletDir ? { configDir: config.TNS_ADMIN ?? walletDir, walletLocation: walletDir } : {}),
    ...(config.ORACLE_WALLET_PASSWORD ? { walletPassword: config.ORACLE_WALLET_PASSWORD } : {}),
  };
  if (config.NODE_ENV === "production" && !poolOptions.walletLocation) {
    throw new Error("Oracle TCPS connections require a mounted wallet.");
  }
  pool = await oracledb.createPool(poolOptions);
}

export async function withConnection<T>(
  callback: (connection: oracledb.Connection) => Promise<T>,
): Promise<T> {
  if (!pool) throw new Error("Oracle connection pool is not initialized.");
  const connection = await pool.getConnection();
  try {
    return await callback(connection);
  } finally {
    await connection.close();
  }
}

export async function closeDatabase(): Promise<void> {
  if (pool) {
    const currentPool = pool;
    pool = undefined;
    await currentPool.close(10);
  }
}

export async function checkDatabase(): Promise<void> {
  await withConnection(async (connection) => {
    await connection.execute("SELECT 1 FROM dual");
  });
}
