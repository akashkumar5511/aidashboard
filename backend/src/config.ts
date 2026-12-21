import { z } from "zod";

const configSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  ORACLE_USER: z.string().min(1),
  ORACLE_PASSWORD: z.string().min(1),
  ORACLE_CONNECT_STRING: z.string().min(1),
  ORACLE_WALLET_DIR: z.string().optional(),
  ORACLE_WALLET_PASSWORD: z.string().optional(),
  TNS_ADMIN: z.string().optional(),
  SESSION_SECRET: z.string().min(32),
  ANTHROPIC_API_KEY: z.string().optional(),
  ANTHROPIC_MODEL: z.string().default("claude-sonnet-4-20250514"),
});

export type AppConfig = z.infer<typeof configSchema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = configSchema.safeParse(env);
  if (!parsed.success) {
    const invalidNames = parsed.error.issues.map((issue) => issue.path.join("."));
    throw new Error(`Invalid server configuration: ${invalidNames.join(", ")}`);
  }
  if (parsed.data.ORACLE_USER.trim().toUpperCase() === "SYSTEM" ||
      parsed.data.ORACLE_USER.trim().toUpperCase() === "SYS") {
    throw new Error("Oracle SYS and SYSTEM accounts cannot be used by the application.");
  }
  if (parsed.data.NODE_ENV === "production" &&
      !parsed.data.ORACLE_WALLET_DIR &&
      !parsed.data.TNS_ADMIN) {
    throw new Error("Production Oracle connections require a mounted TCPS wallet.");
  }
  return parsed.data;
}
