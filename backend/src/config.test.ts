import test from "node:test";
import assert from "node:assert/strict";
import { loadConfig } from "./config.js";

const required = {
  NODE_ENV: "test",
  ORACLE_USER: "PROCUREMENT_APP",
  ORACLE_PASSWORD: "test-only-password",
  ORACLE_CONNECT_STRING: "FREEPDB1",
  SESSION_SECRET: "x".repeat(48),
};

test("configuration accepts the dedicated application database account", () => {
  assert.equal(loadConfig(required).ORACLE_USER, "PROCUREMENT_APP");
});

test("configuration refuses Oracle administrative accounts", () => {
  assert.throws(() => loadConfig({ ...required, ORACLE_USER: "SYSTEM" }), /cannot be used/);
  assert.throws(() => loadConfig({ ...required, ORACLE_USER: "SYS" }), /cannot be used/);
});

test("production requires TCPS wallet configuration", () => {
  assert.throws(() => loadConfig({ ...required, NODE_ENV: "production" }), /mounted TCPS wallet/);
  assert.doesNotThrow(() => loadConfig({
    ...required,
    NODE_ENV: "production",
    ORACLE_WALLET_DIR: "/opt/oracle/wallet",
  }));
});
