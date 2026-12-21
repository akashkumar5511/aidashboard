import test from "node:test";
import assert from "node:assert/strict";
import { createCsrfToken, hashPassword, safeEqual, verifyPassword } from "./security.js";

test("password hashes verify without storing the original password", async () => {
  const password = "a-long-test-password";
  const encoded = await hashPassword(password);
  assert.notEqual(encoded, password);
  assert.equal(await verifyPassword(password, encoded), true);
  assert.equal(await verifyPassword("not-the-password", encoded), false);
});

test("password verification rejects malformed hashes", async () => {
  assert.equal(await verifyPassword("password", "plain-text"), false);
  assert.equal(await verifyPassword("password", "scrypt$999999$8$1$bad$bad"), false);
});

test("CSRF tokens are bound to a session and compare in constant time", () => {
  const first = createCsrfToken("session-one", "x".repeat(32));
  assert.equal(safeEqual(first, createCsrfToken("session-one", "x".repeat(32))), true);
  assert.equal(safeEqual(first, createCsrfToken("session-two", "x".repeat(32))), false);
});
