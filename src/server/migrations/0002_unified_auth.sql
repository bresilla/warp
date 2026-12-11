CREATE TABLE IF NOT EXISTS "auth_tokens" (
  "jti" TEXT PRIMARY KEY NOT NULL,
  "name" TEXT NOT NULL,
  "subject" TEXT NOT NULL,
  "expires_at" INTEGER NOT NULL,
  "revoked" INTEGER NOT NULL DEFAULT 0,
  "created_at" INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS "auth_tokens_by_subject_idx" ON "auth_tokens" ("subject");
CREATE INDEX IF NOT EXISTS "auth_tokens_by_expires_at_idx" ON "auth_tokens" ("expires_at");

CREATE TABLE IF NOT EXISTS "user_ssh_keys" (
  "id" TEXT PRIMARY KEY NOT NULL,
  "subject" TEXT NOT NULL,
  "name" TEXT NOT NULL,
  "public_key" TEXT NOT NULL,
  "fingerprint" TEXT NOT NULL UNIQUE,
  "permissions_json" TEXT NOT NULL,
  "admin" INTEGER NOT NULL DEFAULT 0,
  "created_at" INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS "user_ssh_keys_by_subject_idx" ON "user_ssh_keys" ("subject");
CREATE INDEX IF NOT EXISTS "user_ssh_keys_by_fingerprint_idx" ON "user_ssh_keys" ("fingerprint");
