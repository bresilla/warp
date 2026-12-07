BEGIN;

ALTER TABLE "account" ADD COLUMN "issuer" text;

UPDATE "account"
SET "issuer" = 'local:credential'
WHERE "provider_id" = 'credential'
  AND "account_id" = "user_id";

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM "account" WHERE "issuer" IS NULL) THEN
    RAISE EXCEPTION
      'Better Auth 1.7 account migration blocked: every account must have a reviewed issuer';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM "account"
    GROUP BY "issuer", "account_id"
    HAVING COUNT(*) > 1
  ) THEN
    RAISE EXCEPTION
      'Better Auth 1.7 account migration blocked: issuer/account_id collisions exist';
  END IF;
END $$;

ALTER TABLE "account" ALTER COLUMN "issuer" SET NOT NULL;

CREATE UNIQUE INDEX "account_issuer_account_id_uidx"
  ON "account" USING btree ("issuer", "account_id");

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM "device_code" GROUP BY "device_code" HAVING COUNT(*) > 1
  ) OR EXISTS (
    SELECT 1 FROM "device_code" GROUP BY "user_code" HAVING COUNT(*) > 1
  ) THEN
    RAISE EXCEPTION
      'Better Auth 1.7 device-code migration blocked: duplicate lookup codes exist';
  END IF;
END $$;

DROP INDEX "device_code_device_code_idx";

DROP INDEX "device_code_user_code_idx";

CREATE UNIQUE INDEX "device_code_device_code_uidx"
  ON "device_code" USING btree ("device_code");

CREATE UNIQUE INDEX "device_code_user_code_uidx"
  ON "device_code" USING btree ("user_code");

COMMIT;
