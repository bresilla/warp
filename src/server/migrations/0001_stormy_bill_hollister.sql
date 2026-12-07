ALTER TABLE "network_memberships" DROP CONSTRAINT "network_memberships_status_check";
ALTER TABLE "organization" ADD COLUMN "settings" jsonb DEFAULT '{}'::jsonb NOT NULL;
ALTER TABLE "devices" ADD COLUMN "labels" jsonb DEFAULT '{}'::jsonb NOT NULL;
ALTER TABLE "devices" ADD COLUMN "inactivity_ttl" interval;
ALTER TABLE "devices" ADD COLUMN "expired_at" timestamp with time zone;
CREATE INDEX "devices_by_expired_at_idx" ON "devices" USING btree ("expired_at");
ALTER TABLE "network_memberships" ADD CONSTRAINT "network_memberships_status_check" CHECK ("network_memberships"."status" IN ('active', 'suspended', 'pending', 'expired'));