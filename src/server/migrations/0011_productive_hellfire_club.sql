ALTER TABLE "networks" ADD COLUMN "default_action" text DEFAULT 'allow' NOT NULL;
ALTER TABLE "networks" ADD COLUMN "icmp_policy" text DEFAULT 'allow' NOT NULL;
ALTER TABLE "policies" ADD COLUMN "order_index" integer DEFAULT 0 NOT NULL;
ALTER TABLE "policies" ADD COLUMN "enabled" boolean DEFAULT true NOT NULL;
CREATE INDEX "policies_by_org_order_idx" ON "policies" USING btree ("organization_id","order_index");
CREATE INDEX "policies_by_network_order_idx" ON "policies" USING btree ("network_id","order_index") WHERE "policies"."network_id" IS NOT NULL;
ALTER TABLE "networks" ADD CONSTRAINT "networks_default_action_check" CHECK ("networks"."default_action" IN ('allow', 'deny'));
ALTER TABLE "networks" ADD CONSTRAINT "networks_icmp_policy_check" CHECK ("networks"."icmp_policy" IN ('allow', 'acl', 'deny'));