CREATE TABLE "subscription" (
	"id" text PRIMARY KEY NOT NULL,
	"plan" text NOT NULL,
	"reference_id" text NOT NULL,
	"stripe_customer_id" text,
	"stripe_subscription_id" text,
	"status" text NOT NULL,
	"period_start" timestamp with time zone,
	"period_end" timestamp with time zone,
	"cancel_at_period_end" boolean,
	"cancel_at" timestamp with time zone,
	"canceled_at" timestamp with time zone,
	"ended_at" timestamp with time zone,
	"seats" integer,
	"trial_start" timestamp with time zone,
	"trial_end" timestamp with time zone,
	"billing_interval" text,
	"stripe_schedule_id" text
);

ALTER TABLE "organization" ADD COLUMN "stripe_customer_id" text;
ALTER TABLE "organization" ADD COLUMN "deleted_at" timestamp with time zone;
ALTER TABLE "user" ADD COLUMN "stripe_customer_id" text;
CREATE INDEX "subscription_reference_id_idx" ON "subscription" USING btree ("reference_id");
CREATE INDEX "subscription_stripe_customer_id_idx" ON "subscription" USING btree ("stripe_customer_id");
CREATE INDEX "organization_deleted_at_idx" ON "organization" USING btree ("deleted_at");