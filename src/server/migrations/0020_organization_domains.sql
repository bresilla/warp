CREATE TABLE IF NOT EXISTS "organization_domains" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"organization_id" text NOT NULL REFERENCES "public"."organization"("id") ON DELETE cascade,
	"domain" text NOT NULL,
	"edge_id" uuid REFERENCES "public"."edges"("id") ON DELETE set null,
	"tls_mode" text DEFAULT 'acme_http01' NOT NULL,
	"verified" boolean DEFAULT false NOT NULL,
	"cert_valid_until" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "organization_domains_org_domain_unique" UNIQUE("organization_id","domain"),
	CONSTRAINT "organization_domains_tls_mode_check" CHECK ("tls_mode" IN ('wildcard_cert', 'acme_http01', 'internal_ca'))
);

CREATE INDEX IF NOT EXISTS "organization_domains_by_org_idx" ON "organization_domains" USING btree ("organization_id");
