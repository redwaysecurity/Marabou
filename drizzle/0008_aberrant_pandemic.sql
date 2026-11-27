CREATE TABLE "osv_queries" (
	"coord" text PRIMARY KEY NOT NULL,
	"osv_ids" jsonb NOT NULL,
	"fetched_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "osv_vulns" (
	"osv_id" text PRIMARY KEY NOT NULL,
	"data" jsonb NOT NULL,
	"fetched_at" timestamp with time zone DEFAULT now() NOT NULL
);
