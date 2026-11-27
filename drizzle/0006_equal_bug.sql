CREATE TABLE "global_specs" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"advisory_id" text NOT NULL,
	"package" text NOT NULL,
	"spec" jsonb NOT NULL,
	"source" "spec_source" NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX "global_specs_key" ON "global_specs" USING btree ("advisory_id","package");