ALTER TABLE "analyses" ADD COLUMN "contexts" jsonb;--> statement-breakpoint
ALTER TABLE "findings" ADD COLUMN "contexts" jsonb;--> statement-breakpoint
ALTER TABLE "projects" ADD COLUMN "runtime_scripts" jsonb DEFAULT '[]'::jsonb NOT NULL;