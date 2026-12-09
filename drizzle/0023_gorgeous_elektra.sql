ALTER TABLE "findings" ADD COLUMN "exposure" jsonb;--> statement-breakpoint
ALTER TABLE "projects" ADD COLUMN "deployment" text;--> statement-breakpoint
ALTER TABLE "projects" ADD COLUMN "host_os" text;