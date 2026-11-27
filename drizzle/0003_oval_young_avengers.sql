ALTER TABLE "analyses" ADD COLUMN "taint" jsonb;--> statement-breakpoint
ALTER TABLE "findings" ADD COLUMN "taint" jsonb;