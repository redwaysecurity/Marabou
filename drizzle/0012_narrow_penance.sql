ALTER TABLE "findings" ADD COLUMN "requires_feature" text;--> statement-breakpoint
ALTER TABLE "findings" ADD COLUMN "not_applicable" boolean DEFAULT false NOT NULL;