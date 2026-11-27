ALTER TABLE "analyses" ADD COLUMN "scan_id" uuid;--> statement-breakpoint
ALTER TABLE "findings" ADD COLUMN "scan_id" uuid;--> statement-breakpoint
ALTER TABLE "scans" ADD COLUMN "git_commit" text;--> statement-breakpoint
ALTER TABLE "scans" ADD COLUMN "git_branch" text;--> statement-breakpoint
ALTER TABLE "scans" ADD COLUMN "git_dirty" boolean;--> statement-breakpoint
ALTER TABLE "scans" ADD COLUMN "lockfile_hash" text;--> statement-breakpoint
ALTER TABLE "analyses" ADD CONSTRAINT "analyses_scan_id_scans_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scans"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "findings" ADD CONSTRAINT "findings_scan_id_scans_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scans"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "analyses_scan_idx" ON "analyses" USING btree ("scan_id");--> statement-breakpoint
CREATE INDEX "findings_scan_idx" ON "findings" USING btree ("scan_id");--> statement-breakpoint
-- Backfill: link each legacy analysis to the most recent scan of its project
-- at or before the analysis ran (best-effort; NULL if it predates any scan).
UPDATE "analyses" a
SET "scan_id" = (
  SELECT s."id" FROM "scans" s
  WHERE s."project_id" = a."project_id" AND s."created_at" <= a."created_at"
  ORDER BY s."created_at" DESC
  LIMIT 1
)
WHERE a."scan_id" IS NULL;--> statement-breakpoint
-- Backfill: copy each finding's scan from its (now-linked) analysis.
UPDATE "findings" f
SET "scan_id" = a."scan_id"
FROM "analyses" a
WHERE f."analysis_id" = a."id" AND f."scan_id" IS NULL;