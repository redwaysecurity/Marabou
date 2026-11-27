CREATE INDEX "findings_project_pkg_advisory_idx" ON "findings" USING btree ("project_id","package","advisory_id");--> statement-breakpoint
CREATE INDEX "triage_comments_triage_idx" ON "triage_comments" USING btree ("triage_id");--> statement-breakpoint
CREATE INDEX "triage_events_triage_idx" ON "triage_events" USING btree ("triage_id");