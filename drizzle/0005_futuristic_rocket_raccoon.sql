CREATE TABLE "sink_comments" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"triage_id" uuid NOT NULL,
	"sink_key" text NOT NULL,
	"body" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "sink_comments" ADD CONSTRAINT "sink_comments_triage_id_triage_id_fk" FOREIGN KEY ("triage_id") REFERENCES "public"."triage"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "sink_comments_key" ON "sink_comments" USING btree ("triage_id","sink_key");--> statement-breakpoint
ALTER TABLE "triage_sinks" DROP COLUMN "note";