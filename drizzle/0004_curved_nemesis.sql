CREATE TYPE "public"."sink_status" AS ENUM('undetermined', 'vulnerable', 'not_vulnerable');--> statement-breakpoint
CREATE TABLE "triage_sinks" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"triage_id" uuid NOT NULL,
	"sink_key" text NOT NULL,
	"status" "sink_status" DEFAULT 'undetermined' NOT NULL,
	"note" text,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "triage_sinks" ADD CONSTRAINT "triage_sinks_triage_id_triage_id_fk" FOREIGN KEY ("triage_id") REFERENCES "public"."triage"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "triage_sinks_key" ON "triage_sinks" USING btree ("triage_id","sink_key");