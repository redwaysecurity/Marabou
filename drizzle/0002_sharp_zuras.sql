CREATE TYPE "public"."spec_source" AS ENUM('generated', 'uploaded', 'edited');--> statement-breakpoint
CREATE TABLE "project_specs" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"project_id" uuid NOT NULL,
	"advisory_id" text NOT NULL,
	"package" text NOT NULL,
	"spec" jsonb NOT NULL,
	"source" "spec_source" NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "project_specs" ADD CONSTRAINT "project_specs_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "project_specs_key" ON "project_specs" USING btree ("project_id","advisory_id","package");