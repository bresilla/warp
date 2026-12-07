DROP TABLE "device_group_members" CASCADE;
DROP TABLE "device_groups" CASCADE;
DROP TABLE "user_group_members" CASCADE;
DROP TABLE "user_groups" CASCADE;
ALTER TABLE "enrollment_tokens" ADD COLUMN "tags" text[] DEFAULT '{}' NOT NULL;