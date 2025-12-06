-- Companion API Initial Schema Rollback
-- Drops all tables in reverse order of creation

DROP TABLE IF EXISTS moderation_queue;
DROP TABLE IF EXISTS mood_records;
DROP TABLE IF EXISTS journal_entries;
DROP TABLE IF EXISTS grounding_exercises;
DROP TABLE IF EXISTS share_links;
DROP TABLE IF EXISTS reports;
DROP TABLE IF EXISTS advocates;
DROP TABLE IF EXISTS resources;
DROP TABLE IF EXISTS user_blocks;
DROP TABLE IF EXISTS messages;
DROP TABLE IF EXISTS group_memberships;
DROP TABLE IF EXISTS support_groups;
DROP TABLE IF EXISTS anonymized_incidents;
DROP TABLE IF EXISTS vault_items;
DROP TABLE IF EXISTS comments;
DROP TABLE IF EXISTS stories;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS users;

DROP EXTENSION IF EXISTS "uuid-ossp";
