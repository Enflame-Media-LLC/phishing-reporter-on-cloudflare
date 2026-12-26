CREATE TABLE `abuse_artifacts` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`report_id` TEXT NOT NULL,
	`target_id` TEXT,
	`route_id` TEXT,
	`run_id` TEXT,
	`name` text NOT NULL,
	`kind` text NOT NULL,
	`mime_type` text NOT NULL,
	`sha256` text NOT NULL,
	`size` INTEGER NOT NULL,
	`metadata` text,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`report_id`) REFERENCES `abuse_reports`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`target_id`) REFERENCES `abuse_targets`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`route_id`) REFERENCES `abuse_provider_routes`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`run_id`) REFERENCES `abuse_provider_runs`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `abuse_artifacts_report_sha_size_idx` ON `abuse_artifacts` (`report_id`,`sha256`,`size`);--> statement-breakpoint
CREATE INDEX `abuse_artifacts_report_kind_created_idx` ON `abuse_artifacts` (`report_id`,`kind`,`created_at`);--> statement-breakpoint
CREATE INDEX `abuse_artifacts_run_idx` ON `abuse_artifacts` (`run_id`);--> statement-breakpoint
CREATE TABLE `abuse_events` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`report_id` TEXT NOT NULL,
	`target_id` TEXT,
	`route_id` TEXT,
	`run_id` TEXT,
	`job_id` TEXT,
	`event_type` text NOT NULL,
	`data` text DEFAULT '{}' NOT NULL,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`report_id`) REFERENCES `abuse_reports`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`target_id`) REFERENCES `abuse_targets`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`route_id`) REFERENCES `abuse_provider_routes`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`run_id`) REFERENCES `abuse_provider_runs`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`job_id`) REFERENCES `jobs`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `abuse_events_report_created_idx` ON `abuse_events` (`report_id`,`created_at`);--> statement-breakpoint
CREATE INDEX `abuse_events_route_created_idx` ON `abuse_events` (`route_id`,`created_at`);--> statement-breakpoint
CREATE INDEX `abuse_events_event_type_idx` ON `abuse_events` (`event_type`,`created_at`);--> statement-breakpoint
CREATE INDEX `abuse_events_report_type_created_idx` ON `abuse_events` (`report_id`,`event_type`,`created_at`);--> statement-breakpoint
CREATE TABLE `abuse_locks` (
	`lock_key` text PRIMARY KEY NOT NULL,
	`owner` text NOT NULL,
	`lease_expires_at` INTEGER NOT NULL,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL
);
--> statement-breakpoint
CREATE INDEX `abuse_locks_lease_idx` ON `abuse_locks` (`lease_expires_at`);--> statement-breakpoint
CREATE TABLE `abuse_mail_messages` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`report_id` TEXT NOT NULL,
	`route_id` TEXT NOT NULL,
	`run_id` TEXT,
	`direction` text NOT NULL,
	`kind` text NOT NULL,
	`status` text NOT NULL,
	`from_address` text,
	`to_addresses` text DEFAULT '[]' NOT NULL,
	`subject` text,
	`text_body` text,
	`message_id` text,
	`in_reply_to` text,
	`references` text DEFAULT '[]' NOT NULL,
	`reply_address` text,
	`correlation_key` text,
	`classification` text,
	`raw_artifact_id` TEXT,
	`attachment_artifact_ids` text DEFAULT '[]' NOT NULL,
	`imap_mailbox` text,
	`imap_uidvalidity` INTEGER,
	`imap_uid` INTEGER,
	`processing_attempts` INTEGER DEFAULT 0 NOT NULL,
	`disposition` text,
	`error` text,
	`occurred_at` INTEGER NOT NULL,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`report_id`) REFERENCES `abuse_reports`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`route_id`) REFERENCES `abuse_provider_routes`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`run_id`) REFERENCES `abuse_provider_runs`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`raw_artifact_id`) REFERENCES `abuse_artifacts`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE UNIQUE INDEX `abuse_mail_messages_imap_uid_unique` ON `abuse_mail_messages` (`imap_mailbox`,`imap_uidvalidity`,`imap_uid`);--> statement-breakpoint
CREATE INDEX `abuse_mail_messages_route_occurred_idx` ON `abuse_mail_messages` (`route_id`,`occurred_at`);--> statement-breakpoint
CREATE INDEX `abuse_mail_messages_report_occurred_idx` ON `abuse_mail_messages` (`report_id`,`occurred_at`);--> statement-breakpoint
CREATE INDEX `abuse_mail_messages_message_id_idx` ON `abuse_mail_messages` (`message_id`);--> statement-breakpoint
CREATE INDEX `abuse_mail_messages_reply_address_idx` ON `abuse_mail_messages` (`reply_address`);--> statement-breakpoint
CREATE TABLE `abuse_provider_routes` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`report_id` TEXT NOT NULL,
	`target_id` TEXT NOT NULL,
	`route_key` text NOT NULL,
	`provider_registry_key` text NOT NULL,
	`provider_display_name` text NOT NULL,
	`route_type` text NOT NULL,
	`verified_email` text,
	`provider_definition_version` text,
	`provider_definition_hash` text,
	`resolver_provenance` text NOT NULL,
	`resolution_snapshot` text NOT NULL,
	`case_reference` text,
	`status` text DEFAULT 'resolving' NOT NULL,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`report_id`) REFERENCES `abuse_reports`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`target_id`) REFERENCES `abuse_targets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `abuse_provider_routes_target_route_key_unique` ON `abuse_provider_routes` (`target_id`,`route_key`);--> statement-breakpoint
CREATE INDEX `abuse_provider_routes_report_status_idx` ON `abuse_provider_routes` (`report_id`,`status`);--> statement-breakpoint
CREATE INDEX `abuse_provider_routes_target_idx` ON `abuse_provider_routes` (`target_id`);--> statement-breakpoint
CREATE INDEX `abuse_provider_routes_registry_key_idx` ON `abuse_provider_routes` (`provider_registry_key`);--> statement-breakpoint
CREATE TABLE `abuse_provider_runs` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`report_id` TEXT NOT NULL,
	`route_id` TEXT NOT NULL,
	`provider_payload` text NOT NULL,
	`payload_hash` text NOT NULL,
	`correlation_key` text NOT NULL,
	`attempt_count` INTEGER DEFAULT 0 NOT NULL,
	`execution_status` text DEFAULT 'pending' NOT NULL,
	`confirmation_id` text,
	`confirmation_text` text,
	`final_url` text,
	`submitted_targets` text DEFAULT '[]' NOT NULL,
	`failure_reason` text,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`report_id`) REFERENCES `abuse_reports`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`route_id`) REFERENCES `abuse_provider_routes`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `abuse_provider_runs_correlation_key_unique` ON `abuse_provider_runs` (`correlation_key`);--> statement-breakpoint
CREATE INDEX `abuse_provider_runs_route_created_idx` ON `abuse_provider_runs` (`route_id`,`created_at`);--> statement-breakpoint
CREATE INDEX `abuse_provider_runs_report_created_idx` ON `abuse_provider_runs` (`report_id`,`created_at`);--> statement-breakpoint
CREATE INDEX `abuse_provider_runs_status_updated_idx` ON `abuse_provider_runs` (`execution_status`,`updated_at`);--> statement-breakpoint
CREATE TABLE `abuse_report_cases` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`report_id` TEXT NOT NULL,
	`submission_id` TEXT NOT NULL,
	`role` text DEFAULT 'primary' NOT NULL,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`report_id`) REFERENCES `abuse_reports`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`submission_id`) REFERENCES `submissions`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `abuse_report_cases_report_submission_unique` ON `abuse_report_cases` (`report_id`,`submission_id`);--> statement-breakpoint
CREATE INDEX `abuse_report_cases_submission_idx` ON `abuse_report_cases` (`submission_id`);--> statement-breakpoint
CREATE TABLE `abuse_reports` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`submission_id` TEXT,
	`campaign_id` TEXT,
	`tracking_token_hash` text NOT NULL,
	`idempotency_key` text,
	`request_payload_hash` text NOT NULL,
	`allegation_category` text NOT NULL,
	`description` text NOT NULL,
	`legal_brand_url` text,
	`reported_user_agent` text,
	`reporter_name` text,
	`reporter_contact_email` text,
	`status` text DEFAULT 'accepted' NOT NULL,
	`requester_ip` text,
	`requester_country` text,
	`requester_headers` text,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`submission_id`) REFERENCES `submissions`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`campaign_id`) REFERENCES `campaigns`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `abuse_reports_tracking_token_hash_unique` ON `abuse_reports` (`tracking_token_hash`);--> statement-breakpoint
CREATE UNIQUE INDEX `abuse_reports_idempotency_key_unique` ON `abuse_reports` (`idempotency_key`);--> statement-breakpoint
CREATE INDEX `abuse_reports_submission_idx` ON `abuse_reports` (`submission_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `abuse_reports_campaign_unique` ON `abuse_reports` (`campaign_id`);--> statement-breakpoint
CREATE INDEX `abuse_reports_status_updated_idx` ON `abuse_reports` (`status`,`updated_at`);--> statement-breakpoint
CREATE INDEX `abuse_reports_created_id_desc_idx` ON `abuse_reports` ("created_at" DESC,"id" DESC);--> statement-breakpoint
CREATE TABLE `abuse_targets` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`report_id` TEXT NOT NULL,
	`ordinal` INTEGER NOT NULL,
	`original_input` text NOT NULL,
	`original_inputs` text NOT NULL,
	`normalized_target` text NOT NULL,
	`target_type` text NOT NULL,
	`observed_urls` text DEFAULT '[]' NOT NULL,
	`resolution_status` text DEFAULT 'pending' NOT NULL,
	`resolver_snapshot` text,
	`disposition` text,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`report_id`) REFERENCES `abuse_reports`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `abuse_targets_report_normalized_unique` ON `abuse_targets` (`report_id`,`normalized_target`);--> statement-breakpoint
CREATE INDEX `abuse_targets_report_ordinal_idx` ON `abuse_targets` (`report_id`,`ordinal`);--> statement-breakpoint
CREATE TABLE `jobs` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`job_type` text NOT NULL,
	`report_id` TEXT,
	`route_id` TEXT,
	`run_id` TEXT,
	`payload` text,
	`dedupe_key` text,
	`fair_key` text,
	`serial_key` text,
	`status` text DEFAULT 'queued' NOT NULL,
	`lease_owner` text,
	`lease_expires_at` INTEGER,
	`retry_count` INTEGER DEFAULT 0 NOT NULL,
	`next_attempt_at` INTEGER NOT NULL,
	`unknown_external_state` integer DEFAULT false NOT NULL,
	`last_error` text,
	`waiting_since` INTEGER,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`report_id`) REFERENCES `abuse_reports`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`route_id`) REFERENCES `abuse_provider_routes`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`run_id`) REFERENCES `abuse_provider_runs`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `jobs_claim_idx` ON `jobs` (`status`,`next_attempt_at`,`lease_expires_at`);--> statement-breakpoint
CREATE INDEX `jobs_route_status_idx` ON `jobs` (`route_id`,`status`);--> statement-breakpoint
CREATE INDEX `jobs_report_status_idx` ON `jobs` (`report_id`,`status`,`next_attempt_at`);--> statement-breakpoint
CREATE INDEX `jobs_dedupe_idx` ON `jobs` (`dedupe_key`,`status`);--> statement-breakpoint
CREATE INDEX `jobs_serial_status_idx` ON `jobs` (`serial_key`,`status`);--> statement-breakpoint
CREATE INDEX `jobs_type_fair_status_idx` ON `jobs` (`job_type`,`fair_key`,`status`);--> statement-breakpoint
CREATE TABLE `provider_login_sessions` (
	`session_key` text PRIMARY KEY NOT NULL,
	`session` text,
	`expires_at` INTEGER,
	`failure_message` text,
	`failure_until` INTEGER,
	`updated_at` INTEGER NOT NULL
);
--> statement-breakpoint
CREATE TABLE `retracted_site_groups` (
	`site_group` text PRIMARY KEY NOT NULL,
	`submission_id` TEXT NOT NULL,
	`reason` text NOT NULL,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`submission_id`) REFERENCES `submissions`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `brand_channel_discoveries` (
	`domain` text PRIMARY KEY NOT NULL,
	`brand_name` text NOT NULL,
	`official_url` text DEFAULT '' NOT NULL,
	`status` text NOT NULL,
	`owner_id` text,
	`candidate` text,
	`rejection` text,
	`checked_at` INTEGER NOT NULL,
	`next_attempt_at` INTEGER,
	FOREIGN KEY (`owner_id`) REFERENCES `brand_owners`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE TABLE `brand_owner_changes` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`owner_id` text NOT NULL,
	`actor` text NOT NULL,
	`reason` text NOT NULL,
	`before` text,
	`after` text NOT NULL,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`owner_id`) REFERENCES `brand_owners`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `brand_owner_changes_owner_idx` ON `brand_owner_changes` (`owner_id`,`created_at`);--> statement-breakpoint
CREATE TABLE `brand_owner_domains` (
	`domain` text PRIMARY KEY NOT NULL,
	`owner_id` text NOT NULL,
	FOREIGN KEY (`owner_id`) REFERENCES `brand_owners`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `brand_owner_domains_owner_idx` ON `brand_owner_domains` (`owner_id`);--> statement-breakpoint
CREATE TABLE `brand_owners` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`domain_pattern` text,
	`channel` text NOT NULL,
	`confidence` text NOT NULL,
	`source` text NOT NULL,
	`quote` text NOT NULL,
	`checked_at` INTEGER NOT NULL,
	`added_by` text NOT NULL,
	`transfer_basis` text,
	`enabled` integer DEFAULT true NOT NULL,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL
);
--> statement-breakpoint
CREATE TABLE `campaign_indicators` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`submission_id` TEXT NOT NULL,
	`report_id` TEXT NOT NULL,
	`kind` text NOT NULL,
	`value` text NOT NULL,
	`links` integer NOT NULL,
	`evidence` text NOT NULL,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`submission_id`) REFERENCES `submissions`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`report_id`) REFERENCES `abuse_reports`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `campaign_indicators_member_kind_value_unique` ON `campaign_indicators` (`submission_id`,`report_id`,`kind`,`value`);--> statement-breakpoint
CREATE INDEX `campaign_indicators_kind_value_idx` ON `campaign_indicators` (`kind`,`value`);--> statement-breakpoint
CREATE TABLE `campaign_members` (
	`submission_id` TEXT NOT NULL,
	`report_id` TEXT NOT NULL,
	`campaign_id` TEXT NOT NULL,
	`joined_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	PRIMARY KEY(`submission_id`, `report_id`),
	FOREIGN KEY (`submission_id`) REFERENCES `submissions`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`report_id`) REFERENCES `abuse_reports`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`campaign_id`) REFERENCES `campaigns`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `campaign_members_campaign_idx` ON `campaign_members` (`campaign_id`,`joined_at`);--> statement-breakpoint
CREATE TABLE `campaign_site_facts` (
	`submission_id` TEXT NOT NULL,
	`report_id` TEXT NOT NULL,
	`language` text,
	`thumbnail_artifact_id` TEXT,
	`blank_capture` integer DEFAULT false NOT NULL,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	PRIMARY KEY(`submission_id`, `report_id`),
	FOREIGN KEY (`submission_id`) REFERENCES `submissions`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`report_id`) REFERENCES `abuse_reports`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `campaigns` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`merged_into` TEXT,
	`title` text,
	`summary` text,
	`summary_site_count` INTEGER,
	`visitor_guidance` text,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL
);
--> statement-breakpoint
CREATE INDEX `campaigns_merged_into_idx` ON `campaigns` (`merged_into`);--> statement-breakpoint
CREATE INDEX `campaigns_created_id_desc_idx` ON `campaigns` ("created_at" DESC,"id" DESC);--> statement-breakpoint
CREATE TABLE `kit_hash_checks` (
	`sha256` text PRIMARY KEY NOT NULL,
	`library` text,
	`checked_at` INTEGER NOT NULL
);
--> statement-breakpoint
CREATE TABLE `kit_host_checks` (
	`host` text PRIMARY KEY NOT NULL,
	`platform` integer NOT NULL,
	`checked_at` INTEGER NOT NULL
);
--> statement-breakpoint
CREATE TABLE `kit_sibling_finds` (
	`sha256` text NOT NULL,
	`site` text NOT NULL,
	`report_id` TEXT NOT NULL,
	`found_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	PRIMARY KEY(`sha256`, `site`, `report_id`),
	FOREIGN KEY (`report_id`) REFERENCES `abuse_reports`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `favicons` (
	`domain` text PRIMARY KEY NOT NULL,
	`status` text NOT NULL,
	`png` blob,
	`version` text,
	`source` text,
	`failure` text,
	`reason` text,
	`fetched_at` INTEGER,
	`check_at` INTEGER NOT NULL,
	`claimed_until` INTEGER,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL
);
--> statement-breakpoint
CREATE INDEX `favicons_check_at_idx` ON `favicons` (`check_at`);--> statement-breakpoint
CREATE TABLE `site_checks` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`report_id` TEXT NOT NULL,
	`target_id` TEXT NOT NULL,
	`url` text NOT NULL,
	`state` text NOT NULL,
	`http_status` INTEGER,
	`final_url` text,
	`resolved_addresses` text DEFAULT '[]' NOT NULL,
	`hosting` text,
	`domain_statuses` text DEFAULT '[]' NOT NULL,
	`page_fingerprints` text,
	`detail` text,
	`checked_at` INTEGER NOT NULL,
	FOREIGN KEY (`report_id`) REFERENCES `abuse_reports`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`target_id`) REFERENCES `abuse_targets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `site_checks_target_checked_idx` ON `site_checks` (`target_id`,`checked_at`);--> statement-breakpoint
CREATE INDEX `site_checks_report_checked_idx` ON `site_checks` (`report_id`,`checked_at`);--> statement-breakpoint
CREATE TABLE `mjp_sessions` (
	`id` INTEGER PRIMARY KEY NOT NULL,
	`jsession_id` text DEFAULT '' NOT NULL,
	`xsrf_token` text DEFAULT '' NOT NULL,
	`user_display_name` text,
	`user_safe_id` text,
	`inactivity_timeout` INTEGER,
	`absolute_timeout` INTEGER,
	`last_keep_alive_at` INTEGER,
	`status` text DEFAULT 'disconnected' NOT NULL,
	`last_error` text,
	`incoming_count` INTEGER DEFAULT 0 NOT NULL,
	`incoming_unread_count` INTEGER DEFAULT 0 NOT NULL,
	`latest_incoming_at` INTEGER,
	`last_incoming_sync_at` INTEGER,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL
);
--> statement-breakpoint
CREATE TABLE `mjp_submissions` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`campaign_id` TEXT NOT NULL,
	`authority_id` text NOT NULL,
	`authority_name` text NOT NULL,
	`reader_safe_id` text,
	`kind` text NOT NULL,
	`subject` text NOT NULL,
	`message_uuid` text,
	`status` text DEFAULT 'queued' NOT NULL,
	`remote_status` text,
	`case_reference` text,
	`attachment_names` text DEFAULT '[]' NOT NULL,
	`member_keys` text DEFAULT '[]' NOT NULL,
	`site_count` INTEGER DEFAULT 0 NOT NULL,
	`receipt_meta` text,
	`sent_at` INTEGER,
	`last_synced_at` INTEGER,
	`last_error` text,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`campaign_id`) REFERENCES `campaigns`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `mjp_submissions_campaign_created_idx` ON `mjp_submissions` (`campaign_id`,`created_at`);--> statement-breakpoint
CREATE INDEX `mjp_submissions_status_idx` ON `mjp_submissions` (`status`);--> statement-breakpoint
CREATE INDEX `mjp_submissions_message_uuid_idx` ON `mjp_submissions` (`message_uuid`);--> statement-breakpoint
CREATE TABLE `ct_log_cursors` (
	`log_url` text PRIMARY KEY NOT NULL,
	`tree_size` INTEGER DEFAULT 0 NOT NULL,
	`last_entry_index` INTEGER DEFAULT 0 NOT NULL,
	`sth_timestamp` INTEGER,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL
);
--> statement-breakpoint
CREATE TABLE `error_report_dedupe` (
	`fingerprint` text PRIMARY KEY NOT NULL,
	`issue_number` INTEGER,
	`last_reported_at` INTEGER NOT NULL,
	`occurrence_count` INTEGER DEFAULT 1 NOT NULL,
	`last_message` text,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL
);
--> statement-breakpoint
CREATE INDEX `error_report_dedupe_reported_idx` ON `error_report_dedupe` (`last_reported_at`);--> statement-breakpoint
CREATE TABLE `analysis_runs` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`submission_id` TEXT NOT NULL,
	`status` text DEFAULT 'running' NOT NULL,
	`analysis_kind` text NOT NULL,
	`input` text,
	`output` text,
	`tokens_used` INTEGER,
	`data` text,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`submission_id`) REFERENCES `submissions`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `analysis_runs_submission_created_idx` ON `analysis_runs` (`submission_id`,`created_at`);--> statement-breakpoint
CREATE TABLE `artifacts` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`submission_id` TEXT,
	`name` text,
	`kind` text NOT NULL,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	`archived_at` INTEGER,
	`mime_type` text,
	`sha256` text NOT NULL,
	`size` INTEGER NOT NULL,
	FOREIGN KEY (`submission_id`) REFERENCES `submissions`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `artifacts_submission_kind_created_idx` ON `artifacts` (`submission_id`,`kind`,`created_at`);--> statement-breakpoint
CREATE TABLE `mail_ingest` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`mailbox` text NOT NULL,
	`uid_validity` INTEGER,
	`uid` INTEGER,
	`ingest_key` text,
	`message_id` text,
	`route` text NOT NULL,
	`reason` text,
	`attempts` INTEGER DEFAULT 1 NOT NULL,
	`terminal` integer DEFAULT true NOT NULL,
	`processed_at` INTEGER NOT NULL,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `mail_ingest_mailbox_uid_unique` ON `mail_ingest` (`mailbox`,`uid_validity`,`uid`);--> statement-breakpoint
CREATE UNIQUE INDEX `mail_ingest_ingest_key_unique` ON `mail_ingest` (`ingest_key`);--> statement-breakpoint
CREATE INDEX `mail_ingest_message_id_idx` ON `mail_ingest` (`message_id`);--> statement-breakpoint
CREATE INDEX `mail_ingest_route_processed_idx` ON `mail_ingest` (`route`,`processed_at`);--> statement-breakpoint
CREATE TABLE `submission_retries` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`submission_id` TEXT NOT NULL,
	`from_status` text NOT NULL,
	`previous_info` text,
	`previous_finding` text,
	`trigger` text NOT NULL,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	FOREIGN KEY (`submission_id`) REFERENCES `submissions`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `submission_retries_submission_created_idx` ON `submission_retries` (`submission_id`,`created_at`);--> statement-breakpoint
CREATE INDEX `submission_retries_created_idx` ON `submission_retries` (`created_at`);--> statement-breakpoint
CREATE TABLE `submissions` (
	`id` TEXT PRIMARY KEY NOT NULL,
	`kind` text NOT NULL,
	`source` text,
	`data` text NOT NULL,
	`dedupe_key` text NOT NULL,
	`status` text DEFAULT 'running' NOT NULL,
	`info` text,
	`reporter_ip` text,
	`reporter_country` text,
	`reporter_headers` text,
	`site_group` text,
	`title` text,
	`reported_as` text,
	`verdict_override` text,
	`created_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL,
	`updated_at` INTEGER DEFAULT (unixepoch() * 1000) NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `submissions_dedupe_key_unique` ON `submissions` (`dedupe_key`);--> statement-breakpoint
CREATE INDEX `submissions_kind_received_at_idx` ON `submissions` (`kind`);--> statement-breakpoint
CREATE INDEX `submissions_status_received_at_idx` ON `submissions` (`status`);--> statement-breakpoint
CREATE INDEX `submissions_source_idx` ON `submissions` (`source`);--> statement-breakpoint
CREATE INDEX `submissions_site_group_status_idx` ON `submissions` (`site_group`,`status`);--> statement-breakpoint
CREATE INDEX `submissions_list_covering_idx` ON `submissions` (`created_at`,`id`,`status`,`kind`,`site_group`,`title`,`reported_as`);--> statement-breakpoint
CREATE INDEX `submissions_status_created_id_idx` ON `submissions` (`status`,`created_at`,`id`);--> statement-breakpoint
CREATE INDEX `submissions_id_site_group_idx` ON `submissions` (`id`,`site_group`);--> statement-breakpoint
CREATE INDEX `submissions_created_id_desc_idx` ON `submissions` ("created_at" DESC,"id" DESC);