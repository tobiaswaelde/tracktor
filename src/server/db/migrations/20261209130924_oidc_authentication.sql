ALTER TABLE `users` ADD `oidc_id` text;--> statement-breakpoint
ALTER TABLE `users` ADD `oidc_provider` text;--> statement-breakpoint
CREATE UNIQUE INDEX `users_oidcId_unique` ON `users` (`oidc_id`);