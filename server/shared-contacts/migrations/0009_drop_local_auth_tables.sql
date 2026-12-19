-- Sightline handles sign-in. Remove the old local admin tables from existing databases.
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS login_attempts;
DROP TABLE IF EXISTS admin_account;
