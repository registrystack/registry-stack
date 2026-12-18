-- Sealed layout 2: a session seals its absolute deadline and its earlier
-- review bearers. Rows sealed under layout 1 no longer open, so the upgrade
-- signs everyone out once and ends every sign-in in progress. Deleting the
-- sessions deletes their review_tokens rows through the foreign key.

DELETE FROM sessions;
DELETE FROM pending_sign_ins;
