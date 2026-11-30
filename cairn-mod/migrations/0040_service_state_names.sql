-- Three `service_state` keys take the names the code reads: the backfill's
-- marker, the contract step's marker and the member import's marker. A row
-- stored under the name on the right of a statement is renamed; a database
-- without that row is left as it is.

UPDATE service_state SET key = 'labelers_backfilled' WHERE key = 'slice9_backfilled';
UPDATE service_state SET key = 'labelers_contracted' WHERE key = 'slice9_contracted';
UPDATE service_state SET key = 'members_imported' WHERE key = 'slice9_members_imported';
