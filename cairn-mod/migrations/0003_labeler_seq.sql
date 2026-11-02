-- Two labelers: each label row carries `seq`,
-- its position in its labeler's (src's) gap-free sequence. `seq` is the
-- subscribeLabels sequence number and the queryLabels cursor; the row id is
-- an internal key no label endpoint shows.
--
-- Nothing is deployed, so no row predates this: the migration refuses to run
-- on a label table that holds rows (development and test databases are
-- recreated), and every row ever written has its subject's labeler as src.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM label) THEN
        RAISE EXCEPTION 'the label table holds rows; the two-labeler migration runs only on an empty label table: recreate this database';
    END IF;
END
$$;

ALTER TABLE label ADD COLUMN seq bigint NOT NULL;
ALTER TABLE label ADD CONSTRAINT label_src_seq_key UNIQUE (src, seq);
