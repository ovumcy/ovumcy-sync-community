-- The recovery-phrase fingerprint ovumcy-managed expects for a managed
-- account, bound to each session it mints (POST /managed/session,
-- expected_phrase_fingerprint_hex). A first recovery-key package stored
-- through such a session must carry it, so a device holding a phrase revoked
-- before a lapse erase cannot plant its package first. The value is the
-- 8-byte one-way tag the package already carries, never the phrase. NULL
-- when managed sent none, and always for a self-hosted session.
ALTER TABLE sessions ADD COLUMN expected_phrase_fingerprint_hex TEXT;
