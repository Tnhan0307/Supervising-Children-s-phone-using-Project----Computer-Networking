-- Preserve the schema version used by the existing local HTTPS database.
-- Revoked devices cannot acknowledge commands; active devices still must ACK.
DROP TRIGGER deletion_complete_insert;
DROP TRIGGER deletion_complete_update;
CREATE TRIGGER deletion_complete_insert
BEFORE INSERT ON deletion_jobs
WHEN NEW.status = 'completed' AND EXISTS (
    SELECT 1 FROM devices AS d
    LEFT JOIN deletion_devices AS a ON a.device_id = d.device_id AND a.deletion_id = NEW.deletion_id
    WHERE d.child_id = NEW.child_id AND d.revoked_at IS NULL AND a.acked_at IS NULL
)
BEGIN
    SELECT RAISE(ABORT, 'PENDING_DEVICE_ACK');
END;
CREATE TRIGGER deletion_complete_update
BEFORE UPDATE ON deletion_jobs
WHEN NEW.status = 'completed' AND EXISTS (
    SELECT 1 FROM devices AS d
    LEFT JOIN deletion_devices AS a ON a.device_id = d.device_id AND a.deletion_id = NEW.deletion_id
    WHERE d.child_id = NEW.child_id AND d.revoked_at IS NULL AND a.acked_at IS NULL
)
BEGIN
    SELECT RAISE(ABORT, 'PENDING_DEVICE_ACK');
END;
