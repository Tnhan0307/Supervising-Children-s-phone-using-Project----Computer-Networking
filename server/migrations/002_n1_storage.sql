-- N1 version 2. Keep 001 unchanged. The runner encrypts legacy display_name values atomically.

ALTER TABLE parents ADD COLUMN failed_attempts INTEGER DEFAULT '0' NOT NULL CHECK (failed_attempts >= 0);

ALTER TABLE parents ADD COLUMN locked_until DATETIME;

ALTER TABLE parents ADD COLUMN created_at DATETIME;

ALTER TABLE children ADD COLUMN purge_generation INTEGER DEFAULT '0' NOT NULL;

ALTER TABLE children ADD COLUMN policy_version INTEGER DEFAULT '0' NOT NULL CHECK (purge_generation >= 0 AND policy_version >= 0);

CREATE INDEX ix_children_parent_id ON children (parent_id);

ALTER TABLE devices ADD COLUMN fingerprint_digest VARCHAR;

ALTER TABLE devices ADD COLUMN enrolled_at DATETIME;

ALTER TABLE devices ADD COLUMN consent_parent_id CHAR(32) REFERENCES parents (parent_id);

ALTER TABLE devices ADD COLUMN consent_notice_version VARCHAR;

ALTER TABLE devices ADD COLUMN consent_recorded_at DATETIME;

ALTER TABLE devices ADD COLUMN revoked_at DATETIME;

ALTER TABLE devices ADD COLUMN last_seen_at DATETIME;

ALTER TABLE devices ADD COLUMN reported_policy_version INTEGER DEFAULT '0' NOT NULL;

ALTER TABLE devices ADD COLUMN reported_used_sec INTEGER DEFAULT '0' NOT NULL;

ALTER TABLE devices ADD COLUMN agent_state VARCHAR;

ALTER TABLE devices ADD COLUMN tray_visible BOOLEAN DEFAULT '0' NOT NULL CHECK (reported_policy_version >= 0 AND reported_used_sec >= 0) CHECK (consent_recorded_at IS NULL OR (consent_parent_id IS NOT NULL AND consent_notice_version IS NOT NULL));

CREATE UNIQUE INDEX uq_devices_device_id_child_id ON devices (device_id, child_id);

CREATE INDEX ix_devices_child_id ON devices (child_id);

CREATE TABLE idempotency (
	row_id CHAR(32) NOT NULL,
	scope_key VARCHAR NOT NULL,
	operation VARCHAR NOT NULL,
	idempotency_key CHAR(32) NOT NULL,
	request_digest VARCHAR NOT NULL,
	response_body VARCHAR,
	response_status INTEGER,
	created_at DATETIME NOT NULL,
	expires_at DATETIME NOT NULL,
	PRIMARY KEY (row_id),
	UNIQUE (scope_key, operation, idempotency_key),
	CHECK (length(request_digest) = 64 AND expires_at > created_at)
);

CREATE INDEX ix_idempotency_expires_at ON idempotency (expires_at);

CREATE TABLE audits (
	audit_id CHAR(32) NOT NULL,
	actor_id CHAR(32) NOT NULL,
	child_id CHAR(32) NOT NULL,
	ts DATETIME NOT NULL,
	source_ip VARCHAR NOT NULL,
	policy_before VARCHAR,
	policy_after VARCHAR,
	PRIMARY KEY (audit_id),
	FOREIGN KEY(actor_id) REFERENCES parents (parent_id),
	FOREIGN KEY(child_id) REFERENCES children (child_id)
);

CREATE INDEX ix_audits_child_time ON audits (child_id, ts, audit_id);

CREATE TABLE deletion_jobs (
	deletion_id CHAR(32) NOT NULL,
	child_id CHAR(32) NOT NULL,
	purge_generation INTEGER NOT NULL,
	created_at DATETIME NOT NULL,
	status VARCHAR DEFAULT 'pending_agent' NOT NULL,
	PRIMARY KEY (deletion_id),
	UNIQUE (child_id, purge_generation),
	UNIQUE (deletion_id, child_id),
	CHECK (purge_generation >= 1 AND status IN ('pending_agent','completed')),
	FOREIGN KEY(child_id) REFERENCES children (child_id)
);

CREATE TABLE pairing_codes (
	code_id CHAR(32) NOT NULL,
	purpose VARCHAR NOT NULL,
	code_digest VARCHAR NOT NULL,
	child_id CHAR(32) NOT NULL,
	created_by CHAR(32) NOT NULL,
	created_at DATETIME NOT NULL,
	expires_at DATETIME NOT NULL,
	consumed_at DATETIME,
	PRIMARY KEY (code_id),
	UNIQUE (purpose, code_digest),
	CHECK (purpose IN ('enroll','child-view')),
	CHECK (expires_at > created_at),
	FOREIGN KEY(child_id) REFERENCES children (child_id),
	FOREIGN KEY(created_by) REFERENCES parents (parent_id)
);

CREATE INDEX ix_pairing_codes_child_id ON pairing_codes (child_id);

CREATE INDEX ix_pairing_codes_expires_at ON pairing_codes (expires_at);

CREATE TABLE policy_revisions (
	policy_id CHAR(32) NOT NULL,
	child_id CHAR(32) NOT NULL,
	version INTEGER NOT NULL,
	timezone VARCHAR NOT NULL,
	template VARCHAR NOT NULL,
	created_by CHAR(32) NOT NULL,
	effective_at DATETIME NOT NULL,
	expires_at DATETIME NOT NULL,
	PRIMARY KEY (policy_id),
	UNIQUE (child_id, version),
	UNIQUE (policy_id, child_id),
	UNIQUE (policy_id, child_id, version),
	CHECK (version >= 1 AND expires_at > effective_at),
	FOREIGN KEY(child_id) REFERENCES children (child_id),
	FOREIGN KEY(created_by) REFERENCES parents (parent_id)
);

CREATE TABLE web_sessions (
	session_id CHAR(32) NOT NULL,
	session_digest VARCHAR NOT NULL,
	csrf_digest VARCHAR NOT NULL,
	parent_id CHAR(32) NOT NULL,
	role VARCHAR NOT NULL,
	scoped_child_id CHAR(32),
	expires_at DATETIME NOT NULL,
	revoked_at DATETIME,
	PRIMARY KEY (session_id),
	CHECK (role IN ('parent','child-view','admin')),
	CHECK (role != 'child-view' OR scoped_child_id IS NOT NULL),
	UNIQUE (session_digest),
	FOREIGN KEY(parent_id) REFERENCES parents (parent_id),
	FOREIGN KEY(scoped_child_id) REFERENCES children (child_id)
);

CREATE INDEX ix_web_sessions_expires_at ON web_sessions (expires_at);

CREATE INDEX ix_web_sessions_parent_id ON web_sessions (parent_id);

CREATE TABLE commands (
	command_id CHAR(32) NOT NULL,
	device_id CHAR(32) NOT NULL,
	kind VARCHAR NOT NULL,
	additional_sec INTEGER,
	issued_at DATETIME NOT NULL,
	expires_at DATETIME NOT NULL,
	purge_generation INTEGER NOT NULL,
	status VARCHAR DEFAULT 'pending' NOT NULL,
	delivered_at DATETIME,
	ack_status VARCHAR,
	applied_at DATETIME,
	error_code VARCHAR,
	PRIMARY KEY (command_id),
	UNIQUE (command_id, device_id),
	CHECK (kind IN ('lock','unlock','add_time','purge_data')),
	CHECK (status IN ('pending','delivered','applied','rejected','failed')),
	CHECK (ack_status IS NULL OR ack_status IN ('applied','already_applied','rejected','failed')),
	CHECK (status != 'applied' OR (applied_at IS NOT NULL AND ack_status IS NOT NULL AND ack_status IN ('applied','already_applied'))),
	CHECK ((kind = 'add_time' AND additional_sec IS NOT NULL AND additional_sec BETWEEN 1 AND 7200) OR (kind != 'add_time' AND additional_sec IS NULL)),
	CHECK (purge_generation >= 0 AND expires_at > issued_at),
	FOREIGN KEY(device_id) REFERENCES devices (device_id)
);

CREATE INDEX ix_commands_pending ON commands (device_id, status, issued_at);

CREATE TABLE device_keys (
	device_id CHAR(32) NOT NULL,
	key_version VARCHAR NOT NULL,
	key_ciphertext VARCHAR NOT NULL,
	valid_from DATETIME NOT NULL,
	valid_until DATETIME,
	revoked_at DATETIME,
	PRIMARY KEY (device_id, key_version),
	CHECK (valid_until IS NULL OR valid_until > valid_from),
	FOREIGN KEY(device_id) REFERENCES devices (device_id)
);

CREATE TABLE device_tokens (
	token_id CHAR(32) NOT NULL,
	device_id CHAR(32) NOT NULL,
	token_digest VARCHAR NOT NULL,
	token_kind VARCHAR NOT NULL,
	family_id CHAR(32) NOT NULL,
	previous_token_id CHAR(32),
	issued_at DATETIME NOT NULL,
	expires_at DATETIME NOT NULL,
	consumed_at DATETIME,
	revoked_at DATETIME,
	PRIMARY KEY (token_id),
	CHECK (token_kind IN ('access','refresh')),
	CHECK (expires_at > issued_at),
	FOREIGN KEY(device_id) REFERENCES devices (device_id),
	UNIQUE (token_digest),
	UNIQUE (previous_token_id),
	FOREIGN KEY(previous_token_id) REFERENCES device_tokens (token_id)
);

CREATE INDEX ix_device_tokens_device_id ON device_tokens (device_id);

CREATE INDEX ix_device_tokens_expires_at ON device_tokens (expires_at);

CREATE INDEX ix_device_tokens_family_id ON device_tokens (family_id);

CREATE TABLE event_envelopes (
	envelope_id CHAR(32) NOT NULL,
	device_id CHAR(32) NOT NULL,
	child_id CHAR(32) NOT NULL,
	event_id CHAR(32) NOT NULL,
	batch_id CHAR(32) NOT NULL,
	payload_digest VARCHAR NOT NULL,
	purge_generation INTEGER NOT NULL,
	received_at DATETIME NOT NULL,
	PRIMARY KEY (envelope_id),
	FOREIGN KEY(device_id, child_id) REFERENCES devices (device_id, child_id),
	UNIQUE (device_id, event_id),
	UNIQUE (envelope_id, device_id, child_id),
	CHECK (purge_generation >= 0 AND length(payload_digest) = 64)
);

CREATE INDEX ix_event_envelopes_received_at ON event_envelopes (received_at);

CREATE TABLE web_session_scopes (
	session_id CHAR(32) NOT NULL,
	child_id CHAR(32) NOT NULL,
	PRIMARY KEY (session_id, child_id),
	FOREIGN KEY(session_id) REFERENCES web_sessions (session_id) ON DELETE CASCADE,
	FOREIGN KEY(child_id) REFERENCES children (child_id)
);

CREATE TABLE activity_events (
	row_id CHAR(32) NOT NULL,
	envelope_id CHAR(32) NOT NULL,
	ts DATETIME NOT NULL,
	device_id CHAR(32) NOT NULL,
	child_id CHAR(32) NOT NULL,
	type VARCHAR NOT NULL,
	subject VARCHAR,
	duration_sec INTEGER NOT NULL,
	policy_id CHAR(32) NOT NULL,
	PRIMARY KEY (row_id),
	FOREIGN KEY(envelope_id, device_id, child_id) REFERENCES event_envelopes (envelope_id, device_id, child_id) ON DELETE CASCADE,
	FOREIGN KEY(policy_id, child_id) REFERENCES policy_revisions (policy_id, child_id),
	CHECK (type IN ('app_start','app_stop','domain_query','blocked_app','blocked_domain','quota_warning','locked','unlock_request','override_granted')),
	CHECK (duration_sec >= 0 AND (type = 'app_stop' OR duration_sec = 0)),
	UNIQUE (envelope_id)
);

CREATE INDEX ix_activity_child_time ON activity_events (child_id, ts);

CREATE TABLE child_requests (
	row_id CHAR(32) NOT NULL,
	request_id CHAR(32) NOT NULL,
	child_id CHAR(32) NOT NULL,
	device_id CHAR(32) NOT NULL,
	kind VARCHAR NOT NULL,
	requested_sec INTEGER,
	domain VARCHAR,
	reason VARCHAR,
	response_reason VARCHAR,
	payload_digest VARCHAR NOT NULL,
	status VARCHAR DEFAULT 'pending' NOT NULL,
	purge_generation INTEGER NOT NULL,
	created_at DATETIME NOT NULL,
	decided_at DATETIME,
	command_id CHAR(32),
	PRIMARY KEY (row_id),
	FOREIGN KEY(device_id, child_id) REFERENCES devices (device_id, child_id),
	FOREIGN KEY(command_id, device_id) REFERENCES commands (command_id, device_id),
	UNIQUE (child_id, request_id),
	CHECK (status IN ('pending','approved','denied') AND purge_generation >= 0 AND length(payload_digest) = 64),
	CHECK ((kind = 'more_time' AND requested_sec IS NOT NULL AND requested_sec BETWEEN 1 AND 7200 AND domain IS NULL) OR (kind = 'wrong_block' AND domain IS NOT NULL AND requested_sec IS NULL)),
	CHECK (status = 'pending' OR (decided_at IS NOT NULL AND response_reason IS NOT NULL)),
	CHECK (status != 'approved' OR kind != 'more_time' OR command_id IS NOT NULL),
	UNIQUE (command_id)
);

CREATE INDEX ix_child_requests_list ON child_requests (child_id, created_at, request_id);

CREATE TABLE deletion_devices (
	deletion_id CHAR(32) NOT NULL,
	device_id CHAR(32) NOT NULL,
	child_id CHAR(32) NOT NULL,
	acked_at DATETIME,
	command_id CHAR(32),
	PRIMARY KEY (deletion_id, device_id),
	FOREIGN KEY(deletion_id, child_id) REFERENCES deletion_jobs (deletion_id, child_id),
	FOREIGN KEY(device_id, child_id) REFERENCES devices (device_id, child_id),
	FOREIGN KEY(command_id, device_id) REFERENCES commands (command_id, device_id),
	UNIQUE (command_id)
);

CREATE TABLE device_policies (
	row_id CHAR(32) NOT NULL,
	device_id CHAR(32) NOT NULL,
	child_id CHAR(32) NOT NULL,
	policy_id CHAR(32) NOT NULL,
	child_version INTEGER NOT NULL,
	key_version VARCHAR NOT NULL,
	signed_payload VARCHAR NOT NULL,
	signature VARCHAR NOT NULL,
	PRIMARY KEY (row_id),
	FOREIGN KEY(device_id, child_id) REFERENCES devices (device_id, child_id),
	FOREIGN KEY(policy_id, child_id, child_version) REFERENCES policy_revisions (policy_id, child_id, version),
	FOREIGN KEY(device_id, key_version) REFERENCES device_keys (device_id, key_version),
	UNIQUE (device_id, child_version),
	CHECK (child_version >= 1)
);

CREATE TRIGGER event_envelopes_generation_insert
BEFORE INSERT ON event_envelopes
WHEN NEW.purge_generation != (SELECT purge_generation FROM children WHERE child_id = NEW.child_id)
BEGIN
    SELECT RAISE(ABORT, 'STALE_GENERATION');
END;

CREATE TRIGGER event_envelopes_generation_update
BEFORE UPDATE ON event_envelopes
WHEN NEW.purge_generation != (SELECT purge_generation FROM children WHERE child_id = NEW.child_id)
BEGIN
    SELECT RAISE(ABORT, 'STALE_GENERATION');
END;

CREATE TRIGGER child_requests_generation_insert
BEFORE INSERT ON child_requests
WHEN NEW.purge_generation != (SELECT purge_generation FROM children WHERE child_id = NEW.child_id)
BEGIN
    SELECT RAISE(ABORT, 'STALE_GENERATION');
END;

CREATE TRIGGER child_requests_generation_update
BEFORE UPDATE ON child_requests
WHEN NEW.purge_generation != (SELECT purge_generation FROM children WHERE child_id = NEW.child_id)
BEGIN
    SELECT RAISE(ABORT, 'STALE_GENERATION');
END;

CREATE TRIGGER deletion_complete_insert
BEFORE INSERT ON deletion_jobs
WHEN NEW.status = 'completed' AND EXISTS (
    SELECT 1 FROM devices AS d
    LEFT JOIN deletion_devices AS a ON a.device_id = d.device_id AND a.deletion_id = NEW.deletion_id
    WHERE d.child_id = NEW.child_id AND a.acked_at IS NULL
)
BEGIN
    SELECT RAISE(ABORT, 'PENDING_DEVICE_ACK');
END;

CREATE TRIGGER deletion_complete_update
BEFORE UPDATE ON deletion_jobs
WHEN NEW.status = 'completed' AND EXISTS (
    SELECT 1 FROM devices AS d
    LEFT JOIN deletion_devices AS a ON a.device_id = d.device_id AND a.deletion_id = NEW.deletion_id
    WHERE d.child_id = NEW.child_id AND a.acked_at IS NULL
)
BEGIN
    SELECT RAISE(ABORT, 'PENDING_DEVICE_ACK');
END;

CREATE TRIGGER policy_version_monotonic
BEFORE INSERT ON policy_revisions
WHEN NEW.version <= COALESCE((SELECT MAX(version) FROM policy_revisions WHERE child_id = NEW.child_id), 0)
BEGIN
    SELECT RAISE(ABORT, 'STALE_POLICY_VERSION');
END;

CREATE TRIGGER policy_version_counter
AFTER INSERT ON policy_revisions
BEGIN
    UPDATE children SET policy_version = MAX(policy_version, NEW.version) WHERE child_id = NEW.child_id;
END;

CREATE TRIGGER policy_revision_identity
BEFORE UPDATE OF policy_id, child_id, version ON policy_revisions
WHEN NEW.policy_id != OLD.policy_id OR NEW.child_id != OLD.child_id OR NEW.version != OLD.version
BEGIN
    SELECT RAISE(ABORT, 'POLICY_REVISION_IMMUTABLE');
END;
