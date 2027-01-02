-- Application & compliance schema on top of Gammu's native_pgsql tables.

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS fuzzystrmatch;

-- Widen SenderNumber / DestinationNumber slightly so long alphanumeric senders never fail
ALTER TABLE inbox ALTER COLUMN "SenderNumber" TYPE varchar(64);
ALTER TABLE outbox ALTER COLUMN "DestinationNumber" TYPE varchar(64);
ALTER TABLE sentitems ALTER COLUMN "DestinationNumber" TYPE varchar(64);

CREATE INDEX IF NOT EXISTS inbox_recipient_dt_idx ON inbox ("RecipientID", "ReceivingDateTime" DESC, "ID" DESC);
CREATE INDEX IF NOT EXISTS inbox_sender_idx ON inbox ("SenderNumber");

-- Users & RBAC
CREATE TABLE IF NOT EXISTS app_user (
    id serial PRIMARY KEY,
    username varchar(64) NOT NULL UNIQUE,
    password_hash text NOT NULL,
    role varchar(16) NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS app_session (
    token_hash char(64) PRIMARY KEY,
    user_id integer NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS app_session_user_idx ON app_session (user_id);

-- SIM inventory & per-SIM configuration (including multi-service message forwarding)
CREATE TABLE IF NOT EXISTS sim (
    phone_id varchar(32) PRIMARY KEY,
    label varchar(120) NOT NULL DEFAULT '',
    color varchar(16) NOT NULL DEFAULT '#3b82f6',
    imsi varchar(35) NOT NULL DEFAULT '',
    device_path varchar(128) NOT NULL DEFAULT '',
    active boolean NOT NULL DEFAULT true,
    forward_enabled boolean NOT NULL DEFAULT true,
    forward_emails text[] NOT NULL DEFAULT '{}'::text[],
    forward_sender varchar(160) NOT NULL DEFAULT 'SMS <noreply@example.com>',
    forward_channel_ids integer[] NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE sim ADD COLUMN IF NOT EXISTS forward_channel_ids integer[] NULL;

-- Many-to-many assignment of SIMs to non-admin users (admins see all SIMs)
CREATE TABLE IF NOT EXISTS user_sim (
    user_id integer NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    phone_id varchar(32) NOT NULL REFERENCES sim(phone_id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, phone_id)
);

-- Metadata side-table for Gammu inbox rows (keeps Gammu's inbox table untouched)
CREATE TABLE IF NOT EXISTS inbox_meta (
    inbox_id integer PRIMARY KEY REFERENCES inbox("ID") ON DELETE CASCADE,
    phone_id varchar(32) NOT NULL,
    sender_number varchar(64) NOT NULL,
    read_at timestamptz NULL,
    forwarded_at timestamptz NULL,
    forward_error text NULL,
    deleted_in_ui boolean NOT NULL DEFAULT false,
    imported_from_spool boolean NOT NULL DEFAULT false,
    spool_filename text NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS inbox_meta_unforwarded_idx
    ON inbox_meta (phone_id, inbox_id)
    WHERE forwarded_at IS NULL AND imported_from_spool = false;
CREATE INDEX IF NOT EXISTS inbox_meta_unread_idx
    ON inbox_meta (phone_id)
    WHERE read_at IS NULL AND deleted_in_ui = false;
CREATE UNIQUE INDEX IF NOT EXISTS inbox_meta_spool_file_idx
    ON inbox_meta (phone_id, spool_filename)
    WHERE spool_filename IS NOT NULL;

-- Outbound message registry (survives UI deletion and outbox->sentitems movement)
CREATE TABLE IF NOT EXISTS outbound_message (
    id bigserial PRIMARY KEY,
    gammu_id integer NOT NULL UNIQUE,
    phone_id varchar(32) NOT NULL,
    destination varchar(64) NOT NULL,
    text_decoded text NOT NULL,
    text_sha256 char(64) NOT NULL,
    parts_count smallint NOT NULL DEFAULT 1,
    created_by integer NULL REFERENCES app_user(id) ON DELETE SET NULL,
    created_by_username varchar(64) NOT NULL DEFAULT 'system',
    queued_at timestamptz NOT NULL DEFAULT now(),
    sent_at timestamptz NULL,
    delivered_at timestamptz NULL,
    carrier_delivery_at timestamp without time zone NULL,
    current_status varchar(32) NOT NULL DEFAULT 'Queued',
    status_error integer NOT NULL DEFAULT -1,
    deleted_in_ui boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS outbound_message_phone_dt_idx
    ON outbound_message (phone_id, queued_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS outbound_message_dest_idx
    ON outbound_message (phone_id, destination);

-- Append-only compliance audit log for every outbound SMS state transition & delivery report
CREATE TABLE IF NOT EXISTS sms_status_log (
    id bigserial PRIMARY KEY,
    logged_at timestamptz NOT NULL DEFAULT now(),
    gammu_id integer NOT NULL,
    sequence_position integer NOT NULL DEFAULT 1,
    phone_id varchar(32) NOT NULL,
    destination varchar(64) NOT NULL,
    event_type varchar(32) NOT NULL,
    old_status varchar(64) NULL,
    new_status varchar(64) NOT NULL,
    status_code integer NULL,
    status_error integer NULL,
    tpmr integer NULL,
    sending_datetime timestamp without time zone NULL,
    carrier_delivery_datetime timestamp without time zone NULL,
    text_sha256 char(64) NULL
);
CREATE INDEX IF NOT EXISTS sms_status_log_gammu_idx ON sms_status_log (gammu_id, logged_at);
CREATE INDEX IF NOT EXISTS sms_status_log_phone_idx ON sms_status_log (phone_id, logged_at DESC);

CREATE OR REPLACE FUNCTION prevent_sms_status_log_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'sms_status_log is append-only for compliance and cannot be modified or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS sms_status_log_immutable ON sms_status_log;
CREATE TRIGGER sms_status_log_immutable
    BEFORE UPDATE OR DELETE ON sms_status_log
    FOR EACH ROW EXECUTE FUNCTION prevent_sms_status_log_mutation();

-- Trigger on inbox: populate inbox_meta + emit LISTEN/NOTIFY
CREATE OR REPLACE FUNCTION on_inbox_insert() RETURNS trigger AS $$
BEGIN
    INSERT INTO inbox_meta (inbox_id, phone_id, sender_number, imported_from_spool, read_at, forwarded_at)
    VALUES (
        NEW."ID",
        NEW."RecipientID",
        NEW."SenderNumber",
        NEW."Processed",
        CASE WHEN NEW."Processed" THEN now() ELSE NULL END,
        CASE WHEN NEW."Processed" THEN now() ELSE NULL END
    )
    ON CONFLICT (inbox_id) DO NOTHING;

    IF NOT NEW."Processed" THEN
        PERFORM pg_notify(
            'sms_events',
            json_build_object(
                'type', 'inbox_new',
                'id', NEW."ID",
                'phone_id', NEW."RecipientID",
                'sender', NEW."SenderNumber"
            )::text
        );
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_inbox_after_insert ON inbox;
CREATE TRIGGER trg_inbox_after_insert
    AFTER INSERT ON inbox
    FOR EACH ROW EXECUTE FUNCTION on_inbox_insert();

-- Trigger on sentitems: record compliance log + update outbound_message + emit NOTIFY
CREATE OR REPLACE FUNCTION on_sentitems_change() RETURNS trigger AS $$
DECLARE
    v_event varchar(32);
    v_old_status varchar(64);
    v_hash char(64);
    v_agg_status varchar(32);
    v_all_delivered boolean;
    v_any_failed boolean;
    v_max_deliv timestamp without time zone;
BEGIN
    v_hash := encode(digest(COALESCE(NEW."TextDecoded", ''), 'sha256'), 'hex');

    IF TG_OP = 'INSERT' THEN
        v_old_status := NULL;
        v_event := 'SENT_PART';
    ELSE
        v_old_status := OLD."Status";
        IF OLD."Status" IS NOT DISTINCT FROM NEW."Status"
           AND OLD."DeliveryDateTime" IS NOT DISTINCT FROM NEW."DeliveryDateTime" THEN
            RETURN NEW;
        END IF;
        IF NEW."Status" = 'DeliveryOK' THEN
            v_event := 'DELIVERED';
        ELSIF NEW."Status" IN ('DeliveryFailed', 'SendingError', 'Error') THEN
            v_event := 'FAILED';
        ELSE
            v_event := 'STATUS_CHANGE';
        END IF;
    END IF;

    INSERT INTO sms_status_log (
        gammu_id, sequence_position, phone_id, destination,
        event_type, old_status, new_status,
        status_code, status_error, tpmr,
        sending_datetime, carrier_delivery_datetime, text_sha256
    ) VALUES (
        NEW."ID", NEW."SequencePosition", NEW."SenderID", NEW."DestinationNumber",
        v_event, v_old_status, NEW."Status",
        NEW."StatusCode", NEW."StatusError", NEW."TPMR",
        NEW."SendingDateTime", NEW."DeliveryDateTime", v_hash
    );

    -- Backfill outbound_message if it was injected outside the web UI
    INSERT INTO outbound_message (
        gammu_id, phone_id, destination, text_decoded, text_sha256,
        parts_count, created_by_username, queued_at, sent_at, current_status, status_error
    ) VALUES (
        NEW."ID", NEW."SenderID", NEW."DestinationNumber", NEW."TextDecoded", v_hash,
        1, COALESCE(NULLIF(NEW."CreatorID", ''), 'gammu'),
        now(), now(), NEW."Status", NEW."StatusError"
    )
    ON CONFLICT (gammu_id) DO NOTHING;

    -- Aggregate status across all parts of this message in sentitems
    SELECT
        bool_and("Status" = 'DeliveryOK'),
        bool_or("Status" IN ('DeliveryFailed', 'SendingError', 'Error')),
        max("DeliveryDateTime")
    INTO v_all_delivered, v_any_failed, v_max_deliv
    FROM sentitems
    WHERE "ID" = NEW."ID";

    IF v_any_failed THEN
        v_agg_status := NEW."Status";
    ELSIF v_all_delivered THEN
        v_agg_status := 'DeliveryOK';
    ELSE
        v_agg_status := NEW."Status";
    END IF;

    UPDATE outbound_message
    SET
        sent_at = COALESCE(sent_at, now()),
        delivered_at = CASE WHEN v_all_delivered THEN COALESCE(delivered_at, now()) ELSE delivered_at END,
        carrier_delivery_at = COALESCE(v_max_deliv, carrier_delivery_at),
        current_status = v_agg_status,
        status_error = NEW."StatusError"
    WHERE gammu_id = NEW."ID";

    PERFORM pg_notify(
        'sms_events',
        json_build_object(
            'type', 'sent_status',
            'gammu_id', NEW."ID",
            'phone_id', NEW."SenderID",
            'destination', NEW."DestinationNumber",
            'status', v_agg_status,
            'delivery_dt', v_max_deliv
        )::text
    );

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_sentitems_change ON sentitems;
CREATE TRIGGER trg_sentitems_change
    AFTER INSERT OR UPDATE ON sentitems
    FOR EACH ROW EXECUTE FUNCTION on_sentitems_change();

-- Premade / Quick SMS templates (e.g. carrier balance & bundle queries)
CREATE TABLE IF NOT EXISTS sms_template (
    id serial PRIMARY KEY,
    label varchar(120) NOT NULL,
    carrier varchar(64) NOT NULL DEFAULT '',
    destination varchar(64) NOT NULL DEFAULT '',
    body text NOT NULL,
    sort_order integer NOT NULL DEFAULT 100,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO sms_template (label, carrier, destination, body, sort_order)
SELECT v.label, v.carrier, v.destination, v.body, v.sort_order
FROM (
    VALUES
        ('Vodafone — Check Balance', 'Vodafone', '1252', 'BAL', 10),
        ('Vodafone — Remaining Bundles', 'Vodafone', '1252', 'INFO', 20),
        ('T-Mobile — Check Balance', 'T-Mobile', '150', 'BAL', 30),
        ('T-Mobile — Data Bundles', 'T-Mobile', '150', 'DATA', 40),
        ('O2 — Check Balance', 'O2', '20202', 'BALANCE', 50)
) AS v(label, carrier, destination, body, sort_order)
WHERE NOT EXISTS (SELECT 1 FROM sms_template);

-- Web Push (VAPID RFC 8292 + RFC 8291 aes128gcm) configuration & subscriptions for PWA
CREATE TABLE IF NOT EXISTS push_vapid_keys (
    id smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    public_key text NOT NULL,
    private_key text NOT NULL,
    subject varchar(160) NOT NULL DEFAULT 'mailto:admin@example.com',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS push_subscription (
    id serial PRIMARY KEY,
    user_id integer NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    endpoint text NOT NULL UNIQUE,
    p256dh text NOT NULL,
    auth text NOT NULL,
    user_agent text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS push_subscription_user_idx ON push_subscription (user_id);

-- LILYGO TTGO T-Call ESP32 (SIM800L/C) Remote SMS Relay Nodes
CREATE TABLE IF NOT EXISTS esp32_node (
    node_id varchar(64) PRIMARY KEY,
    label varchar(120) NOT NULL DEFAULT '',
    phone_id varchar(32) REFERENCES sim(phone_id) ON DELETE SET NULL,
    api_key_hash char(64) NOT NULL,
    api_key_prefix varchar(16) NOT NULL DEFAULT '',
    board_revision varchar(32) NOT NULL DEFAULT 'auto',
    pmu_chip varchar(32) NOT NULL DEFAULT '',
    firmware_version varchar(32) NOT NULL DEFAULT '',
    fw_seq integer,
    ota_pending_verify boolean,
    signed_ota_enforced boolean,
    mac_address varchar(32) NOT NULL DEFAULT '',
    local_ip varchar(64) NOT NULL DEFAULT '',
    wifi_ssid varchar(64) NOT NULL DEFAULT '',
    wifi_rssi integer,
    free_heap integer,
    uptime_sec bigint,
    battery_mv integer,
    battery_pct integer,
    charging boolean NOT NULL DEFAULT false,
    imei varchar(32) NOT NULL DEFAULT '',
    imsi varchar(35) NOT NULL DEFAULT '',
    iccid varchar(32) NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz
);
CREATE INDEX IF NOT EXISTS esp32_node_phone_idx ON esp32_node (phone_id);

-- Decoupled Go Modem Agents (1 Agent Host = N USB/Serial Modems, zero udev required)
CREATE TABLE IF NOT EXISTS agent_enrollment_token (
    id serial PRIMARY KEY,
    label varchar(120) NOT NULL DEFAULT '',
    token_hash char(64) NOT NULL UNIQUE,
    token_prefix varchar(20) NOT NULL DEFAULT '',
    max_uses integer NULL,
    uses_count integer NOT NULL DEFAULT 0,
    expires_at timestamptz NULL,
    revoked boolean NOT NULL DEFAULT false,
    created_by integer NULL REFERENCES app_user(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS agent_host (
    agent_id varchar(64) PRIMARY KEY,
    label varchar(120) NOT NULL DEFAULT '',
    hostname varchar(128) NOT NULL DEFAULT '',
    machine_id varchar(64) NOT NULL DEFAULT '',
    api_key_hash char(64) NOT NULL,
    api_key_prefix varchar(20) NOT NULL DEFAULT '',
    os varchar(32) NOT NULL DEFAULT '',
    arch varchar(32) NOT NULL DEFAULT '',
    agent_version varchar(32) NOT NULL DEFAULT '',
    local_ip varchar(64) NOT NULL DEFAULT '',
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz
);

CREATE TABLE IF NOT EXISTS agent_modem (
    agent_id varchar(64) NOT NULL REFERENCES agent_host(agent_id) ON DELETE CASCADE,
    modem_key varchar(64) NOT NULL,
    phone_id varchar(32) NULL REFERENCES sim(phone_id) ON DELETE SET NULL,
    tty_path varchar(128) NOT NULL DEFAULT '',
    usb_vid varchar(8) NOT NULL DEFAULT '',
    usb_pid varchar(8) NOT NULL DEFAULT '',
    usb_product varchar(128) NOT NULL DEFAULT '',
    usb_path varchar(256) NOT NULL DEFAULT '',
    imsi varchar(35) NOT NULL DEFAULT '',
    imei varchar(32) NOT NULL DEFAULT '',
    iccid varchar(32) NOT NULL DEFAULT '',
    msisdn varchar(32) NOT NULL DEFAULT '',
    net_code varchar(16) NOT NULL DEFAULT '',
    net_name varchar(64) NOT NULL DEFAULT '',
    network_state varchar(64) NOT NULL DEFAULT 'Offline',
    signal integer NULL,
    signal_dbm integer NULL,
    csq_rssi integer NULL,
    sim_used integer NOT NULL DEFAULT 0,
    sim_size integer NOT NULL DEFAULT 30,
    cpin varchar(32) NOT NULL DEFAULT '',
    modem_state varchar(64) NOT NULL DEFAULT 'Offline',
    online boolean NOT NULL DEFAULT false,
    last_seen_at timestamptz,
    PRIMARY KEY (agent_id, modem_key)
);
CREATE INDEX IF NOT EXISTS agent_modem_phone_idx ON agent_modem (phone_id);
CREATE INDEX IF NOT EXISTS agent_modem_imsi_idx ON agent_modem (imsi) WHERE imsi <> '';

-- Idempotent event deduplication for SIM-backed ACK retries from Go agents
ALTER TABLE inbox_meta ADD COLUMN IF NOT EXISTS source_event_id varchar(64) NULL;
CREATE UNIQUE INDEX IF NOT EXISTS inbox_meta_source_event_idx
    ON inbox_meta (source_event_id)
    WHERE source_event_id IS NOT NULL;

-- Persistent encrypted secret keystore (fallback Fernet key if env key is unset)
CREATE TABLE IF NOT EXISTS app_kv_secret (
    key_name varchar(64) PRIMARY KEY,
    key_value text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Unified Notification Channels (Webhook, Email SMTP/Gmail/Outlook, Telegram, Jira)
CREATE TABLE IF NOT EXISTS notification_channel (
    id serial PRIMARY KEY,
    name varchar(120) NOT NULL,
    channel_type varchar(32) NOT NULL CHECK (
        channel_type IN ('webhook', 'email_smtp', 'email_gmail', 'email_outlook', 'telegram', 'jira')
    ),
    enabled boolean NOT NULL DEFAULT true,
    is_default_email boolean NOT NULL DEFAULT false,
    events text[] NOT NULL DEFAULT ARRAY['sms.received']::text[],
    sim_filter text[] NOT NULL DEFAULT '{}'::text[],
    sender_filter varchar(256) NOT NULL DEFAULT '',
    keyword_filter varchar(256) NOT NULL DEFAULT '',
    config jsonb NOT NULL DEFAULT '{}'::jsonb,
    secret_config_enc text NOT NULL DEFAULT '',
    last_status varchar(32) NOT NULL DEFAULT '',
    last_error text NULL,
    last_sent_at timestamptz NULL,
    created_by integer NULL REFERENCES app_user(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS notification_channel_enabled_idx
    ON notification_channel (enabled, channel_type);

-- Notification Delivery Audit Log & Retry Queue
CREATE TABLE IF NOT EXISTS notification_delivery (
    id bigserial PRIMARY KEY,
    channel_id integer NOT NULL REFERENCES notification_channel(id) ON DELETE CASCADE,
    event_type varchar(64) NOT NULL,
    phone_id varchar(32) NULL,
    status varchar(24) NOT NULL DEFAULT 'pending' CHECK (
        status IN ('pending', 'retrying', 'sent', 'failed')
    ),
    attempts integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 3,
    http_status integer NULL,
    error_message text NULL,
    response_snippet text NULL,
    event_payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    next_retry_at timestamptz NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    sent_at timestamptz NULL
);
CREATE INDEX IF NOT EXISTS notification_delivery_channel_idx
    ON notification_delivery (channel_id, created_at DESC);
CREATE INDEX IF NOT EXISTS notification_delivery_retry_idx
    ON notification_delivery (status, next_retry_at)
    WHERE status IN ('pending', 'retrying');
CREATE INDEX IF NOT EXISTS notification_delivery_created_idx
    ON notification_delivery (created_at DESC);

-- Short-lived single-use OAuth2 CSRF state tokens for Gmail & Outlook connect flows
CREATE TABLE IF NOT EXISTS notification_oauth_state (
    state_token char(64) PRIMARY KEY,
    provider varchar(32) NOT NULL CHECK (provider IN ('gmail', 'outlook')),
    channel_id integer NOT NULL REFERENCES notification_channel(id) ON DELETE CASCADE,
    user_id integer NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    redirect_uri text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS notification_oauth_state_exp_idx
    ON notification_oauth_state (expires_at);

-- Archive of undelivered SIM PDUs recovered during ESP32 two-phase flush_sim before confirmed deletion
CREATE TABLE IF NOT EXISTS esp32_sim_archive (
    id bigserial PRIMARY KEY,
    node_id varchar(64) NOT NULL,
    phone_id varchar(32) NULL,
    sim_slot integer NOT NULL,
    pdu_hash varchar(16) NOT NULL,
    raw_pdu text NOT NULL,
    sender varchar(64) NOT NULL DEFAULT '',
    text_decoded text NOT NULL DEFAULT '',
    source varchar(32) NOT NULL DEFAULT 'flush_sim_recovered',
    archived_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS esp32_sim_archive_node_slot_hash_idx
    ON esp32_sim_archive (node_id, sim_slot, pdu_hash);
CREATE INDEX IF NOT EXISTS esp32_sim_archive_node_dt_idx
    ON esp32_sim_archive (node_id, archived_at DESC);
