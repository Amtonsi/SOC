-- PostgreSQL 16. Site and zone are recorded at observation time.
CREATE TABLE IF NOT EXISTS app_user(
 login text PRIMARY KEY, role text NOT NULL CHECK(role IN ('admin','analyst','ot','auditor','operator')),
 sites text[] NOT NULL, password text, enabled boolean NOT NULL DEFAULT true, external boolean NOT NULL DEFAULT false,
 created timestamptz DEFAULT now(), revision int NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS web_session(
 token text PRIMARY KEY, login text REFERENCES app_user ON DELETE CASCADE, csrf text NOT NULL,
 created timestamptz DEFAULT now(), expires timestamptz NOT NULL);
CREATE INDEX IF NOT EXISTS session_expiry ON web_session(expires);
CREATE TABLE IF NOT EXISTS attempts(bucket text PRIMARY KEY, errors int, since timestamptz);
CREATE TABLE IF NOT EXISTS saved_view(login text REFERENCES app_user ON DELETE CASCADE, name text, settings jsonb NOT NULL,PRIMARY KEY(login,name));
CREATE TABLE IF NOT EXISTS audit(
 seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, moment timestamptz NOT NULL DEFAULT clock_timestamp(),
 actor text NOT NULL, action text NOT NULL, site text, object_id text, fields jsonb NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS asset(
 id text PRIMARY KEY, site text NOT NULL, zone text NOT NULL CHECK(zone IN ('IT','OT','DMZ')),
 name text NOT NULL, segment text NOT NULL, address inet, agent text UNIQUE, zabbix text UNIQUE, kaspersky text UNIQUE,
 created timestamptz NOT NULL DEFAULT now(), kind text NOT NULL, os text NOT NULL, owner text NOT NULL, criticality int NOT NULL,
 expected jsonb NOT NULL, extra jsonb NOT NULL, enabled boolean NOT NULL DEFAULT true);
CREATE INDEX IF NOT EXISTS asset_addr ON asset(site,address);
-- Read-only observation. It never replaces the inventory alias, enrollment identity or asset ID.
CREATE TABLE IF NOT EXISTS asset_netbios(
 asset text PRIMARY KEY REFERENCES asset(id) ON DELETE CASCADE,
 netbios text NOT NULL CHECK(char_length(netbios) BETWEEN 1 AND 15), scan_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS api_key(
 digest text PRIMARY KEY, label text UNIQUE NOT NULL, asset text REFERENCES asset, source text NOT NULL,
 expires timestamptz NOT NULL, disabled boolean NOT NULL DEFAULT false);
CREATE TABLE IF NOT EXISTS event(
 id uuid PRIMARY KEY, fingerprint text UNIQUE NOT NULL, ts timestamptz NOT NULL, received timestamptz NOT NULL,
 site text NOT NULL, zone text NOT NULL, segment text NOT NULL, asset text NOT NULL REFERENCES asset,
 source text NOT NULL, kind text NOT NULL, subject text NOT NULL, title text NOT NULL,
 priority smallint NOT NULL, quality text NOT NULL, data jsonb NOT NULL, synthetic boolean NOT NULL DEFAULT false,
 indexed timestamptz);
CREATE INDEX IF NOT EXISTS event_time ON event(ts DESC,id);
CREATE INDEX IF NOT EXISTS event_scope ON event(site,zone,ts DESC);
CREATE INDEX IF NOT EXISTS event_kind ON event(asset,kind,ts DESC);
CREATE INDEX IF NOT EXISTS event_subject ON event(asset,subject,ts DESC);
CREATE INDEX IF NOT EXISTS event_auth ON event(asset,source,subject,synthetic,kind,ts DESC)
 WHERE kind IN ('auth.success','auth.failure');
CREATE INDEX IF NOT EXISTS event_acl ON event(asset,subject,synthetic,(coalesce(data->>'observed_by',asset)),ts DESC)
 WHERE source='cisco' AND kind='network.deny';
CREATE INDEX IF NOT EXISTS event_stream ON event(asset,source,ts DESC);
CREATE INDEX IF NOT EXISTS event_usb ON event(asset,synthetic,ts,received,id) WHERE source='usb';
CREATE INDEX IF NOT EXISTS pending ON event(received) WHERE indexed IS NULL;
CREATE TABLE IF NOT EXISTS raw_event(
 event_id uuid PRIMARY KEY REFERENCES event ON DELETE CASCADE, transport text NOT NULL, sender text, received timestamptz NOT NULL,
 payload jsonb NOT NULL, digest text NOT NULL);
CREATE INDEX IF NOT EXISTS raw_time ON raw_event(received);
CREATE TABLE IF NOT EXISTS quarantine(
 seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, received timestamptz DEFAULT now(),
 source text, reason text, digest text, asset text, sample text);
CREATE TABLE IF NOT EXISTS state(
 asset text REFERENCES asset, source text, subject text NOT NULL, ts timestamptz, received timestamptz,
 event_id uuid, quality text NOT NULL, data jsonb NOT NULL, synthetic boolean NOT NULL DEFAULT false,
 PRIMARY KEY(asset,source,subject,synthetic));
CREATE TABLE IF NOT EXISTS incident(
 id uuid PRIMARY KEY, rule text NOT NULL, group_key text NOT NULL, title text NOT NULL, priority smallint NOT NULL,
 status text NOT NULL, owner text NOT NULL DEFAULT '', asset text NOT NULL REFERENCES asset, site text NOT NULL, zone text NOT NULL,
 segment text NOT NULL, first_seen timestamptz NOT NULL, last_seen timestamptz NOT NULL,
 updated timestamptz NOT NULL DEFAULT now(), indexed timestamptz, version int NOT NULL DEFAULT 1,
 mitre text, synthetic boolean NOT NULL DEFAULT false, occurrences int NOT NULL DEFAULT 1);
CREATE INDEX IF NOT EXISTS incident_filter ON incident(site,last_seen DESC);
CREATE INDEX IF NOT EXISTS incident_key ON incident(group_key, last_seen DESC);
CREATE TABLE IF NOT EXISTS evidence(
 incident_id uuid REFERENCES incident ON DELETE CASCADE, event_id uuid REFERENCES event ON DELETE RESTRICT,
 PRIMARY KEY(incident_id,event_id));
CREATE INDEX IF NOT EXISTS related ON evidence(event_id);
CREATE TABLE IF NOT EXISTS timeline(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, incident_id uuid REFERENCES incident ON DELETE CASCADE,
 ts timestamptz NOT NULL DEFAULT clock_timestamp(), actor text NOT NULL, action text NOT NULL, info jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS notice(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, incident_id uuid REFERENCES incident ON DELETE CASCADE,
 channel text NOT NULL, tries int DEFAULT 0, next_at timestamptz DEFAULT now(), delivered timestamptz);
CREATE TABLE IF NOT EXISTS checkpoint(name text PRIMARY KEY, value jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS policy_change(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, ts timestamptz NOT NULL DEFAULT now(), actor text NOT NULL,
 digest text NOT NULL, document jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS counters(metric text PRIMARY KEY,value bigint NOT NULL DEFAULT 0);

ALTER TABLE api_key ADD COLUMN IF NOT EXISTS synthetic boolean NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS event_run ON event(asset,(data->>'run_id')) WHERE source='password';
CREATE INDEX IF NOT EXISTS event_received ON event(received DESC);
CREATE INDEX IF NOT EXISTS timeline_iid ON timeline(incident_id,ts);
CREATE INDEX IF NOT EXISTS state_time ON state(source,ts DESC);

-- The durable Syslog copy is acknowledged only when the manager emits its archive record.
CREATE TABLE IF NOT EXISTS mirror_pending(
 id text PRIMARY KEY,created timestamptz DEFAULT now(),next_at timestamptz DEFAULT now(),
 attempts integer DEFAULT 0,payload jsonb NOT NULL);
CREATE INDEX IF NOT EXISTS mirror_send ON mirror_pending(next_at);

-- Device configuration is transactional. The mounted configuration is the operator's baseline.
CREATE TABLE IF NOT EXISTS device_binding(
 asset text PRIMARY KEY REFERENCES asset, family text NOT NULL CHECK(family IN ('syslog','wazuh')),
 peer text NOT NULL, adapter text NOT NULL, reported text NOT NULL DEFAULT '',
 model text NOT NULL DEFAULT '', platform text NOT NULL DEFAULT '', profile text NOT NULL DEFAULT '',
 first_transport text NOT NULL, synthetic boolean NOT NULL DEFAULT false, UNIQUE(family,peer));
CREATE TABLE IF NOT EXISTS device_change(
 seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, moment timestamptz NOT NULL DEFAULT clock_timestamp(),
 actor text NOT NULL, action text NOT NULL, site text NOT NULL, zone text NOT NULL,
 asset text NOT NULL, name text NOT NULL, origin text NOT NULL, reason text NOT NULL, diff jsonb NOT NULL);
CREATE INDEX IF NOT EXISTS device_change_scope ON device_change(site,zone,seq DESC);
CREATE INDEX IF NOT EXISTS device_change_item ON device_change(asset,seq DESC);
CREATE TABLE IF NOT EXISTS device_seen(
 login text NOT NULL, seq bigint NOT NULL REFERENCES device_change ON DELETE CASCADE,
 moment timestamptz NOT NULL DEFAULT clock_timestamp(), PRIMARY KEY(login,seq));
CREATE TABLE IF NOT EXISTS device_issue(
 family text NOT NULL, peer text NOT NULL, reason text NOT NULL, last_at timestamptz NOT NULL,
 PRIMARY KEY(family,peer,reason));
CREATE TABLE IF NOT EXISTS package_request(
 name text PRIMARY KEY, login text NOT NULL, site text NOT NULL, zone text NOT NULL,
 platform text NOT NULL, stage text NOT NULL CHECK(stage IN ('creating','issued','uncertain','declined')),
 created timestamptz NOT NULL DEFAULT clock_timestamp(), agent text, asset text, address inet,
 confirmed_at timestamptz);
CREATE UNIQUE INDEX IF NOT EXISTS package_pending_ip ON package_request(address)
 WHERE address IS NOT NULL AND stage IN ('creating','uncertain');
CREATE INDEX IF NOT EXISTS package_state ON package_request(stage,created);
CREATE UNIQUE INDEX IF NOT EXISTS package_asset ON package_request(asset) WHERE asset IS NOT NULL;
