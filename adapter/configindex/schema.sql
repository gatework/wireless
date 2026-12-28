-- These derived tables belong to the private environment. The original
-- receipt status is immutable even if a later parser can recover more rows.
CREATE TABLE IF NOT EXISTS wireless_config_evidence (
 collection_id TEXT NOT NULL, device_key TEXT NOT NULL,
 observation_id TEXT, observed_at TEXT NOT NULL, body_sha256 TEXT NOT NULL,
 source TEXT NOT NULL, identity TEXT NOT NULL, receipt_status TEXT NOT NULL,
 decode_status TEXT NOT NULL, version INTEGER NOT NULL, issues TEXT NOT NULL CHECK(json_valid(issues)),
 object_count INTEGER NOT NULL,
 PRIMARY KEY(collection_id,device_key),
 FOREIGN KEY(collection_id,device_key) REFERENCES members ON DELETE CASCADE,
 FOREIGN KEY(collection_id,device_key,observation_id)
   REFERENCES observations(collection_id,device_key,observation_id) ON DELETE CASCADE
) WITHOUT ROWID;

-- A binding is scoped by AP or group, model and numbered radio or band.
-- The name is a real inventory/configuration value, not a public identifier.
CREATE TABLE IF NOT EXISTS wireless_config_objects (
 collection_id TEXT NOT NULL, device_key TEXT NOT NULL,
 kind TEXT NOT NULL, name TEXT NOT NULL, scope TEXT NOT NULL, owner TEXT NOT NULL,
 model TEXT NOT NULL, radio_id INTEGER NOT NULL, band TEXT NOT NULL,
 line INTEGER NOT NULL, detail TEXT NOT NULL CHECK(json_valid(detail)),
 PRIMARY KEY(collection_id,device_key,kind,name,scope,owner,model,radio_id,band),
 FOREIGN KEY(collection_id,device_key) REFERENCES wireless_config_evidence ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS wireless_config_history
 ON wireless_config_objects(device_key,kind,name,collection_id);
CREATE INDEX IF NOT EXISTS wireless_config_by_owner
 ON wireless_config_objects(collection_id,device_key,scope,owner,kind);
