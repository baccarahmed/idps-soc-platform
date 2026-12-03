"""Schema initial de la plateforme SOC.

Revision ID: 0001_initial
Revises:
Create Date: 2026-10-13

Genere depuis la metadata SQLAlchemy (soc_platform.db.models) : les tables, les
index et une partie du DDL sont produits par compilation du meta-donnees, ce qui
garantit que la migration reflete exactement les modeles.

`events` est convertie en hypertable TimescaleDB apres creation (BF01/BNF01).
"""

from __future__ import annotations

from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None

_UPGRADE_DDL: list[str] = [
    "CREATE TYPE incident_status AS ENUM ('NEW','TRIAGED','INVESTIGATING','CONTAINED','RESOLVED','CLOSED','FALSE_POSITIVE')",
    "CREATE TYPE severity_level AS ENUM ('Info','Low','Medium','High','Critical')",
    "CREATE TYPE attack_phase AS ENUM ('RECONNAISSANCE','WEAPONIZATION','DELIVERY','EXPLOITATION','INSTALLATION','COMMAND_CONTROL','ACTIONS_ON_OBJECTIVES','UNKNOWN')",
    "CREATE TABLE actions (\n	action_id BIGSERIAL NOT NULL, \n	ts TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	actor_type TEXT NOT NULL, \n	actor_id TEXT, \n	action TEXT NOT NULL, \n	target_type TEXT NOT NULL, \n	target_ref TEXT NOT NULL, \n	human_approved BOOLEAN DEFAULT 'false' NOT NULL, \n	justification TEXT, \n	metadata JSONB, \n	CONSTRAINT pk_actions PRIMARY KEY (action_id)\n)",
    "CREATE TABLE agents (\n	agent_id TEXT NOT NULL, \n	hostname TEXT NOT NULL, \n	role TEXT DEFAULT 'sensor' NOT NULL, \n	version TEXT, \n	last_seen TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	api_key_hash TEXT, \n	is_active BOOLEAN DEFAULT 'true' NOT NULL, \n	created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	CONSTRAINT pk_agents PRIMARY KEY (agent_id)\n)",
    "CREATE TABLE assets (\n	asset_id BIGSERIAL NOT NULL, \n	ip INET, \n	hostname TEXT, \n	owner TEXT, \n	criticality TEXT DEFAULT 'medium' NOT NULL, \n	tags TEXT[], \n	first_seen TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	last_seen TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	CONSTRAINT pk_assets PRIMARY KEY (asset_id), \n	CONSTRAINT uq_assets_ip UNIQUE (ip)\n)",
    "CREATE TABLE incidents (\n	incident_id BIGSERIAL NOT NULL, \n	reference TEXT NOT NULL, \n	title TEXT NOT NULL, \n	description TEXT, \n	status incident_status DEFAULT 'NEW' NOT NULL, \n	severity severity_level NOT NULL, \n	created_by TEXT DEFAULT 'rule' NOT NULL, \n	phase attack_phase, \n	opened_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	closed_at TIMESTAMP WITH TIME ZONE, \n	alert_count INTEGER DEFAULT '0' NOT NULL, \n	CONSTRAINT pk_incidents PRIMARY KEY (incident_id), \n	CONSTRAINT uq_incidents_reference UNIQUE (reference)\n)",
    "CREATE TABLE playbooks (\n	playbook_id TEXT NOT NULL, \n	name TEXT NOT NULL, \n	description TEXT, \n	trigger TEXT DEFAULT 'manual' NOT NULL, \n	enabled BOOLEAN DEFAULT 'true' NOT NULL, \n	requires_approval BOOLEAN DEFAULT 'false' NOT NULL, \n	definition JSONB, \n	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	CONSTRAINT pk_playbooks PRIMARY KEY (playbook_id)\n)",
    "CREATE TABLE rules (\n	rule_id TEXT NOT NULL, \n	name TEXT NOT NULL, \n	description TEXT, \n	severity severity_level, \n	enabled BOOLEAN DEFAULT 'true' NOT NULL, \n	type TEXT DEFAULT 'frequency' NOT NULL, \n	definition JSONB, \n	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	CONSTRAINT pk_rules PRIMARY KEY (rule_id)\n)",
    "CREATE TABLE alerts (\n	alert_id BIGSERIAL NOT NULL, \n	agent_id TEXT NOT NULL, \n	event_id BIGINT, \n	incident_id BIGINT, \n	attack_type TEXT NOT NULL, \n	severity severity_level NOT NULL, \n	source_ip INET, \n	dest_ip INET, \n	rule_id TEXT, \n	message TEXT, \n	mitre_technique TEXT, \n	phase attack_phase, \n	decision TEXT DEFAULT 'monitor' NOT NULL, \n	blocked BOOLEAN DEFAULT 'false' NOT NULL, \n	ts TIMESTAMP WITH TIME ZONE NOT NULL, \n	created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	CONSTRAINT pk_alerts PRIMARY KEY (alert_id), \n	CONSTRAINT ck_alerts_alert_decision CHECK (decision IN ('monitor', 'block', 'drop', 'allow')), \n	CONSTRAINT fk_alerts_agent_id_agents FOREIGN KEY(agent_id) REFERENCES agents (agent_id) ON DELETE CASCADE, \n	CONSTRAINT fk_alerts_incident_id_incidents FOREIGN KEY(incident_id) REFERENCES incidents (incident_id) ON DELETE SET NULL\n)",
    "CREATE TABLE events (\n	event_id BIGSERIAL NOT NULL, \n	fingerprint TEXT NOT NULL, \n	agent_id TEXT NOT NULL, \n	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, \n	received_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	source_ip INET, \n	dest_ip INET, \n	user_name TEXT, \n	host TEXT, \n	rule_id TEXT, \n	severity severity_level, \n	raw_message TEXT, \n	mitre_technique TEXT, \n	source_port INTEGER, \n	dest_port INTEGER, \n	protocol TEXT, \n	event_type TEXT, \n	ml_score FLOAT, \n	CONSTRAINT pk_events PRIMARY KEY (event_id, timestamp), \n	CONSTRAINT uq_events_agent_fingerprint UNIQUE (agent_id, fingerprint, timestamp), \n	CONSTRAINT fk_events_agent_id_agents FOREIGN KEY(agent_id) REFERENCES agents (agent_id) ON DELETE CASCADE\n)",
    "CREATE INDEX ix_events_timestamp ON events (timestamp)",
    "CREATE INDEX ix_events_source_ip ON events (source_ip)",
    "CREATE TABLE observables (\n	observable_id BIGSERIAL NOT NULL, \n	incident_id BIGINT NOT NULL, \n	type TEXT NOT NULL, \n	value TEXT NOT NULL, \n	first_seen TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	last_seen TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	CONSTRAINT pk_observables PRIMARY KEY (observable_id), \n	CONSTRAINT uq_observables_incident_type_value UNIQUE (incident_id, type, value), \n	CONSTRAINT fk_observables_incident_id_incidents FOREIGN KEY(incident_id) REFERENCES incidents (incident_id) ON DELETE CASCADE\n)",
    "CREATE TABLE playbook_runs (\n	run_id BIGSERIAL NOT NULL, \n	playbook_id TEXT NOT NULL, \n	incident_id BIGINT, \n	status TEXT DEFAULT 'pending' NOT NULL, \n	started_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	finished_at TIMESTAMP WITH TIME ZONE, \n	actor_type TEXT DEFAULT 'system' NOT NULL, \n	actor_id TEXT, \n	log JSONB, \n	CONSTRAINT pk_playbook_runs PRIMARY KEY (run_id), \n	CONSTRAINT fk_playbook_runs_playbook_id_playbooks FOREIGN KEY(playbook_id) REFERENCES playbooks (playbook_id) ON DELETE CASCADE, \n	CONSTRAINT fk_playbook_runs_incident_id_incidents FOREIGN KEY(incident_id) REFERENCES incidents (incident_id) ON DELETE SET NULL\n)",
    "CREATE TABLE blocked_ips (\n	blocked_id BIGSERIAL NOT NULL, \n	agent_id TEXT NOT NULL, \n	ip INET NOT NULL, \n	reason TEXT NOT NULL, \n	alert_id BIGINT, \n	incident_id BIGINT, \n	blocked_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	expires_at TIMESTAMP WITH TIME ZONE, \n	unblocked_at TIMESTAMP WITH TIME ZONE, \n	unblocked_by TEXT, \n	CONSTRAINT pk_blocked_ips PRIMARY KEY (blocked_id), \n	CONSTRAINT ck_blocked_ips_block_expiry CHECK (expires_at IS NULL OR expires_at > blocked_at), \n	CONSTRAINT fk_blocked_ips_agent_id_agents FOREIGN KEY(agent_id) REFERENCES agents (agent_id) ON DELETE CASCADE, \n	CONSTRAINT fk_blocked_ips_alert_id_alerts FOREIGN KEY(alert_id) REFERENCES alerts (alert_id) ON DELETE SET NULL, \n	CONSTRAINT fk_blocked_ips_incident_id_incidents FOREIGN KEY(incident_id) REFERENCES incidents (incident_id) ON DELETE SET NULL\n)",
    "CREATE TABLE enrichments (\n	enrichment_id BIGSERIAL NOT NULL, \n	observable_id BIGINT, \n	incident_id BIGINT, \n	source TEXT NOT NULL, \n	status TEXT DEFAULT 'ok' NOT NULL, \n	score INTEGER, \n	verdict TEXT, \n	detail JSONB, \n	fetched_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	CONSTRAINT pk_enrichments PRIMARY KEY (enrichment_id), \n	CONSTRAINT fk_enrichments_observable_id_observables FOREIGN KEY(observable_id) REFERENCES observables (observable_id) ON DELETE SET NULL, \n	CONSTRAINT fk_enrichments_incident_id_incidents FOREIGN KEY(incident_id) REFERENCES incidents (incident_id) ON DELETE SET NULL\n)",
    "CREATE TABLE incident_transitions (\n	transition_id BIGSERIAL NOT NULL, \n	incident_id BIGINT NOT NULL, \n	from_status incident_status, \n	to_status incident_status NOT NULL, \n	actor_type TEXT NOT NULL, \n	actor_id TEXT, \n	comment TEXT, \n	playbook_run_id BIGINT, \n	ts TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, \n	CONSTRAINT pk_incident_transitions PRIMARY KEY (transition_id), \n	CONSTRAINT fk_incident_transitions_incident_id_incidents FOREIGN KEY(incident_id) REFERENCES incidents (incident_id) ON DELETE CASCADE, \n	CONSTRAINT fk_incident_transitions_playbook_run_id_playbook_runs FOREIGN KEY(playbook_run_id) REFERENCES playbook_runs (run_id) ON DELETE SET NULL\n)",
]

_TABLES_DROP_ORDER: list[str] = [
    "incident_transitions",
    "enrichments",
    "blocked_ips",
    "playbook_runs",
    "observables",
    "events",
    "alerts",
    "rules",
    "playbooks",
    "incidents",
    "assets",
    "agents",
    "actions",
]


def upgrade() -> None:
    # Extension TimescaleDB : requise avant create_hypertable (doit etre
    # installee dans l'image TimescaleDB, cf. docker-compose.yml).
    op.execute("CREATE EXTENSION IF NOT EXISTS timescaledb")
    for statement in _UPGRADE_DDL:
        op.execute(statement)
    # Table de series temporelles a forte volumetrie (BF01, BNF01).
    op.execute(
        "SELECT create_hypertable('events', 'timestamp', "
        "if_not_exists => TRUE, migrate_data => TRUE)"
    )


def downgrade() -> None:
    for table in _TABLES_DROP_ORDER:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
    op.execute("DROP TYPE IF EXISTS attack_phase")
    op.execute("DROP TYPE IF EXISTS severity_level")
    op.execute("DROP TYPE IF EXISTS incident_status")
