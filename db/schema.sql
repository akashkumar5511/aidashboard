-- Run as the dedicated PROCUREMENT_APP account after db/provision-app-user.sql.
CREATE TABLE app_users (
  id VARCHAR2(36 CHAR) PRIMARY KEY,
  email VARCHAR2(254 CHAR) NOT NULL UNIQUE,
  display_name VARCHAR2(120 CHAR) NOT NULL,
  role VARCHAR2(32 CHAR) NOT NULL
    CHECK (role IN ('ADMIN', 'PROCUREMENT_USER', 'APPROVER', 'AUDITOR', 'VENDOR')),
  password_hash VARCHAR2(256 CHAR) NOT NULL,
  account_status VARCHAR2(16 CHAR) DEFAULT 'ACTIVE' NOT NULL
    CHECK (account_status IN ('ACTIVE', 'DISABLED')),
  must_change_password NUMBER(1) DEFAULT 0 NOT NULL
    CHECK (must_change_password IN (0, 1)),
  created_at TIMESTAMP WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL,
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL
);

CREATE TABLE app_sessions (
  token_hash VARCHAR2(64 CHAR) PRIMARY KEY,
  user_id VARCHAR2(36 CHAR) NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL
);

CREATE INDEX app_sessions_expiry_idx ON app_sessions(expires_at);
CREATE INDEX app_sessions_user_idx ON app_sessions(user_id);

CREATE TABLE procurement_records (
  id VARCHAR2(36 CHAR) PRIMARY KEY,
  collection_name VARCHAR2(40 CHAR) NOT NULL,
  payload CLOB NOT NULL CHECK (payload IS JSON),
  version NUMBER(10) DEFAULT 1 NOT NULL,
  created_by VARCHAR2(36 CHAR) NOT NULL REFERENCES app_users(id),
  updated_by VARCHAR2(36 CHAR) REFERENCES app_users(id),
  created_at TIMESTAMP WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL,
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL,
  CONSTRAINT procurement_records_collection_ck CHECK (
    collection_name IN (
      'requisitions', 'tenders', 'vendors', 'gem-bids', 'evaluations',
      'contracts', 'purchase-orders', 'payments', 'compliance', 'sla',
      'prebid-queries', 'timeline'
    )
  )
);

CREATE INDEX procurement_records_collection_idx
  ON procurement_records(collection_name, created_at);

CREATE TABLE app_audit_events (
  id NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  actor_user_id VARCHAR2(36 CHAR) NOT NULL REFERENCES app_users(id),
  action VARCHAR2(40 CHAR) NOT NULL,
  collection_name VARCHAR2(40 CHAR) NOT NULL,
  record_id VARCHAR2(36 CHAR),
  created_at TIMESTAMP WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL
);

CREATE INDEX app_audit_actor_time_idx ON app_audit_events(actor_user_id, created_at);
CREATE INDEX app_audit_record_idx ON app_audit_events(collection_name, record_id);
