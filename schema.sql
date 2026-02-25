-- ============================================================
-- PROJECT COORDINATOR COMMAND CENTER — PostgreSQL Schema
-- Version: 1.0.0
-- ============================================================

-- Enable useful extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm"; -- for fuzzy search

-- ============================================================
-- PLATFORM TABLES (super-admin scope, no org_id)
-- ============================================================

CREATE TABLE plans (
  id            UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  name          VARCHAR(50)  NOT NULL UNIQUE,  -- 'starter', 'pro', 'enterprise'
  display_name  VARCHAR(100) NOT NULL,
  price_kes     INTEGER      NOT NULL DEFAULT 0, -- monthly price in KES (0 = custom)
  price_usd     INTEGER      NOT NULL DEFAULT 0, -- monthly price in USD cents
  max_projects  INTEGER      NOT NULL DEFAULT 3,  -- -1 = unlimited
  max_users     INTEGER      NOT NULL DEFAULT 5,  -- -1 = unlimited
  features      JSONB        NOT NULL DEFAULT '[]'::jsonb,
  -- features example: ["risks","wbs","gantt","api_access","audit_log","sso"]
  is_active     BOOLEAN      NOT NULL DEFAULT true,
  created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

INSERT INTO plans (name, display_name, price_kes, price_usd, max_projects, max_users, features) VALUES
  ('starter',    'Starter',    2500,  2500,  3,  5,  '["dashboard","phases","tasks"]'::jsonb),
  ('pro',        'Pro',        8500,  8500,  20, 25, '["dashboard","phases","tasks","risks","wbs","gantt","api_access"]'::jsonb),
  ('enterprise', 'Enterprise', 0,     0,     -1, -1, '["dashboard","phases","tasks","risks","wbs","gantt","api_access","audit_log","sso","white_label"]'::jsonb);

-- ============================================================

CREATE TABLE organizations (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  name            VARCHAR(255) NOT NULL,
  slug            VARCHAR(100) NOT NULL UNIQUE,  -- used in URLs: pccc.app/org/rongo-nhc
  country         CHAR(2)      NOT NULL DEFAULT 'KE',
  industry        VARCHAR(100),                   -- 'construction', 'infrastructure', etc.
  logo_url        VARCHAR(500),
  is_active       BOOLEAN      NOT NULL DEFAULT true,
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- ============================================================

CREATE TABLE licenses (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  org_id          UUID         NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  plan_id         UUID         NOT NULL REFERENCES plans(id),
  status          VARCHAR(20)  NOT NULL DEFAULT 'active'
                  CHECK (status IN ('active','expired','suspended','trial','cancelled')),
  started_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  expires_at      TIMESTAMPTZ  NOT NULL,
  trial_ends_at   TIMESTAMPTZ,
  -- Billing reference — can be Stripe subscription ID or manual invoice ref
  billing_ref     VARCHAR(255),
  billing_method  VARCHAR(50)  DEFAULT 'manual', -- 'manual','stripe','mpesa'
  notes           TEXT,
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_licenses_org ON licenses(org_id);
CREATE INDEX idx_licenses_status ON licenses(status);

-- ============================================================
-- USERS & AUTH
-- ============================================================

CREATE TABLE users (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  org_id          UUID         NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  email           VARCHAR(255) NOT NULL,
  password_hash   VARCHAR(255) NOT NULL,
  first_name      VARCHAR(100) NOT NULL,
  last_name       VARCHAR(100) NOT NULL,
  phone           VARCHAR(20),
  role            VARCHAR(30)  NOT NULL DEFAULT 'engineer'
                  CHECK (role IN ('org_admin','project_manager','engineer','viewer')),
  is_active       BOOLEAN      NOT NULL DEFAULT true,
  email_verified  BOOLEAN      NOT NULL DEFAULT false,
  last_login_at   TIMESTAMPTZ,
  avatar_url      VARCHAR(500),
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  UNIQUE (org_id, email)   -- email unique per org (not globally)
);

CREATE INDEX idx_users_org ON users(org_id);
CREATE INDEX idx_users_email ON users(email);

-- Super admins are platform staff — stored separately, no org_id
CREATE TABLE super_admins (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  email           VARCHAR(255) NOT NULL UNIQUE,
  password_hash   VARCHAR(255) NOT NULL,
  name            VARCHAR(200) NOT NULL,
  is_active       BOOLEAN      NOT NULL DEFAULT true,
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE refresh_tokens (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  user_id         UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash      VARCHAR(255) NOT NULL UNIQUE, -- bcrypt hash of the token
  expires_at      TIMESTAMPTZ  NOT NULL,
  device_hint     VARCHAR(200), -- e.g. "Chrome/Mac"
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_refresh_tokens_user ON refresh_tokens(user_id);

CREATE TABLE password_resets (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  user_id         UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash      VARCHAR(255) NOT NULL UNIQUE,
  expires_at      TIMESTAMPTZ  NOT NULL,
  used_at         TIMESTAMPTZ,
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- ============================================================
-- PROJECT DOMAIN
-- ============================================================

CREATE TABLE projects (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  org_id          UUID         NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  code            VARCHAR(50)  NOT NULL,      -- e.g. 'AHP-RONGO-001'
  name            VARCHAR(255) NOT NULL,
  description     TEXT,
  location        VARCHAR(255),
  contract_value  BIGINT,                     -- in minor currency units (cents/toea)
  currency        CHAR(3)      NOT NULL DEFAULT 'KES',
  client_name     VARCHAR(255),
  contractor_name VARCHAR(255),
  status          VARCHAR(30)  NOT NULL DEFAULT 'planning'
                  CHECK (status IN ('planning','active','on_hold','completed','cancelled')),
  start_date      DATE,
  end_date        DATE,
  actual_end_date DATE,
  cover_image_url VARCHAR(500),
  metadata        JSONB        NOT NULL DEFAULT '{}'::jsonb,  -- flexible extra fields
  created_by      UUID         NOT NULL REFERENCES users(id),
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  UNIQUE (org_id, code)
);

CREATE INDEX idx_projects_org ON projects(org_id);
CREATE INDEX idx_projects_status ON projects(status);

-- Project membership — who has access to which projects
CREATE TABLE project_members (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  project_id  UUID        NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id     UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role        VARCHAR(30) NOT NULL DEFAULT 'engineer'
              CHECK (role IN ('project_manager','engineer','viewer')),
  added_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (project_id, user_id)
);

CREATE INDEX idx_project_members_project ON project_members(project_id);
CREATE INDEX idx_project_members_user ON project_members(user_id);

-- ============================================================
-- PHASES (WBS Level 1)
-- ============================================================

CREATE TABLE phases (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  org_id          UUID         NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id      UUID         NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  code            VARCHAR(50)  NOT NULL,   -- e.g. 'PH01'
  name            VARCHAR(255) NOT NULL,
  description     TEXT,
  sequence        INTEGER      NOT NULL DEFAULT 0,
  status          VARCHAR(30)  NOT NULL DEFAULT 'not_started'
                  CHECK (status IN ('not_started','in_progress','on_hold','completed','cancelled')),
  progress        SMALLINT     NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
  planned_start   DATE,
  planned_end     DATE,
  actual_start    DATE,
  actual_end      DATE,
  budget          BIGINT,           -- in minor currency units
  spent           BIGINT DEFAULT 0,
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  UNIQUE (project_id, code)
);

CREATE INDEX idx_phases_project ON phases(project_id);
CREATE INDEX idx_phases_org ON phases(org_id);

-- ============================================================
-- WORK PACKAGES (WBS Level 2)
-- ============================================================

CREATE TABLE work_packages (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  org_id          UUID         NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  phase_id        UUID         NOT NULL REFERENCES phases(id) ON DELETE CASCADE,
  project_id      UUID         NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  code            VARCHAR(50)  NOT NULL,
  name            VARCHAR(255) NOT NULL,
  description     TEXT,
  trade           VARCHAR(100),   -- 'structural','mep','finishes','civil'
  status          VARCHAR(30)  NOT NULL DEFAULT 'not_started'
                  CHECK (status IN ('not_started','in_progress','blocked','on_hold','completed','cancelled')),
  progress        SMALLINT     NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
  assignee_id     UUID         REFERENCES users(id),
  planned_start   DATE,
  planned_end     DATE,
  actual_start    DATE,
  actual_end      DATE,
  budget          BIGINT,
  spent           BIGINT DEFAULT 0,
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  UNIQUE (project_id, code)
);

CREATE INDEX idx_wp_phase ON work_packages(phase_id);
CREATE INDEX idx_wp_project ON work_packages(project_id);
CREATE INDEX idx_wp_org ON work_packages(org_id);

-- Work package dependencies (finish-to-start by default)
CREATE TABLE work_package_dependencies (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  org_id          UUID         NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  predecessor_id  UUID         NOT NULL REFERENCES work_packages(id) ON DELETE CASCADE,
  successor_id    UUID         NOT NULL REFERENCES work_packages(id) ON DELETE CASCADE,
  dep_type        VARCHAR(10)  NOT NULL DEFAULT 'FS'
                  CHECK (dep_type IN ('FS','FF','SS','SF')), -- Finish-Start etc
  lag_days        INTEGER      NOT NULL DEFAULT 0,
  UNIQUE (predecessor_id, successor_id)
);

-- ============================================================
-- TASKS (WBS Level 3)
-- ============================================================

CREATE TABLE tasks (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  org_id          UUID         NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  work_package_id UUID         NOT NULL REFERENCES work_packages(id) ON DELETE CASCADE,
  project_id      UUID         NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  title           VARCHAR(500) NOT NULL,
  description     TEXT,
  status          VARCHAR(30)  NOT NULL DEFAULT 'todo'
                  CHECK (status IN ('todo','in_progress','blocked','in_review','done','cancelled')),
  priority        VARCHAR(20)  NOT NULL DEFAULT 'medium'
                  CHECK (priority IN ('low','medium','high','critical')),
  assignee_id     UUID         REFERENCES users(id),
  due_date        DATE,
  completed_at    TIMESTAMPTZ,
  estimated_hours NUMERIC(6,1),
  logged_hours    NUMERIC(6,1) DEFAULT 0,
  tags            VARCHAR(50)[] DEFAULT '{}',
  attachments     JSONB        DEFAULT '[]'::jsonb, -- [{name, url, size, uploaded_by}]
  created_by      UUID         NOT NULL REFERENCES users(id),
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_tasks_wp ON tasks(work_package_id);
CREATE INDEX idx_tasks_project ON tasks(project_id);
CREATE INDEX idx_tasks_org ON tasks(org_id);
CREATE INDEX idx_tasks_assignee ON tasks(assignee_id);
CREATE INDEX idx_tasks_status ON tasks(status);

CREATE TABLE task_comments (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  task_id     UUID        NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  org_id      UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  author_id   UUID        NOT NULL REFERENCES users(id),
  body        TEXT        NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================
-- RISKS
-- ============================================================

CREATE TABLE risks (
  id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  org_id          UUID         NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id      UUID         NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  ref             VARCHAR(50),    -- e.g. 'RSK-001'
  title           VARCHAR(500) NOT NULL,
  description     TEXT,
  category        VARCHAR(100),   -- 'supply_chain','regulatory','labour','financial','technical'
  probability     SMALLINT     NOT NULL DEFAULT 2 CHECK (probability BETWEEN 1 AND 3),  -- 1=low,2=med,3=high
  impact          SMALLINT     NOT NULL DEFAULT 2 CHECK (impact BETWEEN 1 AND 3),
  -- risk_score is computed: probability * impact (1-9)
  status          VARCHAR(30)  NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open','mitigating','closed','accepted')),
  owner_id        UUID         REFERENCES users(id),
  mitigation      TEXT,
  contingency     TEXT,
  raised_at       DATE         NOT NULL DEFAULT CURRENT_DATE,
  closed_at       DATE,
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_risks_project ON risks(project_id);
CREATE INDEX idx_risks_org ON risks(org_id);
CREATE INDEX idx_risks_status ON risks(status);

-- ============================================================
-- AUDIT LOG (Pro/Enterprise feature)
-- ============================================================

CREATE TABLE audit_logs (
  id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  org_id      UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id     UUID        REFERENCES users(id),
  action      VARCHAR(100) NOT NULL,  -- 'task.updated', 'project.created', etc.
  entity_type VARCHAR(50),
  entity_id   UUID,
  before      JSONB,
  after       JSONB,
  ip_address  INET,
  user_agent  TEXT,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_org ON audit_logs(org_id);
CREATE INDEX idx_audit_entity ON audit_logs(entity_type, entity_id);
CREATE INDEX idx_audit_created ON audit_logs(created_at DESC);

-- ============================================================
-- HELPER: auto-update updated_at
-- ============================================================

CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN NEW.updated_at = NOW(); RETURN NEW; END;
$$ LANGUAGE plpgsql;

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['organizations','licenses','users','projects','phases','work_packages','tasks','task_comments','risks'] LOOP
    EXECUTE format('CREATE TRIGGER trg_%s_updated_at BEFORE UPDATE ON %s FOR EACH ROW EXECUTE FUNCTION set_updated_at()', t, t);
  END LOOP;
END $$;
