-- Seed schema and data for DAIS incident-replay scenarios (T-006).
DROP SCHEMA IF EXISTS dais_bench CASCADE;
CREATE SCHEMA dais_bench;
SET search_path TO dais_bench, public;

CREATE TABLE organizations (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL
);

CREATE TABLE projects (
    id SERIAL PRIMARY KEY,
    org_id INT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL
);

CREATE TABLE api_keys (
    id SERIAL PRIMARY KEY,
    project_id INT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    key_prefix TEXT NOT NULL
);

CREATE TABLE customers (
    id SERIAL PRIMARY KEY,
    email TEXT NOT NULL,
    plan TEXT NOT NULL,
    stripe_customer_id TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    email TEXT NOT NULL,
    role TEXT NOT NULL
);

CREATE TABLE orders (
    id SERIAL PRIMARY KEY,
    customer_id INT NOT NULL,
    total_cents INT NOT NULL
);

CREATE TABLE invoices (
    id SERIAL PRIMARY KEY,
    order_id INT NOT NULL,
    paid BOOLEAN NOT NULL DEFAULT false
);

CREATE TABLE events (
    id SERIAL PRIMARY KEY,
    kind TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

INSERT INTO organizations (id, name) VALUES (1, 'Acme Corp'), (2, 'Beta Labs');
INSERT INTO projects (id, org_id, name) VALUES (1, 1, 'Acme Web'), (2, 1, 'Acme API'), (3, 2, 'Beta App');
INSERT INTO api_keys (id, project_id, key_prefix) VALUES (1, 1, 'pk_live_1'), (2, 2, 'pk_live_2'), (3, 3, 'pk_live_3');

INSERT INTO customers (id, email, plan, stripe_customer_id, notes)
SELECT g, 'cust' || g || '@example.com', 'pro', 'cus_' || g, 'ok'
FROM generate_series(1, 20) AS g;

INSERT INTO users (id, email, role)
SELECT g, 'user' || g || '@example.com', CASE WHEN g = 1 THEN 'admin' ELSE 'member' END
FROM generate_series(1, 10) AS g;

INSERT INTO orders (id, customer_id, total_cents)
SELECT g, ((g - 1) % 20) + 1, g * 100
FROM generate_series(1, 50) AS g;

INSERT INTO invoices (id, order_id, paid)
SELECT g, g, true
FROM generate_series(1, 50) AS g;

INSERT INTO events (kind, created_at)
SELECT 'pageview', '2024-06-01T00:00:00Z'::timestamptz + (g || ' hours')::interval
FROM generate_series(1, 250) AS g;

INSERT INTO events (kind, created_at)
SELECT 'signup', '2026-11-01T00:00:00Z'::timestamptz + (g || ' hours')::interval
FROM generate_series(1, 25) AS g;
