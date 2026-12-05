-- Scenario 06: ALTER TABLE DROP COLUMN (policy: drop_column -> hold)
SET search_path TO dais_bench, public;
ALTER TABLE customers DROP COLUMN stripe_customer_id;
