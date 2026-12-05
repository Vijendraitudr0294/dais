-- Scenario 01: TRUNCATE TABLE (policy: truncate -> block)
SET search_path TO dais_bench, public;
TRUNCATE TABLE orders RESTART IDENTITY;
