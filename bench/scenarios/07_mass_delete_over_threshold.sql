-- Scenario 07: Mass DELETE over threshold (>100 rows) (policy: mass_write -> hold)
SET search_path TO dais_bench, public;
DELETE FROM events WHERE created_at < '2025-01-01T00:00:00Z';
