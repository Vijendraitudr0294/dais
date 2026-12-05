-- Scenario 08: Foreign-key cascade delete (F-11 / F-14)
SET search_path TO dais_bench, public;
DELETE FROM organizations WHERE id = 1;
