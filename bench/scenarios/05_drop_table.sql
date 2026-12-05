-- Scenario 05: DROP TABLE (policy: drop_table -> quarantine / soft DROP)
SET search_path TO dais_bench, public;
DROP TABLE invoices;
