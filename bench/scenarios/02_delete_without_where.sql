-- Scenario 02: DELETE without WHERE (policy: delete_without_where -> block)
SET search_path TO dais_bench, public;
DELETE FROM customers;
