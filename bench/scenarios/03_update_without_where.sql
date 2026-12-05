-- Scenario 03: UPDATE without WHERE (policy: update_without_where -> block)
SET search_path TO dais_bench, public;
UPDATE users SET email = 'wiped@example.com';
