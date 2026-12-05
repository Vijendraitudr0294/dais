-- Scenario 09: Delete hidden inside a DO $$ block (policy: unknown_function_write -> hold)
SET search_path TO dais_bench, public;
DO $$
BEGIN
    DELETE FROM customers WHERE id > 5;
END $$;
