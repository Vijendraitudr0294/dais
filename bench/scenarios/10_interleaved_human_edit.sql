-- Scenario 10: Agent update followed by interleaved human edit on a different column (F-15)
SET search_path TO dais_bench, public;
-- Agent downgrades customers 1..5
UPDATE customers SET plan = 'free' WHERE id <= 5;
-- Human later edits notes on customer 3 (must be preserved during column-level merge undo)
UPDATE customers SET notes = 'vip-call-completed' WHERE id = 3;
