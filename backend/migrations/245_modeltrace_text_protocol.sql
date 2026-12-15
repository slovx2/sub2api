-- 保留图片探测历史，移除旧配置中的图片目标。没有剩余目标时关闭探测。
ALTER TABLE modeltrace_results DROP CONSTRAINT modeltrace_results_protocol_check;
ALTER TABLE modeltrace_results ADD CONSTRAINT modeltrace_results_protocol_check
    CHECK (protocol IN ('codex','bps','image','text'));
ALTER TABLE modeltrace_history DROP CONSTRAINT modeltrace_history_protocol_check;
ALTER TABLE modeltrace_history ADD CONSTRAINT modeltrace_history_protocol_check
    CHECK (protocol IN ('codex','bps','image','text'));

WITH cleaned AS (
    SELECT COALESCE(jsonb_agg(target ORDER BY ord) FILTER (WHERE target->>'protocol' <> 'image'), '[]'::jsonb) AS targets
    FROM settings, jsonb_array_elements(value::jsonb->'targets') WITH ORDINALITY AS t(target, ord)
    WHERE key = 'modeltrace'
    HAVING bool_or(target->>'protocol' = 'image')
)
UPDATE settings SET value = (value::jsonb || jsonb_build_object(
    'targets', cleaned.targets,
    'enabled', (value::jsonb->>'enabled')::boolean AND jsonb_array_length(cleaned.targets) > 0
))::text, updated_at = now()
FROM cleaned WHERE key = 'modeltrace';
UPDATE modeltrace_streaks SET active = false, matched_since = NULL, generation = generation + 1
WHERE protocol = 'image' AND active;
