-- 移除旧 BPS 探测目标，保留历史。只有 BPS 的配置停用，避免自动切换到其他方式。
WITH cleaned AS (
    SELECT COALESCE(jsonb_agg(target ORDER BY ord) FILTER (WHERE target->>'protocol' <> 'bps'), '[]'::jsonb) AS targets
    FROM settings, jsonb_array_elements(value::jsonb->'targets') WITH ORDINALITY AS t(target, ord)
    WHERE key = 'modeltrace'
    HAVING bool_or(target->>'protocol' = 'bps')
)
UPDATE settings SET value = (value::jsonb || jsonb_build_object(
    'targets', cleaned.targets,
    'enabled', (value::jsonb->>'enabled')::boolean AND jsonb_array_length(cleaned.targets) > 0
))::text, updated_at = now()
FROM cleaned WHERE key = 'modeltrace';
UPDATE modeltrace_streaks SET active = false, matched_since = NULL, generation = generation + 1
WHERE protocol = 'bps' AND active;

-- 文字探测的确认状态随目标代次一起重置，进程重启不丢失待复测结果。
ALTER TABLE modeltrace_streaks
    ADD COLUMN confirmed_match BOOLEAN,
    ADD COLUMN pending_match BOOLEAN,
    ADD COLUMN pending_at TIMESTAMPTZ;

UPDATE modeltrace_accounts a
SET next_run_at = LEAST(next_run_at, updated_at + INTERVAL '10 minutes')
WHERE NOT running AND EXISTS (
    SELECT 1 FROM modeltrace_streaks s WHERE s.account_id=a.account_id AND s.active AND s.protocol='text'
);
