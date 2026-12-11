-- 扩展 ModelTrace 协议枚举，支持 image（图片模型直调探测）。
ALTER TABLE modeltrace_results DROP CONSTRAINT IF EXISTS modeltrace_results_protocol_check;
ALTER TABLE modeltrace_results ADD CONSTRAINT modeltrace_results_protocol_check CHECK (protocol IN ('codex','bps','image'));

ALTER TABLE modeltrace_history DROP CONSTRAINT IF EXISTS modeltrace_history_protocol_check;
ALTER TABLE modeltrace_history ADD CONSTRAINT modeltrace_history_protocol_check CHECK (protocol IN ('codex','bps','image'));
