-- 脱敏日志记录命中来源（规则层 L1 / 智能层 L2）与本次智能检测状态；仍然只存元数据
-- Record which layer produced each hit (rule / smart) and the smart-layer status; metadata only.

ALTER TABLE privacy_masking_log
    -- [{"kind":"PERSON","source":"smart","count":2,"action":"mask"}, ...]
    ADD COLUMN IF NOT EXISTS detections JSONB NOT NULL DEFAULT '[]',
    -- 智能层状态：''=未启用 ok=已调用 degraded=超时/出错已降级 unconfigured=未配置地址
    ADD COLUMN IF NOT EXISTS smart_status VARCHAR(16) NOT NULL DEFAULT '';
