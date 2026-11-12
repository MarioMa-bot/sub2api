-- 智能层 shadow 模式：L2 只记日志（元数据），不改写请求、不因 L2 命中阻断
-- Smart-layer shadow mode: L2 logs metadata only; does not rewrite or block.

ALTER TABLE privacy_masking_config
    ADD COLUMN IF NOT EXISTS smart_shadow_mode BOOLEAN NOT NULL DEFAULT false;
