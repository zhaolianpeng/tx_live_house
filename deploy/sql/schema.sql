-- 合规一对一音视频平台 · MySQL 8 参考 DDL
-- 说明：当前代码默认使用 internal/shared/store.MemTable（零依赖、可一键运行）。
--       本文件用于生产环境实现 SQLTable 时按域分库/分表，字段与 internal/shared/model.go 对齐。
--       敏感字段（证件号、实名信息）应加密存储并置于独立数据域，访问需审计。

-- v3.3 存量库升级（已建表的环境需手工执行一次）：
--   ALTER TABLE users MODIFY password_hash VARCHAR(255) NOT NULL,
--                     MODIFY salt VARCHAR(32) NOT NULL DEFAULT '';
--   密码摘要由「5000 轮迭代 SHA-256」换成 argon2id（自描述格式，约 100 字符）。
--   旧摘要仍可校验，用户下次登录成功时自动重算迁移，无需重设密码；
--   但原 CHAR(64) 放不下新摘要，不加宽会导致迁移回写被截断、账号从此登不上。
--
-- v3.10 存量库升级（token 吊销）：
--   ALTER TABLE users ADD COLUMN token_ver BIGINT NOT NULL DEFAULT 0 COMMENT 'token 版本号';
--   存量账号默认 0，与没有 ver 字段的老 token 一致，因此升级不会把全体用户踢下线。
--
-- v3.11 存量库升级（摘要信封加密）：
--   ALTER TABLE users MODIFY password_hash VARCHAR(512) NOT NULL;
--   加密后是「前缀 + key id + base64(nonce||ct)」，比明文摘要长约 70 字符，
--   VARCHAR(255) 会被截断（截断后的密文永远解不开 = 账号登不上）。
--   存量明文摘要不需要改写：读到没有 secrets:v1: 前缀即按明文用，
--   用户下次登录成功时自动重封（迁移进度见 /internal/auth/password-sealing）。
--
-- v3.12 存量库升级（两步验证）：
--   ALTER TABLE users
--     ADD COLUMN mfa_enabled  TINYINT(1)  NOT NULL DEFAULT 0 COMMENT 'v3.12 两步验证是否已确认启用',
--     ADD COLUMN mfa_secret   VARCHAR(512) NOT NULL DEFAULT '' COMMENT 'TOTP 共享密钥（信封加密，AAD=mfa|<uid>）',
--     ADD COLUMN mfa_pending  VARCHAR(512) NOT NULL DEFAULT '' COMMENT '待确认的绑定密钥（同样信封加密）',
--     ADD COLUMN mfa_step     BIGINT      NOT NULL DEFAULT 0 COMMENT '最近一次成功的 TOTP 时间步，用于重放防护',
--     ADD COLUMN mfa_recovery TEXT        NULL COMMENT '恢复码的 HMAC 校验值（JSON 数组，不存明文码）';
--   mfa_secret 必须留 512：它和 password_hash 一样是「前缀 + key id + base64(nonce||ct)」，
--   给 255 会在加密开启后被截断，截断的密文永远解不开 = 用户无法完成第二因子登录。
--   存量行全部默认 0 / 空串，因此升级等价于「所有人都还没开启两步验证」，
--   不会影响任何现有登录流程（是否强制由 MFA_REQUIRED_ROLES 决定）。

SET NAMES utf8mb4;

-- 用户域 -------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
  id            VARCHAR(64)  NOT NULL PRIMARY KEY,
  phone_hash    CHAR(64)     NOT NULL COMMENT '手机号哈希/加密值',
  phone_mask    VARCHAR(20)  NOT NULL,
  password_hash VARCHAR(512) NOT NULL COMMENT 'v3.11 起为信封加密值（secrets:v1:<kid>:<b64>）；解密后仍是 v3.3 的 argon2id 自描述摘要（$argon2id$v=19$m=,t=,p=$salt$hash）；仍兼容旧的 64 位迭代 SHA-256 与 v3.10 及之前的明文摘要',
  salt          VARCHAR(32)  NOT NULL DEFAULT '' COMMENT '仅旧格式（迭代 SHA-256）使用；argon2id 的盐内嵌在 password_hash，迁移后置空',
  nickname      VARCHAR(64)  NOT NULL,
  role          ENUM('user','provider','admin') NOT NULL DEFAULT 'user',
  kyc_status    VARCHAR(20)  NOT NULL DEFAULT 'unverified',
  birth_date    DATE         NULL,
  adult         TINYINT(1)   NOT NULL DEFAULT 0,
  status        VARCHAR(20)  NOT NULL DEFAULT 'active',
  token_ver     BIGINT       NOT NULL DEFAULT 0 COMMENT 'v3.10 token 版本号：改密/重置/退出所有设备/封禁时 +1，网关按它吊销旧 token；只增不减',
  mfa_enabled   TINYINT(1)   NOT NULL DEFAULT 0 COMMENT 'v3.12 两步验证（TOTP）是否已确认启用；只写了密钥未确认的仍是 0',
  mfa_secret    VARCHAR(512) NOT NULL DEFAULT '' COMMENT 'v3.12 TOTP 共享密钥，信封加密（AAD=mfa|<uid>），拖库拿到也解不开',
  mfa_pending   VARCHAR(512) NOT NULL DEFAULT '' COMMENT 'v3.12 待确认的绑定密钥（同样信封加密）；确认后移入 mfa_secret 并清空',
  mfa_step      BIGINT       NOT NULL DEFAULT 0 COMMENT 'v3.12 最近一次成功的 TOTP 时间步：命中 step 必须严格更大，否则视为重放',
  mfa_recovery  TEXT         NULL COMMENT 'v3.12 恢复码的 HMAC 校验值（JSON 数组）；不存明文码，用掉一个删一个',
  created_at    DATETIME(3)  NOT NULL,
  UNIQUE KEY uk_phone_hash (phone_hash),
  KEY idx_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='账号主表';

-- v3.4 登录防护：按手机号派生的失败计数与临时锁定。
-- 刻意不存明文手机号与完整 IP：id 为 sha256(phone) 派生键（可解锁、不可逆），
-- phone_mask 供运营定位，last_ip 只保留网段（IPv4 /16、IPv6 /32）。
CREATE TABLE IF NOT EXISTS login_attempts (
  id            VARCHAR(48)  NOT NULL PRIMARY KEY COMMENT 'lg_<sha256(phone)[:16]>',
  phone_mask    VARCHAR(20)  NOT NULL COMMENT '脱敏手机号（139****0001）',
  fails         INT          NOT NULL DEFAULT 0,
  first_fail_at DATETIME(3)  NULL COMMENT '本轮计数窗口起点',
  last_fail_at  DATETIME(3)  NULL,
  last_ip       VARCHAR(48)  NOT NULL DEFAULT '' COMMENT '仅网段，不存完整地址',
  locked_until  DATETIME(3)  NULL,
  updated_at    DATETIME(3)  NOT NULL,
  KEY idx_locked (locked_until)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='登录失败计数与临时锁定';

-- v3.8：短信验证码（忘记密码重置）。只存 HMAC 校验值，不存明文验证码。
CREATE TABLE IF NOT EXISTS sms_codes (
  id          VARCHAR(48)  NOT NULL PRIMARY KEY COMMENT 'vc_<sha256(scene|phone)[:16]>',
  phone_mask  VARCHAR(20)  NOT NULL COMMENT '脱敏手机号（139****0001）',
  scene       VARCHAR(32)  NOT NULL COMMENT '场景：reset_password',
  code_hash   VARCHAR(64)  NOT NULL DEFAULT '' COMMENT 'HMAC 校验值；空=无有效码',
  attempts    INT          NOT NULL DEFAULT 0,
  sent_at     DATETIME(3)  NULL,
  expires_at  DATETIME(3)  NULL,
  used_at     DATETIME(3)  NULL,
  day_start   DATETIME(3)  NULL COMMENT '24h 限额窗口起点',
  day_count   INT          NOT NULL DEFAULT 0 COMMENT '窗口内发送次数',
  KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='短信验证码（哈希存储，5 次失败作废）';

-- v3.9：网段级撞库告警。主键带窗口桶，保证同网段同窗口只告警一次。
CREATE TABLE IF NOT EXISTS guard_alerts (
  id           VARCHAR(48)  NOT NULL PRIMARY KEY COMMENT 'ga_<sha256(net|window)[:16]>',
  net          VARCHAR(48)  NOT NULL COMMENT '网段（203.0.x.x），不存完整 IP',
  locks        INT          NOT NULL DEFAULT 0 COMMENT '窗口内被锁定的不同账号数',
  phones       VARCHAR(255) NOT NULL DEFAULT '' COMMENT '脱敏手机号样本，逗号分隔',
  window_start DATETIME(3)  NOT NULL COMMENT '聚合窗口桶起点',
  created_at   DATETIME(3)  NOT NULL,
  notified     INT          NOT NULL DEFAULT 0 COMMENT '已成功通知的管理员数',
  KEY idx_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='网段级撞库告警（去重靠窗口桶主键）';

-- v3.13：登录网段记录（异地登录告警）。主键由 (uid|net) 派生，
-- 因此同一账号同一网段只有一行 —— 既天然去重，也省掉一层「先查再写」的竞态。
CREATE TABLE IF NOT EXISTS login_nets (
  id            VARCHAR(48)  NOT NULL PRIMARY KEY COMMENT 'ln_<sha256(uid|net)[:16]>',
  user_id       VARCHAR(64)  NOT NULL COMMENT '账号 id（不是明文手机号）',
  net           VARCHAR(48)  NOT NULL COMMENT '网段（203.0.x.x），不存完整 IP',
  first_seen_at DATETIME(3)  NOT NULL COMMENT '首次在该网段登录的时间',
  last_seen_at  DATETIME(3)  NOT NULL COMMENT '最近一次在该网段登录的时间',
  login_count   INT          NOT NULL DEFAULT 0 COMMENT '该网段上的登录次数',
  alerted       TINYINT(1)   NOT NULL DEFAULT 0 COMMENT '是否已给本人发过新网段提醒',
  alerted_at    DATETIME(3)  NULL COMMENT '提醒发出时间（通知限流按它算窗口）',
  KEY idx_user_last (user_id, last_seen_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='登录网段记录（只存网段，供异地登录告警与本人自查）';

-- v3.14：登录会话记录（在线设备列表与精确吊销）。sid 即主键，每次签发 token 一行。
-- 只存设备形态与网段，不存完整 IP 与完整 UA（完整 UA 是指纹原料）。
CREATE TABLE IF NOT EXISTS login_sessions (
  id           VARCHAR(48)  NOT NULL PRIMARY KEY COMMENT 'dev_<随机>，同时写在 token 签名载荷（sid）里',
  user_id      VARCHAR(64)  NOT NULL COMMENT '账号 id',
  device       VARCHAR(64)  NOT NULL DEFAULT '' COMMENT '设备形态（浏览器 · 系统，来自 UA 精简解析）',
  net          VARCHAR(48)  NOT NULL DEFAULT '' COMMENT '网段（203.0.x.x），不存完整 IP',
  created_at   DATETIME(3)  NOT NULL COMMENT '登录（签发 token）时间',
  last_seen_at DATETIME(3)  NOT NULL COMMENT '最近活跃时间（网关回源时推进，5 秒粒度）',
  revoked      TINYINT(1)   NOT NULL DEFAULT 0 COMMENT '是否已退出/被踢',
  revoked_at   DATETIME(3)  NULL,
  reason       VARCHAR(32)  NOT NULL DEFAULT '' COMMENT 'user_revoke/logout_all/password_change/password_reset/banned/mfa_disable',
  KEY idx_user_created (user_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='登录会话记录（设备列表 + 精确吊销；单账号上限 50 行）';

CREATE TABLE IF NOT EXISTS kyc_records (
  id            VARCHAR(64) NOT NULL PRIMARY KEY,
  user_id       VARCHAR(64) NOT NULL,
  real_name_enc VARBINARY(256) NOT NULL COMMENT '加密存储',
  id_number_enc VARBINARY(256) NOT NULL COMMENT '加密存储',
  birth_date    DATE        NOT NULL,
  result        VARCHAR(20) NOT NULL,
  created_at    DATETIME(3) NOT NULL,
  KEY idx_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='实名核验记录（独立加密域）';

-- 供给域 -------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS providers (
  id               VARCHAR(64) NOT NULL PRIMARY KEY,
  user_id          VARCHAR(64) NOT NULL,
  display_name     VARCHAR(64) NOT NULL,
  category         VARCHAR(32) NOT NULL COMMENT '仅允许合规专业类目',
  bio              VARCHAR(512) DEFAULT NULL,
  credential       VARCHAR(256) NOT NULL,
  review_status    VARCHAR(20) NOT NULL DEFAULT 'pending',
  online           TINYINT(1)  NOT NULL DEFAULT 0,
  rating           DECIMAL(3,2) NOT NULL DEFAULT 0,
  rate_per_min_fen INT NOT NULL,
  total_sessions   INT NOT NULL DEFAULT 0,
  created_at       DATETIME(3) NOT NULL,
  KEY idx_category_review (category, review_status, online)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='服务者（仅专业资质维度，无性别/外貌字段）';

-- 角色分离域 ---------------------------------------------------------------
-- 开播只是「可受邀」声明：state=live 时 room_id / session_id 必须为空，不公开推流。
CREATE TABLE IF NOT EXISTS broadcasts (
  id               VARCHAR(64) NOT NULL PRIMARY KEY,
  provider_id      VARCHAR(64) NOT NULL,
  user_id          VARCHAR(64) NOT NULL COMMENT '主播账号，服务端按 JWT 校验归属',
  title            VARCHAR(128) NOT NULL,
  category         VARCHAR(32) NOT NULL,
  rate_per_min_fen INT NOT NULL,
  state            ENUM('live','busy','closed') NOT NULL DEFAULT 'live',
  room_id          VARCHAR(64) DEFAULT NULL COMMENT '仅接麦后写入',
  session_id       VARCHAR(64) DEFAULT NULL COMMENT '仅接麦后写入',
  note             VARCHAR(256) DEFAULT NULL,
  started_at       DATETIME(3) NOT NULL,
  closed_at        DATETIME(3) NULL,
  created_at       DATETIME(3) NOT NULL,
  KEY idx_state (state, created_at),
  KEY idx_provider_user (user_id, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='主播端主动开播（一对一可邀请状态，无公开广场）';

CREATE TABLE IF NOT EXISTS invitations (
  id               VARCHAR(64) NOT NULL PRIMARY KEY,
  broadcast_id     VARCHAR(64) NOT NULL,
  provider_id      VARCHAR(64) NOT NULL,
  provider_user_id VARCHAR(64) NOT NULL,
  user_id          VARCHAR(64) NOT NULL,
  minutes          INT NOT NULL,
  amount_fen       INT NOT NULL COMMENT '人民币分，邀请时直付下单',
  order_id         VARCHAR(64) NOT NULL,
  session_id       VARCHAR(64) DEFAULT NULL,
  state            ENUM('pending','accepted','rejected','cancelled','expired') NOT NULL DEFAULT 'pending',
  note             VARCHAR(256) DEFAULT NULL,
  created_at       DATETIME(3) NOT NULL,
  decided_at       DATETIME(3) NULL,
  expires_at       DATETIME(3) NOT NULL COMMENT '超时自动退款（生产需定时补偿任务）',
  KEY idx_user (user_id, created_at),
  KEY idx_provider (provider_user_id, state),
  KEY idx_pending_expiry (state, expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户端付费连麦邀请；拒麦/撤回/超时原路退款';

-- 会话域 -------------------------------------------------------------------
-- 预约域（v1.3）------------------------------------------------------------
-- 合规要点：预约只是「时间占位」，不预收费、不冻结、不设定金，
-- 因此本域不存金额、不关联订单，也不会形成资金池。实际付费仍由
-- 「主播开播 → 用户付费邀请 → 主播接麦」链路在资金域完成。
CREATE TABLE IF NOT EXISTS availabilities (
  id               VARCHAR(64) NOT NULL PRIMARY KEY,
  provider_id      VARCHAR(64) NOT NULL,
  provider_user_id VARCHAR(64) NOT NULL COMMENT '主播账号，服务端按可信身份校验归属',
  date             DATE        NOT NULL,
  start_time       CHAR(5)     NOT NULL COMMENT 'HH:MM',
  end_time         CHAR(5)     NOT NULL,
  state            ENUM('open','booked','closed') NOT NULL DEFAULT 'open',
  booking_id       VARCHAR(64) DEFAULT NULL,
  created_at       DATETIME(3) NOT NULL,
  KEY idx_provider_date (provider_id, date, state),
  KEY idx_owner (provider_user_id, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='主播发布的可服务时间窗，15~120 分钟且不可重叠';

CREATE TABLE IF NOT EXISTS bookings (
  id               VARCHAR(64) NOT NULL PRIMARY KEY,
  user_id          VARCHAR(64) NOT NULL,
  provider_id      VARCHAR(64) NOT NULL,
  provider_user_id VARCHAR(64) NOT NULL,
  slot_id          VARCHAR(64) NOT NULL,
  date             DATE        NOT NULL,
  start_time       CHAR(5)     NOT NULL,
  end_time         CHAR(5)     NOT NULL,
  minutes          INT         NOT NULL,
  status           ENUM('requested','confirmed','rejected','cancelled','completed','expired','no_show')
                   NOT NULL DEFAULT 'requested' COMMENT 'v1.4 爽约由定时补偿判定',
  note             VARCHAR(512) DEFAULT NULL COMMENT '预约说明，需过前置内容安全规则',
  wardrobe_snapshot JSON DEFAULT NULL COMMENT 'v2.2 随单衣橱快照（styling，≤10 件，受控类目+内容安全）',
  mood_snapshot     JSON DEFAULT NULL COMMENT 'v2.2 随单状态快照（emotion/relation，mood/stress 1~5）',
  session_id       VARCHAR(64) DEFAULT NULL COMMENT '实际连麦后才回填',
  decided_at       DATETIME(3) NULL,
  created_at       DATETIME(3) NOT NULL,
  KEY idx_user (user_id, created_at),
  KEY idx_provider (provider_user_id, status),
  KEY idx_slot (slot_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='预约状态机；拒绝/撤回/过期释放时段';

CREATE TABLE IF NOT EXISTS sessions (
  id                  VARCHAR(64) NOT NULL PRIMARY KEY,
  booking_id          VARCHAR(64) DEFAULT NULL,
  broadcast_id        VARCHAR(64) DEFAULT NULL,
  invitation_id       VARCHAR(64) DEFAULT NULL,
  provider_user_id    VARCHAR(64) DEFAULT NULL COMMENT '主播账号，供主播端读取自己的会话',
  user_id             VARCHAR(64) NOT NULL,
  provider_id         VARCHAR(64) NOT NULL,
  room_id             VARCHAR(64) NOT NULL,
  order_id            VARCHAR(64) NOT NULL,
  state               VARCHAR(20) NOT NULL,
  started_at          DATETIME(3) NULL,
  ended_at            DATETIME(3) NULL,
  billed_minutes      INT NOT NULL DEFAULT 0,
  planned_minutes     INT NOT NULL,
  amount_fen          INT NOT NULL,
  terminate_reason    VARCHAR(256) DEFAULT NULL,
  safety_case_id      VARCHAR(64)  DEFAULT NULL,
  user_camera_opt_in  ENUM('unset','video','audio','off') NOT NULL DEFAULT 'unset'
                      COMMENT '用户端连麦后显式授权，默认不采集；仅本人可修改',
  camera_decided_at   DATETIME(3) NULL,
  created_at          DATETIME(3) NOT NULL,
  KEY idx_user (user_id, created_at),
  KEY idx_provider_user (provider_user_id, created_at),
  KEY idx_state (state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='仅存通话元数据，不存可回放视频';

-- 资金域 -------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS orders (
  id          VARCHAR(64) NOT NULL PRIMARY KEY,
  session_id  VARCHAR(64) NOT NULL,
  user_id     VARCHAR(64) NOT NULL,
  provider_id VARCHAR(64) NOT NULL,
  amount_fen  INT NOT NULL COMMENT '人民币分，无虚拟币',
  state       VARCHAR(20) NOT NULL,
  channel     VARCHAR(32) NOT NULL,
  paid_at     DATETIME(3) NULL,
  created_at  DATETIME(3) NOT NULL,
  KEY idx_user (user_id),
  KEY idx_state (state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS ledger (
  id           VARCHAR(64) NOT NULL PRIMARY KEY,
  order_id     VARCHAR(64) NOT NULL,
  direction    VARCHAR(24) NOT NULL COMMENT 'freeze/in/platform_fee/payout/refund',
  amount_fen   INT NOT NULL,
  counterparty VARCHAR(64) NOT NULL,
  memo         VARCHAR(256) NOT NULL,
  created_at   DATETIME(3) NOT NULL,
  KEY idx_order (order_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='复式流水，只追加不更新';

-- 实时信令域 ---------------------------------------------------------------
CREATE TABLE IF NOT EXISTS rooms (
  id         VARCHAR(64) NOT NULL PRIMARY KEY,
  session_id VARCHAR(64) NOT NULL,
  token      CHAR(32)    NOT NULL,
  expires_at DATETIME(3) NOT NULL,
  closed     TINYINT(1)  NOT NULL DEFAULT 0,
  created_at DATETIME(3) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS signals (
  id         VARCHAR(64) NOT NULL PRIMARY KEY,
  room_id    VARCHAR(64) NOT NULL,
  from_user  VARCHAR(64) NOT NULL,
  type       VARCHAR(20) NOT NULL,
  payload    TEXT,
  created_at DATETIME(3) NOT NULL,
  KEY idx_room (room_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- v1.2：跨端在线心跳，只存最近活跃时间戳，不存任何媒体内容。
CREATE TABLE IF NOT EXISTS room_presence (
  room_id    VARCHAR(64) NOT NULL,
  user_id    VARCHAR(64) NOT NULL,
  last_seen  DATETIME(3) NOT NULL,
  PRIMARY KEY (room_id, user_id),
  KEY idx_room_seen (room_id, last_seen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='房间在线状态，TTL 判定在线';

-- 内容安全域 ---------------------------------------------------------------
CREATE TABLE IF NOT EXISTS safety_cases (
  id            VARCHAR(64) NOT NULL PRIMARY KEY,
  session_id    VARCHAR(64) NOT NULL,
  source        VARCHAR(20) NOT NULL COMMENT 'machine/manual/report',
  category      VARCHAR(32) NOT NULL,
  severity      VARCHAR(20) NOT NULL,
  detail        VARCHAR(1024) DEFAULT NULL,
  decision      VARCHAR(24) NOT NULL,
  evidence_hash CHAR(64) DEFAULT NULL,
  reviewer      VARCHAR(64) DEFAULT NULL,
  reporter_id   VARCHAR(64) DEFAULT NULL COMMENT 'v1.3 举报人，供本人进度查询',
  created_at    DATETIME(3) NOT NULL,
  decided_at    DATETIME(3) NULL,
  KEY idx_decision (decision, created_at),
  KEY idx_reporter (reporter_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS evidence (
  id              VARCHAR(64) NOT NULL PRIMARY KEY,
  case_id         VARCHAR(64) NOT NULL,
  session_id      VARCHAR(64) NOT NULL,
  sha256          CHAR(64)    NOT NULL,
  prev_hash       CHAR(64)    NOT NULL,
  hash            CHAR(64)    NOT NULL,
  object_key      VARCHAR(256) NOT NULL COMMENT 'WORM 对象存储键',
  retention_until DATETIME(3) NOT NULL COMMENT '最短必要保留期',
  created_at      DATETIME(3) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='仅摘要与最小必要片段，不可更新';

-- 风控 / 审计域 ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
  id         VARCHAR(64) NOT NULL PRIMARY KEY,
  seq        BIGINT NOT NULL COMMENT '单调递增序号，audit-verify 按此重算哈希链',
  actor      VARCHAR(64) NOT NULL,
  action     VARCHAR(64) NOT NULL,
  target     VARCHAR(64) NOT NULL,
  payload    VARCHAR(1024) DEFAULT NULL,
  prev_hash  CHAR(64) NOT NULL,
  hash       CHAR(64) NOT NULL,
  created_at DATETIME(3) NOT NULL,
  KEY idx_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='append-only 哈希链';

CREATE TABLE IF NOT EXISTS risk_events (
  id         VARCHAR(64) NOT NULL PRIMARY KEY,
  user_id    VARCHAR(64) NOT NULL,
  scene      VARCHAR(32) NOT NULL,
  score      INT NOT NULL,
  decision   VARCHAR(20) NOT NULL,
  reason     VARCHAR(512) DEFAULT NULL,
  created_at DATETIME(3) NOT NULL,
  KEY idx_user_scene (user_id, scene, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS risk_rules (
  id        VARCHAR(64) NOT NULL PRIMARY KEY,
  name      VARCHAR(64) NOT NULL,
  scene     VARCHAR(32) NOT NULL,
  threshold INT NOT NULL,
  action    VARCHAR(20) NOT NULL,
  enabled   TINYINT(1) NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS blacklist (
  id         VARCHAR(64) NOT NULL PRIMARY KEY,
  user_id    VARCHAR(64) NOT NULL,
  reason     VARCHAR(256) NOT NULL,
  created_at DATETIME(3) NOT NULL,
  UNIQUE KEY uk_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 会话消息域（v1.2）--------------------------------------------------------
-- 文字消息与音视频同属内容安全范围：命中前置规则的原文只对发送者可见，
-- 对端展示占位文案；不保存可回放内容，违规证据只留哈希摘要。
CREATE TABLE IF NOT EXISTS messages (
  id                VARCHAR(64)  NOT NULL PRIMARY KEY,
  session_id        VARCHAR(64)  NOT NULL,
  from_user_id      VARCHAR(64)  NOT NULL COMMENT '以网关注入的可信身份为准',
  from_role         VARCHAR(20)  NOT NULL,
  content           VARCHAR(1500) NOT NULL,
  state             ENUM('approved','blocked') NOT NULL DEFAULT 'approved',
  moderation_reason VARCHAR(256) DEFAULT NULL,
  safety_case_id    VARCHAR(64)  DEFAULT NULL,
  created_at        DATETIME(3)  NOT NULL,
  KEY idx_session (session_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='会话内文字消息，逐条前置内容安全校验';

-- 服务评价域（v1.2）--------------------------------------------------------
-- 默认 pending；管理员审核通过后才计入 provider.rating 并对外展示。
CREATE TABLE IF NOT EXISTS reviews (
  id           VARCHAR(64) NOT NULL PRIMARY KEY,
  session_id   VARCHAR(64) NOT NULL,
  user_id      VARCHAR(64) NOT NULL,
  provider_id  VARCHAR(64) NOT NULL,
  rating       TINYINT     NOT NULL COMMENT '1~5 星',
  comment      VARCHAR(900) DEFAULT NULL,
  state        ENUM('pending','approved','rejected') NOT NULL DEFAULT 'pending',
  moderator    VARCHAR(64) DEFAULT NULL,
  moderated_at DATETIME(3) DEFAULT NULL,
  created_at   DATETIME(3) NOT NULL,
  UNIQUE KEY uk_session (session_id) COMMENT '一个会话只允许评价一次',
  KEY idx_provider_state (provider_id, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 收藏 / 申诉域（v1.3）------------------------------------------------------
-- 收藏是用户私有的便捷入口，不参与任何公开排序、推荐或展示。
CREATE TABLE IF NOT EXISTS favorites (
  id          VARCHAR(64) NOT NULL PRIMARY KEY,
  user_id     VARCHAR(64) NOT NULL,
  provider_id VARCHAR(64) NOT NULL,
  created_at  DATETIME(3) NOT NULL,
  UNIQUE KEY uk_user_provider (user_id, provider_id),
  KEY idx_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户私有收藏，仅可收藏已审核通过的服务者';

-- 处置结果必须可申诉、必须人工复核；复核动作写审计链并通知申诉人。
CREATE TABLE IF NOT EXISTS appeals (
  id          VARCHAR(64) NOT NULL PRIMARY KEY,
  session_id  VARCHAR(64) NOT NULL,
  case_id     VARCHAR(64) DEFAULT NULL,
  user_id     VARCHAR(64) NOT NULL COMMENT '申诉人，须为会话参与者',
  reason      VARCHAR(1500) NOT NULL COMMENT '申诉说明，需过前置内容安全规则',
  state       ENUM('pending','upheld','overturned','rejected') NOT NULL DEFAULT 'pending',
  reviewer    VARCHAR(64) DEFAULT NULL,
  review_note VARCHAR(512) DEFAULT NULL,
  reviewed_at DATETIME(3) NULL,
  created_at  DATETIME(3) NOT NULL,
  KEY idx_user_state (user_id, state),
  KEY idx_session (session_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='申诉工单，管理员人工复核闭环';

-- 通知域 -------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notifications (
  id         VARCHAR(64) NOT NULL PRIMARY KEY,
  user_id    VARCHAR(64) NOT NULL,
  title      VARCHAR(128) NOT NULL,
  body       VARCHAR(512) NOT NULL,
  channel    VARCHAR(20) NOT NULL,
  is_read    TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME(3) NOT NULL,
  KEY idx_user (user_id, is_read)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 呼叫与补偿域（v1.4 / P0）---------------------------------------------------
-- 呼叫只发生在已建立的会话内；未接 / 拒接 / 撤回一律原路退款。
-- 平台不设余额、代金券、积分或虚拟币，compensations 只记录资金去向与非资金权益。
CREATE TABLE IF NOT EXISTS calls (
  id               VARCHAR(64) NOT NULL PRIMARY KEY,
  session_id       VARCHAR(64) NOT NULL,
  room_id          VARCHAR(64) NOT NULL,
  caller_id        VARCHAR(64) NOT NULL COMMENT '主播账号',
  callee_id        VARCHAR(64) NOT NULL COMMENT '用户账号',
  state            ENUM('ringing','answered','declined','missed','cancelled','completed') NOT NULL DEFAULT 'ringing',
  ring_seconds     INT NOT NULL DEFAULT 45,
  compensation_id  VARCHAR(64) DEFAULT NULL,
  reason           VARCHAR(256) DEFAULT NULL,
  decided_by       VARCHAR(64) DEFAULT NULL,
  created_at       DATETIME(3) NOT NULL,
  expires_at       DATETIME(3) NOT NULL COMMENT '振铃超时，后台 sweep 自动补偿',
  answered_at      DATETIME(3) NULL,
  decided_at       DATETIME(3) NULL,
  KEY idx_session (session_id, created_at),
  KEY idx_pending_expiry (state, expires_at),
  KEY idx_callee (callee_id, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='一对一呼叫状态机，不含公开呼叫或围观能力';

CREATE TABLE IF NOT EXISTS compensations (
  id           VARCHAR(64) NOT NULL PRIMARY KEY,
  call_id      VARCHAR(64) DEFAULT NULL,
  booking_id   VARCHAR(64) DEFAULT NULL,
  session_id   VARCHAR(64) DEFAULT NULL,
  user_id      VARCHAR(64) NOT NULL,
  type         ENUM('refund','priority_rebooking') NOT NULL COMMENT '仅两种，无任何余额/代金券',
  refund_fen   INT NOT NULL DEFAULT 0 COMMENT '原路退回金额，priority_rebooking 恒为 0',
  order_id     VARCHAR(64) DEFAULT NULL,
  reason       VARCHAR(512) NOT NULL,
  state        ENUM('issued','applied') NOT NULL DEFAULT 'issued',
  created_at   DATETIME(3) NOT NULL,
  KEY idx_user (user_id, created_at),
  KEY idx_call (call_id),
  KEY idx_booking (booking_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='定时补偿记录；不产生平台资金池';

-- 知情同意 / 课前资料 / 服务小结（v1.4 / P0）--------------------------------
-- 同意书由用户本人在连线开始前签署，服务端强制校验；仅保存版本、哈希与时间。
CREATE TABLE IF NOT EXISTS consents (
  id            VARCHAR(64) NOT NULL PRIMARY KEY,
  session_id    VARCHAR(64) NOT NULL,
  user_id       VARCHAR(64) NOT NULL,
  version       VARCHAR(32) NOT NULL,
  content_hash  CHAR(64)    NOT NULL,
  agreed_at     DATETIME(3) NOT NULL,
  created_at    DATETIME(3) NOT NULL,
  UNIQUE KEY uk_session_user (session_id, user_id),
  KEY idx_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='知情同意书签署记录，仅摘要不可篡改';

-- 课前资料 / 小结只存文本，不做文件托管，更不存可回放音视频。
CREATE TABLE IF NOT EXISTS materials (
  id                VARCHAR(64)  NOT NULL PRIMARY KEY,
  session_id        VARCHAR(64)  NOT NULL,
  from_user_id       VARCHAR(64)  NOT NULL,
  title              VARCHAR(180) NOT NULL,
  body               VARCHAR(3000) NOT NULL,
  state              ENUM('approved','blocked') NOT NULL DEFAULT 'approved',
  moderation_reason  VARCHAR(256) DEFAULT NULL,
  -- v2.1 穿搭垂类：kind=wardrobe 的结构化衣橱档案（items 为受控类目的外穿服饰清单）。
  kind               ENUM('note','wardrobe') NOT NULL DEFAULT 'note',
  items              JSON DEFAULT NULL,
  scene              VARCHAR(60)  DEFAULT NULL,
  style              VARCHAR(60)  DEFAULT NULL,
  created_at         DATETIME(3)  NOT NULL,
  KEY idx_session (session_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='会前资料（含 v2.1 衣橱档案），逐条前置内容安全校验';

CREATE TABLE IF NOT EXISTS summaries (
  id                VARCHAR(64)  NOT NULL PRIMARY KEY,
  session_id        VARCHAR(64)  NOT NULL,
  author_id         VARCHAR(64)  NOT NULL,
  content            VARCHAR(3000) NOT NULL,
  follow_up          VARCHAR(1500) DEFAULT NULL,
  state              ENUM('approved','blocked') NOT NULL DEFAULT 'approved',
  moderation_reason  VARCHAR(256) DEFAULT NULL,
  created_at         DATETIME(3)  NOT NULL,
  updated_at         DATETIME(3)  NOT NULL,
  UNIQUE KEY uk_session (session_id) COMMENT '一个会话只保留一份小结'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='服务小结，仅文本，服务结束后由主播填写';

-- 情绪自评（v2.1 情感垂类）--------------------------------------------------
-- pre / post 各一条（覆盖写）；量表是服务效果记录而非诊断工具，
-- 不用于推荐 / 排序 / 定价等任何自动化决策。
CREATE TABLE IF NOT EXISTS mood_checks (
  id                VARCHAR(64) NOT NULL PRIMARY KEY,
  session_id        VARCHAR(64) NOT NULL,
  user_id           VARCHAR(64) NOT NULL,
  phase             ENUM('pre','post') NOT NULL,
  mood              TINYINT NOT NULL COMMENT '1(很低)~5(很好)',
  stress            TINYINT NOT NULL COMMENT '1(很轻)~5(很重)',
  note              VARCHAR(240) DEFAULT NULL,
  state             ENUM('approved','blocked') NOT NULL DEFAULT 'approved',
  moderation_reason VARCHAR(256) DEFAULT NULL,
  created_at        DATETIME(3) NOT NULL,
  UNIQUE KEY uk_session_phase (session_id, phase),
  KEY idx_user (user_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='服务前后情绪自评；仅用户本人填写，随小结对会话双方可见';

CREATE TABLE IF NOT EXISTS portfolios (
  id                VARCHAR(64) NOT NULL PRIMARY KEY,
  provider_id       VARCHAR(64) NOT NULL,
  title             VARCHAR(120) NOT NULL COMMENT '1~40 字',
  summary           VARCHAR(1800) NOT NULL COMMENT '案例描述 1~600 字，去标识化',
  tags              JSON DEFAULT NULL COMMENT '标签 ≤5 个，每个 ≤12 字',
  state             ENUM('pending','approved','rejected') NOT NULL DEFAULT 'pending',
  moderation_reason VARCHAR(256) DEFAULT NULL,
  moderator         VARCHAR(64) DEFAULT NULL,
  created_at        DATETIME(3) NOT NULL,
  updated_at        DATETIME(3) NOT NULL,
  KEY idx_provider (provider_id, state),
  KEY idx_state (state, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='v2.2 服务者作品集案例；仅文字、去标识化、管理员审核通过后公开';

-- v2.7 个人数据导出：只存申领工单状态，不存任何业务数据副本。
-- 一次性由 used_at 保证；频次上限按 (user_id, created_at) 统计。
CREATE TABLE IF NOT EXISTS export_tickets (
  id          VARCHAR(64) NOT NULL PRIMARY KEY,
  user_id     VARCHAR(64) NOT NULL,
  expires_at  DATETIME(3) NOT NULL,
  used_at     DATETIME(3) DEFAULT NULL,
  request_ip  VARCHAR(64) DEFAULT NULL COMMENT '申领来源 IP，仅审计用',
  counts      JSON DEFAULT NULL COMMENT '各域条目数，只计数不留内容',
  -- v3.5 口令保护：加密与否在申领时刻固定；pass_check 是 HMAC(EXPORT_SECRET, 口令)
  -- 校验值（换取时快速校验、不消耗凭据），不是口令的存储形态——拖库者没有
  -- EXPORT_SECRET 就无法离线试口令。
  encrypted   TINYINT(1) NOT NULL DEFAULT 0 COMMENT 'v3.5：1=换取时返回 AES-256-GCM 加密信封',
  pass_check  VARCHAR(64) DEFAULT NULL COMMENT '口令校验值（HMAC 截断），不含口令本身',
  created_at  DATETIME(3) NOT NULL,
  KEY idx_user_created (user_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='v2.7 个人数据导出凭据工单；短期、一次性、绑定本人；v3.5 起支持口令保护';

-- v2.8 支付回调防重放：只记录「已消费的 nonce + 过期时间」，不存报文内容。
-- 主键即去重闸门：跨实例并发插入同一 nonce 时后到者必然冲突 → 判为重放；
-- 过期行由 claimNonce 顺带清理，也可由外部定时任务按 idx_expires 回收。
CREATE TABLE IF NOT EXISTS pay_nonces (
  id          VARCHAR(96) NOT NULL PRIMARY KEY COMMENT '回调 nonce，主键即去重闸门',
  expires_at  DATETIME(3) NOT NULL COMMENT '有效期，到期后可回收',
  KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='v2.8 支付回调 nonce 去重表；同一 nonce 只允许消费一次';

-- v2.9 资金出站任务：结算 / 退款的可靠投递（at-least-once + 幂等收敛）。
-- id 由 hash(kind|order_id) 确定性派生，主键唯一性即「同一订单同一动作只做一次」；
-- 认领靠 next_at 租约，失败按指数退避重试，超限转 dead 留待人工对账。
-- 不存卡号、不存支付凭证，只留订单号、金额与失败原因。
CREATE TABLE IF NOT EXISTS money_jobs (
  id          VARCHAR(64) NOT NULL PRIMARY KEY COMMENT 'mj_<hash(kind|order_id)>',
  kind        VARCHAR(16) NOT NULL COMMENT 'settle / refund',
  order_id    VARCHAR(64) NOT NULL,
  session_id  VARCHAR(64) DEFAULT NULL,
  comp_id     VARCHAR(64) DEFAULT NULL COMMENT '关联补偿记录，便于用户侧看到退款进度',
  reason      VARCHAR(255) DEFAULT NULL,
  amount_fen  INT NOT NULL DEFAULT 0 COMMENT '仅 settle 使用',
  minutes     INT NOT NULL DEFAULT 0 COMMENT '仅 settle 使用',
  state       VARCHAR(16) NOT NULL DEFAULT 'pending' COMMENT 'pending / done / dead',
  attempts    INT NOT NULL DEFAULT 0,
  next_at     DATETIME(3) NOT NULL COMMENT '下次可投递时间，同时充当投递租约',
  last_error  VARCHAR(512) DEFAULT NULL,
  delivered_at DATETIME(3) DEFAULT NULL,
  created_at  DATETIME(3) NOT NULL,
  updated_at  DATETIME(3) DEFAULT NULL,
  KEY idx_state_next (state, next_at),
  KEY idx_order (order_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='v2.9 资金出站任务；幂等键=(kind, order_id)，dead 需人工对账';

-- v3.0 振铃呼叫的会话级单写者凭证：主键 gate:<session_id> 即互斥锁。
-- 用幂等创建（不存在才插入）代替进程内 mutex，多实例部署下同会话仍只可能有一条振铃；
-- call_id 为空表示已释放；expires_at 是租约，持有者崩溃后到期可被下一次呼叫接管。
CREATE TABLE IF NOT EXISTS call_gates (
  id          VARCHAR(96) NOT NULL PRIMARY KEY COMMENT 'gate:<session_id>',
  session_id  VARCHAR(64) NOT NULL,
  call_id     VARCHAR(64) DEFAULT NULL COMMENT '空表示已释放',
  expires_at  DATETIME(3) NOT NULL COMMENT '租约到期时间',
  created_at  DATETIME(3) NOT NULL,
  KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='v3.0 振铃呼叫互斥凭证；跨实例单写者，租约到期可接管';

-- v3.1 写接口幂等键：客户端超时重试不得重复下单 / 重复扣款。
-- 主键由 hash(user_id | method | path | key) 派生（**含 user_id**，防止 A 用户的键命中 B 用户的响应）；
-- state=in_progress 期间同键并发请求返回 409；closed_at 早于 now-stale 时可被接管；
-- body 只缓存 2xx/4xx 且 ≤256KB 的响应，5xx 一律删除记录、允许真正重跑。
CREATE TABLE IF NOT EXISTS idem_keys (
  id          VARCHAR(64) NOT NULL PRIMARY KEY COMMENT 'idem_<hash(uid|method|path|key)>',
  user_id     VARCHAR(64) NOT NULL,
  `key`       VARCHAR(128) NOT NULL COMMENT '客户端 Idempotency-Key',
  method      VARCHAR(8) NOT NULL,
  path        VARCHAR(255) NOT NULL,
  state       VARCHAR(16) NOT NULL DEFAULT 'in_progress' COMMENT 'in_progress / done',
  status      INT NOT NULL DEFAULT 0 COMMENT '回放用的原状态码',
  body        MEDIUMBLOB DEFAULT NULL COMMENT '回放用的原响应体，≤256KB',
  created_at  DATETIME(3) NOT NULL,
  closed_at   DATETIME(3) DEFAULT NULL COMMENT '完成时间；处理中超时以它判定是否可接管',
  KEY idx_user (user_id, created_at),
  KEY idx_closed (state, closed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='v3.1 写接口幂等键；同键重试回放首次响应，不重复产生资金动作。清理策略见 v3.42 归档表';

-- v3.42 幂等键归档：done 且 closed_at 早于保留期（IDEM_RETENTION_HOURS，默认 72h）
-- 的键由 session-svc 归档器移入本表，**剥离 body**（审计价值在键/归属/方法/路径/
-- 状态/时间，不在响应快照；256KB blob 长期滞留只会放大敏感数据泄露面）。
-- 归档执行幂等：同主键已存在则只删活跃侧。容量告警阈值 IDEM_CAPACITY_ALERT（默认 10000）。
CREATE TABLE IF NOT EXISTS idem_keys_archive (
  id          VARCHAR(64) NOT NULL PRIMARY KEY COMMENT '与活跃表主键一致',
  user_id     VARCHAR(64) NOT NULL,
  `key`       VARCHAR(128) NOT NULL,
  method      VARCHAR(8) NOT NULL,
  path        VARCHAR(255) NOT NULL,
  state       VARCHAR(16) NOT NULL,
  status      INT NOT NULL DEFAULT 0,
  created_at  DATETIME(3) NOT NULL,
  closed_at   DATETIME(3) DEFAULT NULL,
  KEY idx_user (user_id, closed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='v3.42 幂等键归档（剥离响应体）；无 body 字段是有意的数据最小化';

-- v3.13 统一告警台账（v3.40 补 DDL）：所有服务的 FireAlert 落到 notify-svc 本表。
CREATE TABLE IF NOT EXISTS alerts (
  id          VARCHAR(64) NOT NULL PRIMARY KEY COMMENT 'alrt_<随机>',
  severity    VARCHAR(16) NOT NULL COMMENT 'warning / critical',
  source      VARCHAR(32) NOT NULL COMMENT '来源服务',
  kind        VARCHAR(64) NOT NULL COMMENT '告警种类，如 capture_job_dead / idem_capacity',
  title       VARCHAR(255) NOT NULL,
  body        TEXT COMMENT '告警正文（不含敏感数据）',
  ref_id      VARCHAR(64) DEFAULT NULL COMMENT '关联对象（任务号/批次号等）',
  created_at  DATETIME(3) NOT NULL,
  delivered   TINYINT(1) NOT NULL DEFAULT 0 COMMENT '是否已外推到值班通道',
  delivered_at DATETIME(3) DEFAULT NULL,
  KEY idx_sev_time (severity, created_at),
  KEY idx_kind (kind)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='v3.13 告警台账；外推失败仍留台账，人工可见';

-- v3.18 内容审核影子模式聚合快照（v3.40 补 DDL）：risk-svc 聚合单行落库，
-- 重启不归零；刻意不逐条落库（命中量十万级会把库撑成日志表）。
CREATE TABLE IF NOT EXISTS moderation_shadow (
  id          VARCHAR(32) NOT NULL PRIMARY KEY COMMENT '聚合快照固定主键 latest',
  total       BIGINT NOT NULL DEFAULT 0 COMMENT '累计 shadow 命中量',
  by_keyword  JSON DEFAULT NULL COMMENT '按关键词聚合（不含原文）',
  by_scene    JSON DEFAULT NULL COMMENT '按场景聚合',
  by_source   JSON DEFAULT NULL COMMENT '按来源聚合',
  recent      JSON DEFAULT NULL COMMENT '最近指纹（≤50 条，不含原文）',
  updated_at  DATETIME(3) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='v3.18 影子审核聚合快照；指纹可回溯到会话消息但不存原文';

-- v3.35 预授权适配层：只存机构 token 与末四位，绝不落卡号 / CVV。
CREATE TABLE IF NOT EXISTS payment_methods (
  id          VARCHAR(64) NOT NULL PRIMARY KEY COMMENT 'pm_<id>',
  user_id     VARCHAR(64) NOT NULL,
  token       VARCHAR(128) NOT NULL COMMENT '机构侧 token，不回显',
  brand       VARCHAR(16) NOT NULL,
  last4       VARCHAR(4) NOT NULL,
  state       VARCHAR(16) NOT NULL DEFAULT 'active' COMMENT 'active / revoked',
  created_at  DATETIME(3) NOT NULL,
  KEY idx_user (user_id, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='v3.35 支付方式（机构 token + 末四位）；不托管卡号';

-- v3.35 预授权状态机：authorized → captured / voided / failed。
CREATE TABLE IF NOT EXISTS preauthorizations (
  id          VARCHAR(64) NOT NULL PRIMARY KEY COMMENT 'pre_<hash(idem_key)>',
  user_id     VARCHAR(64) NOT NULL,
  order_id    VARCHAR(64) NOT NULL,
  method_id   VARCHAR(64) NOT NULL,
  amount_fen  INT NOT NULL,
  state       VARCHAR(16) NOT NULL COMMENT 'authorized / captured / voided / failed',
  idem_key    VARCHAR(128) NOT NULL,
  provider    VARCHAR(32) DEFAULT NULL,
  reason      VARCHAR(255) DEFAULT NULL,
  created_at  DATETIME(3) NOT NULL,
  updated_at  DATETIME(3) DEFAULT NULL,
  UNIQUE KEY uk_idem (idem_key),
  KEY idx_order (order_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='v3.35 预授权；状态机由 billing 侧 CAS 推进';

-- v3.38 请款失败重试队列：机构请款失败时先入队，后台按退避重试，
-- 成功才推进订单，死信反向 void 并告警。主键由 preauth_id 派生，一笔预授权只有一条任务。
CREATE TABLE IF NOT EXISTS capture_jobs (
  id          VARCHAR(64) NOT NULL PRIMARY KEY COMMENT 'cj_<hash(preauth_id)>',
  preauth_id  VARCHAR(64) NOT NULL,
  order_id    VARCHAR(64) NOT NULL,
  user_id     VARCHAR(64) NOT NULL,
  amount_fen  INT NOT NULL,
  idem_key    VARCHAR(128) NOT NULL,
  state       VARCHAR(16) NOT NULL DEFAULT 'pending' COMMENT 'pending / done / dead',
  attempts    INT NOT NULL DEFAULT 0,
  next_at     DATETIME(3) NOT NULL COMMENT '下次重试时间，同时充当租约',
  last_error  VARCHAR(512) DEFAULT NULL,
  delivered_at DATETIME(3) DEFAULT NULL,
  created_at  DATETIME(3) NOT NULL,
  updated_at  DATETIME(3) DEFAULT NULL,
  KEY idx_state_next (state, next_at),
  KEY idx_preauth (preauth_id),
  KEY idx_order (order_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='v3.38 机构请款失败重试队列；死信需人工对账';
