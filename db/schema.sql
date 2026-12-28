-- Canonical empty-database schema for EdgePlatform. Keep each field on its own line.
-- The model header holds domain, Go type and purpose.
SET default_storage_engine=InnoDB;
SET time_zone='+00:00';
SET NAMES utf8mb4;

-- @model identity Identity 客户和员工独立认证主体
CREATE TABLE identities (
  id BINARY(16) PRIMARY KEY,
  audience ENUM('customer','staff') NOT NULL,
  email_key VARBINARY(254) NOT NULL,
  password_hash VARBINARY(512),
  auth_epoch BIGINT UNSIGNED NOT NULL,
  state VARCHAR(24) NOT NULL DEFAULT 'active',
  created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  UNIQUE (audience,email_key),
  UNIQUE(id,audience)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model identity LoginSession 可单独撤销的受众会话
CREATE TABLE login_sessions (
  id BINARY(16) PRIMARY KEY,
  identity_id BINARY(16) NOT NULL,
  audience ENUM('customer','staff') NOT NULL,
  token_digest BINARY(32) NOT NULL,
  auth_epoch BIGINT UNSIGNED NOT NULL,
  last_seen_at DATETIME(6) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  revoked_at DATETIME(6),
  UNIQUE(token_digest),
  FOREIGN KEY(identity_id,audience) REFERENCES identities(id,audience),
  FOREIGN KEY(identity_id) REFERENCES identities(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model identity IdentityFactor 已验证的多因素认证方式
CREATE TABLE identity_factors (
  id BINARY(16) PRIMARY KEY,
  identity_id BINARY(16) NOT NULL,
  kind VARCHAR(96) NOT NULL,
  material_ref VARBINARY(512) NOT NULL,
  enrolled_at DATETIME(6) NOT NULL,
  disabled_at DATETIME(6),
  KEY(identity_id,disabled_at),
  FOREIGN KEY(identity_id) REFERENCES identities(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model identity AuthChallenge 单次验证及找回凭据
CREATE TABLE auth_challenges (
  id BINARY(16) PRIMARY KEY,
  identity_id BINARY(16),
  purpose VARCHAR(96) NOT NULL,
  destination_digest BINARY(32) NOT NULL,
  proof_digest BINARY(32) NOT NULL,
  attempts INT UNSIGNED NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  consumed_at DATETIME(6),
  UNIQUE(destination_digest,purpose,proof_digest),
  FOREIGN KEY(identity_id) REFERENCES identities(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model identity StaffRole 员工平台角色与可操作资源范围
CREATE TABLE staff_roles (
  id BINARY(16) PRIMARY KEY,
  identity_id BINARY(16) NOT NULL,
  audience ENUM('customer','staff') NOT NULL,
  role_key VARCHAR(96) NOT NULL,
  scope_id BINARY(16) NOT NULL,
  valid_until DATETIME(6),
  CHECK(audience='staff'),
  FOREIGN KEY(identity_id,audience) REFERENCES identities(id,audience),
  UNIQUE(identity_id,scope_id,role_key),
  FOREIGN KEY(identity_id) REFERENCES identities(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model identity RolePermission 角色到动作白名单
CREATE TABLE role_permissions (
  id BINARY(16) PRIMARY KEY,
  audience ENUM('customer','staff') NOT NULL,
  role_key VARCHAR(96) NOT NULL,
  permission VARCHAR(96) NOT NULL,
  UNIQUE(audience,role_key,permission),
  CHECK(audience='staff' OR permission NOT LIKE 'staff.%'),
  CHECK(permission=LOWER(permission))
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model tenants Organization 付款组织
CREATE TABLE organizations (
  id BINARY(16) PRIMARY KEY,
  name VARCHAR(128) NOT NULL
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model tenants Project 组织下的资源隔离边界
CREATE TABLE projects (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  name VARCHAR(96) NOT NULL,
  UNIQUE(org_id,id),
  UNIQUE(org_id,name),
  FOREIGN KEY (org_id) REFERENCES organizations(id),
  UNIQUE(id,org_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model tenants ServiceAccount 项目内程序身份
CREATE TABLE service_accounts (
  id BINARY(16) PRIMARY KEY,
  project_id BINARY(16) NOT NULL,
  name VARCHAR(96) NOT NULL,
  scopes JSON NOT NULL,
  state VARCHAR(96) NOT NULL,
  UNIQUE(project_id,name),
  FOREIGN KEY(project_id) REFERENCES projects(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model tenants ServiceKey 机器调用密钥摘要及权限失效时间
CREATE TABLE service_keys (
  id BINARY(16) PRIMARY KEY,
  service_account_id BINARY(16) NOT NULL,
  key_digest BINARY(32) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  last_used_at DATETIME(6),
  revoked_at DATETIME(6),
  UNIQUE(key_digest),
  FOREIGN KEY(service_account_id) REFERENCES service_accounts(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model tenants SupportGrant 员工限时支援授权
CREATE TABLE support_grants (
  id BINARY(16) PRIMARY KEY,
  project_id BINARY(16) NOT NULL,
  staff_id BINARY(16) NOT NULL,
  audience ENUM('customer','staff') NOT NULL,
  reason VARCHAR(253) NOT NULL,
  scopes JSON NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  revoked_at DATETIME(6),
  CHECK(audience='staff'),
  FOREIGN KEY(staff_id,audience) REFERENCES identities(id,audience),
  FOREIGN KEY(project_id) REFERENCES projects(id),
  FOREIGN KEY(staff_id) REFERENCES identities(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model catalog Product 商品展示及可售状态
CREATE TABLE products (
  id BINARY(16) PRIMARY KEY,
  name VARCHAR(96) NOT NULL,
  state VARCHAR(96) NOT NULL,
  sort_order INT UNSIGNED NOT NULL,
  created_at DATETIME(6) NOT NULL
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model catalog PlanVersion 不可变商品版本和合同条款
CREATE TABLE plan_versions (
  id BINARY(16) PRIMARY KEY,
  product_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  terms JSON NOT NULL,
  UNIQUE(product_id,revision),
  FOREIGN KEY(product_id) REFERENCES products(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model catalog PlanItem 一个版本内可交付的客户权益
CREATE TABLE plan_items (
  plan_version BINARY(16) NOT NULL,
  line_no INT UNSIGNED NOT NULL,
  kind VARCHAR(24) NOT NULL,
  policy JSON NOT NULL,
  PRIMARY KEY(plan_version,line_no),
  UNIQUE(plan_version,line_no,kind),
  CHECK(kind IN ('subscription','forward','cdn')),
  FOREIGN KEY(plan_version) REFERENCES plan_versions(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model catalog Price 周期和币种价格快照
CREATE TABLE prices (
  id BINARY(16) PRIMARY KEY,
  plan_version BINARY(16) NOT NULL,
  period_key VARCHAR(96) NOT NULL,
  currency CHAR(3) NOT NULL,
  amount_minor BIGINT UNSIGNED NOT NULL,
  reset_rule VARCHAR(96) NOT NULL,
  UNIQUE(plan_version,period_key,currency),
  CHECK(period_key IN ('month','quarter','half_year','year','two_year','three_year','once','reset')),
  FOREIGN KEY(plan_version) REFERENCES plan_versions(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model catalog CatalogPublication 已上架价格版本及地区
CREATE TABLE catalog_publications (
  id BINARY(16) PRIMARY KEY,
  plan_version BINARY(16) NOT NULL,
  region VARCHAR(96) NOT NULL,
  starts_at DATETIME(6) NOT NULL,
  ends_at DATETIME(6),
  UNIQUE(plan_version,region,starts_at),
  CHECK(ends_at IS NULL OR ends_at>starts_at),
  FOREIGN KEY(plan_version) REFERENCES plan_versions(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model catalog InventoryPool 可售单位及预占量
CREATE TABLE inventory_pools (
  id BINARY(16) PRIMARY KEY,
  sku VARCHAR(96) NOT NULL,
  region VARCHAR(96) NOT NULL,
  capacity BIGINT UNSIGNED NOT NULL,
  held BIGINT UNSIGNED NOT NULL,
  allocated BIGINT UNSIGNED NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  UNIQUE(sku,region),
  CHECK(held+allocated<=capacity)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model commerce Quote 不可修改的计价和折抵依据
CREATE TABLE quotes (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  project_id BINARY(16) NOT NULL,
  quote_digest BINARY(32) NOT NULL,
  snapshot JSON NOT NULL,
  currency CHAR(3) NOT NULL,
  amount_minor BIGINT UNSIGNED NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  FOREIGN KEY(org_id,project_id) REFERENCES projects(org_id,id),
  UNIQUE(project_id,id),
  FOREIGN KEY(org_id) REFERENCES organizations(id),
  FOREIGN KEY(project_id) REFERENCES projects(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model commerce Order 客户订单与金额快照
CREATE TABLE orders (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  project_id BINARY(16) NOT NULL,
  request_key VARBINARY(96) NOT NULL,
  request_digest BINARY(32) NOT NULL,
  state VARCHAR(24) NOT NULL,
  amount_minor BIGINT UNSIGNED NOT NULL,
  currency CHAR(3) NOT NULL,
  quote JSON NOT NULL,
  quote_id BINARY(16),
  UNIQUE(org_id,request_key),
  KEY orders_by_org(org_id,id),
  UNIQUE(project_id,id),
  FOREIGN KEY(org_id,project_id) REFERENCES projects(org_id,id),
  UNIQUE(quote_id),
  FOREIGN KEY(project_id,quote_id) REFERENCES quotes(project_id,id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model commerce OrderItem 新购续费变更和重置明细
CREATE TABLE order_items (
  id BINARY(16) PRIMARY KEY,
  order_id BINARY(16) NOT NULL,
  project_id BINARY(16) NOT NULL,
  plan_version BINARY(16) NOT NULL,
  amount_minor BIGINT UNSIGNED NOT NULL,
  action_key VARCHAR(24) NOT NULL,
  UNIQUE(project_id,id,plan_version),
  FOREIGN KEY(project_id,order_id) REFERENCES orders(project_id,id),
  FOREIGN KEY(plan_version) REFERENCES plan_versions(id),
  UNIQUE(id,project_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model commerce InventoryHold 明细的库存预约
CREATE TABLE inventory_holds (
  id BINARY(16) PRIMARY KEY,
  pool_id BINARY(16) NOT NULL,
  item_id BINARY(16) NOT NULL,
  quantity BIGINT UNSIGNED NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  state VARCHAR(96) NOT NULL,
  UNIQUE(pool_id,item_id),
  CHECK(quantity>0),
  FOREIGN KEY(pool_id) REFERENCES inventory_pools(id),
  FOREIGN KEY(item_id) REFERENCES order_items(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model commerce PaymentChannel 支付渠道和商户密钥引用
CREATE TABLE payment_channels (
  id BINARY(16) PRIMARY KEY,
  method VARCHAR(96) NOT NULL,
  account_key VARCHAR(96) NOT NULL,
  signing_ref VARBINARY(512) NOT NULL,
  state VARCHAR(96) NOT NULL,
  UNIQUE(method,account_key)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model commerce PaymentAttempt 下单渠道尝试及查询凭据
CREATE TABLE payment_attempts (
  id BINARY(16) PRIMARY KEY,
  order_id BINARY(16) NOT NULL,
  merchant_id BINARY(16) NOT NULL,
  request_key VARBINARY(128) NOT NULL,
  state VARCHAR(96) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  UNIQUE(merchant_id,request_key),
  FOREIGN KEY(order_id) REFERENCES orders(id),
  FOREIGN KEY(merchant_id) REFERENCES payment_channels(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model commerce PaymentEvent 签名校验后回调去重
CREATE TABLE payment_events (
  merchant_id BINARY(16) NOT NULL,
  event_id VARBINARY(128) NOT NULL,
  digest BINARY(32) NOT NULL,
  accepted_at DATETIME(6) NOT NULL,
  PRIMARY KEY(merchant_id,event_id),
  FOREIGN KEY(merchant_id) REFERENCES payment_channels(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model commerce Payment 渠道交易凭证
CREATE TABLE payments (
  id BINARY(16) PRIMARY KEY,
  order_id BINARY(16) NOT NULL,
  merchant_id BINARY(16) NOT NULL,
  transaction_id VARBINARY(128) NOT NULL,
  amount_minor BIGINT UNSIGNED NOT NULL,
  currency CHAR(3) NOT NULL,
  state VARCHAR(24) NOT NULL,
  UNIQUE(merchant_id,transaction_id),
  FOREIGN KEY(order_id) REFERENCES orders(id),
  FOREIGN KEY(merchant_id) REFERENCES payment_channels(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model commerce Refund 原交易的部分或全额退款
CREATE TABLE refunds (
  id BINARY(16) PRIMARY KEY,
  payment_id BINARY(16) NOT NULL,
  request_key VARBINARY(128) NOT NULL,
  amount_minor BIGINT UNSIGNED NOT NULL,
  reason VARCHAR(253) NOT NULL,
  state VARCHAR(96) NOT NULL,
  channel_ref VARBINARY(128),
  created_at DATETIME(6) NOT NULL,
  UNIQUE(payment_id,request_key),
  CHECK(amount_minor>0),
  FOREIGN KEY(payment_id) REFERENCES payments(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model commerce Contract 合同期限和首购明细
CREATE TABLE contracts (
  id BINARY(16) PRIMARY KEY,
  project_id BINARY(16) NOT NULL,
  original_item BINARY(16) NOT NULL UNIQUE,
  plan_version BINARY(16) NOT NULL,
  valid_until DATETIME(6),
  state VARCHAR(24) NOT NULL,
  UNIQUE(project_id,id,plan_version),
  FOREIGN KEY(project_id,original_item,plan_version) REFERENCES order_items(project_id,id,plan_version),
  UNIQUE(id,project_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model commerce ContractChange 续费升级和重置履约历史
CREATE TABLE contract_changes (
  id BINARY(16) PRIMARY KEY,
  contract_id BINARY(16) NOT NULL,
  item_id BINARY(16) NOT NULL,
  action_key VARCHAR(96) NOT NULL,
  effective_at DATETIME(6) NOT NULL,
  before_digest BINARY(32) NOT NULL,
  after_digest BINARY(32) NOT NULL,
  project_id BINARY(16) NOT NULL,
  UNIQUE(item_id),
  FOREIGN KEY(contract_id) REFERENCES contracts(id),
  FOREIGN KEY(item_id) REFERENCES order_items(id),
  FOREIGN KEY(contract_id,project_id) REFERENCES contracts(id,project_id),
  FOREIGN KEY(item_id,project_id) REFERENCES order_items(id,project_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model commerce Entitlement 按明细激活的项目权益
CREATE TABLE entitlements (
  id BINARY(16) PRIMARY KEY,
  project_id BINARY(16) NOT NULL,
  contract_id BINARY(16) NOT NULL,
  plan_version BINARY(16) NOT NULL,
  line_no INT UNSIGNED NOT NULL,
  kind VARCHAR(24) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  state VARCHAR(24) NOT NULL,
  UNIQUE(contract_id,line_no),
  UNIQUE(project_id,id),
  UNIQUE(project_id,id,kind),
  FOREIGN KEY(project_id,contract_id,plan_version) REFERENCES contracts(project_id,id,plan_version),
  FOREIGN KEY(plan_version,line_no,kind) REFERENCES plan_items(plan_version,line_no,kind),
  UNIQUE(id,project_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model commerce RenewalMandate 客户授权的自动续费约定
CREATE TABLE renewal_mandates (
  id BINARY(16) PRIMARY KEY,
  contract_id BINARY(16) NOT NULL,
  payment_ref VARBINARY(512) NOT NULL,
  max_minor BIGINT UNSIGNED NOT NULL,
  currency CHAR(3) NOT NULL,
  next_due_at DATETIME(6) NOT NULL,
  revoked_at DATETIME(6),
  KEY(contract_id,next_due_at),
  FOREIGN KEY(contract_id) REFERENCES contracts(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model ledger LedgerAccount 按组织币种和用途隔离的会计科目
CREATE TABLE ledger_accounts (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  currency CHAR(3) NOT NULL,
  account_key VARCHAR(96) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  UNIQUE(org_id,currency,account_key),
  UNIQUE(org_id,currency,id),
  FOREIGN KEY(org_id) REFERENCES organizations(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model ledger JournalEntry 一次不可变的业务记账事务
CREATE TABLE journal_entries (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  reason VARCHAR(32) NOT NULL,
  source_key VARBINARY(160) NOT NULL,
  currency CHAR(3) NOT NULL,
  posted_at DATETIME(6) NOT NULL,
  UNIQUE(org_id,reason,source_key),
  FOREIGN KEY(org_id) REFERENCES organizations(id),
  UNIQUE(org_id,currency,id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model ledger Posting 带正负号的复式分录
CREATE TABLE postings (
  entry_id BINARY(16) NOT NULL,
  line_no INT UNSIGNED NOT NULL,
  account_id BINARY(16) NOT NULL,
  amount_minor BIGINT NOT NULL CHECK(amount_minor<>0),
  org_id BINARY(16) NOT NULL,
  currency CHAR(3) NOT NULL,
  PRIMARY KEY(entry_id,line_no),
  FOREIGN KEY(entry_id) REFERENCES journal_entries(id),
  FOREIGN KEY(org_id,currency,entry_id) REFERENCES journal_entries(org_id,currency,id),
  FOREIGN KEY(org_id,currency,account_id) REFERENCES ledger_accounts(org_id,currency,id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model ledger BalanceHold 结账或提现前冻结金额
CREATE TABLE balance_holds (
  id BINARY(16) PRIMARY KEY,
  account_id BINARY(16) NOT NULL,
  reason VARCHAR(96) NOT NULL,
  source_key VARBINARY(128) NOT NULL,
  amount_minor BIGINT UNSIGNED NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  state VARCHAR(96) NOT NULL,
  UNIQUE(account_id,reason,source_key),
  CHECK(amount_minor>0),
  FOREIGN KEY(account_id) REFERENCES ledger_accounts(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model ledger Invoice 组织周期结算单
CREATE TABLE invoices (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  currency CHAR(3) NOT NULL,
  period_start DATETIME(6) NOT NULL,
  period_end DATETIME(6) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  amount_minor BIGINT NOT NULL,
  state VARCHAR(96) NOT NULL,
  issued_at DATETIME(6),
  UNIQUE(org_id,currency,period_start,period_end,revision),
  CHECK(period_end>period_start),
  FOREIGN KEY(org_id) REFERENCES organizations(id),
  UNIQUE(id,org_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model ledger InvoiceLine 分项目和计量项列示的账单行
CREATE TABLE invoice_lines (
  id BINARY(16) PRIMARY KEY,
  invoice_id BINARY(16) NOT NULL,
  project_id BINARY(16) NOT NULL,
  source_key VARBINARY(128) NOT NULL,
  quantity BIGINT UNSIGNED NOT NULL,
  amount_minor BIGINT NOT NULL,
  rate_snapshot JSON NOT NULL,
  org_id BINARY(16) NOT NULL,
  UNIQUE(invoice_id,source_key),
  FOREIGN KEY(invoice_id) REFERENCES invoices(id),
  FOREIGN KEY(project_id) REFERENCES projects(id),
  FOREIGN KEY(invoice_id,org_id) REFERENCES invoices(id,org_id),
  FOREIGN KEY(project_id,org_id) REFERENCES projects(id,org_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model ledger Reconciliation 渠道对账及偏差处置
CREATE TABLE reconciliations (
  id BINARY(16) PRIMARY KEY,
  merchant_id BINARY(16) NOT NULL,
  business_day DATE NOT NULL,
  currency CHAR(3) NOT NULL,
  reported_minor BIGINT NOT NULL,
  booked_minor BIGINT NOT NULL,
  state VARCHAR(96) NOT NULL,
  evidence_ref VARBINARY(512) NOT NULL,
  UNIQUE(merchant_id,business_day,currency),
  FOREIGN KEY(merchant_id) REFERENCES payment_channels(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model growth Campaign 适用条件和活动时间
CREATE TABLE campaigns (
  id BINARY(16) PRIMARY KEY,
  name VARCHAR(96) NOT NULL,
  kind VARCHAR(96) NOT NULL,
  starts_at DATETIME(6) NOT NULL,
  ends_at DATETIME(6) NOT NULL,
  conditions JSON NOT NULL,
  CHECK(ends_at>starts_at)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model growth CouponCode 优惠码及核销计数
CREATE TABLE coupon_codes (
  id BINARY(16) PRIMARY KEY,
  campaign_id BINARY(16) NOT NULL,
  code_digest BINARY(32) NOT NULL,
  max_uses BIGINT UNSIGNED NOT NULL,
  uses BIGINT UNSIGNED NOT NULL,
  discount JSON NOT NULL,
  UNIQUE(code_digest),
  CHECK(uses<=max_uses),
  FOREIGN KEY(campaign_id) REFERENCES campaigns(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model growth CouponUse 订单折扣锁定记录
CREATE TABLE coupon_uses (
  id BINARY(16) PRIMARY KEY,
  coupon_id BINARY(16) NOT NULL,
  order_id BINARY(16) NOT NULL,
  amount_minor BIGINT UNSIGNED NOT NULL,
  state VARCHAR(96) NOT NULL,
  UNIQUE(coupon_id,order_id),
  FOREIGN KEY(coupon_id) REFERENCES coupon_codes(id),
  FOREIGN KEY(order_id) REFERENCES orders(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model growth GiftTemplate 通用套餐或随机奖励模板
CREATE TABLE gift_templates (
  id BINARY(16) PRIMARY KEY,
  campaign_id BINARY(16) NOT NULL,
  kind VARCHAR(96) NOT NULL,
  rewards JSON NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  CHECK(kind IN ('general','plan','random')),
  FOREIGN KEY(campaign_id) REFERENCES campaigns(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model growth GiftBatch 礼品码发行批次
CREATE TABLE gift_batches (
  id BINARY(16) PRIMARY KEY,
  template_id BINARY(16) NOT NULL,
  request_key VARBINARY(128) NOT NULL,
  quantity BIGINT UNSIGNED NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  UNIQUE(template_id,request_key),
  FOREIGN KEY(template_id) REFERENCES gift_templates(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model growth GiftCode 单次礼品码摘要
CREATE TABLE gift_codes (
  id BINARY(16) PRIMARY KEY,
  batch_id BINARY(16) NOT NULL,
  code_digest BINARY(32) NOT NULL,
  state VARCHAR(96) NOT NULL,
  UNIQUE(code_digest),
  FOREIGN KEY(batch_id) REFERENCES gift_batches(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model growth Redemption 实领权益和不可重抽结果
CREATE TABLE redemptions (
  id BINARY(16) PRIMARY KEY,
  code_id BINARY(16) NOT NULL,
  org_id BINARY(16) NOT NULL,
  reward_snapshot JSON NOT NULL,
  redeemed_at DATETIME(6) NOT NULL,
  UNIQUE(code_id),
  FOREIGN KEY(code_id) REFERENCES gift_codes(id),
  FOREIGN KEY(org_id) REFERENCES organizations(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model growth ReferralCode 推广码和访问统计
CREATE TABLE referral_codes (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  code_digest BINARY(32) NOT NULL,
  visit_count BIGINT UNSIGNED NOT NULL,
  expires_at DATETIME(6),
  UNIQUE(code_digest),
  FOREIGN KEY(org_id) REFERENCES organizations(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model growth Referral 邀请来源归因
CREATE TABLE referrals (
  id BINARY(16) PRIMARY KEY,
  code_id BINARY(16) NOT NULL,
  invited_org_id BINARY(16) NOT NULL,
  accepted_at DATETIME(6) NOT NULL,
  UNIQUE(invited_org_id),
  FOREIGN KEY(code_id) REFERENCES referral_codes(id),
  FOREIGN KEY(invited_org_id) REFERENCES organizations(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model growth Commission 多级佣金与冲回依据
CREATE TABLE commissions (
  id BINARY(16) PRIMARY KEY,
  order_id BINARY(16) NOT NULL,
  beneficiary_id BINARY(16) NOT NULL,
  level_no INT UNSIGNED NOT NULL,
  amount_minor BIGINT UNSIGNED NOT NULL,
  currency CHAR(3) NOT NULL,
  state VARCHAR(96) NOT NULL,
  settle_after DATETIME(6) NOT NULL,
  UNIQUE(order_id,beneficiary_id,level_no),
  CHECK(level_no BETWEEN 1 AND 3),
  FOREIGN KEY(order_id) REFERENCES orders(id),
  FOREIGN KEY(beneficiary_id) REFERENCES organizations(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model growth PayoutRequest 佣金提现审核及转出
CREATE TABLE payout_requests (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  request_key VARBINARY(128) NOT NULL,
  amount_minor BIGINT UNSIGNED NOT NULL,
  currency CHAR(3) NOT NULL,
  beneficiary_ref VARBINARY(512) NOT NULL,
  state VARCHAR(96) NOT NULL,
  reviewed_by BINARY(16),
  UNIQUE(org_id,request_key),
  CHECK(amount_minor>0),
  FOREIGN KEY(org_id) REFERENCES organizations(id),
  FOREIGN KEY(reviewed_by) REFERENCES identities(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy ProxyService 平台协议线路和最少副本数
CREATE TABLE proxy_services (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  name VARCHAR(96) NOT NULL,
  protocol VARCHAR(32) NOT NULL,
  template_ref VARBINARY(512) NOT NULL,
  min_ready INT UNSIGNED NOT NULL,
  UNIQUE (org_id,name),
  link_transport VARCHAR(16) NOT NULL,
  security_mode VARCHAR(16) NOT NULL,
  flow_key VARCHAR(32) NOT NULL DEFAULT '',
  client_options JSON NOT NULL DEFAULT '{}',
  CHECK(min_ready>0),
  CHECK((protocol IN ('http','socks5') AND link_transport='tcp' AND security_mode IN ('tls','none')) OR (protocol IN ('vless','vmess','trojan') AND link_transport IN ('tcp','ws','grpc','http','httpupgrade') AND security_mode IN ('tls','none')) OR (protocol='vless' AND link_transport='tcp' AND security_mode='reality') OR (protocol IN ('hysteria','hysteria2','tuic') AND link_transport='quic' AND security_mode='tls') OR (protocol IN ('anytls','naive') AND link_transport='tcp' AND security_mode='tls') OR (protocol IN ('shadowsocks','mieru') AND link_transport IN ('tcp','udp') AND security_mode='native')),
  CHECK(flow_key='' OR (protocol='vless' AND link_transport='tcp' AND security_mode IN ('tls','reality') AND flow_key='xtls-rprx-vision'))
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy ProxyEndpoint 客户可见地址与发布版本
CREATE TABLE proxy_endpoints (
  id BINARY(16) PRIMARY KEY,
  service_id BINARY(16) NOT NULL,
  host VARCHAR(253) NOT NULL,
  port SMALLINT UNSIGNED NOT NULL,
  transport VARCHAR(8) NOT NULL,
  tls_ref VARBINARY(512),
  catalog_revision BIGINT UNSIGNED NOT NULL,
  CHECK(transport IN ('tcp','udp')),
  published_revision BIGINT UNSIGNED,
  UNIQUE (service_id,host,port,transport),
  FOREIGN KEY (service_id) REFERENCES proxy_services(id),
  CHECK(port>0)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy ProxyRealm 共享监听的账号命名空间
CREATE TABLE proxy_realms (
  id BINARY(16) PRIMARY KEY,
  name VARCHAR(96) NOT NULL,
  allowed_protocols JSON NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  UNIQUE(name)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy EndpointRealm 入口和认证域绑定
CREATE TABLE endpoint_realms (
  id BINARY(16) PRIMARY KEY,
  endpoint_id BINARY(16) NOT NULL,
  realm_id BINARY(16) NOT NULL,
  UNIQUE(endpoint_id),
  FOREIGN KEY(endpoint_id) REFERENCES proxy_endpoints(id),
  FOREIGN KEY(realm_id) REFERENCES proxy_realms(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy ProxyGroup 套餐授权的线路集合
CREATE TABLE proxy_groups (
  id BINARY(16) PRIMARY KEY,
  name VARCHAR(96) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  region VARCHAR(96) NOT NULL,
  UNIQUE(name,region)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy ProxyGroupMember 线路组的可分配入口
CREATE TABLE proxy_group_members (
  id BINARY(16) PRIMARY KEY,
  group_id BINARY(16) NOT NULL,
  endpoint_id BINARY(16) NOT NULL,
  UNIQUE(group_id,endpoint_id),
  FOREIGN KEY(group_id) REFERENCES proxy_groups(id),
  FOREIGN KEY(endpoint_id) REFERENCES proxy_endpoints(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy ProxyGroupRight 项目权益与线路组的授权
CREATE TABLE proxy_group_rights (
  id BINARY(16) PRIMARY KEY,
  entitlement_id BINARY(16) NOT NULL,
  group_id BINARY(16) NOT NULL,
  valid_until DATETIME(6) NOT NULL,
  UNIQUE(entitlement_id,group_id),
  FOREIGN KEY(entitlement_id) REFERENCES entitlements(id),
  FOREIGN KEY(group_id) REFERENCES proxy_groups(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy SubscriptionTemplate 客户端格式及渲染模板版本
CREATE TABLE subscription_templates (
  id BINARY(16) PRIMARY KEY,
  format_key VARCHAR(96) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  template_ref VARBINARY(512) NOT NULL,
  tested_build VARCHAR(96) NOT NULL,
  UNIQUE(format_key,revision)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy ProxyPrincipal 订阅身份或正向代理子账号
CREATE TABLE proxy_principals (
  id BINARY(16) PRIMARY KEY,
  project_id BINARY(16) NOT NULL,
  entitlement_id BINARY(16) NOT NULL,
  kind VARCHAR(24) NOT NULL CHECK(kind IN ('subscription','forward')),
  realm_id BINARY(16) NOT NULL,
  login_key VARBINARY(96),
  policy JSON NOT NULL,
  label VARCHAR(256) NOT NULL DEFAULT '',
  format_key VARCHAR(32) NOT NULL DEFAULT 'sing-box',
  UNIQUE(realm_id,login_key),
  UNIQUE(project_id,entitlement_id,id),
  CHECK((kind='forward' AND login_key IS NOT NULL AND LENGTH(login_key)>0) OR
        (kind='subscription' AND login_key IS NULL)),
  CHECK(format_key='sing-box'),
  FOREIGN KEY(project_id,entitlement_id,kind) REFERENCES entitlements(project_id,id,kind),
  FOREIGN KEY(realm_id) REFERENCES proxy_realms(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy SubscriptionToken 订阅下载令牌的摘要与时限
CREATE TABLE subscription_tokens (
  digest BINARY(32) PRIMARY KEY,
  principal_id BINARY(16) NOT NULL,
  project_id BINARY(16) NOT NULL,
  entitlement_id BINARY(16) NOT NULL,
  kind VARCHAR(24) NOT NULL DEFAULT 'subscription' CHECK(kind='subscription'),
  expires_at DATETIME(6) NOT NULL,
  revoked_at DATETIME(6),
  active_slot TINYINT AS (IF(revoked_at IS NULL,1,NULL)) STORED,
  UNIQUE(principal_id,active_slot),
  FOREIGN KEY(principal_id) REFERENCES proxy_principals(id),
  FOREIGN KEY(project_id,entitlement_id,kind) REFERENCES entitlements(project_id,id,kind)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy CredentialVersion 认证材料版本及撤销状态
CREATE TABLE credential_versions (
  credential_id BINARY(16) NOT NULL,
  generation BIGINT UNSIGNED NOT NULL,
  principal_id BINARY(16) NOT NULL,
  material_ref VARBINARY(512) NOT NULL,
  valid_until DATETIME(6) NOT NULL,
  revoked_at DATETIME(6),
  PRIMARY KEY(credential_id,generation),
  UNIQUE(principal_id,credential_id,generation),
  FOREIGN KEY(principal_id) REFERENCES proxy_principals(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy EndpointAccess 编译后按入口生效的授权
CREATE TABLE endpoint_access (
  principal_id BINARY(16) NOT NULL,
  endpoint_id BINARY(16) NOT NULL,
  access_revision BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY(principal_id,endpoint_id),
  FOREIGN KEY(principal_id) REFERENCES proxy_principals(id),
  FOREIGN KEY(endpoint_id) REFERENCES proxy_endpoints(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy ProxyPolicy 主体来源目的地及并发速率约束
CREATE TABLE proxy_policies (
  id BINARY(16) PRIMARY KEY,
  principal_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  protocols JSON NOT NULL,
  sources JSON NOT NULL,
  destinations JSON NOT NULL,
  max_sessions INT UNSIGNED NOT NULL,
  rate_bps BIGINT UNSIGNED NOT NULL,
  UNIQUE(principal_id,revision),
  FOREIGN KEY(principal_id) REFERENCES proxy_principals(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy EgressPool 按地区及共享方式管理出口
CREATE TABLE egress_pools (
  id BINARY(16) PRIMARY KEY,
  region VARCHAR(96) NOT NULL,
  name VARCHAR(96) NOT NULL,
  exclusive_ip BOOLEAN NOT NULL,
  UNIQUE(region,name)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy AccessRevocation 持久化最小拒绝水位
CREATE TABLE access_revocations (
  id BINARY(16) PRIMARY KEY,
  credential_id BINARY(16) NOT NULL,
  through_generation BIGINT UNSIGNED NOT NULL,
  force_close BOOLEAN NOT NULL,
  deadline DATETIME(6) NOT NULL,
  created_at DATETIME(6) NOT NULL,
  UNIQUE(credential_id,through_generation),
  FOREIGN KEY(credential_id,through_generation) REFERENCES credential_versions(credential_id,generation)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn CDNSite 客户站点与生效配置
CREATE TABLE cdn_sites (
  id BINARY(16) PRIMARY KEY,
  project_id BINARY(16) NOT NULL,
  entitlement_id BINARY(16) NOT NULL,
  kind VARCHAR(24) NOT NULL DEFAULT 'cdn' CHECK(kind='cdn'),
  revision BIGINT UNSIGNED NOT NULL,
  config_ref VARBINARY(512) NOT NULL,
  label VARCHAR(256) NOT NULL DEFAULT '',
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  UNIQUE(project_id,id),
  FOREIGN KEY(project_id,entitlement_id,kind) REFERENCES entitlements(project_id,id,kind),
  UNIQUE(id,project_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn DomainClaim 规范化域名唯一认领
CREATE TABLE domain_claims (
  id BINARY(16) PRIMARY KEY,
  site_id BINARY(16) NOT NULL,
  canonical_name VARBINARY(253) NOT NULL,
  challenge_digest BINARY(32) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  verified_at DATETIME(6),
  released_at DATETIME(6),
  live_slot TINYINT AS (IF(released_at IS NULL,1,NULL)) STORED,
  UNIQUE(canonical_name,live_slot),
  FOREIGN KEY(site_id) REFERENCES cdn_sites(id),
  CHECK(OCTET_LENGTH(canonical_name)>0)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn DNSConnection 受限区域的 DNS 授权
CREATE TABLE dns_connections (
  id BINARY(16) PRIMARY KEY,
  project_id BINARY(16) NOT NULL,
  zone VARCHAR(253) NOT NULL,
  provider VARCHAR(96) NOT NULL,
  credential_ref VARBINARY(512) NOT NULL,
  state VARCHAR(96) NOT NULL,
  UNIQUE(project_id,zone,provider),
  FOREIGN KEY(project_id) REFERENCES projects(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn DNSChange 可逆的记录变更及原值
CREATE TABLE dns_changes (
  id BINARY(16) PRIMARY KEY,
  connection_id BINARY(16) NOT NULL,
  claim_id BINARY(16) NOT NULL,
  request_key VARBINARY(128) NOT NULL,
  request_digest BINARY(32) NOT NULL,
  record_name VARCHAR(255) NOT NULL,
  record_type VARCHAR(8) NOT NULL,
  ttl INT UNSIGNED NOT NULL,
  lease_until DATETIME(6),
  attempt BIGINT UNSIGNED NOT NULL DEFAULT 1,
  before_value JSON NOT NULL,
  after_value JSON NOT NULL,
  state VARCHAR(96) NOT NULL,
  UNIQUE(connection_id,request_key),
  FOREIGN KEY(connection_id) REFERENCES dns_connections(id),
  FOREIGN KEY(claim_id) REFERENCES domain_claims(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn SiteVersion 每次发布的站点不可变配置
CREATE TABLE site_versions (
  id BINARY(16) PRIMARY KEY,
  site_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  base_rev BIGINT UNSIGNED NOT NULL,
  digest BINARY(32) NOT NULL,
  config_ref VARBINARY(512) NOT NULL,
  state VARCHAR(96) NOT NULL,
  UNIQUE(site_id,revision),
  CHECK(revision>base_rev),
  FOREIGN KEY(site_id) REFERENCES cdn_sites(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn Origin 版本化的源站目标和健康探测
CREATE TABLE origins (
  id BINARY(16) PRIMARY KEY,
  version_id BINARY(16) NOT NULL,
  scheme VARCHAR(96) NOT NULL,
  host VARCHAR(253) NOT NULL,
  port SMALLINT UNSIGNED NOT NULL,
  host_header VARCHAR(253) NOT NULL,
  tls_name VARCHAR(253),
  weight INT UNSIGNED NOT NULL,
  probe_path VARCHAR(253) NOT NULL,
  CHECK(scheme IN ('http','https')),
  CHECK(port>0),
  FOREIGN KEY(version_id) REFERENCES site_versions(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn SiteRule 有序缓存重写路由和访问规则
CREATE TABLE site_rules (
  id BINARY(16) PRIMARY KEY,
  version_id BINARY(16) NOT NULL,
  kind VARCHAR(96) NOT NULL,
  priority INT UNSIGNED NOT NULL,
  conditions JSON NOT NULL,
  action JSON NOT NULL,
  UNIQUE(version_id,kind,priority),
  FOREIGN KEY(version_id) REFERENCES site_versions(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn WAFPolicy 平台防护基线或项目策略
CREATE TABLE waf_policies (
  id BINARY(16) PRIMARY KEY,
  project_id BINARY(16),
  name VARCHAR(96) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  mode_key VARCHAR(96) NOT NULL,
  rules JSON NOT NULL,
  KEY(project_id,name,revision),
  FOREIGN KEY(project_id) REFERENCES projects(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn WAFBinding 站点版本实际应用的策略
CREATE TABLE waf_bindings (
  id BINARY(16) PRIMARY KEY,
  version_id BINARY(16) NOT NULL,
  policy_id BINARY(16) NOT NULL,
  priority INT UNSIGNED NOT NULL,
  mode_key VARCHAR(16) NOT NULL DEFAULT 'enforce',
  CHECK(mode_key IN ('enforce','observe')),
  UNIQUE(version_id,priority),
  FOREIGN KEY(version_id) REFERENCES site_versions(id),
  FOREIGN KEY(policy_id) REFERENCES waf_policies(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn Certificate 受控私钥引用和证书链
CREATE TABLE certificates (
  id BINARY(16) PRIMARY KEY,
  project_id BINARY(16),
  fingerprint BINARY(32) NOT NULL,
  label VARCHAR(256) NOT NULL DEFAULT '',
  chain_ref VARBINARY(512) NOT NULL,
  private_key_ref VARBINARY(512) NOT NULL,
  not_before DATETIME(6) NOT NULL,
  not_after DATETIME(6) NOT NULL,
  UNIQUE(fingerprint),
  KEY(project_id,fingerprint),
  CHECK(not_before<not_after),
  FOREIGN KEY(project_id) REFERENCES projects(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn CertificateMaterial 平台签发证书的加密链与私钥
CREATE TABLE certificate_materials (
  certificate_id BINARY(16) PRIMARY KEY,
  chain_ref MEDIUMBLOB NOT NULL,
  private_key_ref MEDIUMBLOB NOT NULL,
  created_at DATETIME(6) NOT NULL,
  FOREIGN KEY(certificate_id) REFERENCES certificates(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn CertificateBinding 站点域名的有效证书
CREATE TABLE certificate_bindings (
  id BINARY(16) PRIMARY KEY,
  claim_id BINARY(16) NOT NULL,
  certificate_id BINARY(16) NOT NULL,
  activated_at DATETIME(6) NOT NULL,
  retired_at DATETIME(6),
  live_slot TINYINT AS (IF(retired_at IS NULL,1,NULL)) STORED,
  UNIQUE(claim_id,live_slot),
  FOREIGN KEY(claim_id) REFERENCES domain_claims(id),
  FOREIGN KEY(certificate_id) REFERENCES certificates(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn ACMEOrder 证书申请与续期去重
CREATE TABLE acme_orders (
  id BINARY(16) PRIMARY KEY,
  claim_id BINARY(16) NOT NULL,
  account_ref VARBINARY(512) NOT NULL,
  connection_id BINARY(16) NOT NULL,
  challenge_type VARCHAR(96) NOT NULL,
  challenge_value VARBINARY(128),
  request_key VARBINARY(128) NOT NULL,
  state VARCHAR(96) NOT NULL,
  retry_at DATETIME(6),
  certificate_id BINARY(16),
  lease_id BINARY(16),
  delivery_pending BOOLEAN NOT NULL DEFAULT FALSE,
  live_slot TINYINT AS (IF(state IN ('pending','validating','retry'),1,NULL)) STORED,
  UNIQUE(claim_id,live_slot),
  KEY(state,retry_at),
  UNIQUE(claim_id,request_key),
  FOREIGN KEY(claim_id) REFERENCES domain_claims(id),
  FOREIGN KEY(certificate_id) REFERENCES certificates(id),
  FOREIGN KEY(connection_id) REFERENCES dns_connections(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model metering QuotaPool 项目内同单位额度共享边界
CREATE TABLE quota_pools (
  id BINARY(16) PRIMARY KEY,
  project_id BINARY(16) NOT NULL,
  metric VARCHAR(96) NOT NULL,
  unit_key VARCHAR(96) NOT NULL,
  policy_digest BINARY(32) NOT NULL,
  UNIQUE(project_id,id,metric),
  FOREIGN KEY(project_id) REFERENCES projects(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model metering QuotaPeriod 限额已用及未结清分配量
CREATE TABLE quota_periods (
  id BINARY(16) PRIMARY KEY,
  pool_id BINARY(16) NOT NULL,
  project_id BINARY(16) NOT NULL,
  metric VARCHAR(32) NOT NULL,
  start_at DATETIME(6) NOT NULL,
  end_at DATETIME(6) NOT NULL,
  ceiling BIGINT UNSIGNED NOT NULL,
  outstanding BIGINT UNSIGNED NOT NULL,
  consumed BIGINT UNSIGNED NOT NULL,
  CHECK(end_at>start_at),
  CHECK(outstanding+consumed<=ceiling),
  UNIQUE(pool_id,start_at),
  UNIQUE(project_id,id),
  FOREIGN KEY(project_id) REFERENCES projects(id),
  FOREIGN KEY(project_id,pool_id,metric) REFERENCES quota_pools(project_id,id,metric),
  UNIQUE(project_id,id,metric)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model metering QuotaMember 允许扣减本账期的权益
CREATE TABLE quota_members (
  project_id BINARY(16) NOT NULL,
  entitlement_id BINARY(16) NOT NULL,
  period_id BINARY(16) NOT NULL,
  PRIMARY KEY(project_id,entitlement_id,period_id),
  FOREIGN KEY(project_id,entitlement_id) REFERENCES entitlements(project_id,id),
  FOREIGN KEY(project_id,period_id) REFERENCES quota_periods(project_id,id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model metering RateWindow 倍率及跨账期规则
CREATE TABLE rate_windows (
  id BINARY(16) PRIMARY KEY,
  pool_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  starts_at DATETIME(6) NOT NULL,
  ends_at DATETIME(6) NOT NULL,
  numerator BIGINT UNSIGNED NOT NULL,
  denominator BIGINT UNSIGNED NOT NULL,
  UNIQUE(pool_id,revision,starts_at),
  CHECK(denominator>0 AND ends_at>starts_at),
  FOREIGN KEY(pool_id) REFERENCES quota_pools(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model metering QuotaReset 到期重置和人工更正凭据
CREATE TABLE quota_resets (
  id BINARY(16) PRIMARY KEY,
  period_id BINARY(16) NOT NULL,
  reason VARCHAR(96) NOT NULL,
  source_key VARBINARY(128) NOT NULL,
  replacement_id BINARY(16) NOT NULL,
  created_at DATETIME(6) NOT NULL,
  UNIQUE(period_id,source_key),
  CHECK(period_id<>replacement_id),
  FOREIGN KEY(period_id) REFERENCES quota_periods(id),
  FOREIGN KEY(replacement_id) REFERENCES quota_periods(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet Machine 运营设备和会话代次
CREATE TABLE machines (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  name VARCHAR(96) NOT NULL,
  fault_domain VARCHAR(96) NOT NULL,
  lifecycle VARCHAR(24) NOT NULL,
  session_epoch BIGINT UNSIGNED NOT NULL DEFAULT 0,
  auth_epoch BIGINT UNSIGNED NOT NULL DEFAULT 0,
  capabilities JSON NOT NULL,
  UNIQUE (org_id,name),
  KEY (org_id,fault_domain,lifecycle),
  UNIQUE(org_id,id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn CDNPlacement 站点到 CDN 机器的显式放置及发布参数
CREATE TABLE cdn_placements (
  id BINARY(16) PRIMARY KEY,
  site_id BINARY(16) NOT NULL,
  machine_id BINARY(16) NOT NULL,
  certificate_sha256 BINARY(32) NOT NULL,
  cache_namespace BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  public_cache_ttl_seconds INT UNSIGNED NOT NULL DEFAULT 0,
  denied_paths JSON NOT NULL,
  created_at DATETIME(6) NOT NULL,
  updated_at DATETIME(6) NOT NULL,
  UNIQUE(site_id,machine_id),
  KEY(machine_id,site_id),
  CHECK(revision>0),
  CHECK(public_cache_ttl_seconds<=3600),
  FOREIGN KEY(site_id) REFERENCES cdn_sites(id),
  FOREIGN KEY(machine_id) REFERENCES machines(id),
  FOREIGN KEY(certificate_sha256) REFERENCES certificates(fingerprint)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet MachineCredential 设备证书与撤销记录
CREATE TABLE machine_credentials (
  cert_digest BINARY(32) PRIMARY KEY,
  machine_id BINARY(16) NOT NULL,
  public_key_digest BINARY(32) NOT NULL,
  leaf_der VARBINARY(2048) NOT NULL,
  request_id BINARY(16) NOT NULL UNIQUE,
  request_digest BINARY(32) NOT NULL,
  parent_digest BINARY(32) UNIQUE,
  auth_epoch BIGINT UNSIGNED NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  revoked_at DATETIME(6),
  KEY (machine_id,expires_at),
  FOREIGN KEY (machine_id) REFERENCES machines(id),
  UNIQUE(machine_id,cert_digest)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet Enrollment 一次性注册及幂等恢复申请
CREATE TABLE enrollments (
  token_digest BINARY(32) PRIMARY KEY,
  machine_id BINARY(16) NOT NULL,
  request_id BINARY(16) UNIQUE,
  request_digest BINARY(32),
  expires_at DATETIME(6) NOT NULL,
  certificate_ref VARBINARY(512),
  consumed_at DATETIME(6),
  FOREIGN KEY (machine_id) REFERENCES machines(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet MachineSession 唯一有效的设备控制流
CREATE TABLE machine_sessions (
  machine_id BINARY(16) PRIMARY KEY,
  session_id BINARY(16) NOT NULL UNIQUE,
  epoch BIGINT UNSIGNED NOT NULL,
  owner_api BINARY(16) NOT NULL,
  cert_digest BINARY(32) NOT NULL,
  lease_until DATETIME(6) NOT NULL,
  FOREIGN KEY (machine_id) REFERENCES machines(id),
  KEY (owner_api,lease_until),
  FOREIGN KEY(machine_id,cert_digest) REFERENCES machine_credentials(machine_id,cert_digest)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet MachinePool 平台资源池及放置约束
CREATE TABLE machine_pools (
  id BINARY(16) PRIMARY KEY,
  name VARCHAR(96) NOT NULL,
  region VARCHAR(96) NOT NULL,
  allowed_modules JSON NOT NULL,
  constraints_json JSON NOT NULL,
  UNIQUE(name,region)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet PoolMember 机器与资源池关系
CREATE TABLE pool_members (
  id BINARY(16) PRIMARY KEY,
  machine_id BINARY(16) NOT NULL,
  pool_id BINARY(16) NOT NULL,
  drain BOOLEAN NOT NULL,
  weight INT UNSIGNED NOT NULL,
  UNIQUE(machine_id,pool_id),
  FOREIGN KEY(machine_id) REFERENCES machines(id),
  FOREIGN KEY(pool_id) REFERENCES machine_pools(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet CapacitySample 机器资源和负载采样
CREATE TABLE capacity_samples (
  id BINARY(16) PRIMARY KEY,
  machine_id BINARY(16) NOT NULL,
  sampled_at DATETIME(6) NOT NULL,
  cpu_millis BIGINT UNSIGNED NOT NULL,
  ram_bytes BIGINT UNSIGNED NOT NULL,
  disk_bytes BIGINT UNSIGNED NOT NULL,
  open_fds BIGINT UNSIGNED NOT NULL,
  UNIQUE(machine_id,sampled_at),
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet MachineInventory 节点最近一次系统身份和资源上报
CREATE TABLE machine_inventory (
  machine_id BINARY(16) PRIMARY KEY,
  boot_id BINARY(16) NOT NULL,
  sequence BIGINT UNSIGNED NOT NULL,
  agent_version VARCHAR(128) NOT NULL,
  hostname VARCHAR(253) NOT NULL,
  os VARCHAR(64) NOT NULL,
  arch VARCHAR(64) NOT NULL,
  logical_cpus INT UNSIGNED NOT NULL,
  cpu_model VARCHAR(255) NOT NULL,
  memory_total_bytes BIGINT UNSIGNED NOT NULL,
  disk_total_bytes BIGINT UNSIGNED NOT NULL,
  sampled_at DATETIME(6) NOT NULL,
  received_at DATETIME(6) NOT NULL,
  CHECK(sequence>0),
  CHECK(logical_cpus BETWEEN 1 AND 4096),
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet MachineWorkerHealth 节点工作进程最近一次健康探测
CREATE TABLE machine_worker_health (
  machine_id BINARY(16) NOT NULL,
  module SMALLINT UNSIGNED NOT NULL,
  reachable BOOLEAN NOT NULL,
  ready BOOLEAN NOT NULL,
  build_id VARCHAR(128) NOT NULL,
  features JSON NOT NULL,
  active_resource_id BINARY(16),
  active_assignment_id BINARY(16),
  active_revision BIGINT UNSIGNED,
  active_digest BINARY(32),
  reason_code VARCHAR(64) NOT NULL,
  last_probe_unix_ms BIGINT UNSIGNED NOT NULL,
  updated_at DATETIME(6) NOT NULL,
  PRIMARY KEY(machine_id,module),
  CHECK(module IN (2,3,4)),
  CHECK(last_probe_unix_ms>0),
  CHECK(active_revision IS NULL OR active_revision>0),
  CHECK((active_resource_id IS NULL AND active_assignment_id IS NULL AND active_revision IS NULL AND active_digest IS NULL)
    OR (active_resource_id IS NOT NULL AND active_assignment_id IS NOT NULL AND active_revision IS NOT NULL AND active_digest IS NOT NULL)),
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet Assignment 资源到机器的一次副本部署
CREATE TABLE assignments (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  machine_id BINARY(16) NOT NULL,
  module SMALLINT UNSIGNED NOT NULL,
  resource_id BINARY(16) NOT NULL,
  desired_rev BIGINT UNSIGNED NOT NULL,
  active_rev BIGINT UNSIGNED NOT NULL DEFAULT 0,
  active_digest BINARY(32),
  state VARCHAR(24) NOT NULL,
  retired_at DATETIME(6),
  active_slot TINYINT AS (IF(retired_at IS NULL, 1, NULL)) STORED,
  router_slot TINYINT AS (IF(module=2 AND retired_at IS NULL,1,NULL)) STORED,
  UNIQUE (machine_id,module,resource_id,active_slot),
  KEY (org_id,module,resource_id),
  FOREIGN KEY (machine_id) REFERENCES machines(id),
  FOREIGN KEY(org_id,machine_id) REFERENCES machines(org_id,id),
  CHECK(module IN (2,3,4)),
  UNIQUE(machine_id,id),
  UNIQUE(id,module),
  UNIQUE(machine_id,router_slot)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet PortLock 监听地址冲突串行化
CREATE TABLE port_locks (
  machine_id BINARY(16) NOT NULL,
  netns_id BINARY(16) NOT NULL,
  transport VARCHAR(8) NOT NULL,
  port SMALLINT UNSIGNED NOT NULL,
  PRIMARY KEY (machine_id,netns_id,transport,port)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet ListenerClaim 协议端口和地址归属
CREATE TABLE listener_claims (
  id BINARY(16) PRIMARY KEY,
  assignment_id BINARY(16) NOT NULL,
  machine_id BINARY(16) NOT NULL,
  netns_id BINARY(16) NOT NULL,
  transport VARCHAR(8) NOT NULL,
  port SMALLINT UNSIGNED NOT NULL,
  bind_ip VARBINARY(16) NOT NULL,
  v6_only BOOLEAN NOT NULL,
  status VARCHAR(24) NOT NULL,
  KEY (machine_id,netns_id,transport,port),
  FOREIGN KEY (assignment_id) REFERENCES assignments(id),
  FOREIGN KEY(machine_id,assignment_id) REFERENCES assignments(machine_id,id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet Artifact 发布签名摘要及制品定位
CREATE TABLE artifacts (
  id BINARY(16) PRIMARY KEY,
  digest BINARY(32) NOT NULL,
  object_ref VARBINARY(512) NOT NULL,
  signer_ref VARBINARY(512) NOT NULL,
  signature_ref VARBINARY(512) NOT NULL,
  size_bytes BIGINT UNSIGNED NOT NULL,
  created_at DATETIME(6) NOT NULL,
  UNIQUE(digest),
  UNIQUE(id,digest)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet HealthSample 已生效版本与探测结果
CREATE TABLE health_samples (
  id BINARY(16) PRIMARY KEY,
  assignment_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  sampled_at DATETIME(6) NOT NULL,
  ready BOOLEAN NOT NULL,
  reason_code VARCHAR(96) NOT NULL,
  KEY(assignment_id,sampled_at),
  FOREIGN KEY(assignment_id) REFERENCES assignments(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model release Job 请求幂等及最终提交决定
CREATE TABLE jobs (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  client_key VARBINARY(96) NOT NULL,
  request_digest BINARY(32) NOT NULL,
  state VARCHAR(24) NOT NULL,
  decision VARCHAR(16),
  deadline DATETIME(6) NOT NULL,
  decided_at DATETIME(6),
  project_id BINARY(16),
  UNIQUE (org_id,client_key),
  KEY (state,deadline),
  FOREIGN KEY(org_id,project_id) REFERENCES projects(org_id,id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet MachineProbe 只读控制链路探测及回执
CREATE TABLE machine_probes (
  job_id BINARY(16) PRIMARY KEY,
  machine_id BINARY(16) NOT NULL,
  nonce BINARY(32) NOT NULL,
  created_at DATETIME(6) NOT NULL,
  delivered_session_epoch BIGINT UNSIGNED,
  receipt_id BINARY(16) UNIQUE,
  executed_under_epoch BIGINT UNSIGNED,
  received_at DATETIME(6),
  KEY (machine_id,received_at,created_at),
  FOREIGN KEY(job_id) REFERENCES jobs(id),
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model release CoordinatorLease 协调器租约和旧主隔离
CREATE TABLE coordinator_leases (
  scope_id BINARY(16) PRIMARY KEY,
  owner BINARY(16) NOT NULL,
  epoch BIGINT UNSIGNED NOT NULL,
  lease_until DATETIME(6) NOT NULL
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model release OutboxEvent 事务内产生的待投递事件
CREATE TABLE event_outbox (
  event_id BINARY(16) PRIMARY KEY,
  destination VARCHAR(32) NOT NULL,
  aggregate_id BINARY(16) NOT NULL,
  seq BIGINT UNSIGNED NOT NULL,
  event_type VARCHAR(48) NOT NULL,
  payload_ref VARBINARY(512) NOT NULL,
  claimed_by BINARY(16),
  claim_until DATETIME(6),
  due_at DATETIME(6) NOT NULL,
  attempts INT UNSIGNED NOT NULL DEFAULT 0,
  delivered_at DATETIME(6),
  UNIQUE (destination,aggregate_id,seq),
  KEY (destination,delivered_at,due_at)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model release InboxEvent 多副本消费去重
CREATE TABLE event_inbox (
  source_id BINARY(16) NOT NULL,
  event_id BINARY(16) NOT NULL,
  digest BINARY(32) NOT NULL,
  accepted_at DATETIME(6) NOT NULL,
  PRIMARY KEY (source_id,event_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model release AuditEntry 运营和客户操作的脱敏证据
CREATE TABLE platform_audit (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  principal VARBINARY(128) NOT NULL,
  action VARCHAR(64) NOT NULL,
  resource_id BINARY(16) NOT NULL,
  request_id BINARY(16) NOT NULL,
  before_digest BINARY(32),
  after_digest BINARY(32),
  recorded_at DATETIME(6) NOT NULL,
  KEY (org_id,resource_id,recorded_at)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model release ChangeSet 变更计划差异和风险级别
CREATE TABLE change_sets (
  id BINARY(16) PRIMARY KEY,
  kind VARCHAR(96) NOT NULL,
  target_id BINARY(16) NOT NULL,
  base_rev BIGINT UNSIGNED NOT NULL,
  plan_digest BINARY(32) NOT NULL,
  risk VARCHAR(96) NOT NULL,
  author_id BINARY(16) NOT NULL,
  state VARCHAR(96) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  job_id BINARY(16),
  FOREIGN KEY(author_id) REFERENCES identities(id),
  FOREIGN KEY(job_id) REFERENCES jobs(id),
  audience ENUM('customer','staff') NOT NULL DEFAULT 'staff' CHECK(audience='staff'),
  FOREIGN KEY(author_id,audience) REFERENCES identities(id,audience),
  UNIQUE(id,plan_digest)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model release ChangeApproval 绑定差异摘要的变更审批
CREATE TABLE change_approvals (
  id BINARY(16) PRIMARY KEY,
  change_id BINARY(16) NOT NULL,
  reviewer_id BINARY(16) NOT NULL,
  plan_digest BINARY(32) NOT NULL,
  decision VARCHAR(96) NOT NULL,
  decided_at DATETIME(6) NOT NULL,
  UNIQUE(change_id,reviewer_id,plan_digest),
  FOREIGN KEY(change_id) REFERENCES change_sets(id),
  FOREIGN KEY(reviewer_id) REFERENCES identities(id),
  audience ENUM('customer','staff') NOT NULL DEFAULT 'staff' CHECK(audience='staff'),
  FOREIGN KEY(reviewer_id,audience) REFERENCES identities(id,audience),
  FOREIGN KEY(change_id,plan_digest) REFERENCES change_sets(id,plan_digest)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model release IdempotencyKey 按主体动作及范围重放写入响应
CREATE TABLE idempotency_keys (
  id BINARY(16) PRIMARY KEY,
  actor_id BINARY(16) NOT NULL,
  scope_id BINARY(16) NOT NULL,
  action_key VARCHAR(96) NOT NULL,
  client_key VARBINARY(128) NOT NULL,
  request_digest BINARY(32) NOT NULL,
  result_ref VARBINARY(512),
  expires_at DATETIME(6) NOT NULL,
  UNIQUE(actor_id,scope_id,action_key,client_key)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model routing RouterPlan 平台路由意图及本地自治配置
CREATE TABLE router_plans (
  id BINARY(16) PRIMARY KEY,
  assignment_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  enabled BOOLEAN NOT NULL,
  engine VARCHAR(96) NOT NULL,
  bgp_enabled BOOLEAN NOT NULL,
  local_asn INT UNSIGNED NOT NULL,
  router_ip VARBINARY(16) NOT NULL,
  fib_mode VARCHAR(96) NOT NULL,
  module SMALLINT UNSIGNED NOT NULL DEFAULT 2 CHECK(module=2),
  UNIQUE(assignment_id,revision),
  CHECK(engine='bird' AND local_asn>0 AND OCTET_LENGTH(router_ip)=4),
  CHECK(fib_mode IN ('full','filtered','default','none')),
  UNIQUE(id,enabled,bgp_enabled),
  FOREIGN KEY(assignment_id) REFERENCES assignments(id),
  FOREIGN KEY(assignment_id,module) REFERENCES assignments(id,module),
  CHECK(bgp_enabled=0 OR enabled=1)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model routing RoutePolicy 导入导出白名单及过滤规则
CREATE TABLE route_policies (
  id BINARY(16) PRIMARY KEY,
  plan_id BINARY(16) NOT NULL,
  direction VARCHAR(96) NOT NULL,
  name VARCHAR(96) NOT NULL,
  rules JSON NOT NULL,
  default_action VARCHAR(96) NOT NULL,
  UNIQUE(plan_id,direction,name),
  CHECK(direction IN ('import','export') AND default_action='reject'),
  UNIQUE(plan_id,id),
  FOREIGN KEY(plan_id) REFERENCES router_plans(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model routing BGPPeer 外部或内部邻居参数
CREATE TABLE bgp_peers (
  id BINARY(16) PRIMARY KEY,
  plan_id BINARY(16) NOT NULL,
  peer_asn INT UNSIGNED NOT NULL,
  family INT UNSIGNED NOT NULL,
  local_ip VARBINARY(16) NOT NULL,
  peer_ip VARBINARY(16) NOT NULL,
  multihop INT UNSIGNED NOT NULL,
  max_prefixes INT UNSIGNED NOT NULL,
  import_id BINARY(16) NOT NULL,
  export_id BINARY(16) NOT NULL,
  auth_ref VARBINARY(512),
  enabled BOOLEAN NOT NULL,
  UNIQUE(plan_id,family,peer_ip),
  FOREIGN KEY(plan_id,import_id) REFERENCES route_policies(plan_id,id),
  FOREIGN KEY(plan_id,export_id) REFERENCES route_policies(plan_id,id),
  CHECK(family IN (4,6) AND peer_asn>0 AND max_prefixes>0 AND multihop BETWEEN 1 AND 255 AND OCTET_LENGTH(peer_ip)=IF(family=4,4,16) AND OCTET_LENGTH(local_ip)=OCTET_LENGTH(peer_ip)),
  FOREIGN KEY(plan_id) REFERENCES router_plans(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model routing PrefixAuthorization 平台持有前缀及用途授权
CREATE TABLE prefix_authorizations (
  id BINARY(16) PRIMARY KEY,
  prefix VARBINARY(16) NOT NULL,
  prefix_len INT UNSIGNED NOT NULL,
  origin_asn INT UNSIGNED NOT NULL,
  max_len INT UNSIGNED NOT NULL,
  purpose VARCHAR(96) NOT NULL,
  evidence_ref VARBINARY(512) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  CHECK(prefix_len<=max_len AND OCTET_LENGTH(prefix) IN (4,16) AND max_len<=8*OCTET_LENGTH(prefix)),
  UNIQUE(prefix,prefix_len,origin_asn)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model routing OriginPolicy 前缀可发布的邻居和健康条件
CREATE TABLE origin_policies (
  id BINARY(16) PRIMARY KEY,
  authorization_id BINARY(16) NOT NULL,
  peer_id BINARY(16) NOT NULL,
  health_policy JSON NOT NULL,
  approved_by BINARY(16) NOT NULL,
  enabled BOOLEAN NOT NULL,
  UNIQUE(authorization_id,peer_id),
  FOREIGN KEY(authorization_id) REFERENCES prefix_authorizations(id),
  FOREIGN KEY(peer_id) REFERENCES bgp_peers(id),
  FOREIGN KEY(approved_by) REFERENCES identities(id),
  audience ENUM('customer','staff') NOT NULL DEFAULT 'staff' CHECK(audience='staff'),
  FOREIGN KEY(approved_by,audience) REFERENCES identities(id,audience)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model routing BackboneLink 两端均为已启用路由部署的内核隧道
CREATE TABLE backbone_links (
  id BINARY(16) PRIMARY KEY,
  left_plan BINARY(16) NOT NULL,
  right_plan BINARY(16) NOT NULL,
  enabled BOOLEAN NOT NULL,
  bgp_enabled BOOLEAN NOT NULL,
  mtu INT UNSIGNED NOT NULL,
  cost INT UNSIGNED NOT NULL,
  key_generation BIGINT UNSIGNED NOT NULL,
  CHECK(enabled=1 AND bgp_enabled=1 AND left_plan<right_plan AND mtu>=1280 AND cost>0),
  FOREIGN KEY(left_plan,enabled,bgp_enabled) REFERENCES router_plans(id,enabled,bgp_enabled),
  FOREIGN KEY(right_plan,enabled,bgp_enabled) REFERENCES router_plans(id,enabled,bgp_enabled),
  UNIQUE(left_plan,right_plan,key_generation),
  UNIQUE(id,left_plan,right_plan)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model routing WireGuardEnd 隧道公钥与端点地址
CREATE TABLE wireguard_ends (
  id BINARY(16) PRIMARY KEY,
  link_id BINARY(16) NOT NULL,
  plan_id BINARY(16) NOT NULL,
  public_key BINARY(32) NOT NULL,
  endpoint_ip VARBINARY(16) NOT NULL,
  port SMALLINT UNSIGNED NOT NULL,
  tunnel_ip VARBINARY(16) NOT NULL,
  allowed_prefixes JSON NOT NULL,
  UNIQUE(link_id,plan_id),
  CHECK(port>0),
  FOREIGN KEY(link_id) REFERENCES backbone_links(id),
  FOREIGN KEY(plan_id) REFERENCES router_plans(id),
  left_plan BINARY(16) NOT NULL,
  right_plan BINARY(16) NOT NULL,
  FOREIGN KEY(link_id,left_plan,right_plan) REFERENCES backbone_links(id,left_plan,right_plan),
  CHECK(plan_id=left_plan OR plan_id=right_plan)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model routing BFDProfile BIRD BFD 定时参数
CREATE TABLE bfd_profiles (
  id BINARY(16) PRIMARY KEY,
  peer_id BINARY(16) NOT NULL,
  tx_ms INT UNSIGNED NOT NULL,
  rx_ms INT UNSIGNED NOT NULL,
  multiplier INT UNSIGNED NOT NULL,
  UNIQUE(peer_id),
  CHECK(tx_ms>0 AND rx_ms>0 AND multiplier BETWEEN 1 AND 255),
  FOREIGN KEY(peer_id) REFERENCES bgp_peers(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model routing RPKICache RPKI 验证源及过期策略
CREATE TABLE rpki_caches (
  id BINARY(16) PRIMARY KEY,
  plan_id BINARY(16) NOT NULL,
  host VARCHAR(253) NOT NULL,
  port SMALLINT UNSIGNED NOT NULL,
  stale_after_s INT UNSIGNED NOT NULL,
  fail_policy VARCHAR(96) NOT NULL,
  UNIQUE(plan_id,host,port),
  FOREIGN KEY(plan_id) REFERENCES router_plans(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model routing StaticRoute 静态路由和底层保活路径
CREATE TABLE static_routes (
  id BINARY(16) PRIMARY KEY,
  plan_id BINARY(16) NOT NULL,
  prefix VARBINARY(16) NOT NULL,
  prefix_len INT UNSIGNED NOT NULL,
  table_no INT UNSIGNED NOT NULL,
  nexthops JSON NOT NULL,
  protected_path BOOLEAN NOT NULL,
  UNIQUE(plan_id,table_no,prefix,prefix_len),
  FOREIGN KEY(plan_id) REFERENCES router_plans(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model routing RouteObservation 邻居状态及实际收发路由数量
CREATE TABLE route_observations (
  id BINARY(16) PRIMARY KEY,
  peer_id BINARY(16) NOT NULL,
  sampled_at DATETIME(6) NOT NULL,
  state VARCHAR(96) NOT NULL,
  accepted_count BIGINT UNSIGNED NOT NULL,
  exported_count BIGINT UNSIGNED NOT NULL,
  fib_count BIGINT UNSIGNED NOT NULL,
  UNIQUE(peer_id,sampled_at),
  FOREIGN KEY(peer_id) REFERENCES bgp_peers(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model support Ticket 项目工单与处理状态
CREATE TABLE tickets (
  id BINARY(16) PRIMARY KEY,
  project_id BINARY(16) NOT NULL,
  opened_by BINARY(16) NOT NULL,
  subject VARCHAR(253) NOT NULL,
  priority INT UNSIGNED NOT NULL,
  state VARCHAR(96) NOT NULL,
  assigned_to BINARY(16),
  created_at DATETIME(6) NOT NULL,
  KEY(project_id,state,created_at),
  FOREIGN KEY(project_id) REFERENCES projects(id),
  FOREIGN KEY(opened_by) REFERENCES identities(id),
  FOREIGN KEY(assigned_to) REFERENCES identities(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model support TicketMessage 不可变工单消息与内部备注
CREATE TABLE ticket_messages (
  id BINARY(16) PRIMARY KEY,
  ticket_id BINARY(16) NOT NULL,
  sender_id BINARY(16) NOT NULL,
  audience ENUM('customer','staff') NOT NULL,
  content_ref VARBINARY(512) NOT NULL,
  sent_at DATETIME(6) NOT NULL,
  KEY(ticket_id,sent_at),
  FOREIGN KEY(ticket_id) REFERENCES tickets(id),
  FOREIGN KEY(sender_id) REFERENCES identities(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model support ContentEntry 多语言公告和知识库
CREATE TABLE content_entries (
  id BINARY(16) PRIMARY KEY,
  kind VARCHAR(96) NOT NULL,
  slug VARCHAR(96) NOT NULL,
  locale VARCHAR(96) NOT NULL,
  category VARCHAR(96) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  content_ref VARBINARY(512) NOT NULL,
  published_at DATETIME(6),
  expires_at DATETIME(6),
  UNIQUE(kind,slug,locale,revision)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model support NotificationTemplate 邮件及消息模板版本
CREATE TABLE notification_templates (
  id BINARY(16) PRIMARY KEY,
  channel VARCHAR(96) NOT NULL,
  locale VARCHAR(96) NOT NULL,
  event_type VARCHAR(96) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  body_ref VARBINARY(512) NOT NULL,
  UNIQUE(channel,locale,event_type,revision)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model support NotificationPreference 客户提醒偏好
CREATE TABLE notification_preferences (
  id BINARY(16) PRIMARY KEY,
  identity_id BINARY(16) NOT NULL,
  event_type VARCHAR(96) NOT NULL,
  channel VARCHAR(96) NOT NULL,
  enabled BOOLEAN NOT NULL,
  UNIQUE(identity_id,event_type,channel),
  FOREIGN KEY(identity_id) REFERENCES identities(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model support Delivery 单条消息外部投递状态
CREATE TABLE deliveries (
  id BINARY(16) PRIMARY KEY,
  event_id BINARY(16) NOT NULL,
  recipient_digest BINARY(32) NOT NULL,
  channel VARCHAR(96) NOT NULL,
  template_id BINARY(16) NOT NULL,
  state VARCHAR(96) NOT NULL,
  attempts INT UNSIGNED NOT NULL,
  next_try DATETIME(6),
  UNIQUE(event_id,recipient_digest,channel),
  FOREIGN KEY(template_id) REFERENCES notification_templates(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model support TelegramBinding 绑定的聊天标识及撤销状态
CREATE TABLE telegram_bindings (
  id BINARY(16) PRIMARY KEY,
  identity_id BINARY(16) NOT NULL,
  chat_digest BINARY(32) NOT NULL,
  chat_ref VARBINARY(512) NOT NULL,
  verified_at DATETIME(6) NOT NULL,
  revoked_at DATETIME(6),
  UNIQUE(chat_digest),
  FOREIGN KEY(identity_id) REFERENCES identities(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model support Webhook 项目事件订阅及签名密钥引用
CREATE TABLE webhooks (
  id BINARY(16) PRIMARY KEY,
  project_id BINARY(16) NOT NULL,
  endpoint VARCHAR(253) NOT NULL,
  signing_ref VARBINARY(512) NOT NULL,
  topics JSON NOT NULL,
  enabled BOOLEAN NOT NULL,
  FOREIGN KEY(project_id) REFERENCES projects(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model support WebhookAttempt 签名事件投递与退避证据
CREATE TABLE webhook_attempts (
  id BINARY(16) PRIMARY KEY,
  webhook_id BINARY(16) NOT NULL,
  event_id BINARY(16) NOT NULL,
  attempt INT UNSIGNED NOT NULL,
  status_code INT UNSIGNED,
  next_try DATETIME(6),
  UNIQUE(webhook_id,event_id,attempt),
  FOREIGN KEY(webhook_id) REFERENCES webhooks(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model operations PlatformDomain 门户及员工等入口的独立域名
CREATE TABLE platform_domains (
  id BINARY(16) PRIMARY KEY,
  host VARCHAR(253) NOT NULL,
  audience VARCHAR(96) NOT NULL,
  certificate_id BINARY(16),
  state VARCHAR(96) NOT NULL,
  UNIQUE(host),
  FOREIGN KEY(certificate_id) REFERENCES certificates(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model operations SettingsVersion 配置分组及变更版本
CREATE TABLE settings_versions (
  id BINARY(16) PRIMARY KEY,
  category VARCHAR(96) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  config_ref VARBINARY(512) NOT NULL,
  digest BINARY(32) NOT NULL,
  UNIQUE(category,revision)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model operations Theme 受众品牌静态主题
CREATE TABLE themes (
  id BINARY(16) PRIMARY KEY,
  audience ENUM('customer','staff') NOT NULL,
  name VARCHAR(96) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  bundle_ref VARBINARY(512) NOT NULL,
  UNIQUE(audience,name,revision)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model operations ClientRelease 客户端版本与签名下载
CREATE TABLE client_releases (
  id BINARY(16) PRIMARY KEY,
  platform VARCHAR(96) NOT NULL,
  version_key VARCHAR(96) NOT NULL,
  artifact_id BINARY(16) NOT NULL,
  published_at DATETIME(6) NOT NULL,
  UNIQUE(platform,version_key),
  FOREIGN KEY(artifact_id) REFERENCES artifacts(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model operations Integration 受控外部扩展和作用域
CREATE TABLE integrations (
  id BINARY(16) PRIMARY KEY,
  kind VARCHAR(96) NOT NULL,
  version_key VARCHAR(96) NOT NULL,
  config_ref VARBINARY(512) NOT NULL,
  capabilities JSON NOT NULL,
  state VARCHAR(96) NOT NULL
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model operations AutomationRule 版本化触发条件及动作
CREATE TABLE automation_rules (
  id BINARY(16) PRIMARY KEY,
  scope_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  event_type VARCHAR(96) NOT NULL,
  conditions JSON NOT NULL,
  action_key VARCHAR(96) NOT NULL,
  limits_json JSON NOT NULL,
  enabled BOOLEAN NOT NULL,
  KEY(event_type,enabled),
  UNIQUE(id,revision)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model operations AutomationRun 同一触发源对目标仅执行一次
CREATE TABLE automation_runs (
  id BINARY(16) PRIMARY KEY,
  rule_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  event_key VARBINARY(128) NOT NULL,
  target_id BINARY(16) NOT NULL,
  job_id BINARY(16),
  state VARCHAR(24) NOT NULL,
  next_check DATETIME(6),
  UNIQUE(rule_id,event_key,target_id),
  FOREIGN KEY(job_id) REFERENCES jobs(id),
  FOREIGN KEY(rule_id,revision) REFERENCES automation_rules(id,revision)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model operations Schedule 定时任务触发进度
CREATE TABLE schedules (
  id BINARY(16) PRIMARY KEY,
  rule_id BINARY(16) NOT NULL,
  zone VARCHAR(96) NOT NULL,
  cron_spec VARCHAR(96) NOT NULL,
  next_fire_at DATETIME(6) NOT NULL,
  last_fire_at DATETIME(6),
  KEY(next_fire_at),
  FOREIGN KEY(rule_id) REFERENCES automation_rules(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model operations Alert 资源告警及恢复去重
CREATE TABLE alerts (
  id BINARY(16) PRIMARY KEY,
  scope_id BINARY(16) NOT NULL,
  fingerprint BINARY(32) NOT NULL,
  severity VARCHAR(96) NOT NULL,
  opened_at DATETIME(6) NOT NULL,
  resolved_at DATETIME(6),
  summary VARCHAR(253) NOT NULL,
  KEY(scope_id,resolved_at)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model operations ExportJob 受限下载和过期清理
CREATE TABLE export_jobs (
  id BINARY(16) PRIMARY KEY,
  actor_id BINARY(16) NOT NULL,
  scope_id BINARY(16) NOT NULL,
  filter_digest BINARY(32) NOT NULL,
  file_ref VARBINARY(512),
  expires_at DATETIME(6) NOT NULL,
  state VARCHAR(96) NOT NULL,
  FOREIGN KEY(actor_id) REFERENCES identities(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model operations BackupRecord 恢复点和演练验证
CREATE TABLE backup_records (
  id BINARY(16) PRIMARY KEY,
  snapshot_ref VARBINARY(512) NOT NULL,
  position_key VARBINARY(128) NOT NULL,
  created_at DATETIME(6) NOT NULL,
  verified_at DATETIME(6),
  expires_at DATETIME(6) NOT NULL
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model assistant AssistantRun 独立受众的模型任务和预算
CREATE TABLE assistant_runs (
  id BINARY(16) PRIMARY KEY,
  audience ENUM('customer','staff') NOT NULL,
  actor_id BINARY(16) NOT NULL,
  project_id BINARY(16),
  model_ref VARBINARY(128) NOT NULL,
  policy_digest BINARY(32) NOT NULL,
  budget_units BIGINT UNSIGNED NOT NULL,
  state VARCHAR(24) NOT NULL,
  redacted_result_ref VARBINARY(512),
  expires_at DATETIME(6) NOT NULL,
  CHECK(audience='staff' OR project_id IS NOT NULL),
  FOREIGN KEY(actor_id,audience) REFERENCES identities(id,audience),
  FOREIGN KEY(project_id) REFERENCES projects(id),
  UNIQUE(id,audience)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model assistant ModelProfile 可选模型端点与数据驻留限制
CREATE TABLE model_profiles (
  id BINARY(16) PRIMARY KEY,
  audience ENUM('customer','staff') NOT NULL,
  name VARCHAR(96) NOT NULL,
  endpoint_ref VARBINARY(512) NOT NULL,
  region VARCHAR(96) NOT NULL,
  allowed_classes JSON NOT NULL,
  enabled BOOLEAN NOT NULL,
  UNIQUE(audience,name)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model assistant AssistantTool 受众独立的工具授权
CREATE TABLE assistant_tools (
  id BINARY(16) PRIMARY KEY,
  audience ENUM('customer','staff') NOT NULL,
  tool_key VARCHAR(96) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  permission VARCHAR(96) NOT NULL,
  input_schema JSON NOT NULL,
  result_limit INT UNSIGNED NOT NULL,
  UNIQUE(audience,tool_key,revision),
  CHECK(audience='staff' OR permission NOT LIKE 'staff.%'),
  UNIQUE(id,audience),
  CHECK(permission=LOWER(permission))
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model assistant AssistantCall 脱敏工具请求与消耗证据
CREATE TABLE assistant_calls (
  id BINARY(16) PRIMARY KEY,
  run_id BINARY(16) NOT NULL,
  step_no INT UNSIGNED NOT NULL,
  tool_id BINARY(16),
  input_digest BINARY(32) NOT NULL,
  outcome VARCHAR(96) NOT NULL,
  billed_units BIGINT UNSIGNED NOT NULL,
  evidence_ref VARBINARY(512),
  audience ENUM('customer','staff') NOT NULL,
  UNIQUE(run_id,step_no),
  FOREIGN KEY(run_id) REFERENCES assistant_runs(id),
  FOREIGN KEY(tool_id) REFERENCES assistant_tools(id),
  FOREIGN KEY(run_id,audience) REFERENCES assistant_runs(id,audience),
  FOREIGN KEY(tool_id,audience) REFERENCES assistant_tools(id,audience)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model assistant AssistantProposal 不可由模型直接执行的建议
CREATE TABLE assistant_proposals (
  id BINARY(16) PRIMARY KEY,
  run_id BINARY(16) NOT NULL,
  target_id BINARY(16) NOT NULL,
  base_rev BIGINT UNSIGNED NOT NULL,
  diff_ref VARBINARY(512) NOT NULL,
  evidence_digest BINARY(32) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  state VARCHAR(96) NOT NULL,
  audience ENUM('customer','staff') NOT NULL CHECK(audience='staff'),
  FOREIGN KEY(run_id) REFERENCES assistant_runs(id),
  FOREIGN KEY(run_id,audience) REFERENCES assistant_runs(id,audience)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model identity Membership 客户组织成员及所有者
CREATE TABLE memberships (
  org_id BINARY(16) NOT NULL,
  user_id BINARY(16) NOT NULL,
  audience ENUM('customer','staff') NOT NULL DEFAULT 'customer',
  role_key VARCHAR(32) NOT NULL,
  PRIMARY KEY (org_id,user_id),
  CHECK(audience='customer'),
  FOREIGN KEY(user_id,audience) REFERENCES identities(id,audience),
  FOREIGN KEY(org_id) REFERENCES organizations(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model identity ProjectRole 项目内授权
CREATE TABLE project_roles (
  org_id BINARY(16) NOT NULL,
  project_id BINARY(16) NOT NULL,
  user_id BINARY(16) NOT NULL,
  role_key VARCHAR(32) NOT NULL,
  PRIMARY KEY (project_id,user_id,role_key),
  FOREIGN KEY(org_id,project_id) REFERENCES projects(org_id,id),
  FOREIGN KEY(org_id,user_id) REFERENCES memberships(org_id,user_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model tenants MemberInvite 组织入组邀请
CREATE TABLE member_invites (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  inviter_id BINARY(16) NOT NULL,
  email_digest BINARY(32) NOT NULL,
  token_digest BINARY(32) NOT NULL,
  role_key VARCHAR(96) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  accepted_at DATETIME(6),
  UNIQUE(token_digest),
  FOREIGN KEY(org_id,inviter_id) REFERENCES memberships(org_id,user_id),
  FOREIGN KEY(org_id) REFERENCES organizations(id),
  FOREIGN KEY(inviter_id) REFERENCES identities(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model commerce Fulfillment 订单行内每份权益的独立交付
CREATE TABLE fulfillments (
  id BINARY(16) PRIMARY KEY,
  item_id BINARY(16) NOT NULL,
  entitlement_id BINARY(16) NOT NULL,
  state VARCHAR(96) NOT NULL,
  job_id BINARY(16),
  next_retry_at DATETIME(6),
  error_code VARCHAR(96),
  project_id BINARY(16) NOT NULL,
  UNIQUE(item_id,entitlement_id),
  FOREIGN KEY(item_id) REFERENCES order_items(id),
  FOREIGN KEY(entitlement_id) REFERENCES entitlements(id),
  FOREIGN KEY(job_id) REFERENCES jobs(id),
  FOREIGN KEY(entitlement_id,project_id) REFERENCES entitlements(id,project_id),
  FOREIGN KEY(item_id,project_id) REFERENCES order_items(id,project_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy ProxyEndpointTarget 入口候选副本及探测有效期
CREATE TABLE proxy_endpoint_targets (
  endpoint_id BINARY(16) NOT NULL,
  assignment_id BINARY(16) NOT NULL,
  weight INT UNSIGNED NOT NULL,
  ready_until DATETIME(6),
  PRIMARY KEY (endpoint_id,assignment_id),
  FOREIGN KEY (endpoint_id) REFERENCES proxy_endpoints(id),
  FOREIGN KEY (assignment_id) REFERENCES assignments(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy ProxyEndpointPlacement 入口在节点上的环回监听与证书放置
CREATE TABLE proxy_endpoint_placements (
  endpoint_id BINARY(16) NOT NULL,
  machine_id BINARY(16) NOT NULL,
  listen_ip VARBINARY(16) NOT NULL,
  listen_port SMALLINT UNSIGNED NOT NULL,
  tls_certificate_sha256 BINARY(32),
  weight INT UNSIGNED NOT NULL DEFAULT 1,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at DATETIME(6) NOT NULL,
  updated_at DATETIME(6) NOT NULL,
  PRIMARY KEY(endpoint_id,machine_id),
  UNIQUE(machine_id,listen_port),
  CHECK(OCTET_LENGTH(listen_ip)=4),
  CHECK(listen_port BETWEEN 1024 AND 65535),
  CHECK(weight BETWEEN 1 AND 1000),
  FOREIGN KEY(endpoint_id) REFERENCES proxy_endpoints(id),
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy EgressAddress 机器可用的出口地址
CREATE TABLE egress_addresses (
  id BINARY(16) PRIMARY KEY,
  pool_id BINARY(16) NOT NULL,
  machine_id BINARY(16) NOT NULL,
  ip VARBINARY(16) NOT NULL,
  state VARCHAR(96) NOT NULL,
  UNIQUE(machine_id,ip),
  FOREIGN KEY(pool_id) REFERENCES egress_pools(id),
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy DedicatedEgress 专属出口占用
CREATE TABLE dedicated_egress (
  id BINARY(16) PRIMARY KEY,
  address_id BINARY(16) NOT NULL,
  principal_id BINARY(16) NOT NULL,
  starts_at DATETIME(6) NOT NULL,
  released_at DATETIME(6),
  live_slot TINYINT AS (IF(released_at IS NULL,1,NULL)) STORED,
  UNIQUE(address_id,live_slot),
  FOREIGN KEY(address_id) REFERENCES egress_addresses(id),
  FOREIGN KEY(principal_id) REFERENCES proxy_principals(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy RevocationReceipt 每个副本的拒绝与断开证据
CREATE TABLE revocation_receipts (
  id BINARY(16) PRIMARY KEY,
  revocation_id BINARY(16) NOT NULL,
  assignment_id BINARY(16) NOT NULL,
  blocked BOOLEAN NOT NULL,
  closed_count BIGINT UNSIGNED NOT NULL,
  remaining BIGINT UNSIGNED NOT NULL,
  sampled_at DATETIME(6) NOT NULL,
  UNIQUE(revocation_id,assignment_id),
  FOREIGN KEY(revocation_id) REFERENCES access_revocations(id),
  FOREIGN KEY(assignment_id) REFERENCES assignments(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy ConnectionLease 分布式并发和来源名额
CREATE TABLE connection_leases (
  id BINARY(16) PRIMARY KEY,
  principal_id BINARY(16) NOT NULL,
  assignment_id BINARY(16) NOT NULL,
  source_digest BINARY(32) NOT NULL,
  slots INT UNSIGNED NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  KEY(principal_id,expires_at),
  FOREIGN KEY(principal_id) REFERENCES proxy_principals(id),
  FOREIGN KEY(assignment_id) REFERENCES assignments(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn CacheJob 清理或预热范围
CREATE TABLE cache_jobs (
  id BINARY(16) PRIMARY KEY,
  site_id BINARY(16) NOT NULL,
  job_id BINARY(16) NOT NULL,
  action_key VARCHAR(96) NOT NULL,
  paths JSON NOT NULL,
  generation BIGINT UNSIGNED NOT NULL DEFAULT 1,
  deadline DATETIME(6) NOT NULL,
  UNIQUE(job_id),
  UNIQUE(site_id,action_key,generation),
  CHECK(action_key IN ('purge','prefetch')),
  FOREIGN KEY(site_id) REFERENCES cdn_sites(id),
  FOREIGN KEY(job_id) REFERENCES jobs(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn CacheJobTarget 清理任务要求各副本确认的最低版本
CREATE TABLE cache_job_targets (
  job_id BINARY(16) NOT NULL,
  assignment_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  state VARCHAR(24) NOT NULL,
  PRIMARY KEY(job_id,assignment_id),
  KEY(assignment_id,state,revision),
  CHECK(revision>0 AND state IN ('running','completed','failed')),
  FOREIGN KEY(job_id) REFERENCES cache_jobs(job_id),
  FOREIGN KEY(assignment_id) REFERENCES assignments(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model metering QuotaGrant 绑定副本和主体的短期可用额度
CREATE TABLE quota_grants (
  id BINARY(16) PRIMARY KEY,
  project_id BINARY(16) NOT NULL,
  entitlement_id BINARY(16) NOT NULL,
  assignment_id BINARY(16) NOT NULL,
  period_id BINARY(16) NOT NULL,
  principal_id BINARY(16),
  reserved BIGINT UNSIGNED NOT NULL,
  consumed BIGINT UNSIGNED NOT NULL CHECK(consumed<=reserved),
  expires_at DATETIME(6) NOT NULL,
  state VARCHAR(24) NOT NULL,
  FOREIGN KEY(project_id,entitlement_id,period_id) REFERENCES quota_members(project_id,entitlement_id,period_id),
  FOREIGN KEY(project_id,entitlement_id,principal_id) REFERENCES proxy_principals(project_id,entitlement_id,id),
  FOREIGN KEY(assignment_id) REFERENCES assignments(id),
  UNIQUE(project_id,entitlement_id,period_id,id),
  UNIQUE(id,assignment_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model metering UsageBatch 计数器代次下的不可变计量批
CREATE TABLE usage_batches (
  id BINARY(16) PRIMARY KEY,
  assignment_id BINARY(16) NOT NULL,
  meter_epoch BINARY(16) NOT NULL,
  seq BIGINT UNSIGNED NOT NULL,
  envelope_digest BINARY(32) NOT NULL,
  policy_revision BIGINT UNSIGNED NOT NULL,
  start_ms BIGINT NOT NULL,
  end_ms BIGINT NOT NULL,
  accepted_at DATETIME(6) NOT NULL,
  settled_at DATETIME(6),
  UNIQUE (assignment_id,meter_epoch,seq),
  KEY (settled_at,accepted_at),
  FOREIGN KEY (assignment_id) REFERENCES assignments(id),
  CHECK(end_ms>start_ms AND seq>0),
  UNIQUE(id,assignment_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model metering UsageLine 计费明细与原始用量
CREATE TABLE usage_lines (
  batch_id BINARY(16) NOT NULL,
  line_no INT UNSIGNED NOT NULL,
  project_id BINARY(16) NOT NULL,
  entitlement_id BINARY(16) NOT NULL,
  resource_id BINARY(16) NOT NULL,
  period_id BINARY(16) NOT NULL,
  principal_id BINARY(16),
  credential_id BINARY(16),
  generation BIGINT UNSIGNED,
  grant_id BINARY(16),
  endpoint_id BINARY(16),
  metric VARCHAR(32) NOT NULL,
  upload_bytes BIGINT UNSIGNED NOT NULL,
  download_bytes BIGINT UNSIGNED NOT NULL,
  raw_quantity BIGINT UNSIGNED NOT NULL,
  billed_units BIGINT UNSIGNED NOT NULL,
  assignment_id BINARY(16) NOT NULL,
  PRIMARY KEY(batch_id,line_no),
  FOREIGN KEY(batch_id) REFERENCES usage_batches(id),
  FOREIGN KEY(project_id,entitlement_id,period_id) REFERENCES quota_members(project_id,entitlement_id,period_id),
  FOREIGN KEY(project_id,entitlement_id,principal_id) REFERENCES proxy_principals(project_id,entitlement_id,id),
  FOREIGN KEY(principal_id,credential_id,generation) REFERENCES credential_versions(principal_id,credential_id,generation),
  FOREIGN KEY(grant_id) REFERENCES quota_grants(id),
  FOREIGN KEY(project_id,period_id,metric) REFERENCES quota_periods(project_id,id,metric),
  CHECK((credential_id IS NULL AND generation IS NULL) OR (credential_id IS NOT NULL AND generation IS NOT NULL AND principal_id IS NOT NULL)),
  FOREIGN KEY(project_id,entitlement_id,period_id,grant_id) REFERENCES quota_grants(project_id,entitlement_id,period_id,id),
  FOREIGN KEY(batch_id,assignment_id) REFERENCES usage_batches(id,assignment_id),
  FOREIGN KEY(grant_id,assignment_id) REFERENCES quota_grants(id,assignment_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model metering MeterCheckpoint 连续序列与缺口跟踪
CREATE TABLE meter_checkpoints (
  id BINARY(16) PRIMARY KEY,
  assignment_id BINARY(16) NOT NULL,
  meter_epoch BINARY(16) NOT NULL,
  contiguous_seq BIGINT UNSIGNED NOT NULL,
  max_seen BIGINT UNSIGNED NOT NULL,
  gaps JSON NOT NULL,
  finalized_at DATETIME(6),
  UNIQUE(assignment_id,meter_epoch),
  CHECK(contiguous_seq<=max_seen),
  FOREIGN KEY(assignment_id) REFERENCES assignments(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model metering UsageAdjustment 历史用量冲正且保留证据
CREATE TABLE usage_adjustments (
  id BINARY(16) PRIMARY KEY,
  batch_id BINARY(16) NOT NULL,
  line_no INT UNSIGNED NOT NULL,
  source_key VARBINARY(128) NOT NULL,
  delta_units BIGINT NOT NULL,
  reason VARCHAR(253) NOT NULL,
  approved_by BINARY(16) NOT NULL,
  UNIQUE(batch_id,line_no,source_key),
  FOREIGN KEY(batch_id,line_no) REFERENCES usage_lines(batch_id,line_no),
  FOREIGN KEY(batch_id) REFERENCES usage_batches(id),
  FOREIGN KEY(approved_by) REFERENCES identities(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model metering BandwidthSample 按站点及副本对齐的带宽窗口
CREATE TABLE bandwidth_samples (
  id BINARY(16) PRIMARY KEY,
  site_id BINARY(16) NOT NULL,
  assignment_id BINARY(16) NOT NULL,
  window_start DATETIME(6) NOT NULL,
  duration_ms INT UNSIGNED NOT NULL,
  egress_bytes BIGINT UNSIGNED NOT NULL,
  complete BOOLEAN NOT NULL,
  UNIQUE(site_id,assignment_id,window_start),
  CHECK(duration_ms>0),
  FOREIGN KEY(site_id) REFERENCES cdn_sites(id),
  FOREIGN KEY(assignment_id) REFERENCES assignments(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model fleet DesiredVersion 期望版本及不可变制品
CREATE TABLE desired_versions (
  assignment_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  base_rev BIGINT UNSIGNED NOT NULL,
  content_digest BINARY(32) NOT NULL,
  artifact_id BINARY(16) NOT NULL,
  artifact_digest BINARY(32) NOT NULL,
  schema_version INT UNSIGNED NOT NULL,
  created_at DATETIME(6) NOT NULL,
  PRIMARY KEY (assignment_id,revision),
  FOREIGN KEY (assignment_id) REFERENCES assignments(id),
  FOREIGN KEY(artifact_id,artifact_digest) REFERENCES artifacts(id,digest)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model release Operation 可重试部署阶段操作
CREATE TABLE operations (
  id BINARY(16) PRIMARY KEY,
  job_id BINARY(16) NOT NULL,
  assignment_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  phase SMALLINT UNSIGNED NOT NULL,
  attempt INT UNSIGNED NOT NULL,
  state VARCHAR(24) NOT NULL,
  coordinator_epoch BIGINT UNSIGNED NOT NULL,
  delivered_session_epoch BIGINT UNSIGNED,
  UNIQUE (job_id,assignment_id,phase,attempt),
  FOREIGN KEY (job_id) REFERENCES jobs(id),
  FOREIGN KEY (assignment_id,revision) REFERENCES desired_versions(assignment_id,revision)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model release OperationReceipt 机器执行证据
CREATE TABLE operation_receipts (
  receipt_id BINARY(16) PRIMARY KEY,
  operation_id BINARY(16) NOT NULL,
  result_state SMALLINT UNSIGNED NOT NULL,
  digest BINARY(32) NOT NULL,
  executed_under_epoch BIGINT UNSIGNED NOT NULL,
  coordinator_epoch BIGINT UNSIGNED NOT NULL,
  active_rev BIGINT UNSIGNED NOT NULL,
  active_digest BINARY(32),
  error_code VARCHAR(64),
  evidence_digest BINARY(32),
  received_at DATETIME(6) NOT NULL,
  UNIQUE (operation_id,result_state),
  FOREIGN KEY (operation_id) REFERENCES operations(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy ForwardControl 本地正向代理独占绑定与发布版本
CREATE TABLE forward_control (
  id TINYINT PRIMARY KEY CHECK(id=1),
  machine_id BINARY(16),
  revision BIGINT UNSIGNED NOT NULL DEFAULT 1,
  active_revision BIGINT UNSIGNED NOT NULL DEFAULT 0,
  http_port INT UNSIGNED NOT NULL,
  socks_port INT UNSIGNED NOT NULL,
  ready_until DATETIME(6),
  CHECK(revision>=active_revision),
  CHECK(http_port BETWEEN 1024 AND 65535 AND socks_port BETWEEN 1024 AND 65535 AND http_port<>socks_port),
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy ForwardRelease 绑定设备证书的正向代理加密快照及执行结果
CREATE TABLE forward_releases (
  operation_id BINARY(16) PRIMARY KEY,
  machine_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  cert_digest BINARY(32) NOT NULL,
  artifact_id BINARY(16) NOT NULL UNIQUE,
  instruction VARBINARY(1024) NOT NULL,
  sealed_artifact MEDIUMBLOB,
  expires_at DATETIME(6) NOT NULL,
  first_epoch BIGINT UNSIGNED NOT NULL,
  last_dispatch_epoch BIGINT UNSIGNED NOT NULL,
  receipt_id BINARY(16) UNIQUE,
  result_digest BINARY(32),
  verified BOOLEAN,
  executed_under_epoch BIGINT UNSIGNED,
  received_at DATETIME(6),
  UNIQUE(machine_id,revision),
  CHECK(first_epoch<=last_dispatch_epoch),
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy SingboxControl 节点订阅数据面发布队列与生效状态
CREATE TABLE singbox_controls (
  machine_id BINARY(16) PRIMARY KEY,
  revision BIGINT UNSIGNED NOT NULL DEFAULT 0,
  active_revision BIGINT UNSIGNED NOT NULL DEFAULT 0,
  ttl_seconds INT UNSIGNED NOT NULL,
  ready_until DATETIME(6),
  created_at DATETIME(6) NOT NULL,
  updated_at DATETIME(6) NOT NULL,
  CHECK(revision>=active_revision),
  CHECK(ttl_seconds BETWEEN 15 AND 86400),
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model proxy SingboxRelease 绑定设备证书的订阅代理加密快照及执行结果
CREATE TABLE singbox_releases (
  operation_id BINARY(16) PRIMARY KEY,
  machine_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  cert_digest BINARY(32) NOT NULL,
  artifact_id BINARY(16) NOT NULL UNIQUE,
  instruction VARBINARY(1024) NOT NULL,
  sealed_artifact MEDIUMBLOB,
  expires_at DATETIME(6) NOT NULL,
  first_epoch BIGINT UNSIGNED NOT NULL DEFAULT 0,
  last_dispatch_epoch BIGINT UNSIGNED NOT NULL DEFAULT 0,
  receipt_id BINARY(16) UNIQUE,
  result_digest BINARY(32),
  verified BOOLEAN,
  error_code VARCHAR(64),
  executed_under_epoch BIGINT UNSIGNED,
  received_at DATETIME(6),
  UNIQUE(machine_id,revision),
  CHECK(first_epoch<=last_dispatch_epoch),
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model routing PlanSpec 路由变更的加密配置和脱敏摘要
CREATE TABLE routing_plan_specs (
  change_id BINARY(16) PRIMARY KEY,
  plan_id BINARY(16) NOT NULL,
  machine_id BINARY(16) NOT NULL,
  config_ref MEDIUMBLOB NOT NULL,
  summary JSON NOT NULL,
  created_at DATETIME(6) NOT NULL,
  UNIQUE(plan_id),
  FOREIGN KEY(change_id) REFERENCES change_sets(id),
  FOREIGN KEY(plan_id) REFERENCES router_plans(id),
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model routing Release 路由制品的加密下发和验证回执
CREATE TABLE routing_releases (
  operation_id BINARY(16) PRIMARY KEY,
  machine_id BINARY(16) NOT NULL,
  assignment_id BINARY(16) NOT NULL,
  module SMALLINT UNSIGNED NOT NULL DEFAULT 2 CHECK(module=2),
  revision BIGINT UNSIGNED NOT NULL,
  change_id BINARY(16) NOT NULL,
  artifact_id BINARY(16) NOT NULL UNIQUE,
  cert_digest BINARY(32),
  instruction VARBINARY(1024) NOT NULL,
  sealed_artifact MEDIUMBLOB,
  expires_at DATETIME(6) NOT NULL,
  first_epoch BIGINT UNSIGNED,
  last_dispatch_epoch BIGINT UNSIGNED,
  receipt_id BINARY(16) UNIQUE,
  result_digest BINARY(32),
  verified BOOLEAN,
  error_code VARCHAR(64),
  executed_under_epoch BIGINT UNSIGNED,
  received_at DATETIME(6),
  UNIQUE(machine_id,revision),
  CHECK(first_epoch<=last_dispatch_epoch),
  FOREIGN KEY(machine_id,assignment_id) REFERENCES assignments(machine_id,id),
  FOREIGN KEY(assignment_id,module) REFERENCES assignments(id,module),
  FOREIGN KEY(change_id) REFERENCES change_sets(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn CDNRelease 绑定实例的 HTTPS 清单和探测回执
CREATE TABLE cdn_releases (
  operation_id BINARY(16) PRIMARY KEY,
  machine_id BINARY(16) NOT NULL,
  assignment_id BINARY(16) NOT NULL,
  module SMALLINT UNSIGNED NOT NULL DEFAULT 3 CHECK(module=3),
  revision BIGINT UNSIGNED NOT NULL,
  artifact_id BINARY(16) NOT NULL UNIQUE,
  instruction VARBINARY(1024) NOT NULL,
  cdn_manifest MEDIUMBLOB,
  expires_at DATETIME(6) NOT NULL,
  renew_seconds INT UNSIGNED NOT NULL DEFAULT 0 CHECK(renew_seconds=0 OR renew_seconds BETWEEN 60 AND 86400),
  renew_at DATETIME(6),
  KEY(renew_at,operation_id),
  first_epoch BIGINT UNSIGNED,
  last_dispatch_epoch BIGINT UNSIGNED,
  receipt_id BINARY(16) UNIQUE,
  result_digest BINARY(32),
  verified BOOLEAN,
  error_code VARCHAR(64),
  executed_under_epoch BIGINT UNSIGNED,
  received_at DATETIME(6),
  UNIQUE(machine_id,revision),
  CHECK(first_epoch<=last_dispatch_epoch),
  FOREIGN KEY(machine_id,assignment_id) REFERENCES assignments(machine_id,id),
  FOREIGN KEY(assignment_id,module) REFERENCES assignments(id,module)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model cdn CDNReleaseSite 保留已发布站点的计量归属，清单清理后仍可核验
CREATE TABLE cdn_release_sites (
  operation_id BINARY(16) NOT NULL,
  site_id BINARY(16) NOT NULL,
  project_id BINARY(16) NOT NULL,
  entitlement_id BINARY(16) NOT NULL,
  serve_until DATETIME(6),
  PRIMARY KEY(operation_id,site_id),
  FOREIGN KEY(operation_id) REFERENCES cdn_releases(operation_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
