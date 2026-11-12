package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// PrivacyMaskingAction 定义对检测到的敏感信息采取的动作
// Privacy Masking Action: defines the action to take for detected sensitive data
type PrivacyMaskingAction string

const (
	PrivacyMaskingActionMask  PrivacyMaskingAction = "mask"  // 脱敏
	PrivacyMaskingActionWarn  PrivacyMaskingAction = "warn"  // 警告但不脱敏
	PrivacyMaskingActionBlock PrivacyMaskingAction = "block" // 阻止请求
)

// IsValid 判断动作是否为受支持的取值
func (a PrivacyMaskingAction) IsValid() bool {
	switch a {
	case PrivacyMaskingActionMask, PrivacyMaskingActionWarn, PrivacyMaskingActionBlock:
		return true
	}
	return false
}

// PrivacyMaskingKind 敏感信息类型
// Privacy Masking Kind: types of sensitive information
type PrivacyMaskingKind string

const (
	KindAPIKey     PrivacyMaskingKind = "API_KEY"
	KindPrivateKey PrivacyMaskingKind = "PRIVATE_KEY"
	KindToken      PrivacyMaskingKind = "TOKEN"
	KindPassword   PrivacyMaskingKind = "PASSWORD"
	KindEmail      PrivacyMaskingKind = "EMAIL"
	KindPhone      PrivacyMaskingKind = "PHONE"
	KindCreditCard PrivacyMaskingKind = "CREDIT_CARD"
	KindIDNumber   PrivacyMaskingKind = "ID_NUMBER"
	KindCustom     PrivacyMaskingKind = "CUSTOM"
)

// PrivacyMaskingSource 命中来源：规则层（L1）或智能层（L2，Presidio 旁路）
type PrivacyMaskingSource string

const (
	PrivacyMaskingSourceRule  PrivacyMaskingSource = "rule"
	PrivacyMaskingSourceSmart PrivacyMaskingSource = "smart"
)

// 智能层在单次请求中的状态（写入日志，便于区分「没命中」和「没跑成」）
const (
	SmartStatusOff          = ""             // 未启用智能检测
	SmartStatusOK           = "ok"           // 已调用旁路（或没有需要扫描的正文）
	SmartStatusShadow       = "shadow"       // shadow 模式：已调用旁路，仅记日志不改写
	SmartStatusDegraded     = "degraded"     // 超时 / 出错 / 连接失败，已跳过智能层
	SmartStatusUnconfigured = "unconfigured" // 已启用但未配置旁路地址，已跳过智能层
)

// privacyMaskingKindPattern 类型名必须能被占位符正则 {{KIND_hash}} 识别
var privacyMaskingKindPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,31}$`)

// PrivacyMaskingConfig 脱敏配置
// Privacy Masking Configuration: stores global or per-group masking settings
type PrivacyMaskingConfig struct {
	ID              int64                           `json:"id"`
	Enabled         bool                            `json:"enabled"`
	MaskSecrets     bool                            `json:"mask_secrets"`
	MaskPersonal    bool                            `json:"mask_personal"`
	MaskedKinds     map[string]bool                 `json:"masked_kinds"`
	CustomRules     []PrivacyMaskingRule            `json:"custom_rules"`
	AllowList       []string                        `json:"allow_list"`
	KindActions     map[string]PrivacyMaskingAction `json:"kind_actions"`
	GroupID         *int64                          `json:"group_id,omitempty"`
	CreatedAt       time.Time                       `json:"created_at"`
	UpdatedAt       time.Time                       `json:"updated_at"`
	UpdatedByUserID *int64                          `json:"updated_by_user_id,omitempty"`

	// 智能脱敏（Presidio 旁路），动作沿用 KindActions，MaskedKinds 不影响智能实体
	SmartMaskingEnabled bool     `json:"smart_masking_enabled"`
	SmartSidecarURL     string   `json:"smart_sidecar_url"`
	SmartTimeoutMS      int      `json:"smart_timeout_ms"`
	SmartMinScore       float64  `json:"smart_min_score"`
	SmartEntities       []string `json:"smart_entities"`
	// SmartShadowMode 打开时 L2 只把命中记入日志（元数据），不改写请求、不因 L2 命中阻断
	SmartShadowMode bool `json:"smart_shadow_mode"`
}

// PrivacyMaskingRule 自定义脱敏规则
type PrivacyMaskingRule struct {
	Pattern string               `json:"pattern"` // 正则表达式
	Kind    PrivacyMaskingKind   `json:"kind"`    // 类型
	Action  PrivacyMaskingAction `json:"action"`  // 动作
}

// PrivacyMaskingLog 脱敏日志（仅元数据，绝不包含原始敏感值）
type PrivacyMaskingLog struct {
	ID             int64                           `json:"id"`
	RequestID      string                          `json:"request_id,omitempty"`
	UserID         int64                           `json:"user_id"`
	APIKeyID       *int64                          `json:"api_key_id,omitempty"`
	GroupID        *int64                          `json:"group_id,omitempty"`
	DetectedAt     time.Time                       `json:"detected_at"`
	Kinds          map[string]int                  `json:"kinds"`
	Actions        map[string]PrivacyMaskingAction `json:"actions"`
	TotalCount     int                             `json:"total_count"`
	MaskedCount    int                             `json:"masked_count"`
	WarnedCount    int                             `json:"warned_count"`
	BlockedCount   int                             `json:"blocked_count"`
	RequestBlocked bool                            `json:"request_blocked"`
	ValueSamples   []PrivacyMaskingValueSample     `json:"value_samples,omitempty"`
	// Detections 每种类型分别由哪一层命中；Kinds/Actions 是不区分来源的汇总
	Detections  []PrivacyMaskingDetectionSummary `json:"detections"`
	SmartStatus string                           `json:"smart_status,omitempty"`
	Endpoint    string                           `json:"endpoint,omitempty"`
	Model       string                           `json:"model,omitempty"`
	CreatedAt   time.Time                        `json:"created_at"`
}

// PrivacyMaskingValueSample 值的示例（不存储完整值）
type PrivacyMaskingValueSample struct {
	Kind   PrivacyMaskingKind   `json:"kind"`
	Source PrivacyMaskingSource `json:"source,omitempty"`
	Prefix string               `json:"prefix"` // 前几个字符，仅对带公开前缀的类型保留
	Length int                  `json:"length"`
}

// PrivacyMaskingDetectionSummary 按「类型 + 来源」聚合的命中数（仅元数据）
type PrivacyMaskingDetectionSummary struct {
	Kind   string               `json:"kind"`
	Source PrivacyMaskingSource `json:"source"`
	Count  int                  `json:"count"`
	Action PrivacyMaskingAction `json:"action"`
}

// PrivacyMaskingLogFilter 管理后台日志查询条件
type PrivacyMaskingLogFilter struct {
	Page      int
	PageSize  int
	Endpoint  string
	Kind      string
	Source    string
	Model     string
	UserID    *int64
	APIKeyID  *int64
	GroupID   *int64
	Blocked   *bool
	StartTime *time.Time
	EndTime   *time.Time
}

// PrivacyMaskingEndpointSummary 按 API 接口聚合的脱敏统计
type PrivacyMaskingEndpointSummary struct {
	Endpoint      string    `json:"endpoint"`
	EventCount    int64     `json:"event_count"`
	BlockedCount  int64     `json:"blocked_count"`
	DetectedCount int64     `json:"detected_count"`
	MaskedCount   int64     `json:"masked_count"`
	WarnedCount   int64     `json:"warned_count"`
	LastSeenAt    time.Time `json:"last_seen_at"`
}

// PrivacyMaskingStats 脱敏统计概览
type PrivacyMaskingStats struct {
	Since         time.Time        `json:"since"`
	EventCount    int64            `json:"event_count"`
	BlockedCount  int64            `json:"blocked_count"`
	DetectedCount int64            `json:"detected_count"`
	MaskedCount   int64            `json:"masked_count"`
	WarnedCount   int64            `json:"warned_count"`
	ByKind        map[string]int64 `json:"by_kind"`
	BySource      map[string]int64 `json:"by_source"`
}

// PrivacyMaskingStore 脱敏配置与日志的持久化接口（由 repository 实现）
type PrivacyMaskingStore interface {
	GetGlobalConfig(ctx context.Context) (*PrivacyMaskingConfig, error)
	SaveGlobalConfig(ctx context.Context, cfg *PrivacyMaskingConfig) error
	InsertLog(ctx context.Context, log *PrivacyMaskingLog) error
	ListLogs(ctx context.Context, filter PrivacyMaskingLogFilter) ([]PrivacyMaskingLog, int64, error)
	ListEndpointSummary(ctx context.Context, start, end *time.Time) ([]PrivacyMaskingEndpointSummary, error)
	GetStats(ctx context.Context, since time.Time) (*PrivacyMaskingStats, error)
}

// ErrPrivacyMaskingInvalidConfig 配置校验失败
var ErrPrivacyMaskingInvalidConfig = errors.New("invalid privacy masking config")

// ErrPrivacyMaskingStoreUnavailable 未配置持久化存储
var ErrPrivacyMaskingStoreUnavailable = errors.New("privacy masking store unavailable")

// privacyMaskingConfigTTL 配置缓存时间；管理员保存后会立即失效，TTL 只用于多实例间的最终一致
const privacyMaskingConfigTTL = 10 * time.Second

// placeholderPattern 占位符格式 {{KIND_hash}}
var placeholderPattern = regexp.MustCompile(`\{\{([A-Z][A-Z0-9_]*)_([a-z0-9]{8})\}\}`)

// PrivacyMaskingService 隐私脱敏服务
type PrivacyMaskingService struct {
	store   PrivacyMaskingStore
	smart   SmartDetector
	hmacKey []byte // HMAC key for generating stable placeholders

	mu          sync.RWMutex
	config      *PrivacyMaskingConfig
	rules       []*maskingRule
	configCache time.Time
}

// maskingRule 编译后的脱敏规则
type maskingRule struct {
	Kind    PrivacyMaskingKind
	Pattern *regexp.Regexp
	Action  PrivacyMaskingAction
	// base64Guard 跳过紧邻 base64 字符的命中
	base64Guard bool
}

// MaskingDetection 检测结果
type MaskingDetection struct {
	Source PrivacyMaskingSource
	Kind   PrivacyMaskingKind
	Value  string
	Start  int
	End    int
	Action PrivacyMaskingAction
}

// MaskingResult 脱敏结果
type MaskingResult struct {
	Masked       string
	Detections   []MaskingDetection
	ShouldBlock  bool
	HasWarnings  bool
	MaskedCount  int
	WarnedCount  int
	BlockedCount int
	// Placeholders 占位符 -> 原始值，仅在本次请求生命周期内存在于内存中
	Placeholders map[string]string
	SmartStatus  string
	// ShadowDetections shadow 模式下 L2 的额外命中（只记日志，不参与改写/阻断）
	ShadowDetections []MaskingDetection
}

// NewPrivacyMaskingService 创建脱敏服务
// Create a new privacy masking service instance
func NewPrivacyMaskingService(store PrivacyMaskingStore) (*PrivacyMaskingService, error) {
	// HMAC key 每个进程随机生成：占位符只需在单次请求内稳定
	hmacKey := make([]byte, 32)
	if _, err := rand.Read(hmacKey); err != nil {
		return nil, fmt.Errorf("failed to generate HMAC key: %w", err)
	}
	return &PrivacyMaskingService{store: store, smart: NewPresidioSmartDetector(), hmacKey: hmacKey}, nil
}

func defaultPrivacyMaskingConfig() *PrivacyMaskingConfig {
	return &PrivacyMaskingConfig{
		Enabled:     false,
		MaskSecrets: true,
		MaskedKinds: map[string]bool{},
		CustomRules: []PrivacyMaskingRule{},
		AllowList:   []string{},
		KindActions: map[string]PrivacyMaskingAction{},

		SmartTimeoutMS: DefaultSmartTimeoutMS,
		SmartMinScore:  DefaultSmartMinScore,
		SmartEntities:  DefaultSmartEntities(),
	}
}

// LoadConfig 加载全局配置（带短 TTL 缓存）
// 数据库暂时不可用时沿用上一次成功加载的配置；从未加载成功则返回错误，由调用方阻断请求。
func (s *PrivacyMaskingService) LoadConfig(ctx context.Context) (*PrivacyMaskingConfig, error) {
	cfg, _, err := s.snapshot(ctx)
	return cfg, err
}

// snapshot 返回一致的配置与已编译规则
func (s *PrivacyMaskingService) snapshot(ctx context.Context) (*PrivacyMaskingConfig, []*maskingRule, error) {
	s.mu.RLock()
	cfg, rules, loadedAt := s.config, s.rules, s.configCache
	s.mu.RUnlock()

	if cfg != nil && (s.store == nil || time.Since(loadedAt) < privacyMaskingConfigTTL) {
		return cfg, rules, nil
	}
	if s.store == nil {
		return defaultPrivacyMaskingConfig(), nil, nil
	}

	loaded, err := s.store.GetGlobalConfig(ctx)
	if err != nil || loaded == nil {
		if cfg != nil {
			return cfg, rules, nil
		}
		if err == nil {
			err = errors.New("privacy masking config not found")
		}
		return nil, nil, fmt.Errorf("load privacy masking config: %w", err)
	}

	compiled := compileMaskingRules(loaded)
	s.mu.Lock()
	s.config, s.rules, s.configCache = loaded, compiled, time.Now()
	s.mu.Unlock()
	return loaded, compiled, nil
}

// applyConfig 直接设置配置（测试与保存后使用）
func (s *PrivacyMaskingService) applyConfig(cfg *PrivacyMaskingConfig) {
	compiled := compileMaskingRules(cfg)
	s.mu.Lock()
	s.config, s.rules, s.configCache = cfg, compiled, time.Now()
	s.mu.Unlock()
}

// InvalidateConfig 让下一次请求重新从数据库加载配置
func (s *PrivacyMaskingService) InvalidateConfig() {
	s.mu.Lock()
	s.configCache = time.Time{}
	s.mu.Unlock()
}

// compileMaskingRules 编译所有规则
func compileMaskingRules(cfg *PrivacyMaskingConfig) []*maskingRule {
	if cfg == nil {
		return nil
	}
	rules := make([]*maskingRule, 0)
	actionFor := func(kind PrivacyMaskingKind) PrivacyMaskingAction {
		if action, ok := cfg.KindActions[string(kind)]; ok && action.IsValid() {
			return action
		}
		return PrivacyMaskingActionMask
	}
	// MaskedKinds 中显式设为 false 的类型不检测
	kindEnabled := func(kind PrivacyMaskingKind) bool {
		enabled, ok := cfg.MaskedKinds[string(kind)]
		return !ok || enabled
	}
	add := func(p builtinRule) {
		if kindEnabled(p.kind) {
			rules = append(rules, &maskingRule{Kind: p.kind, Pattern: p.pattern, Action: actionFor(p.kind), base64Guard: p.base64Guard})
		}
	}

	if cfg.MaskSecrets {
		for _, p := range builtinSecretRules {
			add(p)
		}
	}
	if cfg.MaskPersonal {
		for _, p := range builtinPersonalRules {
			add(p)
		}
	}
	for _, customRule := range cfg.CustomRules {
		pattern, err := regexp.Compile(customRule.Pattern)
		if err != nil {
			continue
		}
		kind := customRule.Kind
		if !privacyMaskingKindPattern.MatchString(string(kind)) {
			kind = KindCustom
		}
		action := customRule.Action
		if !action.IsValid() {
			action = actionFor(kind)
		}
		rules = append(rules, &maskingRule{Kind: kind, Pattern: pattern, Action: action})
	}
	return rules
}

type builtinRule struct {
	kind    PrivacyMaskingKind
	pattern *regexp.Regexp
	// base64Guard 命中片段紧邻 + / = 时视为 base64 数据（如图片）的一段而跳过
	base64Guard bool
}

func isBase64Neighbor(text string, start, end int) bool {
	isB64 := func(ch byte) bool { return ch == '+' || ch == '/' || ch == '=' }
	return (start > 0 && isB64(text[start-1])) || (end < len(text) && isB64(text[end]))
}

// 顺序即优先级：同一片段被多条规则命中时保留先出现的（具体规则在前，通用规则在后）
var builtinSecretRules = []builtinRule{
	{kind: KindPrivateKey, pattern: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
	{kind: KindAPIKey, pattern: regexp.MustCompile(`\b(sk-ant-[a-zA-Z0-9_-]{20,})`)},                           // Anthropic style
	{kind: KindAPIKey, pattern: regexp.MustCompile(`\b(sk-[a-zA-Z0-9_-]{20,})`)},                               // OpenAI style
	{kind: KindToken, pattern: regexp.MustCompile(`\b(gh[pousr]_[a-zA-Z0-9]{36,})\b`)},                         // GitHub tokens
	{kind: KindToken, pattern: regexp.MustCompile(`\b(eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)`)}, // JWT
	{kind: KindPassword, pattern: regexp.MustCompile(`(?i)(?:password|pwd|passwd)\s*[:=]\s*['"]?([^'"\s\\]{8,})`)},
	{kind: KindAPIKey, pattern: regexp.MustCompile(`\b([a-zA-Z0-9]{32,})\b`), base64Guard: true}, // Generic long keys
}

var builtinPersonalRules = []builtinRule{
	{kind: KindEmail, pattern: regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)},
	{kind: KindPhone, pattern: regexp.MustCompile(`\b(?:\+?1[-.]?)?\(?\d{3}\)?[-.]?\d{3}[-.]?\d{4}\b`)}, // US phone
	{kind: KindPhone, pattern: regexp.MustCompile(`(?:\+86)?\b1[3-9]\d{9}\b`)},                          // China phone
	{kind: KindCreditCard, pattern: regexp.MustCompile(`\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b`)},
}

// ValidatePrivacyMaskingConfig 校验管理员提交的配置
func ValidatePrivacyMaskingConfig(cfg *PrivacyMaskingConfig) error {
	if cfg == nil {
		return fmt.Errorf("%w: config is required", ErrPrivacyMaskingInvalidConfig)
	}
	for kind, action := range cfg.KindActions {
		if !action.IsValid() {
			return fmt.Errorf("%w: invalid action %q for kind %s", ErrPrivacyMaskingInvalidConfig, action, kind)
		}
	}
	for i, rule := range cfg.CustomRules {
		if strings.TrimSpace(rule.Pattern) == "" {
			return fmt.Errorf("%w: custom rule #%d has empty pattern", ErrPrivacyMaskingInvalidConfig, i+1)
		}
		if _, err := regexp.Compile(rule.Pattern); err != nil {
			return fmt.Errorf("%w: custom rule #%d: %v", ErrPrivacyMaskingInvalidConfig, i+1, err)
		}
		if rule.Kind != "" && !privacyMaskingKindPattern.MatchString(string(rule.Kind)) {
			return fmt.Errorf("%w: custom rule #%d kind must match [A-Z][A-Z0-9_]*", ErrPrivacyMaskingInvalidConfig, i+1)
		}
		if rule.Action != "" && !rule.Action.IsValid() {
			return fmt.Errorf("%w: custom rule #%d has invalid action %q", ErrPrivacyMaskingInvalidConfig, i+1, rule.Action)
		}
	}
	return validateSmartConfig(cfg)
}

// Mask 对文本进行脱敏（仅规则，不调用智能检测旁路）
func (s *PrivacyMaskingService) Mask(ctx context.Context, text string) (*MaskingResult, error) {
	cfg, rules, err := s.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return &MaskingResult{Masked: text}, nil
	}
	return s.buildMaskingResult(text, detectWithRules(cfg, rules, text), nil), nil
}

func detectWithRules(cfg *PrivacyMaskingConfig, rules []*maskingRule, text string) []MaskingDetection {
	detections := make([]MaskingDetection, 0)
	for _, rule := range rules {
		for _, match := range rule.Pattern.FindAllStringSubmatchIndex(text, -1) {
			start, end := match[0], match[1]
			// 如果有捕获组，使用第一个捕获组
			if len(match) >= 4 && match[2] >= 0 {
				start, end = match[2], match[3]
			}
			if start >= end || (rule.base64Guard && isBase64Neighbor(text, start, end)) {
				continue
			}
			value := text[start:end]
			if isAllowedValue(cfg, value) {
				continue
			}
			detections = append(detections, MaskingDetection{
				Source: PrivacyMaskingSourceRule, Kind: rule.Kind, Value: value, Start: start, End: end, Action: rule.Action,
			})
		}
	}
	return detections
}

// buildMaskingResult 合并两层结果并应用；规则层（L1）命中的区间优先，见 mergeLayerDetections
func (s *PrivacyMaskingService) buildMaskingResult(text string, ruleHits, smartHits []MaskingDetection) *MaskingResult {
	result := &MaskingResult{Masked: text, Detections: mergeLayerDetections(ruleHits, smartHits)}
	if len(result.Detections) > 0 {
		result.Masked = s.applyMasking(text, result)
	}
	return result
}

// mergeLayerDetections 先确定规则层（L1）的命中，再加入与任何 L1 命中都不重叠的智能层（L2）命中。
// 只要和 L1 有一个字节重叠，L2 命中整体丢弃，保证规则识别出的密钥不会被 L2 的区间截断而部分外泄。
func mergeLayerDetections(ruleHits, smartHits []MaskingDetection) []MaskingDetection {
	kept := dedupeDetections(ruleHits)
	if len(smartHits) == 0 {
		return kept
	}
	// 先剔除与 L1 重叠的 L2 命中，再在剩余 L2 命中之间去重，避免被丢弃的 L2 命中挤掉其他合法命中
	remaining := make([]MaskingDetection, 0, len(smartHits))
	for _, det := range smartHits {
		// kept 按 Start 升序且互不重叠：找第一个 End > det.Start 的 L1 命中，判断是否与 det 相交
		i := sort.Search(len(kept), func(i int) bool { return kept[i].End > det.Start })
		if i < len(kept) && kept[i].Start < det.End {
			continue
		}
		remaining = append(remaining, det)
	}
	merged := append(make([]MaskingDetection, 0, len(kept)+len(remaining)), kept...)
	merged = append(merged, dedupeDetections(remaining)...)
	sort.SliceStable(merged, func(i, j int) bool { return merged[i].Start < merged[j].Start })
	return merged
}

// dedupeDetections 去掉重叠的命中：多条规则命中同一片段时只保留最先出现、最长的一条，
// 否则从后往前替换会破坏文本。规则顺序决定优先级（具体规则排在通用规则之前）。
func dedupeDetections(detections []MaskingDetection) []MaskingDetection {
	if len(detections) < 2 {
		return detections
	}
	sort.SliceStable(detections, func(i, j int) bool {
		if detections[i].Start != detections[j].Start {
			return detections[i].Start < detections[j].Start
		}
		return detections[i].End > detections[j].End
	})
	kept := detections[:0:0]
	lastEnd := -1
	for _, det := range detections {
		if det.Start < lastEnd {
			continue
		}
		kept = append(kept, det)
		lastEnd = det.End
	}
	return kept
}

// applyMasking 应用脱敏（detections 已按位置升序且不重叠）
func (s *PrivacyMaskingService) applyMasking(text string, result *MaskingResult) string {
	var b strings.Builder
	b.Grow(len(text))
	cursor := 0
	for _, det := range result.Detections {
		switch det.Action {
		case PrivacyMaskingActionWarn:
			result.HasWarnings = true
			result.WarnedCount++
			continue
		case PrivacyMaskingActionBlock:
			result.ShouldBlock = true
			result.BlockedCount++
		default:
			result.MaskedCount++
		}
		placeholder := s.generatePlaceholder(det.Kind, det.Value)
		if result.Placeholders == nil {
			result.Placeholders = make(map[string]string)
		}
		result.Placeholders[placeholder] = det.Value
		_, _ = b.WriteString(text[cursor:det.Start])
		_, _ = b.WriteString(placeholder)
		cursor = det.End
	}
	_, _ = b.WriteString(text[cursor:])
	return b.String()
}

// generatePlaceholder 生成稳定的占位符
// Generate a stable placeholder for a sensitive value using HMAC-SHA256
func (s *PrivacyMaskingService) generatePlaceholder(kind PrivacyMaskingKind, value string) string {
	h := hmac.New(sha256.New, s.hmacKey)
	_, _ = h.Write([]byte(value))
	suffix := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h.Sum(nil)[:8])
	return fmt.Sprintf("{{%s_%s}}", kind, strings.ToLower(suffix)[:8])
}

// UnmaskWith 使用本次请求的占位符映射恢复原始值
func UnmaskWith(placeholders map[string]string, text string) string {
	if len(placeholders) == 0 || !strings.Contains(text, "{{") {
		return text
	}
	return placeholderPattern.ReplaceAllStringFunc(text, func(ph string) string {
		if original, ok := placeholders[ph]; ok {
			return original
		}
		return ph
	})
}

// isAllowedValue 检查值是否在白名单中（精确匹配，不区分大小写）
func isAllowedValue(cfg *PrivacyMaskingConfig, value string) bool {
	for _, allowed := range cfg.AllowList {
		if strings.EqualFold(allowed, value) {
			return true
		}
	}
	return false
}

// MaskJSON 对 JSON 进行脱敏；脱敏后不再是合法 JSON 时返回错误（失败即阻断，绝不放行原文）
//
// 规则层 × 智能层的配合：
//  1. 总开关 cfg.Enabled 关闭时两层都不运行，原样返回；
//  2. 规则层（L1：内置规则 + 自定义规则 + 白名单）在总开关打开时总是先运行；
//  3. 智能层（L2：Presidio 旁路）仅在 SmartMaskingEnabled 打开且配置了旁路地址时在 L1 之后运行；
//     扫描消息正文、tool/function 参数等字段（见 collectSmartSegments）；
//  4. 两层命中区间重叠时 L1 优先（mergeLayerDetections）；高风险密钥类仍以规则层为准；
//  5. 旁路超时 / 非 200 / 连接失败时只跳过 L2（SmartStatus=degraded），L1 的命中与动作照常生效；
//     不会因为 L2 失败本身拒绝请求，但 L1 的 block 仍会阻断；规则层自身故障仍拒绝转发；
//  6. 合并后按类型动作处理：mask / warn / block；非 shadow 时任一层的 block 命中都会阻断请求；
//  7. SmartShadowMode 打开时 L2 命中只写入日志（ShadowDetections），不改写请求、不因 L2 阻断。
func (s *PrivacyMaskingService) MaskJSON(ctx context.Context, data []byte) ([]byte, *MaskingResult, error) {
	cfg, rules, err := s.snapshot(ctx)
	if err != nil {
		return nil, nil, err
	}
	if !cfg.Enabled {
		return data, &MaskingResult{Masked: string(data)}, nil
	}
	text := string(data)
	ruleHits := detectWithRules(cfg, rules, text)
	var smartHits []MaskingDetection
	smartStatus := SmartStatusOff
	if cfg.SmartMaskingEnabled {
		smartHits, smartStatus = s.detectSmart(ctx, cfg, data)
	}
	applySmart := smartHits
	var shadowHits []MaskingDetection
	if cfg.SmartShadowMode && len(smartHits) > 0 {
		// shadow：L2 命中只记日志，改写与阻断完全由 L1 决定
		shadowHits = smartHits
		applySmart = nil
		if smartStatus == SmartStatusOK {
			smartStatus = SmartStatusShadow
		}
	}
	result := s.buildMaskingResult(text, ruleHits, applySmart)
	result.SmartStatus = smartStatus
	result.ShadowDetections = shadowHits
	if len(result.Placeholders) == 0 {
		return data, result, nil
	}
	masked := []byte(result.Masked)
	if !json.Valid(masked) {
		return nil, result, errors.New("masked body is not valid JSON")
	}
	return masked, result, nil
}

// maskingSamplePrefixKinds 只有这些类型的前缀是公开的格式标识（如 sk-、ghp_、eyJ），可安全保留
var maskingSamplePrefixKinds = map[PrivacyMaskingKind]bool{
	KindAPIKey: true,
	KindToken:  true,
}

// CreateSamplePrefix 创建值的安全前缀示例
func CreateSamplePrefix(kind PrivacyMaskingKind, value string, maxLen int) string {
	if !maskingSamplePrefixKinds[kind] || len(value) < 16 {
		return ""
	}
	if maxLen <= 0 || maxLen > 4 {
		maxLen = 4
	}
	return value[:maxLen] + "..."
}

// BuildPrivacyMaskingLog 由脱敏结果生成仅含元数据的日志记录
func BuildPrivacyMaskingLog(result *MaskingResult) *PrivacyMaskingLog {
	if result == nil || (len(result.Detections) == 0 && len(result.ShadowDetections) == 0) {
		return nil
	}
	kinds := make(map[string]int)
	actions := make(map[string]PrivacyMaskingAction)
	samples := make([]PrivacyMaskingValueSample, 0, 10)
	type layerKind struct {
		source PrivacyMaskingSource
		kind   string
	}
	bySource := make(map[layerKind]*PrivacyMaskingDetectionSummary)

	add := func(det MaskingDetection, shadow bool) {
		kind := string(det.Kind)
		kinds[kind]++
		source := det.Source
		if source == "" {
			source = PrivacyMaskingSourceRule
		}
		key := layerKind{source, kind}
		summary := bySource[key]
		if summary == nil {
			summary = &PrivacyMaskingDetectionSummary{Kind: kind, Source: source}
			bySource[key] = summary
		}
		summary.Count++
		// shadow 命中只记元数据：动作记为 warn，避免把未实际阻断的请求标成 block
		action := det.Action
		if shadow {
			action = PrivacyMaskingActionWarn
		}
		if actionSeverity(action) > actionSeverity(summary.Action) {
			summary.Action = action
		}
		if actionSeverity(action) > actionSeverity(actions[kind]) {
			actions[kind] = action
		}
		if len(samples) < 10 {
			samples = append(samples, PrivacyMaskingValueSample{
				Kind:   det.Kind,
				Source: source,
				Prefix: CreateSamplePrefix(det.Kind, det.Value, 4),
				Length: len(det.Value),
			})
		}
	}
	for _, det := range result.Detections {
		add(det, false)
	}
	for _, det := range result.ShadowDetections {
		add(det, true)
	}
	detections := make([]PrivacyMaskingDetectionSummary, 0, len(bySource))
	for _, summary := range bySource {
		detections = append(detections, *summary)
	}
	sort.Slice(detections, func(i, j int) bool {
		if detections[i].Source != detections[j].Source {
			return detections[i].Source < detections[j].Source
		}
		return detections[i].Kind < detections[j].Kind
	})
	return &PrivacyMaskingLog{
		DetectedAt:     time.Now(),
		Kinds:          kinds,
		Actions:        actions,
		Detections:     detections,
		SmartStatus:    result.SmartStatus,
		TotalCount:     len(result.Detections) + len(result.ShadowDetections),
		MaskedCount:    result.MaskedCount,
		WarnedCount:    result.WarnedCount,
		BlockedCount:   result.BlockedCount,
		RequestBlocked: result.ShouldBlock,
		ValueSamples:   samples,
	}
}

func actionSeverity(a PrivacyMaskingAction) int {
	switch a {
	case PrivacyMaskingActionBlock:
		return 3
	case PrivacyMaskingActionMask:
		return 2
	case PrivacyMaskingActionWarn:
		return 1
	}
	return 0
}

// LogMasking 记录脱敏事件
func (s *PrivacyMaskingService) LogMasking(ctx context.Context, log *PrivacyMaskingLog) error {
	if log == nil {
		return nil
	}
	if s.store == nil {
		return ErrPrivacyMaskingStoreUnavailable
	}
	return s.store.InsertLog(ctx, log)
}

// GetConfig 管理后台读取全局配置（不走缓存）
func (s *PrivacyMaskingService) GetConfig(ctx context.Context) (*PrivacyMaskingConfig, error) {
	if s.store == nil {
		return nil, ErrPrivacyMaskingStoreUnavailable
	}
	return s.store.GetGlobalConfig(ctx)
}

// SaveConfig 校验并保存全局配置，保存成功后本实例立即生效
func (s *PrivacyMaskingService) SaveConfig(ctx context.Context, cfg *PrivacyMaskingConfig) error {
	if err := ValidatePrivacyMaskingConfig(cfg); err != nil {
		return err
	}
	if s.store == nil {
		return ErrPrivacyMaskingStoreUnavailable
	}
	if cfg.MaskedKinds == nil {
		cfg.MaskedKinds = map[string]bool{}
	}
	if cfg.CustomRules == nil {
		cfg.CustomRules = []PrivacyMaskingRule{}
	}
	if cfg.AllowList == nil {
		cfg.AllowList = []string{}
	}
	if cfg.KindActions == nil {
		cfg.KindActions = map[string]PrivacyMaskingAction{}
	}
	cfg.SmartSidecarURL = strings.TrimSpace(cfg.SmartSidecarURL)
	if cfg.SmartTimeoutMS == 0 {
		cfg.SmartTimeoutMS = DefaultSmartTimeoutMS
	}
	if cfg.SmartEntities == nil {
		cfg.SmartEntities = []string{}
	}
	for i, kind := range cfg.SmartEntities {
		cfg.SmartEntities[i] = normalizeSmartKind(kind)
	}
	if err := s.store.SaveGlobalConfig(ctx, cfg); err != nil {
		return err
	}
	s.InvalidateConfig()
	return nil
}

// ListLogs 管理后台分页查询脱敏日志
func (s *PrivacyMaskingService) ListLogs(ctx context.Context, filter PrivacyMaskingLogFilter) ([]PrivacyMaskingLog, int64, error) {
	if s.store == nil {
		return nil, 0, ErrPrivacyMaskingStoreUnavailable
	}
	return s.store.ListLogs(ctx, filter)
}

// ListEndpointSummary 管理后台按 API 接口聚合脱敏事件
func (s *PrivacyMaskingService) ListEndpointSummary(ctx context.Context, start, end *time.Time) ([]PrivacyMaskingEndpointSummary, error) {
	if s.store == nil {
		return nil, ErrPrivacyMaskingStoreUnavailable
	}
	return s.store.ListEndpointSummary(ctx, start, end)
}

// GetStats 管理后台统计概览
func (s *PrivacyMaskingService) GetStats(ctx context.Context, since time.Time) (*PrivacyMaskingStats, error) {
	if s.store == nil {
		return nil, ErrPrivacyMaskingStoreUnavailable
	}
	return s.store.GetStats(ctx, since)
}
