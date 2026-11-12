export default {
  privacyMasking: {
    title: '隐私脱敏',
    description: '在请求发送到上游前自动检测并脱敏敏感信息，并按 API 接口记录脱敏日志',

    // 标签页
    tabs: {
      rules: '规则配置',
      logs: '脱敏日志',
    },

    // 全局开关
    enabled: {
      title: '启用隐私脱敏',
      description: '在请求发送到上游前自动检测并脱敏敏感信息',
      hint: '关闭后所有脱敏规则停止工作，请求将直接转发；保存后立即生效',
    },

    // 两层检测的名称
    layers: {
      rule: '规则',
      smart: '智能',
      ruleL1: '规则（L1）',
      smartL2: '智能（L2）',
      ruleBadge: '规则检测（L1）',
      smartBadge: '智能检测（L2）',
    },

    // 规则层 × 智能层配合说明
    cooperation: {
      title: '配合说明：规则层（L1）× 智能层（L2）',
      step1: '总开关同时控制两层：关闭「启用隐私脱敏」后，规则层和智能层都不运行，请求原样转发。',
      step2: '规则层（L1）总是先运行：内置规则、自定义规则和白名单，处理密钥、令牌、邮箱、电话等格式化数据。',
      step3: '智能层（L2）可选：仅当「智能检测」开关打开且配置了旁路地址时，才在 L1 之后调用 Presidio 旁路，只扫描消息正文类字段（content、text、system、prompt 等）。',
      step4: '同一段文本两层都命中时，以规则层（L1）为准，L2 的重叠命中整体丢弃。',
      step5: '旁路超时、返回错误或无法连接时只跳过 L2：L1 的命中与动作照常生效（包括阻止），请求不会因为 L2 失败本身被拒绝，上游自身的错误也照常返回。',
      step6: '合并后按每种类型的动作处理（脱敏 / 仅警告 / 阻止），任一层命中「阻止」类型都会拦截请求；日志按来源分别标注「规则」或「智能」，只记录类型与数量。',
      step7: '影子模式（Shadow）：打开后智能层仍会调用旁路并在日志中记录额外命中（仅元数据），但不改写请求、也不因智能层命中阻断；规则层照常改写与阻断。',
    },

    // 基础配置
    basic: {
      title: '基础配置',
      maskSecrets: {
        title: '脱敏密钥和令牌',
        description: '自动检测并脱敏 API 密钥、私钥、令牌、密码等敏感凭证',
      },
      maskPersonal: {
        title: '脱敏个人信息',
        description: '自动检测并脱敏邮箱、电话、信用卡号等个人身份信息',
      },
    },

    // 动作配置
    actions: {
      title: '类型与动作',
      description: '勾选需要检测的类型，并为每种类型选择动作：脱敏后转发、仅警告（原文转发）或直接阻止请求',
      mask: '脱敏 (推荐)',
      warn: '仅警告',
      block: '阻止请求',
      kinds: {
        API_KEY: {
          label: 'API 密钥',
          description: 'OpenAI、Anthropic 等 API 密钥',
        },
        PRIVATE_KEY: {
          label: '私钥',
          description: 'RSA、SSH 私钥',
        },
        TOKEN: {
          label: '令牌',
          description: 'JWT、GitHub token 等',
        },
        PASSWORD: {
          label: '密码',
          description: '密码字段',
        },
        EMAIL: {
          label: '邮箱',
          description: '电子邮箱地址',
        },
        PHONE: {
          label: '电话',
          description: '电话号码',
        },
        CREDIT_CARD: {
          label: '信用卡',
          description: '信用卡号',
        },
        PERSON: {
          label: '人名',
          description: '人名（智能检测）',
        },
        LOCATION: {
          label: '地点',
          description: '城市、国家、地址等地点（智能检测）',
        },
        ORG: {
          label: '机构',
          description: '公司、组织机构名称（智能检测）',
        },
        NRP: {
          label: '族群/宗教/政治',
          description: '国籍、宗教、政治团体等（智能检测，误报较多）',
        },
        DATE_TIME: {
          label: '日期时间',
          description: '日期与时间（智能检测，误报较多）',
        },
        IP_ADDRESS: {
          label: 'IP 地址',
          description: 'IPv4 / IPv6 地址（智能检测）',
        },
        IBAN: {
          label: 'IBAN',
          description: '国际银行账号（智能检测）',
        },
        URL: {
          label: 'URL',
          description: '网址（智能检测，误报可能较多）',
        },
        CUSTOM: {
          label: '自定义',
          description: '自定义规则命中',
        },
      },
    },

    // 智能检测（Presidio 旁路）
    smart: {
      title: '智能检测 / Presidio（L2）',
      badge: '灰度',
      optionalBadge: '可选旁路',
      description:
        '在规则层（L1）之后调用 Presidio 旁路服务识别人名、地点、机构，以及邮箱、电话、证件号、卡号等实体，替换为占位符并在响应中恢复；与 L1 重叠时以 L1 为准。扫描消息正文与 tool/function 参数等字段；日志标注为「智能」，只记录类型与数量。密钥类高风险类型仍由规则层强制。',
      status: {
        label: '旁路状态：',
        unknown: '未检测',
        ok: '已连接（{ms} ms）',
        failed: '连接失败',
        unconfigured: '未配置地址',
        independent: '（连接状态与启用开关相互独立）',
      },
      url: '旁路服务地址',
      urlHint: '留空时使用后端环境变量 PRIVACY_MASKING_SMART_URL；docker compose 默认地址为 http://privacy-ner:5002',
      check: '检测连接',
      checking: '检测中...',
      checkOk: '连接正常：{url}（{ms} ms）',
      checkFailed: '连接失败：{error}',
      timeout: '超时（毫秒）',
      timeoutHint: '单次请求的硬超时，建议 50~100 ms，默认 80 ms',
      minScore: '置信度阈值',
      minScoreHint: '0~1，低于阈值的实体不处理，默认 0.6',
      entities: '实体类型与动作',
      fallbackHint: '旁路超时、出错或未部署时只跳过智能层：规则层（L1）的命中与动作照常生效（包括阻止），请求不会因智能层失败本身被拒绝。规则层自身故障仍拒绝转发。',
      shadow: {
        title: '影子模式（只记日志，不改写）',
        description: '开启后智能层命中只写入脱敏日志（标注为智能 / smart_status=shadow），不改写发往上游的请求，也不因智能层命中阻断。规则层仍照常工作。',
      },
    },

    // 白名单
    allowList: {
      title: '白名单',
      description: '这些值永远不会被脱敏（每行一个，精确匹配，不区分大小写）',
      placeholder: "example-key-12345\ntest{'@'}example.com\n+1234567890",
      hint: '添加已知安全的值，如测试密钥',
    },

    // 自定义规则
    customRules: {
      title: '自定义规则',
      description: '使用正则表达式定义自定义的脱敏规则；有捕获组时只替换第一个捕获组',
      pattern: '正则表达式',
      action: '动作',
      add: '+ 添加规则',
      remove: '删除',
      patternPlaceholder: '例如: secret-[a-zA-Z0-9]+',
      kindPlaceholder: '类型，如 CUSTOM',
    },

    // 日志
    logs: {
      title: '脱敏日志',
      refresh: '刷新',
      empty: '暂无脱敏日志',
      disabledHint: '隐私脱敏当前未启用，网关不会产生新的脱敏日志。请在“规则配置”中开启。',
      unknownEndpoint: '(未知接口)',
      endpoints: {
        title: '按 API 接口统计',
        hint: '点击某一行按该接口过滤日志',
        events: '事件数',
        blocked: '阻止',
        detected: '命中值',
        lastSeen: '最近一次',
      },
      stats: {
        events: '脱敏事件',
        blocked: '被阻止的请求',
        masked: '已脱敏的值',
        warned: '仅警告的值',
        bySource: '按来源统计命中值：',
      },
      filters: {
        all: '全部',
        allEndpoints: '全部接口',
        source: '来源',
        allSources: '全部来源',
        endpoint: 'API 接口',
        kind: '类型',
        result: '结果',
        model: '模型',
        userId: '用户 ID',
        apiKeyId: 'API Key ID',
      },
      columns: {
        time: '时间',
        endpoint: '接口 / 模型',
        caller: '调用方',
        source: '来源',
        kinds: '类型',
        count: '数量',
        action: '处理',
        status: '状态',
        requestId: '请求 ID',
      },
      caller: {
        user: '用户',
        apiKey: 'Key',
        group: '分组',
      },
      actions: {
        masked: '已脱敏',
        warned: '已警告',
        blocked: '已阻止',
      },
      status: {
        blocked: '已阻止',
        passed: '已通过',
      },
      smartStatus: {
        degraded: '智能层已降级（仅规则）',
        unconfigured: '智能层未配置（仅规则）',
        shadow: '智能层影子模式（只记日志）',
      },
    },

    // 按钮和操作
    buttons: {
      save: '保存配置',
      saving: '保存中...',
    },

    // 消息
    messages: {
      saveSuccess: '配置已保存',
      saveError: '保存失败',
      loadError: '加载配置失败',
      loadLogsError: '加载脱敏日志失败',
    },

    // 帮助文本
    help: {
      howItWorks: {
        title: '工作原理',
        description: "脱敏功能会在请求发送到上游 API 前自动检测并替换敏感信息为占位符（如 {'{{'}API_KEY_hash{'}}'}），响应返回时再将占位符恢复为原始值。原始值仅存储在内存中，不会写入磁盘。",
      },
      placeholders: {
        title: '占位符格式',
        description: "敏感值会被替换为 {'{{'}KIND_hash{'}}'} 格式的占位符，例如 {'{{'}API_KEY_a3b4c5d6{'}}'}。相同的值总是生成相同的占位符，保证上下文一致性。",
      },
      safety: {
        title: '安全保障',
        description: '如果脱敏过程失败，请求将被直接阻止而不会发送到上游，确保敏感信息不会泄露。',
      },
    },
  },
}
