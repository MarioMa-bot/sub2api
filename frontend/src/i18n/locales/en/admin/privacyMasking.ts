export default {
  privacyMasking: {
    title: 'Privacy Masking',
    description: 'Auto-detect and mask sensitive data before sending to upstream, with masking logs per API endpoint',

    // Tabs
    tabs: {
      rules: 'Rules',
      logs: 'Masking Logs',
    },

    // Global toggle
    enabled: {
      title: 'Enable Privacy Masking',
      description: 'Auto-detect and mask sensitive data before sending to upstream',
      hint: 'When disabled, all masking rules stop working and requests are forwarded directly. Changes apply immediately after saving.',
    },

    // Names of the two detection layers
    layers: {
      rule: 'Rule',
      smart: 'Smart',
      ruleL1: 'Rule (L1)',
      smartL2: 'Smart (L2)',
      ruleBadge: 'Rule detection (L1)',
      smartBadge: 'Smart detection (L2)',
    },

    // How the rule layer and the smart layer work together
    cooperation: {
      title: 'How it works: rule layer (L1) × smart layer (L2)',
      step1: 'The master switch gates both layers: when Privacy Masking is disabled, neither layer runs and requests are forwarded unchanged.',
      step2: 'The rule layer (L1) always runs first: built-in rules, custom rules and the allow list, covering keys, tokens, emails, phone numbers and other structured data.',
      step3: 'The smart layer (L2) is optional: it calls the Presidio sidecar after L1 only when Smart detection is enabled and a sidecar URL is configured, and scans message text fields only (content, text, system, prompt, ...).',
      step4: 'When both layers hit the same text, the rule layer (L1) wins and the overlapping L2 hit is dropped.',
      step5: 'If the sidecar times out, returns an error or is unreachable, only L2 is skipped: L1 hits and actions still apply (including block). A request is never rejected because of the L2 failure itself, and normal upstream errors are still returned.',
      step6: 'Per-type actions then apply (mask / warn / block); a block-type hit from either layer stops the request. Logs label each hit as Rule or Smart and keep kinds and counts only.',
      step7: 'Shadow mode: when on, the smart layer still calls the sidecar and records extra hits in logs (metadata only), but does not rewrite the request or block because of smart hits. The rule layer still rewrites and blocks as usual.',
    },

    // Basic settings
    basic: {
      title: 'Basic Settings',
      maskSecrets: {
        title: 'Mask Secrets',
        description: 'Auto-detect and mask API keys, private keys, tokens, passwords',
      },
      maskPersonal: {
        title: 'Mask Personal Data',
        description: 'Auto-detect and mask emails, phone numbers, credit cards',
      },
    },

    // Action settings
    actions: {
      title: 'Types & Actions',
      description: 'Choose which types to detect and the action for each: mask and forward, warn only (forward original), or block the request',
      mask: 'Mask (Recommended)',
      warn: 'Warn Only',
      block: 'Block Request',
      kinds: {
        API_KEY: {
          label: 'API Keys',
          description: 'OpenAI, Anthropic and other API keys',
        },
        PRIVATE_KEY: {
          label: 'Private Keys',
          description: 'RSA, SSH private keys',
        },
        TOKEN: {
          label: 'Tokens',
          description: 'JWT, GitHub tokens',
        },
        PASSWORD: {
          label: 'Passwords',
          description: 'Password fields',
        },
        EMAIL: {
          label: 'Emails',
          description: 'Email addresses',
        },
        PHONE: {
          label: 'Phone Numbers',
          description: 'Phone numbers',
        },
        CREDIT_CARD: {
          label: 'Credit Cards',
          description: 'Credit card numbers',
        },
        PERSON: {
          label: 'Person',
          description: 'Person names (smart detection)',
        },
        LOCATION: {
          label: 'Location',
          description: 'Cities, countries, addresses (smart detection)',
        },
        ORG: {
          label: 'Organization',
          description: 'Company and organization names (smart detection)',
        },
        NRP: {
          label: 'Nationality/Religion/Political',
          description: 'Nationalities, religious or political groups (smart detection, noisy)',
        },
        DATE_TIME: {
          label: 'Date/Time',
          description: 'Dates and times (smart detection, noisy)',
        },
        IP_ADDRESS: {
          label: 'IP Address',
          description: 'IPv4 / IPv6 addresses (smart detection)',
        },
        IBAN: {
          label: 'IBAN',
          description: 'International bank account numbers (smart detection)',
        },
        URL: {
          label: 'URL',
          description: 'Web URLs (smart detection, can be noisy)',
        },
        CUSTOM: {
          label: 'Custom',
          description: 'Matched by a custom rule',
        },
      },
    },

    // Smart detection (Presidio sidecar)
    smart: {
      title: 'Smart detection / Presidio (L2)',
      badge: 'Beta',
      optionalBadge: 'Optional sidecar',
      description:
        'After the rule layer (L1), call the Presidio sidecar to detect person, location, organization, plus email, phone, ID numbers, card numbers and related entities. They are replaced with placeholders and restored in responses; L1 wins on overlap. Message text and tool/function argument fields are scanned; logs label these hits as Smart and keep kinds and counts only. High-risk secret kinds stay enforced by the rule layer.',
      status: {
        label: 'Sidecar status:',
        unknown: 'Not checked',
        ok: 'Connected ({ms} ms)',
        failed: 'Connection failed',
        unconfigured: 'No URL configured',
        independent: '(connection status is independent of the enable switch)',
      },
      url: 'Sidecar URL',
      urlHint: 'Leave empty to use the backend env var PRIVACY_MASKING_SMART_URL; docker compose default is http://privacy-ner:5002',
      check: 'Test connection',
      checking: 'Testing...',
      checkOk: 'Connected: {url} ({ms} ms)',
      checkFailed: 'Connection failed: {error}',
      timeout: 'Timeout (ms)',
      timeoutHint: 'Hard per-request timeout, 50-100 ms recommended, default 80 ms',
      minScore: 'Score threshold',
      minScoreHint: '0-1, entities below the threshold are ignored, default 0.6',
      entities: 'Entity types and actions',
      fallbackHint: 'If the sidecar times out, fails or is not deployed, only the smart layer is skipped: rule-layer (L1) hits and actions still apply (including block). A request is not rejected because of the smart-layer failure itself. If the rule layer itself faults, the request is refused.',
      shadow: {
        title: 'Shadow mode (log only, no rewrite)',
        description: 'When on, smart-layer hits are written to masking logs only (labeled Smart / smart_status=shadow). The request is not rewritten and is not blocked because of smart hits. The rule layer still runs normally.',
      },
    },

    // Allow list
    allowList: {
      title: 'Allow List',
      description: 'These values will never be masked (one per line, exact match, case-insensitive)',
      placeholder: "example-key-12345\ntest{'@'}example.com\n+1234567890",
      hint: 'Add known safe values like test keys',
    },

    // Custom rules
    customRules: {
      title: 'Custom Rules',
      description: 'Define custom masking rules using regular expressions; with capture groups only the first group is replaced',
      pattern: 'Regular Expression',
      action: 'Action',
      add: '+ Add Rule',
      remove: 'Remove',
      patternPlaceholder: 'e.g. secret-[a-zA-Z0-9]+',
      kindPlaceholder: 'Kind, e.g. CUSTOM',
    },

    // Logs
    logs: {
      title: 'Masking Logs',
      refresh: 'Refresh',
      empty: 'No masking logs yet',
      disabledHint: 'Privacy masking is currently disabled, so the gateway produces no new masking logs. Enable it on the Rules tab.',
      unknownEndpoint: '(unknown endpoint)',
      endpoints: {
        title: 'By API Endpoint',
        hint: 'Click a row to filter logs by that endpoint',
        events: 'Events',
        blocked: 'Blocked',
        detected: 'Values hit',
        lastSeen: 'Last seen',
      },
      stats: {
        events: 'Masking events',
        blocked: 'Blocked requests',
        masked: 'Values masked',
        warned: 'Values warned',
        bySource: 'Values hit by source:',
      },
      filters: {
        all: 'All',
        allEndpoints: 'All endpoints',
        source: 'Source',
        allSources: 'All sources',
        endpoint: 'API endpoint',
        kind: 'Type',
        result: 'Result',
        model: 'Model',
        userId: 'User ID',
        apiKeyId: 'API Key ID',
      },
      columns: {
        time: 'Time',
        endpoint: 'Endpoint / Model',
        caller: 'Caller',
        source: 'Source',
        kinds: 'Types',
        count: 'Count',
        action: 'Handling',
        status: 'Status',
        requestId: 'Request ID',
      },
      caller: {
        user: 'User',
        apiKey: 'Key',
        group: 'Group',
      },
      actions: {
        masked: 'Masked',
        warned: 'Warned',
        blocked: 'Blocked',
      },
      status: {
        blocked: 'Blocked',
        passed: 'Passed',
      },
      smartStatus: {
        degraded: 'Smart layer degraded (rules only)',
        unconfigured: 'Smart layer not configured (rules only)',
        shadow: 'Smart layer shadow mode (log only)',
      },
    },

    // Buttons
    buttons: {
      save: 'Save Configuration',
      saving: 'Saving...',
    },

    // Messages
    messages: {
      saveSuccess: 'Configuration saved',
      saveError: 'Failed to save',
      loadError: 'Failed to load configuration',
      loadLogsError: 'Failed to load masking logs',
    },

    // Help text
    help: {
      howItWorks: {
        title: 'How It Works',
        description: "Masking feature automatically detects and replaces sensitive data with placeholders (like {'{{'}API_KEY_hash{'}}'}) before sending to upstream API. Original values are restored when responses return. Raw values are stored in memory only, never written to disk.",
      },
      placeholders: {
        title: 'Placeholder Format',
        description: "Sensitive values are replaced with {'{{'}KIND_hash{'}}'} format placeholders, e.g. {'{{'}API_KEY_a3b4c5d6{'}}'}. Same value always generates same placeholder to ensure context consistency.",
      },
      safety: {
        title: 'Safety First',
        description: 'If masking fails, request will be blocked and not sent to upstream, ensuring sensitive data never leaks.',
      },
    },
  },
}
