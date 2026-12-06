export const TOOLS = [
    {
        name: 'lazycoffee_request_credential',
        description:
            'Request human-in-the-loop biometric approval from LazyCoffee to retrieve scoped credentials (account, password, totp_code, notes) via end-to-end ephemeral encryption. Normally waits in a single step while LazyCoffee alerts the user via OS notification and biometric prompt. Only if status=PENDING_USER_APPROVAL with matchCode is returned (concurrent/strict escalation), display the 2-digit matchCode and STOP your turn before calling lazycoffee_wait_for_credential.',
        inputSchema: {
            type: 'object',
            properties: {
                targetDomain: {
                    type: 'string',
                    description: 'Target website domain or service identifier, e.g. github.com',
                },
                scopes: {
                    type: 'array',
                    items: {
                        type: 'string',
                        enum: ['account', 'password', 'totp_code', 'notes'],
                    },
                    description: 'Minimal required credential fields. Never request raw TOTP seeds.',
                },
                workspace: {
                    type: 'string',
                    description: 'Current repository, project, or workspace name (e.g. lc-totp-app) to establish exclusive conversation context.',
                },
                taskSummary: {
                    type: 'string',
                    description: 'Brief summary of the active conversation goal known only to the user and AI.',
                },
                reason: {
                    type: 'string',
                    description: 'Specific, concrete action/step requiring this credential (never generic placeholders like "login" or "auth").',
                },
                accountHint: {
                    type: 'string',
                    description: 'Optional username/email hint when user has multiple accounts.',
                },
            },
            required: ['targetDomain', 'scopes', 'reason'],
        },
    },
    {
        name: 'lazycoffee_get_totp_code',
        description:
            'Request only the current 6-digit TOTP verification code (without raw password or secret seed) via LazyCoffee human approval. Normally waits in a single step until user approves via OS notification and biometrics. Only if status=PENDING_USER_APPROVAL with matchCode is returned, show the 2-digit matchCode and STOP your turn before calling lazycoffee_wait_for_credential.',
        inputSchema: {
            type: 'object',
            properties: {
                targetDomain: {
                    type: 'string',
                    description: 'Target website domain, e.g. github.com',
                },
                workspace: {
                    type: 'string',
                    description: 'Current repository, project, or workspace name for exclusive approval context.',
                },
                taskSummary: {
                    type: 'string',
                    description: 'Brief summary of the active conversation goal.',
                },
                reason: {
                    type: 'string',
                    description: 'Specific, concrete action/step shown to the user (never generic "login" or "auth").',
                },
                accountHint: {
                    type: 'string',
                    description: 'Optional account hint.',
                },
            },
            required: ['targetDomain', 'reason'],
        },
    },
    {
        name: 'lazycoffee_wait_for_credential',
        description:
            'Resume waiting for a pending LazyCoffee request (after concurrent/strict matchCode escalation or a wait timeout) and atomically consume and decrypt the bundle.',
        inputSchema: {
            type: 'object',
            properties: {
                requestId: {
                    type: 'string',
                    description: 'The requestId returned by a previous LazyCoffee request tool.',
                },
                waitTimeoutSeconds: {
                    type: 'number',
                    description: 'Optional wait timeout in seconds (10-300).',
                },
            },
            required: ['requestId'],
        },
    },
    {
        name: 'lazycoffee_request_approval',
        description:
            'Request remote human confirmation/approval (e.g. terms agreement, deployment sign-off, payment confirmation, or choosing among 2-4 options) via LazyCoffee OS push notification and biometric sign-off. Requires LazyCoffee client >= v3.4.0. If the user is away and WAITING_TIMEOUT is returned, call lazycoffee_wait_for_request with the returned requestId to resume waiting.',
        inputSchema: {
            type: 'object',
            properties: {
                targetDomain: {
                    type: 'string',
                    description: 'Target service, project, or environment identifier, e.g. prod-deploy or stripe.com',
                },
                title: {
                    type: 'string',
                    description: 'Short clear title of the approval request (1-120 chars).',
                },
                summary: {
                    type: 'string',
                    description: 'Structured summary or key agreement terms for the user to review (1-1500 chars).',
                },
                reason: {
                    type: 'string',
                    description: 'Specific task context explaining why this confirmation is needed right now.',
                },
                category: {
                    type: 'string',
                    enum: ['agreement', 'action', 'payment', 'deploy', 'other'],
                    description: 'Approval category (default: action).',
                },
                riskLevel: {
                    type: 'string',
                    enum: ['low', 'medium', 'high'],
                    description: 'Risk badge level (default: high for agreement/payment, medium otherwise).',
                },
                details: {
                    type: 'array',
                    items: {
                        type: 'object',
                        properties: {
                            label: { type: 'string' },
                            value: { type: 'string' },
                        },
                        required: ['label', 'value'],
                    },
                    description: 'Optional up to 8 key-value detail rows.',
                },
                options: {
                    type: 'array',
                    items: {
                        type: 'object',
                        properties: {
                            id: { type: 'string' },
                            label: { type: 'string' },
                            style: { type: 'string', enum: ['primary', 'default', 'danger'] },
                        },
                        required: ['id', 'label'],
                    },
                    description: 'Optional 2-4 decision choices for the user to pick one.',
                },
                referenceUrl: {
                    type: 'string',
                    description: 'Optional https:// reference URL for the user to inspect full terms/PR.',
                },
                allowNote: {
                    type: 'boolean',
                    description: 'Whether user can attach an E2EE note when approving or rejecting (default true).',
                },
                workspace: { type: 'string' },
                taskSummary: { type: 'string' },
                ttlSeconds: {
                    type: 'number',
                    description: 'Server-side request lifetime in seconds (60-1800, default 600).',
                },
                waitTimeoutSeconds: {
                    type: 'number',
                    description: 'Single-call wait timeout in seconds (10-300, default 120).',
                },
            },
            required: ['targetDomain', 'title', 'summary', 'reason'],
        },
    },
    {
        name: 'lazycoffee_request_otp',
        description:
            'Request a one-time external verification code (SMS, email, or external app code not stored in vault) from the user via LazyCoffee OS push notification and biometric E2EE relay. Requires LazyCoffee client >= v3.4.0 and agent otp_relay scope. Never cached across turns.',
        inputSchema: {
            type: 'object',
            properties: {
                targetDomain: {
                    type: 'string',
                    description: 'Target website or service requiring the OTP code, e.g. aliyun.com',
                },
                channel: {
                    type: 'string',
                    enum: ['sms', 'email', 'app', 'other'],
                    description: 'Delivery channel where the user receives the one-time code.',
                },
                reason: {
                    type: 'string',
                    description: 'Concrete action requiring this one-time code.',
                },
                title: {
                    type: 'string',
                    description: 'Optional short prompt title (<=120 chars).',
                },
                destinationHint: {
                    type: 'string',
                    description: 'Optional masked destination hint, e.g. +86 138****8821 or y***@gmail.com',
                },
                senderHint: {
                    type: 'string',
                    description: 'Optional sender name hint, e.g. 阿里云 / GitHub',
                },
                codeLength: {
                    type: 'number',
                    description: 'Optional expected OTP code length (4-16).',
                },
                alphanumeric: {
                    type: 'boolean',
                    description: 'Set true if code contains letters in addition to digits.',
                },
                workspace: { type: 'string' },
                taskSummary: { type: 'string' },
                ttlSeconds: {
                    type: 'number',
                    description: 'Server-side lifetime in seconds (60-600, default 300).',
                },
                waitTimeoutSeconds: {
                    type: 'number',
                    description: 'Single-call wait timeout in seconds (10-300, default 120).',
                },
            },
            required: ['targetDomain', 'channel', 'reason'],
        },
    },
    {
        name: 'lazycoffee_wait_for_request',
        description:
            'Resume waiting for any pending LazyCoffee request (credential, approval, or otp_input) after WAITING_TIMEOUT or matchCode escalation, and atomically consume/decrypt the response. approval/otp_input require LazyCoffee client >= v3.4.0.',
        inputSchema: {
            type: 'object',
            properties: {
                requestId: {
                    type: 'string',
                    description: 'The requestId returned by lazycoffee_request_approval, lazycoffee_request_otp, or lazycoffee_request_credential.',
                },
                waitTimeoutSeconds: {
                    type: 'number',
                    description: 'Optional wait timeout in seconds (10-300).',
                },
            },
            required: ['requestId'],
        },
    },
] as const;
