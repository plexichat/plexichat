# Default configuration reference

This document lists the default configuration that Plexichat uses when no
configuration file is present. Values come from `src/config_defaults.py`,
`src/config_defaults_authentication.py`, and
`src/config_defaults_artifacts.py`.

Use this file as your starting point. Copy it to `config/config.yaml` or
`$XDG_CONFIG_HOME/plexichat/config.yaml` (or `~/.plexichat/config/config.yaml` for an existing legacy install) and edit the values for your deployment.

> **Important:** Use the exact key names shown here. The server ignores
> unknown keys.

## Complete default configuration

```yaml
# Plexichat default configuration
# Copy to $XDG_CONFIG_HOME/plexichat/config.yaml (legacy: ~/.plexichat/config/config.yaml)
application:
  name: Plexichat
  version: 1.0.0a253
  environment: development
server:
  host: 127.0.0.1
  port: 8000
  reload: false
logging:
  level: DEBUG
  max_bytes: 10485760
  backup_count: 5
  zip_logs: true
  rotate: true
  include_exception_details: false
database:
  type: sqlite
  path: $XDG_DATA_HOME/plexichat/plexichat.db
  postgres:
    host: ${POSTGRES_HOST:-localhost}
    port: 5432
    user: ${POSTGRES_USER:-postgres}
    password: ${POSTGRES_PASSWORD:-}
    dbname: ${POSTGRES_DBNAME:-plexichat}
    sslmode: ${POSTGRES_SSLMODE:-prefer}
  connection_pool:
    min_connections: 5
    max_connections: 100
    connect_timeout: 10
    cache_size_kb: -32000
    mmap_size: 268435456
    journal_size_limit: 67108864
    temp_store: MEMORY
    idle_reclaim_seconds: 5.0
  monitoring:
    slow_query_threshold_ms: 1000
    alert_on_slow_queries: true
  migrations:
    auto_migrate: true
    migration_dir: $XDG_CONFIG_HOME/plexichat/migrations
    irreversible_migration_delay_days: 7
valkey:
  enabled: false
  host: ${VALKEY_HOST:-localhost}
  port: 6379
  password: ${VALKEY_PASSWORD:-}
  db: 0
  ssl: false
  key_prefix: 'plexichat:'
  connection_pool:
    timeout: 5
    max_connections: 50
  ttl:
    session: 1800
    presence: 300
    cache: 60
  cache_max_items: 1000
authentication:
  encryption:
    require_secure_source: true
    media_key: ${PLEXICHAT_MEDIA_KEY:-}
    hardware_root_of_trust:
      mode: any_secure
      require_hardware: false
      allow_env_fallback: true
    kek_validation:
      enabled: true
      min_entropy_bits_per_byte: 7.0
  account_deletion:
    enabled: true
    grace_period_days: 30
    reminder_days_before_purge:
    - 7
    - 1
    hard_freeze: true
    anonymize_content: true
    audit_log:
      file_path: $XDG_DATA_HOME/plexichat/deletion_log.jsonl
      hash_chain_enabled: true
      backup_to_s3: true
      s3_backup_path: audit/deletions/log_backup.jsonl
      halt_on_invalid_audit: true
      rotate_on_broken_chain: false
    reaper:
      interval_hours: 24
      boot_check_enabled: true
      batch_size: 50
  accounts:
    allow_registration: true
    require_email_verification: false
    max_bots_per_user: 5
    username_min_length: 3
    username_max_length: 32
    age_gate_enabled: false
    minimum_age: 13
    age_verification_type: boolean
  dsar:
    enabled: true
    require_admin_review: true
    default_format: json
    export_formats:
    - json
    - zip
    max_export_size_mb: 500
    retention_days: 7
    pending_expiry_days: 30
    local_path: $XDG_DATA_HOME/plexichat/exports/dsar
    s3_path_prefix: dsar-exports
    rate_limit:
      requests: 1
      window_seconds: 86400
    audit_log:
      file_path: $XDG_DATA_HOME/plexichat/dsar_audit_log.jsonl
      hash_chain_enabled: true
      backup_to_s3: true
      s3_backup_path: audit/dsar/log_backup.jsonl
      halt_on_invalid_audit: true
      rotate_on_broken_chain: false
    harvester:
      interval_hours: 24
      boot_check_enabled: true
      batch_size: 20
      require_admin_review: true
      retention_days: 7
  email_validation:
    strict: true
    allow_custom_tlds: false
    valid_tlds: []
  sessions:
    token_bytes: 32
    expire_hours: 168
    absolute_timeout_hours: 720
    max_per_user: 10
    extend_on_activity: true
    extend_threshold_hours: 24
    trusted_expire_hours: 720
    trusted_extend_threshold_hours: 168
  reset_password:
    client_url: ""
    path: /reset-password
  security:
    max_failed_attempts: 5
    lockout_duration_minutes: 15
    lockout_min_distinct_ips: 2
    failed_login_window_minutes: 15
    token_cache_ttl: 30
    token_verify_rate_limit: 100
    token_binding: false
    session_cookie_secure: true
  totp:
    issuer: Plexichat
    digits: 6
    interval: 30
    backup_code_count: 10
    backup_code_length: 8
  password:
    min_length: 12
    max_length: 128
    require_uppercase: true
    require_lowercase: true
    require_digit: true
    require_special: true
    guidance_url: /docs/api/end-user/password-guidance.md
  passkeys:
    enabled: true
    rp_name: Plexichat
    rp_id: ${PASSKEY_RP_ID:-localhost}
    origin: ${PASSKEY_ORIGIN:-http://localhost}
    challenge_ttl_seconds: 300
    cleanup_interval_hours: 24
  bots:
    token_bytes: 48
    require_owner_2fa: false
api:
  title: Plexichat API
  description: REST API for the Plexichat messaging platform
  version: 1.0.0a253
  api_prefix: /api/v1
  debug: true
  warmup_enabled: true
  warmup_delay_seconds: 2.0
  cors_origins:
  - http://localhost:5000
  - http://127.0.0.1:5000
  - http://localhost:8000
  - http://127.0.0.1:8000
  - https://plexichat.com
  - https://app.plexichat.com
  - https://api.plexichat.com
  - http://localhost:8443
  cors_allow_credentials: true
  cors_allow_methods:
  - GET
  - POST
  - PUT
  - PATCH
  - DELETE
  - OPTIONS
  cors_allow_headers:
  - Authorization
  - Content-Type
  - X-Requested-With
  - Accept
  - Origin
  - X-API-Access-Token
  - X-Plexichat-Request
  - X-RateLimit-Bypass
  trusted_proxies: []
  trust_x_forwarded_for: false
  docs_url: /docs
  redoc_url: /redoc
  openapi_url: /openapi.json
  max_worker_threads: 16
websocket:
  heartbeat_interval_ms: 45000
  session_timeout_ms: 60000
  max_connections_per_user: 5
  rate_limit_per_minute: 120
  max_message_size: 65536
  max_decompressed_size: 262144
  compression_enabled: true
  allowed_origins: []
messaging:
  encrypt_messages: true
  encrypt_attachments: true
  max_message_length: 4000
  max_group_participants: 100
  max_attachment_size: 10485760
  max_attachments_per_message: 10
  dm_auto_create: true
  message_preview_length: 100
storage:
  default_quota_mb: 5120
  reservation_ttl_seconds: 900
media:
  data_dir: $XDG_DATA_HOME/plexichat
  logs_dir: $XDG_STATE_HOME/plexichat/logs
  media_dir: $XDG_DATA_HOME/plexichat/media
  temp_dir: $XDG_CACHE_HOME/plexichat
  storage_backend: local
  encrypt_at_rest: true
  local_path: $XDG_DATA_HOME/plexichat/media
  local_url: /media
  s3_bucket: ${S3_BUCKET:-}
  s3_access_key: ${S3_ACCESS_KEY:-}
  s3_secret_key: ${S3_SECRET_KEY:-}
  s3_region: ${S3_REGION:-us-east-1}
  s3_endpoint: ${S3_ENDPOINT:-}
  s3_public_url: ${S3_PUBLIC_URL:-}
  database_url: /api/v1/media/blob
  database_max_size: 524288
  auto_route_to_database:
    enabled: true
    max_size: 524288
    content_types:
    - text/plain
    - application/json
    - text/markdown
    - text/csv
  size_limits:
    image: 10485760
    video: 104857600
    audio: 52428800
    document: 26214400
    icon: 2097152
    avatar: 5242880
    other: 10485760
  allowed_types:
    image:
    - image/jpeg
    - image/png
    - image/gif
    - image/webp
    video:
    - video/mp4
    - video/webm
    - video/quicktime
    audio:
    - audio/mpeg
    - audio/ogg
    - audio/wav
    - audio/webm
    document:
    - application/pdf
    - text/plain
    - application/zip
    - text/markdown
    - application/json
  thumbnail_sizes:
  - 64
  - 128
  - 256
  - 512
  image_quality: 85
  image_optimize: true
  processing_threads: 8
  image_processing:
    max_dimension: 16384
    max_pixels: 178956970
    max_thumbnail_requests_per_minute: 60
  video_processing:
    ffprobe_timeout: 30
    max_size_for_metadata: 524288000
  signing_key: CHANGE_THIS_SIGNING_KEY
  signing_expiry: 3600
  scanner_enabled: false
  scanner_host: localhost
  scanner_port: 3310
  proxy_enabled: true
  proxy_cache_ttl: 86400
  proxy_max_size: 10485760
  proxy_buffer_size: 65536
  rate_limit:
    enabled: true
    uploads_per_minute: 10
    uploads_per_hour: 100
    max_total_size_per_day: 536870912
  phash:
    enabled: true
    algorithm: phash
    hash_size: 8
    similarity_threshold: 10
    highfreq_factor: 4
  deduplication:
    enabled: true
    hash_algorithm: sha256
    min_size: 10240
    auto_block_threshold: 5
rate_limiting:
  enabled: true
  global:
    requests: 25000
    window_seconds: 60.0
    burst: 5000
  user:
    requests: 10000
    window_seconds: 60.0
    burst: 2500
    hourly_limit: 300000
    daily_limit: 5000000
  ip:
    requests: 5000
    window_seconds: 60.0
    burst: 1500
    hourly_limit: 150000
    daily_limit: 1000000
  routes:
    static_client_html:
      requests: 300
      window_seconds: 60.0
      burst: 100
      hourly_limit: 6000
    static_client_assets:
      requests: 5000
      window_seconds: 60.0
      burst: 1000
      hourly_limit: 180000
  bot_multiplier: 1.5
  webhook_multiplier: 1.0
  admin_bypass: true
  internal_bypass: true
servers:
  server_name_min_length: 2
  server_name_max_length: 100
  channel_name_max_length: 100
  role_name_max_length: 100
  invite_code_length: 12
  events:
    max_event_duration_hours: 168
    max_recurring_instances: 50
  onboarding:
    max_onboarding_steps: 10
    max_welcome_channels: 5
    max_step_options: 25
  templates:
    template_code_length: 8
    max_channels_in_template: 100
    max_roles_in_template: 50
    max_templates_per_user: 25
user_features:
  alpha_registration_enabled: true
  default_tier: standard
  badge_display_limit: 5
  available_badges:
  - alpha_tester
  - early_supporter
  - staff
  - verified
  - bug_hunter
  - contributor
  - moderator
  - partner
  rate_limit_tiers:
    standard:
      multiplier: 1.0
      max_voice_minutes_per_day: 120
      max_video_minutes_per_day: 60
      max_file_uploads_per_day: 50
      max_file_size_mb: 50
      max_storage_mb: 5120
      max_servers: 100
      max_message_length: 2000
      max_reactions_per_message: 20
      max_pins_per_channel: 50
      custom_emoji_slots: 50
    alpha:
      multiplier: 2.0
      max_voice_minutes_per_day: 480
      max_video_minutes_per_day: 240
      max_file_uploads_per_day: 200
      max_file_size_mb: 25
      max_storage_mb: 10240
      max_servers: 200
      max_message_length: 4000
      max_reactions_per_message: 50
      max_pins_per_channel: 100
      custom_emoji_slots: 100
    premium:
      multiplier: 3.0
      max_voice_minutes_per_day: -1
      max_video_minutes_per_day: -1
      max_file_uploads_per_day: 500
      max_file_size_mb: 100
      max_storage_mb: 51200
      max_servers: 500
      max_message_length: 4000
      max_reactions_per_message: 100
      max_pins_per_channel: 200
      custom_emoji_slots: 250
    staff:
      multiplier: 10.0
      max_voice_minutes_per_day: -1
      max_video_minutes_per_day: -1
      max_file_uploads_per_day: -1
      max_file_size_mb: 500
      max_storage_mb: -1
      max_servers: -1
      max_message_length: 8000
      max_reactions_per_message: -1
      max_pins_per_channel: -1
      custom_emoji_slots: -1
  admin_rate_limit:
    max_per_minute: 30
    max_per_hour: 200
voice:
  enabled: true
  sfu_backend: aiortc
  mediasoup_url: https://localhost:4443
  janus_url: http://localhost:8088/janus
  stun_urls:
  - stun:stun.l.google.com:19302
  - stun:stun1.l.google.com:19302
  - stun:stun2.l.google.com:19302
  - stun:stun3.l.google.com:19302
  turn_urls: []
  turn_username: ''
  turn_credential: ''
  turn_secret: ''
  turn_ttl: 86400
  log_connections: false
  acoustic_defense:
    enabled: false
    jitter_ms_min: 5.0
    jitter_ms_max: 20.0
    spectral_masking: true
    spectral_mask_noise_db: -40.0
    spectral_mask_low_hz: 1000.0
    spectral_mask_high_hz: 8000.0
    vad_gating: true
    vad_speech_threshold: 0.02
    vad_silence_frames: 3
    transient_shaving: true
    transient_attack_ms: 0.5
    transient_release_ms: 5.0
    transient_ratio: 0.3
search:
  enabled: true
  backend: sqlite_fts5
  result_limit: 100
  batch_size: 100
  write_time_indexing: true
  reindex_page_size: 200
  elasticsearch:
    hosts:
    - http://localhost:9200
    index_prefix: plexichat
  meilisearch:
    host: http://localhost:7700
    api_key: null
    index_prefix: plexichat
  discovery:
    enabled: true
    min_members_for_listing: 10
    max_tags: 10
    bump_cooldown_hours: 4
oauth:
  state_ttl_seconds: 600
  state_token_bytes: 32
  nonce_token_bytes: 32
  cleanup_on_verify: true
  max_states_per_ip: 10
  state_cookie_required: true
  pkce_enabled: true
  pkce:
    verifier_length: 64
    min_verifier_length: 43
    max_verifier_length: 128
  google:
    client_id: ''
    client_secret: ''
  github:
    client_id: ''
    client_secret: ''
  microsoft:
    client_id: ''
    client_secret: ''
encryption:
  argon2:
    time_cost: 3
    memory_cost: 65536
    parallelism: 2
    hash_length: 32
    salt_length: 16
  aes_gcm:
    key_length: 32
    nonce_length: 12
    tag_length: 16
  snowflake:
    epoch: '2024-01-01T00:00:00Z'
    worker_id: null
    datacenter_id: null
  key_rotation_days: 180
  kms:
    enabled: false
    key_ref: ''
  password_pepper:
    enabled: true
    current_id: v1
    peppers:
      v1:
        source: keyring
  hsm:
    enabled: false
    library_path: /usr/lib/softhsm/libsofthsm2.so
    slot_id: 0
    token_label: ''
    pin: ''
    pin_env: PLEXICHAT_HSM_PIN
    pin_file: ''
    key_label: plexichat_kek
    key_extractable: true
    allow_generate: true
  tpm:
    enabled: true
    hierarchy: owner
    key_template: aes256
    label: PLEXICHAT_KEK_V2
    salt: plexichat:tpm-kek:v2
    persistent_handle: ''
    pcr_selection: []
monitoring:
  enabled: true
  log_interval: 300
  metrics_enabled: true
  alert_thresholds:
    cpu_percent: 80
    memory_percent: 85
    db_pool_saturation_percent: 75
    query_time_ms: 5000
    db_errors_per_minute: 10
    api_response_time_ms: 2000
    error_rate_percent: 5
    active_connections: 1000
selftest:
  enabled: false
  run_on_startup: false
  exit_on_failure: false
  capture_stack_traces: true
  retry_on_failure: true
  enable_admin_tests: true
  journal_path: $XDG_DATA_HOME/plexichat/selftest_artifact_journal.json
  retry_non_idempotent: false
  excluded_endpoints:
  - /api/v1/auth/logout
  - /api/v1/admin/logout
  test_user:
    username: selftest_admin
    email: selftest@plexichat.com
    password: null
admin_ui:
  enabled: true
  path: /admin
  require_otp: true
  force_password_change_first_login: true
  session_timeout_minutes: 480
  max_concurrent_sessions: 3
  host_restriction:
    enabled: true
    allowed_hosts:
    - 127.0.0.1
    - localhost
    - ::1
  blocked_ips: []
  allowed_origins: []
  rate_limit:
    max_attempts: 5
    window_seconds: 300
    lockout_seconds: 900
  rbac:
    enabled: true
    default_role: super_admin
  approval_workflows:
    enabled: true
    single_admin_bypass: true
    require_approval_for:
    - users.force_purge
    - users.delete
    - servers.delete
    approval_required_admins: 2
    approval_timeout_hours: 48
    auto_approve_after_hours: 72
  audit:
    log_to_file: true
    log_to_database: true
    sensitive_actions_always_db: true
    retention_days: 365
  notifications:
    email_on_critical_actions: false
    email_on_approval_required: false
    webhook_url: ''
  security:
    password_policy:
      min_length: 12
      require_uppercase: true
      require_lowercase: true
      require_numbers: true
      require_special_chars: true
      prevent_common_passwords: true
    session:
      max_concurrent_sessions: 3
      timeout_idle_minutes: 30
tls:
  enabled: false
  auto_generate_self_signed: false
  cert_path: $XDG_CONFIG_HOME/plexichat/certs/server.crt
  key_path: $XDG_CONFIG_HOME/plexichat/certs/server.key
  hostname: localhost
  cert_days: 365
email:
  smtp_host: localhost
  smtp_port: 587
  smtp_user: ''
  from_email: noreply@plexichat.internal
  use_tls: true
presence:
  typing_timeout_ms: 10000
  timeout_ms: 300000
  update_interval_ms: 60000
polls:
  max_options: 10
  min_options: 2
  max_question_length: 300
  max_option_length: 100
  min_duration_hours: 1
  max_duration_hours: 168
emojis:
  max_emojis_per_server: 50
  max_animated_emojis_per_server: 50
  max_emoji_size: 262144
  emoji_min_name_length: 2
  emoji_max_name_length: 32
  allowed_formats:
  - image/png
  - image/jpeg
  - image/gif
  - image/webp
stickers:
  max_packs_per_server: 50
  max_packs_per_user: 100
  max_stickers_per_pack: 100
  max_sticker_size: 524288
  max_sticker_name_length: 32
  max_pack_name_length: 64
  max_pack_description_length: 256
  allowed_formats:
  - png
  - apng
  - json
  max_suggestions: 10
soundboard:
  max_sounds_per_server: 50
  max_sound_size: 2097152
  max_sound_duration_seconds: 10
  max_sound_name_length: 64
  allowed_formats:
  - audio/mpeg
  - audio/ogg
  - audio/wav
  - audio/webm
  default_cooldown_seconds: 3.0
  max_cooldown_seconds: 30.0
webhooks:
  max_webhooks_per_channel: 10
  max_webhooks_per_server: 50
  max_message_length: 2000
  max_embeds_per_message: 10
  rate_limit_per_minute: 30
  delivery_interval_seconds: 30
automod:
  enabled: true
  exempt_owners: true
  exempt_admins: true
  fail_closed: true
  default_alert_channel_id: null
  rules:
    caps:
      enabled: true
      max_percentage: 70.0
      min_length: 10
      ignore_commands: true
  ai:
    shieldstral:
      endpoint_url: ""
      api_key: ""
      model: shieldstral
      threshold: 0.5
      policy_query: "Evaluate the following content for harmful, toxic, hateful, sexually explicit, or unsafe material. Answer with a single word only: 'yes' if it is harmful, 'no' if it is not."
      timeout_seconds: 60
applications:
  max_applications_per_user: 25
  max_commands_per_app: 100
  interaction_timeout: 900
  webhook_signature_secret: <auto-generated-32-byte-hex>
  oauth:
    code_expiry_seconds: 600
    token_expiry_seconds: 604800
    refresh_enabled: true
  rate_limits:
    requests_per_minute: 60
artifacts:
  enabled: true
  default_retention_days: null
  evaluation:
    enabled: false
    ttl_days: 30
  allow_per_server_override: true
  max_artifact_size_mb: 200
  plexiscribe:
    enabled: true
    licensed_feature: plexiscribe
    max_document_size_mb: 100
    max_participants: 50
    native_format_version: 1
  plexiscript:
    enabled: true
    licensed_feature: plexiscript
    max_file_size_kb: 2048
    max_participants: 50
    allowed_languages:
    - python
    - javascript
    - typescript
    - json
    - markdown
    - go
    - rust
    - sql
    - yaml
    - html
    - css
    - cpp
    - c
    - java
    - ruby
    - php
    - bash
    - lua
    - swift
    - kotlin
    - scala
    - r
    - dart
    - graphql
    - dockerfile
    - makefile
    - toml
    - ini
    - protobuf
    - xml
    - csv
    - conf
    allowed_extensions:
    - .py
    - .js
    - .ts
    - .json
    - .md
    - .go
    - .rs
    - .sql
    - .yaml
    - .yml
    - .html
    - .htm
    - .css
    - .scss
    - .less
    - .cpp
    - .c
    - .h
    - .hpp
    - .java
    - .rb
    - .php
    - .sh
    - .bash
    - .lua
    - .swift
    - .kt
    - .scala
    - .r
    - .dart
    - .graphql
    - .dockerfile
    - .makefile
    - .toml
    - .ini
    - .proto
    - .xml
    - .csv
    - .txt
    - .env
    - .cfg
    - .conf
    - .gitignore
    - .editorconfig
    blocked_extensions:
    - .exe
    - .dll
    - .dmg
    - .pkg
    - .bin
    - .wasm
    - .so
    - .o
    - .a
    - .class
    - .jar
    - .pyc
    - .pyo
    - .elf
  plexistash:
    enabled: true
    licensed_feature: plexistash
    cleanup_interval_minutes: 60
    retention_days: 30
  plexisum:
    enabled: true
    licensed_feature: plexisum
  whiteboard:
    enabled: true
    licensed_feature: artifacts_whiteboard
    max_participants: 50
    persist_ops: true
    op_rate_per_sec: 30
    native_format_version: 2
  voice:
    allow_recording: true
    recording:
      output_dir: $XDG_DATA_HOME/plexichat/recordings
      max_duration_minutes: 120
      format: webm
    transcription:
      provider: local_whisper
      enabled: false
      auto_transcribe: false
      language: auto
      diarize: false
      model_size: base
      whisper_probe_on_startup: true
      openai_api_key: ${OPENAI_API_KEY:-}
      azure_key: ${AZURE_SPEECH_KEY:-}
      max_audio_minutes: 120
    transcript_retention_days: null
  retention:
    run_cleanup_interval_minutes: 60
    purge_expired: true
    suite_deleted_retention_days: 30
bots:
  enabled: true
  max_per_server: 10
  max_per_server_premium: 50
  allow_custom_bots: false
  allow_custom_bots_premium: true
  manage_bots_role: admin
  request_bot_enabled: true
  curated_bots_only: false
  webhook_retention_days: 30
  interaction_timeout: 900
  slash_commands_enabled: true
  oauth_consent_required: true
  bot_avatar_max_size: 512
  bot_avatar_max_file_size: 5242880
  bot_avatar_allowed_types:
  - image/jpeg
  - image/png
  - image/gif
  - image/webp
  rate_limits:
    requests_per_minute: 30
    burst_limit: 10
  approved_bots_page_size: 50
  max_requests_pending_per_user: 10
versioning:
  # Defaults to the server's own version at startup (src/config_defaults.py).
  min_supported_version: 1.0.0a253
  update_url: null
docs:
  enabled: true
  path: /docs/api
  title: Plexichat API Documentation
  description: Runtime documentation for the Plexichat backend
  base_url: https://your-plexichat-host.example/api/v1
  websocket_url: wss://your-plexichat-host.example/gateway
  theme:
    style: dark
    primary_color: '#6366f1'
    primary_dark_color: '#4f46e5'
    background_color: '#0b0f19'
    surface_color: '#111827'
    code_background: '#0f172a'
    text_color: '#f9fafb'
    muted_color: '#9ca3af'
    accent_color: '#10b981'
    warning_color: '#f59e0b'
    error_color: '#ef4444'
    border_color: '#1f2937'
    font_family: '''JetBrains Mono'', ''Inter'', -apple-system, BlinkMacSystemFont,
      ''Segoe UI'', sans-serif'
    code_font: '''JetBrains Mono'', ''Fira Code'', ''Consolas'', monospace'
  rate_limit:
    enabled: true
    requests: 60
    window_seconds: 60
  cache:
    enabled: true
    ttl_seconds: 300
  security:
    require_auth: false
feedback:
  enabled: true
  rate_limit:
    max_per_hour: 5
    max_per_day: 20
reports:
  enabled: true
avatars:
  max_size: 512
  max_file_size: 5242880
  max_dimension: 16384
  max_pixels: 178956970
  allowed_types:
  - image/jpeg
  - image/png
  - image/gif
  - image/webp
  default_colors:
  - '#e94560'
  - '#4ade80'
  - '#fbbf24'
  - '#60a5fa'
  - '#a78bfa'
  - '#f472b6'
embeds:
  max_embeds_per_message: 10
  max_fields_per_embed: 25
  total_char_limit: 6000
  url_preview:
    enabled: true
    timeout_seconds: 8
    max_html_bytes: 524288
    max_redirects: 5
    max_image_size: 5242880
    cache_ttl_seconds: 3600
    rate_limit_requests: 10
    rate_limit_window_seconds: 60
    proxy_images: true
    allowed_schemes:
    - http
    - https
transcript_export:
  enabled: true
  max_messages_per_export: 10000
  max_date_range_days: 365
  allowed_formats:
  - json
  - csv
  - txt
  - html
  rate_limit:
    requests_per_hour: 5
    requests_per_day: 20
  max_file_size_mb: 50
  temporary_storage_hours: 24
telemetry:
  enabled: false
  rate_limit:
    max_per_minute: 10
  retention_days: 30
  max_distinct_endpoints: 500
  max_total_rows: 100000
  percentile_sample_rows: 25000
  client_hash_salt: <auto-generated-32-byte-hex>
dsar:
  enabled: true
  require_admin_review: true
  auto_approve_after_hours: null
  default_format: json
  export_formats:
  - json
  - zip
  max_export_size_mb: 500
  retention_days: 7
  pending_expiry_days: 30
  local_path: $XDG_DATA_HOME/plexichat/exports/dsar
  s3_path_prefix: dsar-exports
  rate_limit:
    requests: 1
    window_seconds: 86400
  audit_log:
    file_path: $XDG_DATA_HOME/plexichat/dsar_audit_log.jsonl
    hash_chain_enabled: true
    backup_to_s3: true
    s3_backup_path: audit/dsar/log_backup.jsonl
    halt_on_invalid_audit: true
    rotate_on_broken_chain: false
  harvester:
    interval_hours: 24
    boot_check_enabled: true
    batch_size: 20
    require_admin_review: true
    retention_days: 7
static_client:
  enabled: false
  serve: true
  install_dir: $XDG_DATA_HOME/plexichat/client
  source: gitlab_release
  version_pin: match_server
  auto_update: false
  auto_update_min_age_seconds: 3600
  auto_update_check_interval_seconds: 3600
  git_lab:
    project_id: 2
    api_url: https://gitlab.plexichat.com/api/v4
    private_token_env: PLEXICHAT_GITLAB_TOKEN
    verify_tls: true
    request_timeout_seconds: 30
  cache_control:
    hashed_assets: public, max-age=31536000, immutable
    html: no-store, max-age=0
    other: public, max-age=300
  security_headers:
    x_content_type_options: nosniff
    x_frame_options: SAMEORIGIN
    referrer_policy: strict-origin-when-cross-origin
    permissions_policy: geolocation=(), microphone=(self), camera=()
    content_security_policy: 'default-src ''self''; script-src ''self''; style-src
      ''self'' ''unsafe-inline''; font-src ''self'' data:; img-src ''self'' data:
      blob:; media-src ''self'' blob: data:; worker-src blob:; connect-src ''self''
      http://localhost:8000 http://127.0.0.1:8000 wss:; manifest-src ''self'';
      frame-ancestors ''none'';'
  rate_limit:
    enabled: true
    html:
      requests: 300
      window_seconds: 60
      burst: 60
    assets:
      requests: 1200
      window_seconds: 60
      burst: 120
  max_zip_size_bytes: 104857600
  spa_routes:
    /app: app.html
    /settings: settings.html
    /register: register.html
    /forgot-password: forgot-password.html
    /reset-password: reset-password.html
    /oauth-callback: oauth-callback.html
    /error: error.html
    /invite: app.html
  log_downloads: false
  config_injection:
    enabled: true
    filename: config.js
    public_server_url: ""
    content: 'window.PLEXICHAT_CONFIG = { serverUrl: "{origin}", hideServerField:
      true, defaultTheme: "ocean", version: "{version}" };'
  invite_redirect: true
```

## Configuration file locations

An explicit path always wins: `--config /path/to/config.yaml` takes precedence
over the `PLEXICHAT_CONFIG` environment variable. When neither is set,
Plexichat uses the first existing file in this order:

1. `$XDG_CONFIG_HOME/plexichat/config.yaml` (fallback
   `~/.config/plexichat/config.yaml`; legacy `~/.plexichat/config/config.yaml`
   for existing installs).
2. `/etc/plexichat/config.yaml` (read-only system config, Linux only; never
   written by Plexichat).
3. `<project_root>/config/config.yaml` (development fallback in the checkout).

If none of those files exists, the user config path is selected and written
with the built-in defaults from `src/config_defaults.py`.

Relative directory values are anchored to the platform bases and a resolved
path inside the source checkout is rejected. See [configuration](configuration.md)
for precedence, path guarding, and migration from `~/.plexichat`.

If no file is present, the server starts with the defaults shown above and
logs a warning.

## Quick start example

```yaml
application:
  name: Plexichat
  environment: production
server:
  host: 0.0.0.0
  port: 8000
database:
  type: postgres
  postgres:
    host: "${POSTGRES_HOST:-localhost}"
    password: "${POSTGRES_PASSWORD:-}"
    sslmode: require
valkey:
  enabled: true
  host: "${VALKEY_HOST:-localhost}"
  password: "${VALKEY_PASSWORD:-}"
authentication:
  accounts:
    allow_registration: true
  sessions:
    expire_hours: 168
  security:
    max_failed_attempts: 5
    lockout_duration_minutes: 15
```

## Related documentation

* [Configuration overview](configuration.md) - Discovery, interpolation, and module guides
* [Authentication configuration](deployment/configuration/config-authentication.md)
* [Database configuration](deployment/configuration/config-database.md)
* [Valkey configuration](deployment/configuration/config-valkey.md)
* [Media configuration](deployment/configuration/config-media.md)
* [Voice configuration](deployment/configuration/config-voice.md)
* [WebSocket configuration](deployment/configuration/config-websocket.md)
* [Search configuration](deployment/configuration/config-search.md)
* [Rate limiting configuration](deployment/configuration/config-rate-limiting.md)
* [API and server configuration](deployment/configuration/config-api.md) - CORS, proxies, and docs paths

<!-- runtime-paths-authoritative -->
## Runtime paths and configuration discovery (authoritative)

Linux defaults follow the XDG Base Directory Specification: config
`$XDG_CONFIG_HOME/plexichat` (fallback `~/.config/plexichat`), data
`$XDG_DATA_HOME/plexichat` (fallback `~/.local/share/plexichat`), state/logs
`$XDG_STATE_HOME/plexichat/logs` (fallback `~/.local/state/plexichat/logs`),
and cache/temp `$XDG_CACHE_HOME/plexichat` (fallback `~/.cache/plexichat`).
macOS and Windows keep the historic home-based layout. If `~/.plexichat`
already exists, that install keeps its layout and logs a one-time warning
pointing at XDG.

Precedence: `--config` / `PLEXICHAT_CONFIG` (explicit) > user config >
`/etc/plexichat/config.yaml` (read-only system config, Linux only) >
`<checkout>/config/config.yaml` (development fallback) > built-in defaults.
`PLEXICHAT_CONFIG_DIR` and `PLEXICHAT_DATA_DIR` override the user config and
data bases. Relative directory-producing config values are anchored to those
bases, never to the process working directory. A value resolving inside the
source checkout (a `.git` ancestor, the repository root, or its `src` tree)
is rejected with an error naming the key; PlexiSum's dev opt-in resolves under
`<data-root>/dev`.

To migrate from `~/.plexichat`, move `config/config.yaml` and the `data`,
`logs`, `media`, `temp`, and `certs` directories into the XDG bases above,
then remove `~/.plexichat`.
