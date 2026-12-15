#!/usr/bin/env bash
# Re-record docs/media/zwei-tui.gif: build zwei, assemble a fake repo from the
# vulnerable test fixtures (every secret in them is FAKE/EXAMPLE), and drive the
# TUI with vhs (https://github.com/charmbracelet/vhs; needs ttyd and ffmpeg).
# HOME points at a throwaway folder, so nothing from your own machine shows up.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cargo build --release --locked -p zwei-tui --manifest-path "$repo/Cargo.toml"
mkdir -p "$work/home/bin" "$work/home/projects/toko"
cp "${CARGO_TARGET_DIR:-$repo/target}/release/zwei" "$work/home/bin/"

f="$repo/crates/zwei-code/tests/fixtures"
d="$work/home/projects/toko"
mkdir -p "$d/src/lib" "$d/supabase/migrations" "$d/public" "$d/agent" "$d/server" "$d/deploy" "$d/.claude"
cp "$f/client/supabase_service_role_client/vulnerable.tsx" "$d/src/lib/supabase.tsx"
cp "$f/client/supabase_table_without_rls/vulnerable.sql" "$d/supabase/migrations/0001_init.sql"
cp "$f/ai_leak/mcp_plaintext_token/vulnerable.json" "$d/.mcp.json"
cp "$f/ai_leak/agent_token_in_web_root/vulnerable.json" "$d/public/.mcp.json"
cp "$f/llm_app/openai_agents_host_shell/vulnerable.py" "$d/agent/shell_agent.py"
cp "$f/config/dockerfile_no_user/vulnerable.Dockerfile" "$d/Dockerfile"
cp "$f/config/compose_db_port_public/vulnerable.yml" "$d/docker-compose.yml"
cp "$f/repo_open_commands/claude_settings_download_run.json" "$d/.claude/settings.json"
cp "$f/crypto/tls_go_vulnerable.go" "$d/server/tls.go"
cp "$f/crypto/tls_nginx_vulnerable.conf" "$d/deploy/nginx.conf"
cp "$f/ai_leak/instruction_injection_phrase/vulnerable_ignore.md" "$d/AGENTS.md"
cp "$f/secrets/openai-api-key/vulnerable.txt" "$d/.env"
printf 'node_modules\n' > "$d/.gitignore"
git -C "$d" init -q
git -C "$d" -c user.name=demo -c user.email=demo@example.invalid add -A
git -C "$d" -c user.name=demo -c user.email=demo@example.invalid commit -qm init

sed "s#@HOME@#$work/home#" "$repo/docs/media/zwei-tui.tape" > "$work/zwei-tui.tape"
(cd "$work" && vhs zwei-tui.tape)
cp "$work/zwei-tui.gif" "$repo/docs/media/zwei-tui.gif"
