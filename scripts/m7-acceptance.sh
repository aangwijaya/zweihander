#!/usr/bin/env bash
# M7 acceptance for the Host Scanner on a real Linux VM or VPS (not WSL, not a container).
#
# Run as a normal user with sudo rights, after installing the release binaries:
#   sudo install -o root -g root -m 0755 zwei-host /usr/local/bin/
#   bash scripts/m7-acceptance.sh [path/to/zwei]   (default: zwei from $PATH)
#
# Needs python3 (to read the JSON Reports). Docker and an active UFW are needed
# for step 8 (required: without them step 8 FAILs); node is optional for step 9. Paste the whole output into the PR.
#
# Changes to the host, each undone on exit (trap cleanup EXIT):
#   step 8   three test containers (zwei-m7-*), removed with `docker rm -f`
#   step 9   a root `python3 -m http.server` (and `node` when present) on 0.0.0.0, killed
#   step 10  `chmod g+w` on /usr/local/bin/zwei-host, restored to its original mode
# Nothing else is changed: UFW is never enabled or disabled, nothing is installed.
# Environment: DOCKER_IMAGE (default nginx:alpine), HOST_IP (default: the source
# address of the default route), M7_PORT (default 18080, step 9).

set -uo pipefail

HOST_BIN=/usr/local/bin/zwei-host
ZWEI=${1:-$(command -v zwei || true)}
DOCKER_IMAGE=${DOCKER_IMAGE:-nginx:alpine}
M7_PORT=${M7_PORT:-18080}
NODE_PORT=$((M7_PORT + 1))
WORK=$(mktemp -d /tmp/zwei-m7.XXXXXX)
CONTAINERS=(zwei-m7-public zwei-m7-loopback zwei-m7-ip)
ORIG_MODE=""
STARTED_CONTAINERS=0
HTTP_PIDS=()
RESULTS=()

cleanup() {
    local rc=$?
    if [ "$STARTED_CONTAINERS" = 1 ]; then
        docker rm -f "${CONTAINERS[@]}" >/dev/null 2>&1 ||
            sudo docker rm -f "${CONTAINERS[@]}" >/dev/null 2>&1 || true
        echo "cleanup: removed test containers ${CONTAINERS[*]}"
    fi
    if [ "${#HTTP_PIDS[@]}" -gt 0 ]; then
        sudo pkill -f -- "$WORK/www" >/dev/null 2>&1 || true
        for pid in "${HTTP_PIDS[@]}"; do
            kill "$pid" >/dev/null 2>&1 || true
            wait "$pid" 2>/dev/null || true
        done
        echo "cleanup: stopped the root test listeners"
    fi
    if [ -n "$ORIG_MODE" ]; then
        local now
        now=$(stat -c '%a' "$HOST_BIN" 2>/dev/null || true)
        if [ "$now" != "$ORIG_MODE" ]; then
            sudo chmod "$ORIG_MODE" "$HOST_BIN" && echo "cleanup: restored mode $ORIG_MODE on $HOST_BIN"
        fi
    fi
    rm -rf "$WORK"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

say() { printf '\n=== %s\n' "$*"; }
record() {
    # record PASS|FAIL|SKIP|INFO "<check>" ["<detail>"]
    RESULTS+=("$(printf '%-4s  %s%s' "$1" "$2" "${3:+  ($3)}")")
    printf '%s: %s%s\n' "$1" "$2" "${3:+  ($3)}"
}
now() { date +%s.%N; }
elapsed() { python3 -I -c 'import sys; print("%.2f" % (float(sys.argv[2]) - float(sys.argv[1])))' "$1" "$2"; }
lt() { python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) < float(sys.argv[2]) else 1)' "$1" "$2"; }

# Reads a JSON Report and answers one question about it; prints lines, exit 0 = ok.
report() {
    python3 -I - "$@" <<'PY'
import json, sys

# report <mode> [args...] <report.json>
mode, path = sys.argv[1], sys.argv[-1]
args = sys.argv[2:-1]
with open(path) as f:
    r = json.load(f)
fs = r.get("findings", [])

def ev(f):
    return (f.get("evidence") or [""])[0]

def show(f):
    print(f"  {f['status']:7} {f['rule_id']:28} {ev(f)[:150]}")

if mode == "errors":
    bad = [f for f in fs if f["status"] == "error"]
    for f in bad: show(f)
    sys.exit(1 if bad else 0)
if mode == "skipped":
    for f in fs:
        if f["status"] == "skipped": show(f)
    sys.exit(0)
if mode == "walkcaps":
    bad = [f for f in fs if f["status"] == "skipped"
           and ("walk truncated" in ev(f) or "depth limit" in ev(f))]
    for f in bad: show(f)
    sys.exit(1 if bad else 0)
if mode == "hostinfo":
    hosts = [t for t in r.get("targets", []) if t.get("kind") == "host"]
    if not hosts:
        print("  no host Target in the Report"); sys.exit(1)
    h = hosts[0]
    ok = True
    for k in ("hostname", "os", "kernel"):
        v = str(h.get(k, ""))
        print(f"  {k}: {v} ")
        if not v or v == "unknown": ok = False
    print(f"  euid: {h.get('euid')}")
    sys.exit(0 if ok else 1)
if mode == "noroot":
    # Root-only Rules must be skipped with "needs root", never fail or error.
    bad = [f for f in fs if f["status"] == "error"
           or (f.get("needs_root") and not (f["status"] == "skipped" and ev(f).startswith("needs root")))]
    n = sum(1 for f in fs if f["status"] == "skipped" and ev(f).startswith("needs root"))
    print(f"  {n} Findings skipped with \"needs root\"")
    for f in bad: show(f)
    sys.exit(1 if bad else 0)
if mode == "status":
    # status <rule_id> <wanted status> [substring in evidence]
    rule, want = args[0], args[1]
    sub = args[2] if len(args) > 2 else None
    mine = [f for f in fs if f["rule_id"] == rule]
    for f in mine: show(f)
    hit = [f for f in mine if f["status"] == want
           and (sub is None or any(sub in e for e in f.get("evidence", [])))]
    sys.exit(0 if hit else 1)
if mode == "counts":
    from collections import Counter
    c = Counter(f["status"] for f in fs)
    print("  " + ", ".join(f"{k}={c[k]}" for k in sorted(c)) + f", total={len(fs)}")
    sys.exit(0)
sys.exit(2)
PY
}

# ---------------------------------------------------------------- preflight
say "0. Preflight"
if [ "$(id -u)" = 0 ]; then
    echo "Run this as a normal user with sudo rights, not as root."; exit 2
fi
command -v python3 >/dev/null || { echo "python3 is needed to read the Reports."; exit 2; }
[ -n "$ZWEI" ] && [ -x "$ZWEI" ] || { echo "zwei not found; pass its path as the first argument."; exit 2; }
[ -x "$HOST_BIN" ] || {
    echo "$HOST_BIN missing. Install it first:"
    echo "  sudo install -o root -g root -m 0755 zwei-host /usr/local/bin/"
    exit 2
}
echo "date:      $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "uname:     $(uname -srvm)"
[ -r /etc/os-release ] && echo "os:        $(. /etc/os-release && echo "${PRETTY_NAME:-?}")"
echo "zwei:      $("$ZWEI" --version 2>&1)"
echo "zwei-host: $("$HOST_BIN" --version 2>&1)"
echo "user:      $(id -un) (uid $(id -u))"
if grep -qi microsoft /proc/version 2>/dev/null; then
    echo "WARNING: this is WSL. WSL is not a server: SSH, firewall and sysctl results say nothing about one."
    record INFO "host is WSL; results are not acceptance evidence"
fi
if [ -f /.dockerenv ] || grep -qa container= /proc/1/environ 2>/dev/null; then
    echo "WARNING: this looks like a container, not a VM or VPS."
fi
sudo -v || { echo "sudo is needed."; exit 2; }

# ---------------------------------------------------------------- 1. TUI and R (manual)
say "1. sudo prompt and R in the TUI (manual)"
cat <<EOF
In another terminal on this host, as $(id -un):
  a) sudo -k; then run: $ZWEI host
     -> the sudo password prompt shows BEFORE the screen switches to the TUI.
  b) Quit (q), run: $ZWEI host --no-sudo
     -> the header says "unprivileged — press R".
  c) Press R, enter the password
     -> the scan reruns as root, the header no longer says unprivileged,
        and the screen is clean (no password prompt or text left over).
EOF
read -r -p "Press Enter when done... " _ </dev/tty
read -r -p "Did a), b) and c) all hold? [y/n] " ans </dev/tty
case "$ans" in
    y|Y) record PASS "1 TUI: sudo prompt before alternate screen, unprivileged header, R rescans cleanly" ;;
    *)   read -r -p "What went wrong? " why </dev/tty
         record FAIL "1 TUI: sudo prompt / unprivileged header / R" "$why" ;;
esac
sudo -v

# ---------------------------------------------------------------- 2. time under 10 s
say "2. Time of sudo zwei-host scan --format json"
t0=$(now)
sudo "$HOST_BIN" scan --format json >"$WORK/root.json" 2>"$WORK/root.err"
rc=$?
t1=$(now)
total=$(elapsed "$t0" "$t1")
echo "  all groups: ${total}s (exit $rc)"
[ -s "$WORK/root.err" ] && sed 's/^/  stderr: /' "$WORK/root.err" | tail -n 5
if [ "$rc" = 0 ] && lt "$total" 10; then
    record PASS "2 sudo zwei-host scan under 10 s" "${total}s"
else
    record FAIL "2 sudo zwei-host scan under 10 s" "${total}s, exit $rc"
fi
for g in accounts ssh fs network kernel firewall deploy; do
    t0=$(now)
    sudo "$HOST_BIN" scan --format json --only "$g" >/dev/null 2>&1
    rc=$?
    t1=$(now)
    printf '  --only %-9s %6ss (exit %s)\n' "$g" "$(elapsed "$t0" "$t1")" "$rc"
done
report counts "$WORK/root.json"

# ---------------------------------------------------------------- 3. walk caps
say "3. Walk caps (fs.suid_dangerous, fs.suid_unknown, deploy.env_readable)"
if report walkcaps "$WORK/root.json"; then
    record PASS "3 no Finding skipped for walk truncated or depth limit"
else
    record FAIL "3 a walk hit its cap" "see the lines above"
fi

# ---------------------------------------------------------------- 4. no error, few skipped
say "4. Findings under sudo: error and skipped"
if report errors "$WORK/root.json"; then
    record PASS "4 no error Findings under sudo"
else
    record FAIL "4 error Findings under sudo" "see the lines above"
fi
echo "  skipped under sudo (each must be truly absent data, e.g. no sshd, no nft):"
report skipped "$WORK/root.json"
record INFO "4 review the skipped list above by hand"

# ---------------------------------------------------------------- 5. HostInfo
say "5. HostInfo"
if report hostinfo "$WORK/root.json"; then
    record PASS "5 hostname, OS and kernel are known"
else
    record FAIL "5 HostInfo has unknown or empty fields"
fi

# ---------------------------------------------------------------- 6. without sudo
say "6. zwei-host scan without sudo"
"$HOST_BIN" scan --format json >"$WORK/user.json" 2>"$WORK/user.err"
rc=$?
report counts "$WORK/user.json"
if [ "$rc" = 0 ] && report noroot "$WORK/user.json"; then
    record PASS "6 without sudo: root-only Rules skipped with needs root, no fail or error"
else
    record FAIL "6 without sudo" "exit $rc; see the lines above"
fi

# ---------------------------------------------------------------- 7. jsonl | head -1
say "7. zwei-host scan --format jsonl | head -1"
"$HOST_BIN" scan 2>"$WORK/jsonl.err" --format jsonl | head -1 | cut -c1-200
rc=${PIPESTATUS[0]}
echo "  zwei-host exit: $rc"
if [ "$rc" = 0 ] && ! grep -q panicked "$WORK/jsonl.err"; then
    record PASS "7 jsonl | head -1 exits 0 without panic"
else
    record FAIL "7 jsonl | head -1" "exit $rc; $(head -c 200 "$WORK/jsonl.err")"
fi

# ---------------------------------------------------------------- 8. Docker + UFW
say "8. Docker + UFW: firewall.docker_bypass"
# Step 8 is required: missing Docker, inactive UFW or no host IP is a FAIL, not a SKIP.
UFW_STATUS=$(sudo ufw status 2>/dev/null || true)
if ! command -v docker >/dev/null; then
    record FAIL "8 Docker + UFW (required)" "docker not installed"
elif ! grep -q '^Status: active' <<<"$UFW_STATUS"; then
    record FAIL "8 Docker + UFW (required)" "UFW is not active; enable it yourself and rerun (this script never changes UFW)"
else
    HOST_IP=${HOST_IP:-$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')}
    if [ -z "$HOST_IP" ]; then
        record FAIL "8 Docker + UFW (required)" "no public or LAN IP found; set HOST_IP"
    else
        echo "  image $DOCKER_IMAGE, host IP $HOST_IP"
        STARTED_CONTAINERS=1
        d() { if docker info >/dev/null 2>&1; then docker "$@"; else sudo docker "$@"; fi; }
        d run -d --name zwei-m7-public -p 8080:80 "$DOCKER_IMAGE" >/dev/null &&
            d run -d --name zwei-m7-loopback -p 127.0.0.1:5432:5432 "$DOCKER_IMAGE" >/dev/null &&
            d run -d --name zwei-m7-ip -p "$HOST_IP":8443:443 "$DOCKER_IMAGE" >/dev/null
        rc=$?
        if [ "$rc" != 0 ]; then
            record FAIL "8 could not start the test containers" "docker exit $rc"
        else
            sudo "$HOST_BIN" scan --format json --only firewall >"$WORK/fw.json" 2>/dev/null
            echo "  firewall.docker_bypass, port 8080 on 0.0.0.0:"
            if report status firewall.docker_bypass fail ":8080 " "$WORK/fw.json" >/dev/null; then
                record PASS "8 docker_bypass fails for -p 8080:80"
            else
                report status firewall.docker_bypass fail ":8080 " "$WORK/fw.json"
                record FAIL "8 docker_bypass misses -p 8080:80"
            fi
            # The iptables fallback keeps the `-d <ip>/32` suffix in the evidence.
            if report status firewall.docker_bypass fail "$HOST_IP:8443 " "$WORK/fw.json" >/dev/null ||
                report status firewall.docker_bypass fail "$HOST_IP/32:8443 " "$WORK/fw.json" >/dev/null; then
                record PASS "8 docker_bypass fails for -p $HOST_IP:8443:443"
            else
                record FAIL "8 docker_bypass misses -p $HOST_IP:8443:443"
            fi
            if report status firewall.docker_bypass fail ":5432 " "$WORK/fw.json" >/dev/null; then
                record FAIL "8 docker_bypass flags -p 127.0.0.1:5432:5432"
            else
                record PASS "8 docker_bypass leaves -p 127.0.0.1:5432:5432 alone"
            fi
            report status firewall.docker_bypass fail "$WORK/fw.json"
            if report status firewall.active pass "$WORK/fw.json"; then
                record PASS "8 firewall.active passes with UFW active"
            else
                record FAIL "8 firewall.active does not pass with UFW active"
            fi
        fi
        d rm -f "${CONTAINERS[@]}" >/dev/null 2>&1
        STARTED_CONTAINERS=0
        echo "  removed the test containers"
    fi
fi

# ---------------------------------------------------------------- 9. deploy.app_root
say "9. deploy.app_root: root app listening on 0.0.0.0"
mkdir -p "$WORK/www"
sudo python3 -I -m http.server "$M7_PORT" --bind 0.0.0.0 --directory "$WORK/www" >/dev/null 2>&1 &
HTTP_PIDS+=($!)
if command -v node >/dev/null; then
    sudo node -e "require('http').createServer((q,r)=>r.end()).listen($NODE_PORT,'0.0.0.0')" "$WORK/www" >/dev/null 2>&1 &
    HTTP_PIDS+=($!)
fi
sleep 2
sudo "$HOST_BIN" scan --format json --only deploy >"$WORK/deploy.json" 2>/dev/null
if report status deploy.app_root fail "0.0.0.0:$M7_PORT" "$WORK/deploy.json"; then
    record PASS "9 deploy.app_root fails for root python3 on 0.0.0.0:$M7_PORT"
else
    record FAIL "9 deploy.app_root misses root python3 on 0.0.0.0:$M7_PORT"
fi
if command -v node >/dev/null; then
    if report status deploy.app_root fail "0.0.0.0:$NODE_PORT" "$WORK/deploy.json" >/dev/null; then
        record PASS "9 deploy.app_root fails for root node on 0.0.0.0:$NODE_PORT"
    else
        record FAIL "9 deploy.app_root misses root node on 0.0.0.0:$NODE_PORT"
    fi
else
    record SKIP "9 node" "node not installed"
fi
sudo pkill -f -- "$WORK/www" >/dev/null 2>&1
for pid in "${HTTP_PIDS[@]}"; do wait "$pid" 2>/dev/null; done
HTTP_PIDS=()
echo "  stopped the root test listeners"

# ---------------------------------------------------------------- 10. install path check
say "10. Install path check"
ORIG_MODE=$(stat -c '%a' "$HOST_BIN")
echo "  $(stat -c '%U:%G %a %n' "$HOST_BIN")"
if [ "$(stat -c '%U:%G' "$HOST_BIN")" = root:root ] && [ "$ORIG_MODE" = 755 ]; then
    record PASS "10 $HOST_BIN is root:root 0755"
else
    record FAIL "10 $HOST_BIN is not root:root 0755" "$(stat -c '%U:%G %a' "$HOST_BIN")"
fi
"$ZWEI" host --format json >/dev/null 2>"$WORK/ok.err"
rc=$?
echo "  zwei host --format json: exit $rc"
if [ "$rc" = 0 ]; then
    record PASS "10 zwei host runs the installed Host Scanner"
else
    record FAIL "10 zwei host with the installed Host Scanner" "exit $rc: $(head -n 1 "$WORK/ok.err")"
fi
sudo chmod g+w /usr/local/bin/zwei-host
"$ZWEI" host --format json >/dev/null 2>"$WORK/refuse.err"
rc=$?
sudo chmod g-w /usr/local/bin/zwei-host
echo "  after chmod g+w: exit $rc: $(head -n 1 "$WORK/refuse.err")"
if [ "$rc" = 3 ] && grep -q "refusing to run Host Scanner" "$WORK/refuse.err"; then
    record PASS "10 zwei host refuses a group-writable Host Scanner (exit 3)"
else
    record FAIL "10 zwei host did not refuse a group-writable Host Scanner" "exit $rc"
fi
"$ZWEI" host --format json >/dev/null 2>&1
rc=$?
if [ "$rc" = 0 ]; then
    record PASS "10 chmod g-w restores zwei host"
else
    record FAIL "10 zwei host after chmod g-w" "exit $rc"
fi
if [ "$(stat -c '%a' "$HOST_BIN")" != "$ORIG_MODE" ]; then
    sudo chmod "$ORIG_MODE" "$HOST_BIN"
fi

# ---------------------------------------------------------------- summary
say "Summary"
printf '%s\n' "${RESULTS[@]}"
fails=0
for r in "${RESULTS[@]}"; do
    case "$r" in FAIL*) fails=$((fails + 1)) ;; esac
done
echo
if [ "$fails" = 0 ]; then
    echo "M7 acceptance: no FAIL"
else
    echo "M7 acceptance: $fails FAIL"
    exit 1
fi
