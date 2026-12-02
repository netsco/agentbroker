#!/bin/zsh
# End-to-end checks for the git credential helper, the HTTP proxy and the SSH agent, against
# local test targets only (nothing leaves this Mac):
#   * git: a smart-HTTP server on 127.0.0.1 needing Basic auth
#   * proxy: a local JSON API needing a Bearer token
#   * ssh: a user-mode sshd on 127.0.0.1, plus ssh-keygen -Y sign/verify
# It makes a throwaway database (.scratch/e2e-credentials/E2E.psafe3) whose entries point at
# those targets, opens it in the installed AgentBroker, and runs each check. You approve the
# prompts; the script reports PASS/FAIL. Needs the installed app (the CLI is trusted by its
# code signature), AI agent access on, and the SSH agent turned on in Manage › AI Agents….
#
#   tools/e2e-credentials.sh [git|proxy|ssh]...   (default: all three)

set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP=/Applications/AgentBroker.app
CLI="$APP/Contents/MacOS/agentbroker-cli"
W="$ROOT/.scratch/e2e-credentials"
DBPASS=e2e-demo-2026
FILEUUID=e2e00000000000000000000000c0de01
SOCK="$HOME/Library/Application Support/AgentBroker/ssh-agent.sock"
WANT=("$@"); (( $#WANT )) || WANT=(git proxy ssh)
PASS=0; FAIL=0
ok()   { print -P "%F{green}PASS%f ${1//\%/%%}"; PASS=$((PASS+1)); }
bad()  { print -P "%F{red}FAIL%f ${1//\%/%%}"; FAIL=$((FAIL+1)); }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
say()  { print -P "%F{cyan}» $1%f"; }
wants(){ (( ${WANT[(Ie)$1]} )); }

[[ -x $CLI ]] || { echo "AgentBroker isn't installed in /Applications"; exit 1; }
# Your own git settings, hooks and signing never apply to the test repositories.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
export GIT_AUTHOR_NAME=e2e GIT_AUTHOR_EMAIL=e2e@example.invalid GIT_COMMITTER_NAME=e2e GIT_COMMITTER_EMAIL=e2e@example.invalid
# The app is the real one, so a few of its preferences are touched: this database's access list
# (removed on exit) and recents / remembered names (only the test database's entries removed).
PIDS=()
cleanup() {
    for p in $PIDS; do kill $p 2>/dev/null; done
    [[ -f $W/sshd.pid ]] && kill $(cat $W/sshd.pid) 2>/dev/null
    defaults delete app.agentbroker.AgentBroker "AgentAccess.$FILEUUID" 2>/dev/null
}
trap cleanup EXIT INT TERM

rm -rf "$W"; mkdir -p "$W/git"
GITPW=$(openssl rand -hex 12); APITOK=$(openssl rand -hex 16); SSHPASS='e2e pass phrase'

# Targets ------------------------------------------------------------------------------------
git init -q --bare "$W/git/repo.git" && git -C "$W/git/repo.git" config http.receivepack true
git init -q "$W/seed" && git -C "$W/seed" -c user.name=e2e -c user.email=e2e@example.invalid commit -q --allow-empty -m seed \
    && git -C "$W/seed" push -q "$W/git/repo.git" HEAD:refs/heads/main && git -C "$W/git/repo.git" symbolic-ref HEAD refs/heads/main
python3 -I "$ROOT/Tests/E2E/credentials/servers.py" "$W" "$GITPW" "$APITOK" >/dev/null & PIDS+=($!)
for i in {1..100}; do [[ -s $W/ports.json ]] && break; python3 -c 'import time; time.sleep(0.1)'; done
[[ -s $W/ports.json ]] || { echo "the test servers didn't start"; exit 1; }
GITPORT=$(python3 -c "import json;print(json.load(open('$W/ports.json'))['git'])")
APIPORT=$(python3 -c "import json;print(json.load(open('$W/ports.json'))['api'])")

ssh-keygen -q -t ed25519 -N "$SSHPASS" -C e2e-ed25519 -f "$W/id_ed25519"
ssh-keygen -q -t rsa -b 2048 -N '' -C e2e-rsa -f "$W/id_rsa"
ssh-keygen -q -t ed25519 -N '' -f "$W/hostkey"
cat "$W/id_ed25519.pub" "$W/id_rsa.pub" > "$W/authorized_keys"; chmod 600 "$W/authorized_keys"
SSHPORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
cat > "$W/sshd_config" <<EOF
Port $SSHPORT
ListenAddress 127.0.0.1
HostKey $W/hostkey
PidFile $W/sshd.pid
AuthorizedKeysFile $W/authorized_keys
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PermitUserRC no
EOF
/usr/sbin/sshd -f "$W/sshd_config" -E "$W/sshd.log"

# Database -----------------------------------------------------------------------------------
( cd "$ROOT" && swift build -q --product pwsafe-swift ) || exit 1
python3 - "$W" "$GITPORT" "$APIPORT" "$SSHPORT" "$GITPW" "$APITOK" "$SSHPASS" "$FILEUUID" <<'EOF'
import json, sys
w, gp, ap, sp, gitpw, tok, sshpass, fu = sys.argv[1:]
key = lambda n: open(f"{w}/{n}").read()
entries = [
    {"uuid": "e2e00000000000000000000000000001", "group": "E2E", "title": "Git Test", "url": f"http://127.0.0.1:{gp}", "user": "agent", "password": gitpw},
    {"uuid": "e2e00000000000000000000000000002", "group": "E2E", "title": "API Test", "url": f"http://127.0.0.1:{ap}", "password": tok,
     "customFields": [{"name": "Proxy URL", "value": f"http://127.0.0.1:{ap}"}, {"name": "Proxy Methods", "value": "GET, POST"},
                      {"name": "Proxy Paths", "value": "/allowed/**"}]},
    {"uuid": "e2e00000000000000000000000000003", "group": "E2E", "title": "SSH Ed25519", "url": f"ssh://127.0.0.1:{sp}", "password": sshpass,
     "customFields": [{"name": "SSH Private Key", "value": key("id_ed25519"), "sensitive": True}]},
    {"uuid": "e2e00000000000000000000000000004", "group": "E2E", "title": "SSH RSA", "url": f"ssh://127.0.0.1:{sp}",
     "customFields": [{"name": "SSH Private Key", "value": key("id_rsa"), "sensitive": True}]},
]
json.dump({"header": {"dbName": "E2E", "fileUUID": fu}, "entries": entries}, open(f"{w}/db.json", "w"))
EOF
"$ROOT/.build/debug/pwsafe-swift" create "$W/E2E.psafe3" "$DBPASS" "$W/db.json" >/dev/null || { echo "couldn't make the database"; exit 1; }
defaults write app.agentbroker.AgentBroker "AgentAccess.$FILEUUID" -array \
    E2E00000-0000-0000-0000-000000000001 E2E00000-0000-0000-0000-000000000002 \
    E2E00000-0000-0000-0000-000000000003 E2E00000-0000-0000-0000-000000000004

open -a "$APP" "$W/E2E.psafe3"
say "Unlock E2E.psafe3 in AgentBroker (password: $DBPASS). Check AI agent access is on, and the SSH agent too for the ssh checks. Then press Return."
read -r

# git ----------------------------------------------------------------------------------------
if wants git; then
    H="!'$CLI' --db E2E git-credential"
    G=(git -c core.hooksPath=/dev/null -c commit.gpgSign=false -c credential.helper= -c "credential.helper=$H")
    export GIT_TERMINAL_PROMPT=0
    say "git: clone — approve the prompt"
    $G clone -q "http://127.0.0.1:$GITPORT/repo.git" "$W/clone" 2>"$W/git-clone.err"
    check "git clone through the helper" "[[ -d $W/clone/.git ]]"
    if [[ -d $W/clone/.git ]]; then
        git -C "$W/clone" -c user.name=e2e -c user.email=e2e@example.invalid commit -q --allow-empty -m "from e2e"
        say "git: push — approve the prompt"
        ( cd "$W/clone" && $G push -q origin HEAD:main 2>"$W/git-push.err" )
        check "git push through the helper" "[[ \$(git -C $W/git/repo.git log -1 --format=%s main) == 'from e2e' ]]"
    fi
    say "git: with a second helper that would store the login, AgentBroker must refuse (no prompt expected)"
    git -c credential.helper= -c "credential.helper=store --file=$W/leaked-creds" -c "credential.helper=$H" \
        clone -q "http://127.0.0.1:$GITPORT/repo.git" "$W/clone-leak" 2>/dev/null
    check "second helper: refused, nothing stored" "[[ ! -d $W/clone-leak ]] && ! grep -qs $GITPW $W/leaked-creds"
    say "git: 'git credential fill' must be refused (no prompt expected)"
    OUT=$(printf 'protocol=http\nhost=127.0.0.1:%s\n\n' $GITPORT | $G credential fill 2>&1)
    check "git credential fill gets nothing" "[[ \$OUT != *$GITPW* ]]"
    say "git: calling the helper directly (not from git) must be refused, without a prompt"
    OUT=$(printf 'protocol=http\nhost=127.0.0.1:%s\n\n' $GITPORT | "$CLI" --db E2E git-credential get 2>/dev/null)
    check "direct call: empty answer" "[[ -z \$OUT ]]"
fi

# proxy --------------------------------------------------------------------------------------
if wants proxy; then
    say "proxy: one command, several requests — approve the prompt"
    "$CLI" --db E2E exec --reason "AgentBroker e2e proxy check" --proxy API="E2E.API Test" -- /bin/sh -c '
        curl -s "$API/allowed/hello" > "$0/p-ok.json"
        curl -s -X POST -d "x=1" "$API/allowed/post" > "$0/p-post.json"
        curl -s -o /dev/null -w "%{http_code}" "$API/forbidden" > "$0/p-path.txt"
        curl -s -o /dev/null -w "%{http_code}" -X DELETE "$API/allowed/x" > "$0/p-method.txt"
        curl -s -o /dev/null -w "%{http_code}" --path-as-is "$API/allowed/../forbidden" > "$0/p-dots.txt"
        curl -s -o /dev/null -w "%{http_code}" --path-as-is "$API/allowed/%2e%2e/forbidden" > "$0/p-encoded.txt"
        curl -s -o /dev/null -w "%{http_code}" "$API/allowed/x?a=%zz" > "$0/p-badquery.txt"
        curl -s -H "Authorization: Bearer wrong" "$API/allowed/own-auth" > "$0/p-ownauth.json"
        curl -s "$API/allowed/echo-token" > "$0/p-mask.json"
        curl -s -o /dev/null -w "%{http_code} %{redirect_url}" "$API/allowed/redirect" > "$0/p-redirect.txt"
        printf %s "$API" > "$0/p-url.txt"' "$W" 2>"$W/proxy.err"
    check "GET with the credential added"            "grep -q '\"authorised\": true' $W/p-ok.json"
    check "POST with body"                           "grep -q '\"body\": \"x=1\"' $W/p-post.json"
    check "path outside Proxy Paths refused (403)"   "[[ \$(cat $W/p-path.txt) == 403 ]]"
    check "method outside Proxy Methods refused"     "[[ \$(cat $W/p-method.txt) == 403 ]]"
    check "../ refused"                              "[[ \$(cat $W/p-dots.txt) == 403 ]]"
    check "%2e%2e refused"                           "[[ \$(cat $W/p-encoded.txt) == 403 ]]"
    check "malformed query refused (no crash)"       "[[ \$(cat $W/p-badquery.txt) == 403 ]]"
    check "client's own Authorization replaced"      "grep -q '\"authorised\": true' $W/p-ownauth.json"
    check "credential masked in responses"           "grep -q REDACTED $W/p-mask.json && ! grep -q $APITOK $W/p-mask.json"
    check "redirect passed back, not followed"       "[[ \$(cat $W/p-redirect.txt) == '302 https://example.invalid/elsewhere' ]]"
    check "proxy URL ends with the command"          "[[ \$(curl -s -o /dev/null -w %{http_code} \$(cat $W/p-url.txt)/allowed/hello) == 404 ]]"
fi

# ssh ----------------------------------------------------------------------------------------
if wants ssh; then
    export SSH_AUTH_SOCK="$SOCK"
    S=(ssh -F /dev/null -o StrictHostKeyChecking=no -o UserKnownHostsFile="$W/known_hosts" -o IdentitiesOnly=yes -o BatchMode=yes -p $SSHPORT)
    # Listed by entry title; compare the key material itself.
    check "ssh-add -L lists both keys (no prompt)" "ssh-add -L 2>/dev/null | grep -qF \"\$(cut -d' ' -f2 $W/id_ed25519.pub)\" && ssh-add -L | grep -qF \"\$(cut -d' ' -f2 $W/id_rsa.pub)\""
    say "ssh: ed25519 key with a passphrase — approve the prompt"
    check "ssh login with the ed25519 key" "[[ \$(\$S -i $W/id_ed25519.pub 127.0.0.1 echo ssh-ok 2>$W/ssh1.err) == ssh-ok ]]"
    say "ssh: RSA key (rsa-sha2-512) — approve the prompt"
    check "ssh login with the RSA key" "[[ \$(\$S -i $W/id_rsa.pub 127.0.0.1 echo ssh-ok 2>$W/ssh2.err) == ssh-ok ]]"
    say "ssh: ssh-keygen -Y sign — approve the prompt (shown as a file signature)"
    echo "e2e message" > "$W/msg"
    ssh-keygen -q -Y sign -f "$W/id_ed25519.pub" -n file "$W/msg" 2>"$W/sign.err"
    echo "e2e $(cat $W/id_ed25519.pub)" > "$W/allowed_signers"
    check "SSHSIG verifies" "ssh-keygen -q -Y verify -f $W/allowed_signers -I e2e -n file -s $W/msg.sig < $W/msg >/dev/null 2>&1"
    check "adding keys to the agent is refused" "! ssh-add $W/id_rsa 2>/dev/null"
fi

print; print -P "%BPASS $PASS  FAIL $FAIL%b  (logs in $W)"
say "Close E2E.psafe3 in AgentBroker, then press Return to remove it from recents and remembered names."
read -r
python3 - "$W" <<'PY'
import plistlib, subprocess, sys
w = sys.argv[1]
dom = "app.agentbroker.AgentBroker"
prefs = plistlib.loads(subprocess.run(["defaults", "export", dom, "-"], capture_output=True).stdout or plistlib.dumps({}))
for k in ("MRUFiles", "LastSessionDatabases"):
    v = prefs.get(k)
    if isinstance(v, list) and any(w in x for x in v):
        subprocess.run(["defaults", "write", dom, k, "-array", *[x for x in v if w not in x]])
names = prefs.get("DatabaseNames")
if isinstance(names, dict) and any(w in k for k in names):
    args = [a for k, v in names.items() if w not in k for a in (k, v)]
    subprocess.run(["defaults", "write", dom, "DatabaseNames", "-dict", *args])
PY
(( PASS > 0 && FAIL == 0 ))
