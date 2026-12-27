#!/usr/bin/env bash
# Tests of up.sh, run.sh and down.sh against a stand-in for the AWS CLI
# (test/aws): a working login, an expired one, a wrong account, and a
# call that fails half way. No AWS call is made.
#
#   test/test.sh
set -uo pipefail
kit=$(cd "$(dirname "$0")/.." && pwd)
fails=0
export PATH="$kit/test:$PATH"

# run NAME WANT-EXIT CMD...: runs CMD with a fresh stub state; its output
# is in $outf, the stub's calls in $STUB_DIR/calls.
run() {
  local name=$1 want=$2; shift 2
  STUB_DIR=$(mktemp -d); export STUB_DIR
  : >"$STUB_DIR/calls"
  outf=$STUB_DIR/out
  "$@" >"$outf" 2>&1
  local got=$?
  if [ "$got" != "$want" ]; then
    echo "FAIL $name: exit $got, want $want"; sed 's/^/    /' "$outf"; fails=$((fails + 1)); return 1
  fi
  echo "ok   $name"
}
says() { grep -qF -- "$1" "$outf" || { echo "FAIL $name_: output lacks: $1"; sed 's/^/    /' "$outf"; fails=$((fails + 1)); }; }
lacks() { ! grep -qF -- "$1" "$outf" || { echo "FAIL $name_: output has: $1"; fails=$((fails + 1)); }; }
called() { grep -qF -- "$1" "$STUB_DIR/calls" || { echo "FAIL $name_: no call: $1"; fails=$((fails + 1)); }; }
notcalled() { ! grep -qF -- "$1" "$STUB_DIR/calls" || { echo "FAIL $name_: called: $1"; fails=$((fails + 1)); }; }

acct=123456789012
up=("$kit/up.sh" --profile p --account "$acct")
down=("$kit/down.sh" --profile p --account "$acct" --stack vtlab-0a1b2c)

# ---- up.sh ----
name_='up'; run "$name_" 0 "${up[@]}"
called "OperatorArn=arn:aws:iam::$acct:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123abcd"
# The stack's name is printed before the deploy.
grep -n '^stack: vtlab-' "$outf" >/dev/null || { echo "FAIL up: no stack name"; fails=$((fails + 1)); }
says "about \$0.72 a day"
name_='up-expired'; STUB_EXPIRED=1 run "$name_" 1 "${up[@]}" && { says 'does not work'; notcalled 'cloudformation deploy'; }
name_='up-wrong-account'; STUB_ACCOUNT=999999999999 run "$name_" 1 "${up[@]}" && { says 'not 123456789012'; notcalled 'cloudformation deploy'; }
name_='up-hours-0'; run "$name_" 2 "${up[@]}" --hours 0
name_='up-hours-49'; run "$name_" 2 "${up[@]}" --hours 49
name_='up-hours-48'; run "$name_" 0 "${up[@]}" --hours 48
name_='up-break-copy'; STUB_FAIL='kit/runner.ps1' run "$name_" 1 "${up[@]}" && { says 'copying runner.ps1 failed'; says 'down.sh --profile p --account 123456789012 --stack vtlab-'; }
name_='up-break-deploy'; STUB_FAIL='cloudformation deploy' run "$name_" 1 "${up[@]}" && says 'the stack failed; remove what was made with: down.sh'

# ---- down.sh ----
name_='down'; run "$name_" 0 "${down[@]}" && { says 'everything it made are gone'; called 'cloudformation delete-stack'; called 'ssm delete-parameter'; }
name_='down-expired'; STUB_EXPIRED=1 run "$name_" 1 "${down[@]}" && { says 'does not work'; lacks 'are gone'; notcalled 'delete-stack'; }
name_='down-wrong-account'; STUB_ACCOUNT=999999999999 run "$name_" 1 "${down[@]}" && { lacks 'are gone'; notcalled 'delete-stack'; }
# A mistyped name: no such stack, which is not "gone".
name_='down-no-such-stack'; STUB_NO_STACK=1 run "$name_" 1 "${down[@]}" && { says 'no stack named vtlab-0a1b2c was found'; lacks 'are gone'; notcalled 'delete-stack'; }
# A break half way: the stack's deletion is not confirmed.
name_='down-break-wait'; STUB_FAIL='cloudformation wait' run "$name_" 1 "${down[@]}" && { says 'NOT CHECKED'; says 'LEFT:'; lacks 'are gone'; }
# A check that fails at the end is not "nothing there".
name_='down-break-check'; STUB_FAIL='iam list-roles' run "$name_" 1 "${down[@]}" && { says 'NOT CHECKED'; says 'roles: '; lacks 'are gone'; }
name_='down-break-params'; STUB_FAIL='get-parameters-by-path' run "$name_" 1 "${down[@]}" && { says 'parameters'; lacks 'are gone'; }

# ---- run.sh ----
b1=$(mktemp -d) b2=$(mktemp -d)
printf 'agent one' >"$b1/vettid-agent.exe"; printf 'launcher' >"$b1/vettid-agent-launcher.exe"
printf 'agent two' >"$b2/vettid-agent.exe"; printf 'launcher' >"$b2/vettid-agent-launcher.exe"
h() { sha256sum "$1" | cut -d' ' -f1; }
runsh=("$kit/run.sh" --profile p --account "$acct" --stack vtlab-0a1b2c --build "$b1" --agent-sha256 "$(h "$b1/vettid-agent.exe")"
  --launcher-sha256 "$(h "$b1/vettid-agent-launcher.exe")" --build2 "$b2" --agent2-sha256 "$(h "$b2/vettid-agent.exe")"
  --launcher2-sha256 "$(h "$b2/vettid-agent-launcher.exe")")
name_='run'; run "$name_" 0 "${runsh[@]}" && { says 'results: '; says 'vt-std'; called 'ssm send-command'; called '-RunId '; }
rm -rf "$kit/results"
name_='run-expired'; STUB_EXPIRED=1 run "$name_" 1 "${runsh[@]}" && { says 'does not work'; notcalled 'send-command'; }
name_='run-same-build'; run "$name_" 2 "${runsh[@]}" --build2 "$b1" --agent2-sha256 "$(h "$b1/vettid-agent.exe")"
name_='run-wrong-hash'; run "$name_" 1 "${runsh[@]}" --agent-sha256 "$(printf '0%.0s' {1..64})" && notcalled 'send-command'
name_='run-member-failed'; STUB_NOT_READY=1 STUB_MEMBER_ERROR=1 run "$name_" 1 "${runsh[@]}" && { says 'failed its set-up'; says 'status/member-error'; notcalled 'send-command'; }
name_='run-not-ready'; STUB_NOT_READY=1 run "$name_" 1 "${runsh[@]}" --ready-minutes 0 && { says 'not there after 0 minutes'; notcalled 'send-command'; }
name_='run-runner-failed'; STUB_RUN_STATUS=Failed STUB_RESULTS=partial run "$name_" 1 "${runsh[@]}" && { says 'ended as Failed'; says 'access denied'; says 'did not finish'; }
name_='run-no-results'; STUB_RUN_STATUS=Failed STUB_RESULTS=none run "$name_" 1 "${runsh[@]}" && says 'no results for run'
rm -rf "$kit/results" "$b1" "$b2"

if [ $fails -gt 0 ]; then echo "$fails failed"; exit 1; fi
echo "all passed"
