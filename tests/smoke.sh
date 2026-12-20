#!/bin/bash
set -euo pipefail
umask 077
root=$(mktemp -d)
bin=$(realpath "${1:-target/debug/snx-manager}")
export SNX_STATE="$root/master"
control(){ "$bin" admin "$@"; }
cleanup(){
  if [[ -n ${agent:-} ]]; then kill "$agent" 2>/dev/null || true; fi
  if [[ -n ${server:-} ]]; then kill "$server" 2>/dev/null || true; fi
  wait || true
  rm -rf -- "$root"
}
trap cleanup EXIT
"$bin" init 127.0.0.1
echo disabled > "$SNX_STATE/bot.token"
"$bin" server --owner 10000 --enroll 127.0.0.1:9443 --listen 127.0.0.1:9444 &
server=$!
for i in {1..30}; do [[ -S $SNX_STATE/admin.sock ]] && break; sleep .1; done
token=$(control add worker)
for w in worker reuse; do
  mkdir -p "$root/$w/gateways"
  cp "$SNX_STATE/ca.pem" "$root/$w/"
  echo server-name=vpn.invalid > "$root/$w/gateways/office.conf"
done
enroll(){ printf '%s\n' "$token" | "$bin" --state "$root/$1" enroll 127.0.0.1; }
enroll worker
if enroll reuse 2>/dev/null; then echo "Enrollment token replayed"; exit 1; fi
"$bin" --state "$root/worker" agent &
agent=$!
await_status(){
  for i in {1..40}; do
    if control status 2>/dev/null | grep -qF "$1"; then return; fi
    sleep .25
  done
  control status
  exit 1
}
await_status '1/1/'
control config all tunnel ipsec
await_status '2/2/'
control config worker gateway missing
await_status rejected
control config worker gateway inherit
await_status '4/4/'
control status
kill "$agent"
wait "$agent"
agent=
await_status 'shutdown'
"$bin" --state "$root/worker" agent 2>"$root/retry.log" &
agent=$!
await_status 'online'
kill "$server"
wait "$server" || true
server=
for i in {1..40}; do grep -q 'retrying' "$root/retry.log" && break; sleep .1; done
grep -q 'retrying' "$root/retry.log"
kill "$agent"
for i in {1..20}; do kill -0 "$agent" 2>/dev/null || break; sleep .1; done
if kill -0 "$agent" 2>/dev/null; then
  kill -KILL "$agent"
  echo "Agent ignored termination during reconnect"
  exit 1
fi
wait "$agent"
agent=
"$bin" server --owner 10000 --enroll 127.0.0.1:9443 --listen 127.0.0.1:9444 &
server=$!
await_status 'checking'
control revoke worker
echo "Enrollment, mutual TLS, configuration, rejection, recovery, shutdown and revocation passed."
