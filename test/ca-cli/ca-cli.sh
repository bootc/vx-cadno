#!/bin/bash
# The real `puppetserver ca` command, run against vx-cadno.
#
# vx-cadno promises the API that command uses. This runs its online commands
# over TLS and checks the exit status of each, which scripts branch on. After
# those that change something it also checks what vx-cadno holds, read back over
# the API rather than taken from what the command printed. `list` is checked by
# what it printed.
#
# It needs vx-cadno to itself, with TLS on and autosigning off, so it has a
# topology of its own: test/compose-ca-cli.yml. The command comes from the
# pinned OpenVox Server image there, so that pin sets its version.
#
# Runs on the host and reaches in with `compose exec`. Run from the project root
# (`mage test:migration` does). It builds the vx-cadno image itself, from
# whatever is in bin/, so run `mage build:all` first when invoking it directly.
#
# Output: TAP format.  Exit 0 when all pass, exit 1 if any fail.

set -uo pipefail

# shellcheck source=test/failure-log.sh
. test/failure-log.sh

# -- Container engine / compose detection ----------------------------------
# The same resolution as composeCmd() in magefile.go and test/roundtrip/
# roundtrip.sh, kept as a copy for the reason test/failure-log.sh gives.
if [[ -n "${CONTAINER_ENGINE:-}" ]]; then
    _ENGINE="$CONTAINER_ENGINE"
elif command -v podman &>/dev/null; then
    _ENGINE=podman
elif command -v docker &>/dev/null; then
    _ENGINE=docker
else
    printf 'Error: neither podman nor docker found\n' >&2
    exit 1
fi
if [[ "$_ENGINE" == podman ]] && command -v podman-compose &>/dev/null; then
    _COMPOSE=(podman-compose -f test/compose-ca-cli.yml)
elif docker compose version &>/dev/null 2>&1; then
    _COMPOSE=(docker compose -f test/compose-ca-cli.yml)
elif command -v docker-compose &>/dev/null; then
    _COMPOSE=(docker-compose -f test/compose-ca-cli.yml)
else
    printf 'Error: no compose tool found; install podman-compose or docker compose\n' >&2
    exit 1
fi

# -- TAP helpers --------------------------------------------------------------
T=0
FAILURES=0

pass() {
    T=$(( T + 1 ))
    printf 'ok %d - %s\n' "$T" "$1"
}

fail() {
    T=$(( T + 1 ))
    FAILURES=$(( FAILURES + 1 ))
    printf 'not ok %d - %s\n' "$T" "$1"
    [ -n "${2:-}" ] && printf '  # %s\n' "$(printf '%s' "$2" | tr '\n' ' ' | head -c 900)"
    return 0
}

finish() {
    printf '\n1..%d\n' "$T"
    printf '# Results: %d passed, %d failed out of %d\n' \
        $(( T - FAILURES )) "$FAILURES" "$T"
}

cleanup() {
    local _rc=$?
    if [ "$_rc" -ne 0 ] || [ "$FAILURES" -gt 0 ]; then
        printf '\n# Run failed (exit %d, %d failed assertions) -- service log follows\n' \
            "$_rc" "$FAILURES" >&2
        failure_log_dump vx-cadno "${_COMPOSE[@]}" >&2
    fi
    "${_COMPOSE[@]}" down --volumes --timeout 2 >/dev/null 2>&1
}
trap cleanup EXIT

bail() {
    fail "$1" "${2:-}"
    finish
    printf 'Bail out! %s\n' "$1"
    exit 1
}

# -- Reading vx-cadno, without the command under test --------------------------
SSLDIR=/tmp/ssl

vx_sh()  { "${_COMPOSE[@]}" exec -T vx-cadno bash -c "$1" </dev/null; }
cli_sh() { "${_COMPOSE[@]}" exec -T cli sh -c "$1" </dev/null; }

# api makes a request as the administrator, from vx-cadno's own container.
api() {  # curl-arguments path
    vx_sh "curl -sS --cacert /data/ca_crt.pem --cert /tmp/tls/cli-admin.pem \
        --key /tmp/tls/cli-admin.key $1 https://localhost:8140/puppet-ca/v1/$2" 2>&1
}

# state prints the state vx-cadno gives a name, "none" when it holds nothing
# under it, or the response when that is neither.
state() {  # certname
    local _body _state
    _body=$(api "-w ' (HTTP %{http_code})'" "certificate_status/$1")
    _state=$(printf '%s' "$_body" | grep -o '"state":"[a-z]*"' | cut -d'"' -f4)
    case "$_state:$_body" in
        :*"(HTTP 404)") printf 'none' ;;
        :*)             printf 'no state in: %s' "$_body" ;;
        *)              printf '%s' "$_state" ;;
    esac
}

serial() {  # certname -> the serial of its current certificate
    vx_sh "curl -sS --cacert /data/ca_crt.pem https://localhost:8140/puppet-ca/v1/certificate/$1 \
        | openssl x509 -noout -serial" 2>&1 | cut -d= -f2
}

# request submits a certificate request for each name, and ends the run if one is
# not left waiting: the commands that follow would have nothing to act on.
request() {  # certname...
    local _n _out _got
    for _n in "$@"; do
        _out=$(vx_sh "set -e -o pipefail
            openssl req -new -newkey rsa:2048 -nodes -keyout /dev/null -subj /CN=$_n 2>/dev/null \
            | curl -sS --cacert /data/ca_crt.pem -X PUT -H 'Content-Type: text/plain' \
                --data-binary @- https://localhost:8140/puppet-ca/v1/certificate_request/$_n" 2>&1)
        _got=$(state "$_n")
        [ "$_got" = requested ] || bail "a request for $_n waits to be signed" "got [$_got]: $_out"
    done
}

# -- Running the command -------------------------------------------------------
# ca runs `puppetserver ca` with a certificate, leaving its output in CA_OUT and
# its exit status in CA_RC. The status is printed inside the container: compose
# exec has failures of its own, which would read as the command's exit 1.
CA_AS=cli-admin
ca() {  # argument...
    local _raw
    # shellcheck disable=SC2016 # expanded by the container's shell
    _raw=$("${_COMPOSE[@]}" exec -T cli sh -c \
        'puppetserver ca "$@" 2>&1; printf "\nexit=%s" "$?"' sh \
        "$@" --config "$SSLDIR/$CA_AS.conf" </dev/null 2>&1)
    CA_RC=${_raw##*exit=}
    CA_OUT=${_raw%exit=*}
}

expect_exit() {  # what want
    [ "$CA_RC" = "$2" ] \
        && pass "$1 exits $2" \
        || fail "$1 exits $2" "exit [$CA_RC]: $CA_OUT"
}

expect_state() {  # want certname...
    local _want=$1 _n _got _what
    shift
    for _n in "$@"; do
        _what="  and vx-cadno has $_n as $_want"
        [ "$_want" = none ] && _what="  and vx-cadno has nothing left for $_n"
        _got=$(state "$_n")
        [ "$_got" = "$_want" ] \
            && pass "$_what" \
            || fail "$_what" "got [$_got]; the command said: $CA_OUT"
    done
}

# expect_in_crl takes the serial, not the name: a cleaned certificate can no
# longer be looked up. When the lookup failed, what it takes is empty or an error
# message, so anything that is not a serial is a failure.
expect_in_crl() {  # certname serial
    local _crl
    _crl=$(vx_sh "curl -sS --cacert /data/ca_crt.pem \
        https://localhost:8140/puppet-ca/v1/certificate_revocation_list/ca | openssl crl -noout -text" 2>&1)
    if [[ "$2" =~ ^[0-9A-F]+$ ]] && grep -qiE "Serial Number: 0*${2#0}$" <<<"$_crl"; then
        pass "  and the CRL lists the certificate $1 had"
    else
        fail "  and the CRL lists the certificate $1 had" "serial [$2]; CRL: $_crl"
    fi
}

# expect_refused checks that the command failed because vx-cadno turned its
# certificate down. Exit 1 alone would not show that: it is also the status for
# an unknown name. A request with no certificate gets a 403 too, with another
# message.
expect_refused() {
    [[ "$CA_OUT" == *"code: 403"*"body: access denied"* ]] \
        && pass "  because vx-cadno refused it" \
        || fail "  because vx-cadno refused it" "the command said: $CA_OUT"
}

# expect_not_found checks the other cause, that vx-cadno has nothing under the
# name. The command says this only for a 404; for any other answer it prints the
# code instead.
expect_not_found() {  # what-is-missing
    [[ "$CA_OUT" == *"Could not find $1 for nobody"* ]] \
        && pass "  because vx-cadno has none" \
        || fail "  because vx-cadno has none" "the command said: $CA_OUT"
}

# expect_listed compares everything the command listed, so that a name in the
# wrong section, or one that should not be there, fails as well as a missing one.
expect_listed() {  # what want ("state name" lines, sorted)
    local _got
    _got=$(printf '%s\n' "$CA_OUT" | awk '
        /^[A-Z][a-z]+ Certificates:$/ { s = tolower($1); next }
        /\(SHA256\)/                  { print s, $1 }' | sort)
    [ "$_got" = "$2" ] \
        && pass "  and lists $1" \
        || fail "  and lists $1" "got [$_got], want [$2]; the command said: $CA_OUT"
}

# -- Start ---------------------------------------------------------------------
"${_COMPOSE[@]}" down --volumes --timeout 2 >/dev/null 2>&1
_out=$("${_COMPOSE[@]}" build vx-cadno 2>&1) \
    || bail "vx-cadno image builds" "$(printf '%s' "$_out" | tail -5)"
_out=$("${_COMPOSE[@]}" up -d 2>&1) \
    || bail "the two containers start" "$(printf '%s' "$_out" | tail -5)"

_ready=false
for _i in $(seq 1 60); do
    if vx_sh 'curl -sf --cacert /data/ca_crt.pem https://localhost:8140/healthz/ready' >/dev/null 2>&1; then
        _ready=true; break
    fi
    sleep 1
done
$_ready || bail "vx-cadno starts" "not ready after 60 probes"

# Give the command an ssldir laid out as an agent's would be: it reads the CA
# certificate and the CRL from there too. The two identities share it, and each
# has a configuration file that selects it by certname.
copy() {  # path-in-vx-cadno path-in-cli
    "${_COMPOSE[@]}" exec -T vx-cadno cat "$1" </dev/null \
        | "${_COMPOSE[@]}" exec -T cli sh -c "umask 077; cat > $2 && [ -s $2 ]"
}
cli_sh "mkdir -p $SSLDIR/certs $SSLDIR/private_keys $SSLDIR/public_keys" \
    || bail "the command's ssldir can be made"
copy /data/ca_crt.pem "$SSLDIR/certs/ca.pem" && copy /data/ca_crl.pem "$SSLDIR/crl.pem" \
    || bail "the CA certificate and CRL reach the command"
for n in cli-admin cli-ordinary; do
    copy "/tmp/tls/$n.pem" "$SSLDIR/certs/$n.pem" \
        && copy "/tmp/tls/$n.key" "$SSLDIR/private_keys/$n.pem" \
        && cli_sh "printf '[main]\nssldir = $SSLDIR\ncertname = $n\nca_server = vx-cadno\nca_port = 8140\n' \
            > $SSLDIR/$n.conf" \
        || bail "the certificate for $n reaches the command"
done

printf '# puppetserver ca %s\n' "$(cli_sh 'puppetserver ca --version' 2>&1)"

# -- list and sign ---------------------------------------------------------------
request one two three timed all-1 all-2

ca list
expect_exit "list" 0
expect_listed "the waiting requests and nothing else" "requested all-1
requested all-2
requested one
requested three
requested timed
requested two"

ca sign --certname one
expect_exit "sign --certname with one name" 0
expect_state signed one
expect_state requested two three timed all-1 all-2

ca sign --certname two,three
expect_exit "sign --certname with two names" 0
expect_state signed two three
expect_state requested timed all-1 all-2

ca sign --certname timed --ttl 2d
expect_exit "sign --ttl" 0
expect_state signed timed
# Two days, give or take an hour.
_out=$(vx_sh "curl -sS --cacert /data/ca_crt.pem https://localhost:8140/puppet-ca/v1/certificate/timed > /tmp/timed.pem
    openssl x509 -noout -enddate -in /tmp/timed.pem \
        && openssl x509 -noout -checkend 169200 -in /tmp/timed.pem \
        && ! openssl x509 -noout -checkend 176400 -in /tmp/timed.pem" 2>&1) \
    && pass "  and the certificate lasts the two days asked for" \
    || fail "  and the certificate lasts the two days asked for" "$_out"

ca sign --all
expect_exit "sign --all with requests waiting" 0
expect_state signed all-1 all-2

ca sign --all
expect_exit "sign --all with nothing waiting" 24

ca sign --certname nobody
expect_exit "sign for a name with no request" 1
expect_not_found "certificate request"

# -- revoke ----------------------------------------------------------------------
_serial=$(serial one)
ca revoke --certname one
expect_exit "revoke" 0
expect_state revoked one
expect_in_crl one "$_serial"

request waiting
ca revoke --certname waiting
expect_exit "revoke for a request not yet signed" 24
expect_state requested waiting

ca revoke --certname nobody
expect_exit "revoke for a name with no certificate" 1
expect_not_found "certificate"

ca list --all
expect_exit "list --all" 0
expect_listed "every name under its state" "requested waiting
revoked one
signed all-1
signed all-2
signed cli-admin
signed cli-ordinary
signed three
signed timed
signed two
signed vx-cadno"

# -- clean -----------------------------------------------------------------------
_serial_two=$(serial two)
_serial_three=$(serial three)
ca clean --certname two,three
expect_exit "clean with two names" 0
expect_state none two three
expect_in_crl two "$_serial_two"
expect_in_crl three "$_serial_three"

ca clean --certname waiting
expect_exit "clean for a request not yet signed" 24
expect_state none waiting

ca clean --certname nobody
expect_exit "clean for a name vx-cadno does not have" 1
expect_not_found "files to clean"

# -- generate --------------------------------------------------------------------
ca generate --certname made-1,made-2
expect_exit "generate with two names" 0
expect_state signed made-1 made-2
for n in made-1 made-2; do
    # The certificate saved is vx-cadno's, and is for the key saved beside it.
    _out=$(cli_sh "cd $SSLDIR && openssl verify -CAfile certs/ca.pem certs/$n.pem \
        && openssl x509 -noout -pubkey -in certs/$n.pem > /tmp/$n.cert.pub \
        && openssl pkey -pubout -in private_keys/$n.pem > /tmp/$n.key.pub \
        && cmp /tmp/$n.cert.pub /tmp/$n.key.pub \
        && openssl x509 -noout -serial -in certs/$n.pem" 2>&1)
    _rc=$?
    _serial=$(serial "$n")
    [ "$_rc" -eq 0 ] && [ -n "$_serial" ] && [ "${_out##*serial=}" = "$_serial" ] \
        && pass "  and saves the certificate and key for $n" \
        || fail "  and saves the certificate and key for $n" "vx-cadno has serial [$_serial]; $_out"
done

# -- Without pp_cli_auth -----------------------------------------------------------
# The same command with a certificate that is no administrator's. If this were
# let through, everything above would prove nothing about pp_cli_auth.
CA_AS=cli-ordinary
ca list --all
expect_exit "list --all with a certificate that lacks pp_cli_auth" 1
expect_refused
expect_listed "nothing" ""
ca revoke --certname timed
expect_exit "revoke with a certificate that lacks pp_cli_auth" 1
expect_refused
expect_state signed timed

finish
[ "$FAILURES" -eq 0 ]
