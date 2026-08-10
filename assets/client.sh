#!/bin/sh
# binstore reference shell client.
#
# Depends on curl and sha256sum only — no jq, no Rust binary. This is how a
# fresh machine bootstraps, and it is a complete client in its own right.
#
# Exit codes:
#   0  already current
#  10  updated
#  11  rolled back (the build in use was yanked or removed)
#  20  pin resolves to nothing, or a pinned build no longer exists
#  21  refusing to move backward (newer builds were deleted; use --build N)
#  30  network or server error
#  40  auth error
#  50  local error (checksum mismatch, disk, permissions)

set -eu

CONFIG="${BINSTORE_CONFIG:-/etc/binstore/config}"
PROG="$(basename "$0")"

die() { echo "$PROG: $2" >&2; exit "$1"; }

usage() {
    cat >&2 <<EOF
usage: $PROG get   --group G --name N [--arch A] [--pin P] --output PATH
       $PROG update PATH
       $PROG list  --group G --name N [--arch A] [--pin P]

Reads endpoint and read_token from \$BINSTORE_CONFIG (default $CONFIG).
EOF
    exit 2
}

# ---------------------------------------------------------------- config

load_config() {
    [ -r "$CONFIG" ] || die 50 "cannot read config $CONFIG"
    # The config is deliberately key=value so it can simply be sourced.
    . "$CONFIG"
    [ -n "${endpoint:-}" ] || die 50 "config $CONFIG has no endpoint"
    endpoint="${endpoint%/}"
    CURL="curl -sS --fail-with-body"
    # Same definition as config::flag_is_true: 1 or true, any case. Both
    # clients read this key out of the same file, so a narrower rule here
    # meant this client verifying a certificate the Rust client skipped.
    case "$(printf %s "${tls_skip_verify:-}" | tr 'A-Z' 'a-z')" in
        1|true) CURL="$CURL -k" ;;
    esac
    [ -n "${read_token:-}" ] && CURL="$CURL -H 'Authorization: Bearer $read_token'"
}

# Run curl with the configured auth. Uses eval so the quoted header survives.
api() {
    _url="$1"; shift
    _out=$(eval "$CURL" "$@" "'$endpoint$_url'" 2>&1) || {
        case "$_out" in
            *401*|*403*|*"authentication required"*|*"admin credentials"*)
                die 40 "authentication failed: $_out" ;;
            *404*|*"resolves to no build"*|*"not found"*)
                return 4 ;;
            *) die 30 "server error: $_out" ;;
        esac
    }
    printf '%s\n' "$_out"
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64)   echo amd64 ;;
        aarch64|arm64)  echo arm64 ;;
        armv7l)         echo armv7 ;;
        riscv64)        echo riscv64 ;;
        *)              uname -m ;;
    esac
}

# ---------------------------------------------------------------- helpers

# Number of components in a pin. Empty pin -> 0.
pin_len() {
    [ -z "$1" ] && { echo 0; return; }
    echo "$1" | tr '.' '\n' | grep -c .
}

# Compare two dotted numeric strings. Echoes -1, 0 or 1.
cmp_dotted() {
    _a="$1"; _b="$2"; _i=1
    while :; do
        _x=$(echo "$_a" | cut -d. -f$_i); _y=$(echo "$_b" | cut -d. -f$_i)
        [ -z "$_x" ] && [ -z "$_y" ] && { echo 0; return; }
        [ -z "$_x" ] && _x=0
        [ -z "$_y" ] && _y=0
        [ "$_x" -lt "$_y" ] && { echo -1; return; }
        [ "$_x" -gt "$_y" ] && { echo 1; return; }
        _i=$((_i + 1))
    done
}

sha256_of() { sha256sum "$1" | cut -d' ' -f1; }

# Resolve a pin into shell variables prefixed with r_ (r_version, r_build, ...).
resolve_pin() {
    _g="$1"; _n="$2"; _a="$3"; _p="$4"
    _env=$(api "/api/v1/resolve/$_g/$_n/$_a?pin=$_p&format=env") || return 4
    # Namespace the result so it cannot clobber the sidecar's own variables.
    eval "$(printf '%s\n' "$_env" | sed 's/^/r_/')"
}

# Download one exact build and install it atomically at $2.
#
# Resolution and download are separate requests, so the exact build coordinates
# are used for the download — otherwise a push landing in between would hand us
# different bytes than the ones we verified against.
install_build() {
    _g="$1"; _n="$2"; _a="$3"; _v="$4"; _s="$5"; _sha="$6"; _dest="$7"
    _dir=$(dirname "$_dest")
    [ -w "$_dir" ] || die 50 "directory $_dir is not writable"
    _tmp=$(mktemp "$_dir/.binstore.XXXXXX") || die 50 "cannot create temp file"
    # shellcheck disable=SC2064
    trap "rm -f '$_tmp'" EXIT

    eval "$CURL" -o "'$_tmp'" "'$endpoint/api/v1/download/$_g/$_n/$_a/$_v/$_s'" \
        || die 30 "download failed"

    _got=$(sha256_of "$_tmp")
    [ "$_got" = "$_sha" ] || die 50 "checksum mismatch: expected $_sha, got $_got"

    # Preserve the executable bit if we are replacing something executable,
    # otherwise default to executable since this is a binary store.
    if [ -x "$_dest" ] || [ ! -e "$_dest" ]; then chmod 755 "$_tmp"; else chmod 644 "$_tmp"; fi

    # rename(2) is atomic and safe against a running executable: Linux keeps the
    # running inode alive, so the file is replaced now and the service can be
    # restarted whenever convenient.
    mv -f "$_tmp" "$_dest" || die 50 "cannot replace $_dest"
    trap - EXIT
}

# A sidecar is sourced by `cmd_update` below with a real shell, exactly as the
# config is, so every value is written single-quoted: POSIX `.` treats a
# single-quoted string as fully literal, and the Rust client's parser strips
# exactly one surrounding pair with no escape processing. Writing these bare
# let an endpoint like https://x/$(id) reach `. "$meta"` as live shell syntax.
#
# A single quote is the one byte a single-quoted string cannot hold on either
# side, so it is refused rather than written out mangled — the same rule
# `generate::kv_safe` applies to the config file.
write_sidecar() {
    _dest="$1"; _pin="$2"
    for _v in "$endpoint" "$_pin"; do
        case "$_v" in
            *\'*) die 50 "value '$_v' contains a single quote, which a key=value sidecar cannot represent" ;;
        esac
    done
    cat > "$_dest.meta" <<EOF
group='$r_group'
name='$r_name'
arch='$r_arch'
version='$r_version'
build='$r_build'
build_time='$r_build_time'
build_time_ms='$r_build_time_ms'
sha256='$r_sha256'
md5='$r_md5'
size='$r_size'
pin='$_pin'
source='$endpoint'
EOF
}

# ---------------------------------------------------------------- commands

cmd_get() {
    group=; name=; arch=; pin=; output=
    while [ $# -gt 0 ]; do
        case "$1" in
            --group)  group="$2"; shift 2 ;;
            --name)   name="$2"; shift 2 ;;
            --arch)   arch="$2"; shift 2 ;;
            --pin)    pin="$2"; shift 2 ;;
            --output|-o) output="$2"; shift 2 ;;
            *) usage ;;
        esac
    done
    [ -n "$group" ] && [ -n "$name" ] && [ -n "$output" ] || usage
    [ -n "$arch" ] || arch=$(detect_arch)

    resolve_pin "$group" "$name" "$arch" "$pin" \
        || die 20 "pin '${pin:-<any>}' resolves to no build"

    if [ -f "$output" ] && [ "$(sha256_of "$output")" = "$r_sha256" ]; then
        write_sidecar "$output" "$pin"
        echo "$name $r_version.$r_build already current"
        exit 0
    fi

    install_build "$group" "$name" "$arch" "$r_version" "$r_build" "$r_sha256" "$output"
    write_sidecar "$output" "$pin"
    echo "installed $name $r_version.$r_build ($r_build_time)"
    exit 10
}

cmd_update() {
    dest="${1:-}"
    [ -n "$dest" ] || usage
    meta="$dest.meta"
    [ -r "$meta" ] || die 50 "no sidecar at $meta — use '$PROG get' for a first install"
    # shellcheck disable=SC1090
    . "$meta"
    : "${group:?}" "${name:?}" "${arch:?}" "${version:?}" "${build:?}" "${sha256:?}"
    local_pin="${pin:-}"
    local_version="$version"; local_build="$build"; local_sha="$sha256"

    if ! resolve_pin "$group" "$name" "$arch" "$local_pin"; then
        # An exact pin names one build and cannot fall back. Fail loudly and
        # leave the binary alone rather than violating an explicit freeze.
        die 20 "pin '${local_pin:-<any>}' resolves to no build (yanked or pruned)"
    fi

    if [ "$r_sha256" = "$local_sha" ]; then
        write_sidecar "$dest" "$local_pin"
        echo "$name $local_version.$local_build already current"
        exit 0
    fi

    direction=$(cmp_dotted "$r_version.$r_build" "$local_version.$local_build")
    code=10
    if [ "$direction" != "1" ]; then
        # The server offers something older. That is only legitimate if what we
        # are running has been yanked or removed — which is exactly the case a
        # bad build creates, and the case that must not be frozen out.
        if resolve_pin_exact "$group" "$name" "$arch" "$local_version.$local_build"; then
            die 21 "refusing to move backward: server has $r_version.$r_build, local is $local_version.$local_build (use an explicit --build to force)"
        fi
        # Re-resolve, since the probe above overwrote r_*.
        resolve_pin "$group" "$name" "$arch" "$local_pin" \
            || die 20 "pin '${local_pin:-<any>}' resolves to no build"
        code=11
        echo "build $local_version.$local_build was yanked, rolling back to $r_version.$r_build" >&2
    fi

    install_build "$group" "$name" "$arch" "$r_version" "$r_build" "$r_sha256" "$dest"
    write_sidecar "$dest" "$local_pin"
    echo "updated $name to $r_version.$r_build ($r_build_time)"
    exit "$code"
}

# Probe whether one exact build still exists and is not yanked.
resolve_pin_exact() {
    resolve_pin "$1" "$2" "$3" "$4"
}

cmd_list() {
    group=; name=; arch=; pin=
    while [ $# -gt 0 ]; do
        case "$1" in
            --group) group="$2"; shift 2 ;;
            --name)  name="$2"; shift 2 ;;
            --arch)  arch="$2"; shift 2 ;;
            --pin)   pin="$2"; shift 2 ;;
            *) usage ;;
        esac
    done
    [ -n "$group" ] && [ -n "$name" ] || usage
    [ -n "$arch" ] || arch=$(detect_arch)
    api "/api/v1/artifacts/$group/$name/$arch/builds?pin=$pin" \
        || die 20 "no builds match pin '${pin:-<any>}'"
}

# ---------------------------------------------------------------- main

[ $# -gt 0 ] || usage
command="$1"; shift
load_config
case "$command" in
    get)    cmd_get "$@" ;;
    update) cmd_update "$@" ;;
    list)   cmd_list "$@" ;;
    *)      usage ;;
esac
