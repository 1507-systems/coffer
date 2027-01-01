#!/usr/bin/env bash
# common.sh -- Shared helpers for coffer CLI
# Sourced by bin/coffer and all lib/ scripts. Never executed directly.
set -euo pipefail

# ntfy topic for urgent failure notifications. Deliberately EMPTY by default:
# an ntfy topic URL is a bearer-style capability (whoever knows it reads every
# alert, and can forge one on a server that allows anonymous writes), so it is
# deployment data and never ships in this repository. Write the https URL to
# <account home>/.config/coffer/ntfy-topic (see coffer_anchor_dir; not
# COFFER_CONFIG_DIR); COFFER_NTFY_TOPIC may override it only with
# an https URL on that file's origin (see coffer_ntfy_topic). With no topic,
# failures still print to stderr but push no notification.
COFFER_NTFY_TOPIC="${COFFER_NTFY_TOPIC:-}"

# --- Alert-path recursion guard ---
#
# The nested `coffer get` that fetches the ntfy token must not re-enter
# alerting (one failure would recurse into an alert storm), so the alert path
# passes COFFER_IN_ALERT to that child. An INHERITED value is not trusted:
# any caller could otherwise export COFFER_IN_ALERT=1 and silence every coffer
# failure alert. The child honours it only when it is a nonce that the parent
# alert path wrote as a marker file under the user's private cache dir just
# before spawning it. Anything else is discarded here, at source time.
_COFFER_ALERT_STATE_DIR="${HOME}/.cache/coffer/alerts"
_COFFER_IN_ALERT=""
if [[ "${COFFER_IN_ALERT:-}" =~ ^[0-9a-f]{32}$ ]] \
    && [[ -f "${_COFFER_ALERT_STATE_DIR}/in-alert.${COFFER_IN_ALERT}" ]]; then
    _COFFER_IN_ALERT=1
fi
unset COFFER_IN_ALERT

# --- Logging ---

# Return the machine identity used in alert titles/tags.
# Prefers the coffer machine-name file (hosta/hostb) and falls back to the
# short hostname if coffer hasn't been initialized. Always prints something.
coffer_machine_id() {
    local machine_id=""
    if [[ -f "${HOME}/.config/coffer/machine-name" ]]; then
        machine_id="$(cat "${HOME}/.config/coffer/machine-name" 2>/dev/null || echo '')"
    fi
    if [[ -z "$machine_id" ]]; then
        machine_id="$(hostname -s 2>/dev/null || echo unknown)"
    fi
    printf '%s' "$machine_id"
}

# --- Trust anchor ---
#
# The ntfy-topic file is the operator's allowlist for where alerts (and the
# bearer token) may go. Its location must not be chosen by the caller's
# environment: COFFER_CONFIG_DIR and HOME are both inherited and both
# spoofable, so neither is used here. The anchor is the account's home as the
# directory service reports it (dscl on macOS, getent on Linux), with HOME only
# as a last resort when neither tool can answer.
# (Tests redefine _coffer_account_home after sourcing this file.)
_coffer_account_home() {
    local user home=""
    user="$(id -un 2>/dev/null || true)"
    if [[ -n "$user" ]]; then
        if [[ -x /usr/bin/dscl ]]; then
            home="$(/usr/bin/dscl . -read "/Users/${user}" NFSHomeDirectory 2>/dev/null | awk 'NR==1 {print $2}')"
        elif command -v getent >/dev/null 2>&1; then
            home="$(getent passwd "$user" 2>/dev/null | cut -d: -f6)"
        fi
    fi
    [[ "$home" == /* ]] || home="${HOME:-}"
    printf '%s' "$home"
}

# Directory holding the trust-anchor files (ntfy-topic). Not COFFER_CONFIG_DIR.
coffer_anchor_dir() {
    printf '%s/.config/coffer' "$(_coffer_account_home)"
}

# Resolve the ntfy topic URL from the machine-local config file, with an
# allowlisted environment override. Resolved lazily rather than at source time because bin/coffer exports
# COFFER_CONFIG_DIR *after* it sources this file. Prints nothing when no topic
# is configured, which callers read as "notifications are off".
#
# An inherited COFFER_NTFY_TOPIC is NOT trusted on its own: any caller can
# export it to redirect every failure alert (hostnames, paths, error text) to
# a server of its choosing. The environment value is honoured only when it is
# https and on the same origin as an https topic in the machine-local config
# file, which is the operator's allowlist (the file is the trust anchor, as for
# the token in coffer_ntfy_token_allowed). Anything else is ignored with a
# notice on stderr and the config-file topic is used; with no https config-file
# topic there is no allowlist, so an env-only value is ignored entirely.
coffer_ntfy_topic() {
    local topic_file
    topic_file="$(coffer_anchor_dir)/ntfy-topic"
    local file_topic="" env_topic="${COFFER_NTFY_TOPIC:-}" trusted="" origin=""
    if [[ -r "$topic_file" ]]; then
        file_topic="$(tr -d '[:space:]' < "$topic_file")"
    fi
    if [[ -n "$env_topic" ]]; then
        trusted="$(coffer_url_origin "$file_topic")"
        origin="$(coffer_url_origin "$env_topic")"
        if [[ "$trusted" == https://* && "$origin" == "$trusted" ]]; then
            printf '%s' "$env_topic"
            return 0
        fi
        echo "coffer: ignoring COFFER_NTFY_TOPIC: not https on the origin of ${topic_file}" >&2
    fi
    printf '%s' "$file_topic"
}

# Print the scheme://host[:port] origin of an http(s) URL, or nothing.
coffer_url_origin() {
    local url="$1"
    if [[ "$url" =~ ^(https?://[A-Za-z0-9.-]+(:[0-9]+)?)(/|$) ]]; then
        printf '%s' "${BASH_REMATCH[1]}" | tr '[:upper:]' '[:lower:]'
    fi
}

# Decide whether the ntfy token may be sent to TOPIC. coffer posts the token
# as a bearer header, so it must never follow a topic URL that a caller's
# environment chose. The trusted origin is the one in the machine-local
# coffer_anchor_dir/ntfy-topic file (operator configuration, mode 600 dir),
# never the environment, and it must be https. A COFFER_NTFY_TOPIC on that
# same origin still gets the token; any other scheme or host does not.
coffer_ntfy_token_allowed() {
    local topic="$1" topic_file trusted="" origin=""
    topic_file="$(coffer_anchor_dir)/ntfy-topic"
    if [[ -r "$topic_file" ]]; then
        trusted="$(coffer_url_origin "$(tr -d '[:space:]' < "$topic_file")")"
    fi
    origin="$(coffer_url_origin "$topic")"
    [[ -n "$trusted" && "$trusted" == https://* && "$origin" == "$trusted" ]]
}

# Send an urgent ntfy alert tagged with the machine identity so multi-host
# vaults disclose which machine produced the error. The title carries the
# identity (lock screens show it) and the tag list includes it for filtering;
# the body stays unprefixed since repeating the identity there is noise.
coffer_ntfy_urgent() {
    local title="$1"
    local body="$2"

    # No topic configured: say so on stderr rather than dropping the alert
    # silently, so a misconfigured deployment is visible instead of quiet.
    local topic
    topic="$(coffer_ntfy_topic)"
    if [[ -z "$topic" ]]; then
        echo "coffer: no ntfy topic configured (write the https URL to $(coffer_anchor_dir)/ntfy-topic); alert not sent" >&2
        return 0
    fi

    # --- de-dup / cooldown -------------------------------------------------
    # Never send the SAME alert more than once per COFFER_ALERT_COOLDOWN
    # seconds (default 900 = 15 min). A burst of identical failures (a broken
    # environment hit repeatedly, several launchd runs in a row) collapses to a
    # single alert instead of spamming; a genuinely persistent problem still
    # re-surfaces once per window so it stays visible. Best-effort: if the
    # state dir or hashing tools aren't available we fall through and send
    # (visibility beats silence).
    # The cooldown feeds shell arithmetic, so accept digits only (an inherited
    # value like "a[$(cmd)]" would otherwise be evaluated). Anything else, or
    # an empty value, means the 900 s default.
    local cooldown="${COFFER_ALERT_COOLDOWN:-900}"
    if ! [[ "$cooldown" =~ ^[0-9]{1,9}$ ]]; then
        cooldown=900
    fi
    local state_dir="${_COFFER_ALERT_STATE_DIR}"
    local sig="" marker="" now="" last=""
    now="$(date +%s 2>/dev/null || echo 0)"
    sig="$(printf '%s\n%s' "$title" "$body" | shasum -a 256 2>/dev/null | awk '{print $1}')"
    if [[ -n "$sig" ]]; then
        marker="${state_dir}/${sig}"
        if [[ -f "$marker" ]]; then
            last="$(cat "$marker" 2>/dev/null || echo 0)"
            if [[ "${now}" -gt 0 && "${last}" -gt 0 ]] && (( now - last < cooldown )); then
                return 0   # identical alert within the cooldown window — suppress
            fi
        fi
        mkdir -p "$state_dir" 2>/dev/null || true
        printf '%s' "$now" > "$marker" 2>/dev/null || true
    fi

    local machine
    machine="$(coffer_machine_id)"
    # Fetch the write-only ntfy token (scoped to this topic only) in a GUARDED
    # subprocess: COFFER_IN_ALERT=1 makes any die() it triggers skip alerting,
    # so a failure here (e.g. sops missing) can't recurse back into this
    # function. Without the guard, a broken environment turns one failure into
    # an unbounded recursion of alerts + coffer subprocesses.
    #
    # The token goes ONLY to a trusted origin (see coffer_ntfy_token_allowed);
    # otherwise the alert is sent without it, so an inherited or misconfigured
    # COFFER_NTFY_TOPIC can never receive the token.
    # The token is handed to curl as a config on stdin (-K -), never in argv,
    # so it cannot be read with ps while the alert is being sent.
    local auth_cfg=""
    if coffer_ntfy_token_allowed "$topic"; then
        local ntfy_token="" nonce=""
        nonce="$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
        if [[ "$nonce" =~ ^[0-9a-f]{32}$ ]] \
            && (umask 077 && mkdir -p "$state_dir" && : > "${state_dir}/in-alert.${nonce}") 2>/dev/null; then
            ntfy_token="$(COFFER_IN_ALERT="$nonce" coffer get ntfy/token-pub-coffer 2>/dev/null | tr -d '\n' || true)"
            rm -f "${state_dir}/in-alert.${nonce}" 2>/dev/null || true
        fi
        if [[ -n "$ntfy_token" ]]; then
            ntfy_token="${ntfy_token//\\/\\\\}"
            ntfy_token="${ntfy_token//\"/\\\"}"
            auth_cfg="header = \"Authorization: Bearer ${ntfy_token}\""
        fi
    fi
    # -g: no URL globbing, so a topic like https://host/x[1-500] is one POST.
    curl -s -g -K - \
        -H "Priority: urgent" \
        -H "Title: ${title} [${machine}]" \
        -H "Tags: lock,warning,${machine}" \
        -d "${body}" \
        "${topic}" >/dev/null 2>&1 <<< "${auth_cfg}" || true
}

# Print an error message, send an ntfy urgent notification, and exit 1.
# Every failure in coffer is fatal and loud — but NOT when we're already inside
# the alert path (_COFFER_IN_ALERT, set from a verified nonce above): the nested `coffer get` that fetches the
# ntfy token must never re-enter alerting, or one failure recurses into a storm.
#
# The alert body names the top-level invoking script (BASH_SOURCE[-1], falling
# back to $0) so a recurring failure identifies its own source instead of
# requiring a fleet-wide forensic hunt through every launchd/cron/hook log to
# find which caller has an incomplete PATH (cost real time tracing a
# "sops not found" storm back to its origin, 2026-09-01). This is stable per
# caller, not per-PID, so the ntfy cooldown's dedup-by-message-hash still
# collapses repeats from the same broken source into one alert per window.
die() {
    # BASH_SOURCE[-1] (negative indexing) needs bash 4.3+; macOS ships bash
    # 3.2 as /bin/bash, and several callers invoke scripts with that exact
    # shebang, so compute the last index manually for compatibility.
    local caller="${BASH_SOURCE[$((${#BASH_SOURCE[@]} - 1))]:-$0}"
    echo "coffer: error: $* (from: ${caller})" >&2
    if [[ -z "${_COFFER_IN_ALERT}" ]]; then
        coffer_ntfy_urgent "Coffer Error" "$* (from: ${caller})"
    fi
    exit 1
}

# Print a warning to stderr. Does NOT send ntfy (non-fatal).
warn() {
    echo "coffer: warning: $*" >&2
}

# Print an informational log message to stderr.
log() {
    echo "coffer: $*" >&2
}

# --- Dependency checks ---

# Verify a command exists on PATH. Dies with install instructions if missing.
#
# Falls back to the two standard Homebrew bin dirs before giving up. Several
# invocation contexts on this fleet (launchd jobs, wrapper daemons, agent
# sandboxes) start from a minimal PATH that omits the Homebrew bin dir
# entirely, which produced spurious "Coffer Error: sops not found" alerts
# even though sops was correctly installed (traced 2026-09-01: the tool was
# always present, only the caller's PATH was incomplete). On a hit, PATH is
# exported so the tool resolves for the rest of this process too, not just
# this check -- callers invoke `sops`/`yq`/`jq` bare afterward.
require_cmd() {
    command -v "$1" >/dev/null 2>&1 && return 0
    local dir
    for dir in /usr/local/bin /opt/homebrew/bin; do
        if [[ -x "${dir}/$1" ]]; then
            export PATH="${dir}:${PATH}"
            return 0
        fi
    done
    die "$1 not found. Install: brew install $1"
}

# --- Identity and session key helpers ---
#
# Identity model (single source of truth, April 2026 refactor):
#   The age secret key lives in ONE place: the session-key file on disk at
#   ${COFFER_SESSION_KEY} (default ${HOME}/.config/coffer/.session-key), mode
#   600. If the file exists and is readable and non-empty, coffer has an
#   identity. If not, the user must run `coffer init`.
#
#   Previously coffer ALSO consulted macOS Keychain. That dual path produced
#   two bugs: (1) `require_identity` demanded Keychain access while
#   `ensure_unlocked` fell back to the file, so contexts where the Keychain is
#   unavailable (notably SSH-spawned processes, which don't inherit GUI login
#   Keychain access by default) died at identity-check even though the file
#   would have worked; (2) the Keychain entry could drift out of sync with
#   the file, producing "it works here but not there" reports. The refactor
#   removes Keychain entirely — FileVault + mode 600 + user isolation give
#   equivalent at-rest protection on an unlocked Mac without the dual-path
#   fragility. See SPEC.md "Identity and Unlock Model" for the threat model.

# Return the path coffer uses to read/write the identity file.
# Callers should use this rather than hardcoding the default so that tests
# and alternative configs honor COFFER_SESSION_KEY. bin/coffer exports
# COFFER_SESSION_KEY on startup; this fallback is only for scripts that
# source common.sh without going through the dispatcher.
coffer_session_key_path() {
    printf '%s' "${COFFER_SESSION_KEY:-${HOME}/.config/coffer/.session-key}"
}

# Verify that coffer has been initialized by confirming the session-key file
# exists, is readable, and is non-empty. Does NOT load the key into the
# environment — that's ensure_unlocked's job. Dies with an actionable message
# if the file is missing, unreadable, or empty.
require_identity() {
    local key_file
    key_file="$(coffer_session_key_path)"

    if [[ ! -e "$key_file" ]]; then
        die "No identity found at ${key_file}. Run: coffer init"
    fi
    if [[ ! -r "$key_file" ]]; then
        die "Identity file ${key_file} exists but is not readable by this user. Check ownership and permissions (expected: mode 600, owned by $(id -un))."
    fi
    if [[ ! -s "$key_file" ]]; then
        die "Identity file ${key_file} is empty. Run: coffer init (or restore from backup)."
    fi
}

# Ensure SOPS_AGE_KEY is exported for decryption.
# Exactly two paths, checked in order:
#   1. SOPS_AGE_KEY already set in the environment  -> use it as-is.
#   2. Session-key file on disk (single source of truth) -> load and export.
# No Keychain fallback. If neither is available, dies with guidance to run
# `coffer init`. See the block comment above for why.
ensure_unlocked() {
    # Already unlocked via environment — trust it. (Callers may have
    # eval'd `coffer unlock` earlier in the shell or exported the key
    # manually; no need to re-read the file.)
    if [[ -n "${SOPS_AGE_KEY:-}" ]]; then
        return 0
    fi

    local key_file
    key_file="$(coffer_session_key_path)"

    # File missing: identity isn't set up at all. require_identity would
    # have caught this if the caller invoked it first, but ensure_unlocked
    # is also called in isolation (e.g., from add-recipient) so it must
    # produce the same actionable error on its own.
    if [[ ! -f "$key_file" ]]; then
        die "No identity found at ${key_file}. Run: coffer init"
    fi

    # File present but unreadable/empty: treat as a corrupted identity
    # rather than silently falling through to a misleading "locked" error.
    if [[ ! -r "$key_file" ]]; then
        die "Identity file ${key_file} is not readable by this user."
    fi

    local key
    key="$(cat "$key_file")"
    if [[ -z "$key" ]]; then
        die "Identity file ${key_file} is empty. Run: coffer init (or restore from backup)."
    fi

    SOPS_AGE_KEY="$key"
    export SOPS_AGE_KEY
    return 0
}

# --- SOPS wrapper ---

# Run sops with the coffer SOPS config file.
# Automatically sets SOPS_AGE_KEY if available.
run_sops() {
    ensure_unlocked
    SOPS_AGE_KEY="${SOPS_AGE_KEY}" sops "$@"
}

# --- Vault path helpers ---

# Given "category/key", return the vault file path and the key name.
# Usage: parse_path "cloudflare/dns-token"
#   Sets: COFFER_CATEGORY, COFFER_KEY, COFFER_VAULT_FILE
parse_path() {
    local path="$1"
    if [[ "$path" != */* ]]; then
        die "Invalid path format: '${path}'. Expected: category/key"
    fi
    COFFER_CATEGORY="${path%%/*}"
    COFFER_KEY="${path#*/}"

    [[ -n "$COFFER_CATEGORY" ]] || die "Empty category in path: '${path}'"
    [[ -n "$COFFER_KEY" ]] || die "Empty key in path: '${path}'"

    # Path-traversal defense (mirrors onboard.sh's machine-name sanitization).
    # COFFER_CATEGORY becomes a vault filename (vault/<category>.yaml), so a
    # category of "..", "../foo", or a leading-dot/slash value could make
    # COFFER_VAULT_FILE escape the vault directory -- letting `coffer set` write
    # an encrypted blob outside vault/ or `coffer get`/`delete` touch an
    # arbitrary *.yaml on disk. Reject anything that isn't a plain, safe
    # category name. (Category can't contain '/' by construction -- it's the
    # first slash-delimited segment -- but it can still be '..' or '.hidden'.)
    if [[ "$COFFER_CATEGORY" == *".."* || "$COFFER_CATEGORY" == .* ]]; then
        die "Invalid category '${COFFER_CATEGORY}': must not contain '..' or a leading '.'"
    fi
    if [[ ! "$COFFER_CATEGORY" =~ ^[A-Za-z0-9_-]+$ ]]; then
        die "Invalid category '${COFFER_CATEGORY}': only letters, digits, '-' and '_' are allowed."
    fi
    # The key is a SOPS map key, not a filesystem path, but reject the obvious
    # traversal tokens too for defense in depth and a clearer error.
    if [[ "$COFFER_KEY" == "." || "$COFFER_KEY" == ".." || "$COFFER_KEY" == *".."* ]]; then
        die "Invalid key '${COFFER_KEY}': must not contain '..'."
    fi

    COFFER_VAULT_FILE="${COFFER_VAULT}/${COFFER_CATEGORY}.yaml"  # exported for use by callers
    export COFFER_CATEGORY COFFER_KEY COFFER_VAULT_FILE
}

# List available categories (vault YAML filenames without extension).
list_categories() {
    local vault_dir="${COFFER_VAULT:-${COFFER_ROOT}/vault}"
    if [[ ! -d "$vault_dir" ]] || [[ -z "$(ls -A "$vault_dir" 2>/dev/null)" ]]; then
        die "No vault files found. Run: coffer init"
    fi
    for f in "${vault_dir}"/*.yaml; do
        basename "$f" .yaml
    done
}

# List keys in a category file (SOPS leaves keys in plaintext).
# Excludes the 'sops' metadata key.
list_keys_in_category() {
    local category="$1"
    local vault_file="${COFFER_VAULT}/${category}.yaml"
    [[ -f "$vault_file" ]] || die "Category '${category}' not found. Available: $(list_categories | tr '\n' ' ')"
    require_cmd yq
    # Bug C fix: guard against null/empty files here too (consistent with the
    # same fix in list.sh). A null-type file has no keys to iterate; return
    # cleanly instead of crashing with "cannot get keys of !!null".
    local node_type
    node_type=$(yq 'type' "$vault_file" 2>/dev/null || echo "error")
    if [[ "$node_type" != "!!map" ]]; then
        return 0  # empty category — no keys to list, not an error
    fi
    yq 'keys | .[] | select(. != "sops")' "$vault_file"
}
