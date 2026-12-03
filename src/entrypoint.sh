#!/bin/bash
# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

set -euo pipefail # Enable error checking

# Keep stream decisions separate: container exec does not allocate a TTY.
console_color_enabled() {
    local stream="$1" hint=""
    [[ -z "${NO_COLOR:-}" && "${TERM:-}" != dumb ]] || return 1
    if [[ "$stream" == stderr ]]; then
        hint="${_VULNSCOUT_COLOR_STDERR:-}"
    else
        hint="${_VULNSCOUT_COLOR_STDOUT:-}"
    fi
    case "$hint" in
        1) return 0 ;;
        0) return 1 ;;
    esac
    if [[ "$stream" == stderr ]]; then [[ -t 2 ]]; else [[ -t 1 ]]; fi
}

console_message() {
    local stream="$1" role="$2" code=36
    shift 2
    case "$role" in
        success) code=32 ;;
        warning) code=33 ;;
        error) code=31 ;;
        heading) code='1;36' ;;
    esac
    if console_color_enabled "$stream"; then
        printf '\033[%sm%s\033[0m\n' "$code" "$*"
    else
        printf '%s\n' "$*"
    fi
}

console_out() { console_message stdout "$@"; }
console_err() { console_message stderr "$@" >&2; }

console_help() {
    local line prefix label rest
    while IFS= read -r line || [[ -n "$line" ]]; do
        if ! console_color_enabled stdout || [[ -z "$line" ]]; then
            printf '%s\n' "$line"
        elif [[ "$line" != " "* || "$line" == *: ]]; then
            console_out heading "$line"
        elif [[ "$line" =~ ^([[:space:]]+)([^[:space:]].*)$ ]]; then
            prefix="${BASH_REMATCH[1]}"
            rest="${BASH_REMATCH[2]}"
            if [[ "$rest" == *"  "* ]]; then
                label="${rest%%  *}"
                printf '%s\033[1;36m%s\033[0m%s\n' "$prefix" "$label" "${rest#"$label"}"
            else
                printf '%s\n' "$line"
            fi
        else
            printf '%s\n' "$line"
        fi
    done
}

set -m # enable job control to allow `fg` command

CONFIG_FILE="${VULNSCOUT_CONFIG:-/etc/vulnscout/config.env}"
export VULNSCOUT_CONFIG="$CONFIG_FILE"
readonly BASE_DIR="${VULNSCOUT_BASE_DIR:-/scan}"
INPUTS_DIR="${VULNSCOUT_INPUTS_DIR:-$BASE_DIR/inputs}"
PROJECT_NAME="default"
PROJECT_SPECIFIED=false
VARIANT_NAME=""
VARIANT_SPECIFIED=false

INTERACTIVE_MODE="${INTERACTIVE_MODE:-false}"
DEV_MODE="${DEV_MODE:-false}"

# Load config file if present
if [ -f "$CONFIG_FILE" ]; then
    unset AI_PROVIDER AI_AUTH_CREDENTIALS AI_MODEL AI_BASE_URL AI_CONTEXT_TIER AI_REASONING_EFFORT
    # shellcheck disable=SC1090
    . "$CONFIG_FILE"
    export AI_PROVIDER AI_AUTH_CREDENTIALS AI_MODEL AI_BASE_URL AI_CONTEXT_TIER AI_REASONING_EFFORT
fi

# Preserve console eligibility through internal pipes, but never style data outputs.
if console_color_enabled stdout; then _VULNSCOUT_COLOR_STDOUT=1; else _VULNSCOUT_COLOR_STDOUT=0; fi
if console_color_enabled stderr; then _VULNSCOUT_COLOR_STDERR=1; else _VULNSCOUT_COLOR_STDERR=0; fi
export _VULNSCOUT_COLOR_STDOUT _VULNSCOUT_COLOR_STDERR
export NO_COLOR TERM

# The sbom-cve-check advisory databases live inside the VulnScout cache directory
# (mounted at /cache/vulnscout), in a local_databases sub-folder next to
# vulnscout.db.  Default SBOM_CVE_CHECK_DATABASES_DIR to that location so the engine
# finds (and, with SBOM_CVE_CHECK_AUTO_UPDATE=1, clones) them without an explicit env
# var; config.env (sourced above) or an explicit override may still change this.
export SBOM_CVE_CHECK_DATABASES_DIR="${SBOM_CVE_CHECK_DATABASES_DIR:-/cache/vulnscout/local_databases}"

# resolve_grype_memlimit  —  translate GRYPE_MEMLIMIT into a GOMEMLIMIT value.
#
# GRYPE_MEMLIMIT accepts:
#   - An explicit memory string accepted by Go's runtime (e.g. "4GiB", "24GiB",
#     "6442450944").  The value is forwarded to GOMEMLIMIT unchanged.
#   - "off", "0", or "disabled"  —  disable the limit (no GOMEMLIMIT set).
#   - Unset / empty  —  auto mode: compute ~80 % of the available memory limit
#     detected from the container's cgroup (v2 memory.max or v1
#     memory.limit_in_bytes) or, as a fallback, from /proc/meminfo MemTotal.
#     Output as an integer number of bytes.
#
# Prints the effective GOMEMLIMIT value, or nothing if no limit should be set.
resolve_grype_memlimit() {
    local raw="${GRYPE_MEMLIMIT:-}"

    # Explicit opt-out
    if [[ "$raw" == "off" || "$raw" == "0" || "$raw" == "disabled" ]]; then
        return 0
    fi

    # Explicit value — forward verbatim
    if [[ -n "$raw" ]]; then
        echo "$raw"
        return 0
    fi

    # Auto mode: detect available memory and use 80 %.
    # Try cgroup v2 first, then v1, then /proc/meminfo.
    local mem_bytes=0
    local cg2="/sys/fs/cgroup/memory.max"
    local cg1="/sys/fs/cgroup/memory/memory.limit_in_bytes"
    if [[ -r "$cg2" ]]; then
        local val
        val=$(cat "$cg2" 2>/dev/null || true)
        if [[ "$val" =~ ^[0-9]+$ ]] && (( val > 0 )); then
            mem_bytes=$val
        fi
    fi
    if (( mem_bytes == 0 )) && [[ -r "$cg1" ]]; then
        local val
        val=$(cat "$cg1" 2>/dev/null || true)
        # cgroup v1 uses a large sentinel (PAGE_COUNTER_MAX) when unconstrained
        if [[ "$val" =~ ^[0-9]+$ ]] && (( val > 0 && val < 9223372036854771712 )); then
            mem_bytes=$val
        fi
    fi
    if (( mem_bytes == 0 )) && [[ -r "/proc/meminfo" ]]; then
        local kb
        kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)
        if [[ "$kb" =~ ^[0-9]+$ ]] && (( kb > 0 )); then
            mem_bytes=$(( kb * 1024 ))
        fi
    fi

    if (( mem_bytes > 0 )); then
        echo $(( mem_bytes * 80 / 100 ))
    fi
}
mkdir -p "$SBOM_CVE_CHECK_DATABASES_DIR" 2>/dev/null || true
# Auto-update is on by default: the engine will clone/fetch the NVD-FKIE and CVEList
# databases on first use and keep them current.  Set SBOM_CVE_CHECK_AUTO_UPDATE=0 to
# run in offline mode against an already-cloned database.
export SBOM_CVE_CHECK_AUTO_UPDATE="${SBOM_CVE_CHECK_AUTO_UPDATE:-1}"

show_help() { _show_help | console_help; }

_show_help() {
    cat <<EOF
VulnScout - Vulnerability Scanner
Usage: /scan/src/entrypoint.sh [--project <name>] [--variant <name>] <command> [options]

Project and variant options:
        --project <name>                Select a project
        --variant <name>                Select a variant within --project

Commands without --project or --variant:

        Container lifecycle:
        daemon                          Keep the container running
        --version                       Show current version
        --help, -h                      Show this help message

        Development and web interface:
        --serve                         Run scan then start web UI (port 7275)

        Report assets:
        --add-asset <path>              Stage an image asset for report templates

        Data maintenance:
        --delete-scan <id>              Delete a past scan by ID
        --delete-outdated               Delete outdated packages and assessments
        --delete-empty-scans            Delete scans with no recorded changes
        --delete-orphaned-vulns         Delete CVEs absent from every project and variant

        Refresh vulnerability data:
        --refresh-vulnerability-data    Refresh all projects (optionally limited by --project and --variant)
        --export-vulnerability-history --since <timestamp> [--until <timestamp>] [--format json|csv]
        --export-vulnerability-history --last-refresh [--format json|csv]
                                        Export recorded changes (or each vulnerability's latest refresh)
                                        to stdout; remaining options go to Flask

        Data listing:
        --list-projects                 List all projects and their variants (optionally in JSON format with --json)
        --list-scans                    List all past scans (optionally in JSON format with --json)

        Configuration:
        --config <key> <value>          Set a config value
        --config-list                   Show current configuration
        --config-clear <key>            Remove a config key

        Import or export AI assessment context for a project:
        --export-context                Export AI assessment context
        --import-context <path>         Import AI assessment context

        Host folders attached to a variant's AI context (use the remaining arguments):
        --ai-context-attach <alias>=<host path>...
                                        Wrapper-only: requires approval from the host's ai-context attach command
        --ai-context-list [--json]      List attached folders and their availability
        --ai-context-detach <alias>...  Detach folders

Options used by the host wrapper's subcommands:
        --dry-run                       Preview the --delete-* flag that follows without deleting anything
        --clear-vulnerability-history   Also clear refresh history with the --delete-outdated flag that follows
        --all-variants                  Custom OpenVEX export/import: do not default --variant to "default"
        --retarget-context              --import-context: import into --project (and --variant) instead of
                                        the names in the file
        --report-format <pdf|html>      Override the report output format

Report generation by project (uses "default" if --project is omitted):
        --report <template|path>        Generate a report from a template
                    Includes all variants in the selected project

Commands with optional --project and --variant (uses "default" project and variant if not specified):

        Import a SBOM or vulnerability data file into the selected project/variant:
        --add-spdx <path>               Add an SPDX 2/3 SBOM file or archive
        --add-cve-check <path>          Add a Yocto CVE check JSON file
        --add-yocto-vex <path>          Add a Yocto VEX JSON file
        --add-openvex <path>            Add an OpenVEX JSON file
        --add-cdx <path>                Add a CycloneDX file
        --add-grype <path>              Add a Grype results file

        Trigger scanning to detect new vulnerabilities in the selected project/variant:
        --perform-scans <types|all>     Run grype, nvd, osv, sbom-cve-check, or all
                        (comma-separated types or repeated flag)

        Export the selected project/variant's vulnerability data to a SBOM file:
        --export-spdx                   Export as SPDX 3.0 SBOM
        --export-cdx                    Export as CycloneDX 1.6 SBOM
        --export-openvex                Export as OpenVEX

        Import or export custom OpenVEX custom assessments for a project/variant:
        --export-custom-openvex-assessments Export custom OpenVEX assessments
        --import-custom-openvex-assessments <path> Import custom OpenVEX assessments

        Test for vulnerabilities matching a condition:
        --match-condition <expr>        Test for vulnerabilities matching a condition
                         --project without --variant tests all project variants
                         No scope tests the default project/variant

        Assess vulnerabilities with the embedded AI agent (uses the remaining arguments):
        --ai-assess --cve <id>... | --filter <expr> [--model <id>] [--timeout <seconds>] [--dry-run] [--json]
                         --project without --variant assesses all project variants
                         No scope assesses the default project/variant

        Review custom assessments with the embedded AI agent (uses the remaining arguments):
        --project <name> --ai-review --assessment-id <uuid>... | --cve <id>... [--variant <name>]... [--re-review] [--model <id>] [--timeout <seconds>] [--dry-run] [--json]
                         --project is required; --variant only with --cve

Commands only requiring --project (uses default project if not specified):

        Import or export custom VulnScout data for a project:
        --export-custom-vulnscout-data  Export custom VulnScout JSON data
        --import-custom-vulnscout-data <path> Import custom VulnScout JSON data

Timestamp options for custom data imports:
        Applies to --import-custom-vulnscout-data and --import-custom-openvex-assessments.
        --use-original-timestamps       Preserve assessment timestamps from the imported file
        --use-current-timestamps        Set imported assessment timestamps to the current time
        Default: current time for VulnScout JSON; original timestamps for OpenVEX.

Custom review export options:
        Applies to --export-custom-vulnscout-data and --export-custom-openvex-assessments.
        --amend                         Update the existing output file while preserving stable review ordering

Examples:
  /scan/src/entrypoint.sh --project test --variant x86 --add-cve-check ./cve.json --add-spdx ./sbom.json
    /scan/src/entrypoint.sh --project test --variant x86 --perform-scans grype,nvd
  /scan/src/entrypoint.sh --project test --match-condition "cvss >= 9.0"
  /scan/src/entrypoint.sh --project test --variant x86 --match-condition "cvss >= 9.0"
  /scan/src/entrypoint.sh --project test --ai-assess --filter "pending and cvss >= 9"
  /scan/src/entrypoint.sh --project test --ai-review --cve CVE-2024-3094
  /scan/src/entrypoint.sh --serve
  /scan/src/entrypoint.sh --report summary.adoc
  /scan/src/entrypoint.sh --config NVD_API_KEY abc123

Exit codes:
  0   Success
  1   Execution error
  2   Match condition triggered
EOF
}

setup_user() {
    local uid="${USER_UID:-}" gid="${USER_GID:-}"
    if [[ "${VULNSCOUT_ROOTLESS_PODMAN:-false}" = true ]]; then
        # The wrapper maps container root to the host owner, not a subordinate UID.
        uid=0
        gid=0
    fi
    if [ -n "$uid" ] && [ -n "$gid" ]; then
        groupadd -og "$gid" -f builders 2>/dev/null || true
        if ! id -u builder &>/dev/null; then
            useradd -s /bin/sh -oN -u "$uid" -g "$gid" -d /builder builder
        fi
        mkdir -p /builder
        # Source trees under /scan may be bind-mounted from the host in dev mode.
        chown -f "$uid:$gid" /scan
        chown -Rf "$uid:$gid" /builder /scan/inputs /scan/tmp /scan/outputs
        # Leave old user-owned context trees untouched; context-files holds managed uploads.
        local cache_dir="${VULNSCOUT_CACHE_DIR:-/cache/vulnscout}"
        cache_dir="${cache_dir%/}"
        find /cache -type d -path "$cache_dir/context-*" ! -path "$cache_dir/context-*/*" \
            ! -name context-files -prune \
            -o -exec chown -h "$uid:$gid" {} +
    fi
}

#######################################
# Extract a .tar, .tar.gz, .tar.xz or .tar.zst file into a given folder
#######################################
extract_tar_file() {
    local file="$1"
    local folder="$2"
    case "$file" in
        *.tar)     tar -xf "$file" -C "$folder" ;;
        *.tar.gz)  tar -xzf "$file" -C "$folder" ;;
        *.tar.xz)  tar -xJf "$file" -C "$folder" ;;
        *.tar.zst)
            unzstd "$file" -o "${file%.zst}" --force
            tar -xf "${file%.zst}" -C "$folder"
            rm -f "${file%.zst}"
            ;;
        *) console_out error "Unsupported archive format: $file"; return 1 ;;
    esac
}

cmd_add_file() {
    local type="$1"
    local src="$2"
    mkdir -p "$INPUTS_DIR/$type"

    # For SPDX inputs, archives (.tar/.tar.gz/.tar.xz/.tar.zst) must be extracted first
    if [[ "$type" == "spdx" ]] && [[ "$src" == *.tar || "$src" == *.tar.gz || "$src" == *.tar.xz || "$src" == *.tar.zst ]]; then
        local tmp_extract
        tmp_extract=$(mktemp -d)
        console_out info "Extracting SPDX archive: $src"
        extract_tar_file "$src" "$tmp_extract"
        local count=0
        while IFS= read -r -d '' f; do
            cp "$f" "$INPUTS_DIR/$type/$(basename "$f")"
            console_out success "Added spdx input (from archive): $INPUTS_DIR/$type/$(basename "$f")"
            count=$(( count + 1 ))
        done < <(find "$tmp_extract" \( -name "*.spdx.json" -o -name "*.jsonld" \) -print0)
        rm -rf "$tmp_extract"
        if [[ $count -eq 0 ]]; then
            console_out warning "Warning: no .spdx.json or .jsonld files found inside archive $src"
        fi
    else
        local dest
        dest="$INPUTS_DIR/$type/$(basename "$src")"
        cp "$src" "$dest"
        console_out success "Added $type input: $dest"
    fi
}

cmd_add_asset() {
    local src="$1"
    local dest_name
    dest_name="$(basename "$src")"
    dest_name="${dest_name#vulnscout_stage_}"  # strip staging prefix added by the wrapper
    local ext="${dest_name##*.}"
    case "$ext" in
        png|jpg|jpeg|gif|svg|webp) ;;
        *) console_err warning "Warning: '$dest_name' has an unsupported image extension, skipping."; return 0 ;;
    esac
    mkdir -p "/cache/vulnscout/templates/assets"
    cp "$src" "/cache/vulnscout/templates/assets/$dest_name"
    console_err success "Added report asset: /cache/vulnscout/templates/assets/$dest_name"
}

cmd_add_report_template() {
    local src="$1"
    local dest_name
    dest_name="$(basename "$src")"
    dest_name="${dest_name#vulnscout_stage_}"  # strip staging prefix added by the wrapper
    mkdir -p "/cache/vulnscout/templates"
    cp "$src" "/cache/vulnscout/templates/$dest_name"
    console_err success "Added report template: /cache/vulnscout/templates/$dest_name"
}

cmd_stage_report_template() {
    local template="$1"
    local raw_basename dest_name
    raw_basename="$(basename "$template")"
    # Strip the staging prefix that the host wrapper added
    dest_name="${raw_basename#vulnscout_stage_}"

    # Bare name — use the template already present in
    # the container without any copying or md5 check.
    if [[ "$template" != */* ]]; then
        echo "$template"
        return 0
    fi

    if [[ ! -f "$template" ]]; then
        console_err warning "Warning: '$template' not found inside the container, falling back to '$dest_name'."
        echo "$dest_name"
        return 0
    fi

    local in_scan_templates="/cache/vulnscout/templates/$dest_name"
    local in_views_templates="$BASE_DIR/src/views/templates/$dest_name"

    local src_md5
    src_md5=$(md5sum "$template" | awk '{print $1}')

    if [[ -f "$in_scan_templates" ]]; then
        local dst_md5
        dst_md5=$(md5sum "$in_scan_templates" | awk '{print $1}')
        if [[ "$src_md5" == "$dst_md5" ]]; then
            console_err info "Template '$dest_name' already up-to-date in /cache/vulnscout/templates/, skipping copy."
        else
            console_err info "Template '$dest_name' differs from /cache/vulnscout/templates/ copy, updating..."
            cmd_add_report_template "$template"
        fi
    elif [[ -f "$in_views_templates" ]]; then
        local dst_md5
        dst_md5=$(md5sum "$in_views_templates" | awk '{print $1}')
        if [[ "$src_md5" == "$dst_md5" ]]; then
            console_err info "Template '$dest_name' matches built-in template, skipping copy."
        else
            console_err info "Template '$dest_name' differs from built-in template, copying to /cache/vulnscout/templates/..."
            cmd_add_report_template "$template"
        fi
    else
        console_err info "Template '$dest_name' not found in templates directories, copying..."
        cmd_add_report_template "$template"
    fi

    echo "$dest_name"
}

cmd_scan() {
    # Export all variables from config file
    if [ -f "$CONFIG_FILE" ]; then
        while IFS='=' read -r key value; do
            [ -z "$key" ] || [ "${key#\#}" != "$key" ] && continue
            export "$key=$value"
        done < "$CONFIG_FILE"
    fi

    # Pass config values as env vars to scan.sh
    export PRODUCT_NAME="${PRODUCT_NAME:-}"
    export PRODUCT_VERSION="${PRODUCT_VERSION:-}"
    export AUTHOR_NAME="${AUTHOR_NAME:-}"
    export CLIENT_NAME="${CLIENT_NAME:-}"
    export CONTACT_EMAIL="${CONTACT_EMAIL:-}"
    export DOCUMENT_URL="${DOCUMENT_URL:-}"
    export NVD_API_KEY="${NVD_API_KEY:-}"
    export REFRESH_REMOTE_DELAY="${REFRESH_REMOTE_DELAY:-48h}"
    export HTTP_PROXY="${HTTP_PROXY:-}"
    export HTTPS_PROXY="${HTTPS_PROXY:-}"
    export NO_PROXY="${NO_PROXY:-}"
    export IGNORE_PARSING_ERRORS="${IGNORE_PARSING_ERRORS:-false}"
    export GRYPE_MEMLIMIT="${GRYPE_MEMLIMIT:-}"

    if [[ -n "${MATCH_CONDITION:-}" ]]; then
        export MATCH_CONDITION
        export INTERACTIVE_MODE="false"
    fi

    cd "$BASE_DIR"

    # 0. Run server to start page
    if [[ "${INTERACTIVE_MODE}" == "true" ]]; then
        set_status "0" "Server started"
        FLASK_ARGS=(--app src.bin.webapp run)
        if [[ "${DEV_MODE}" == "true" ]]; then
            FLASK_ARGS+=(--debug)
        fi
        (cd "$BASE_DIR" && flask "${FLASK_ARGS[@]}") &
    fi

    # All input files belong to a single variant set for this invocation
    PROJECT_NAME=${PROJECT_NAME:-"$PRODUCT_NAME"}
    INIT_APP_ARGS=(--project "$PROJECT_NAME")
    if [[ -n "$VARIANT_NAME" ]]; then
        INIT_APP_ARGS+=(--variant "$VARIANT_NAME")
    fi
    local has_inputs=false

    if [[ -d "$INPUTS_DIR/spdx" ]]; then
        for f in "$INPUTS_DIR/spdx"/*.spdx.json "$INPUTS_DIR/spdx"/*.jsonld; do
            [[ -f "$f" ]] && INIT_APP_ARGS+=(--spdx "$f") && has_inputs=true
        done
        # Warn about files that don't match the SPDX naming convention
        for f in "$INPUTS_DIR/spdx"/*; do
            [[ -f "$f" ]] || continue
            case "$f" in
                *.spdx.json|*.jsonld) ;;  # SPDX JSON / JSON-LD
                *.spdx)               ;;  # SPDX tag-value
                *) console_err warning "Warning: '$f' was added with --add-spdx but does not match a supported SPDX filename (*.spdx.json, *.jsonld, or *.spdx). File will be ignored." ;;
            esac
        done
    fi
    if [[ -d "$INPUTS_DIR/cdx" ]]; then
        for f in "$INPUTS_DIR/cdx"/*.json; do
            [[ -f "$f" ]] && INIT_APP_ARGS+=(--cdx "$f") && has_inputs=true
        done
    fi
    if [[ -d "$INPUTS_DIR/openvex" ]]; then
        for f in "$INPUTS_DIR/openvex"/*openvex*.json; do
            [[ -f "$f" ]] && INIT_APP_ARGS+=(--openvex "$f") && has_inputs=true
        done
        # Warn about files that don't match the OpenVEX naming convention
        for f in "$INPUTS_DIR/openvex"/*; do
            [[ -f "$f" ]] || continue
            case "$f" in
                *openvex*.json) ;;
                *) console_err warning "Warning: '$f' was added with --add-openvex but does not contain 'openvex' in its filename. File will be ignored." ;;
            esac
        done
    fi
    if [[ -d "$INPUTS_DIR/yocto_cve_check" ]]; then
        for f in "$INPUTS_DIR/yocto_cve_check"/*.json; do
            [[ -f "$f" ]] && INIT_APP_ARGS+=(--yocto-cve "$f") && has_inputs=true
        done
    fi
    if [[ -d "$INPUTS_DIR/yocto_vex" ]]; then
        for f in "$INPUTS_DIR/yocto_vex"/*.json; do
            [[ -f "$f" ]] && INIT_APP_ARGS+=(--yocto-vex "$f") && has_inputs=true
        done
    fi
    if [[ -d "$INPUTS_DIR/grype" ]]; then
        for f in "$INPUTS_DIR/grype"/*.grype.json; do
            [[ -f "$f" ]] && INIT_APP_ARGS+=(--grype "$f") && has_inputs=true
        done
        # Warn about files that don't match the Grype naming convention
        for f in "$INPUTS_DIR/grype"/*; do
            [[ -f "$f" ]] || continue
            case "$f" in
                *.grype.json) ;;
                *) console_err warning "Warning: '$f' was added with --add-grype but does not match the expected naming convention (*.grype.json). File will be ignored." ;;
            esac
        done
    fi
    if [[ "$has_inputs" == "true" && "${REFRESH_VULNERABILITY_DATA:-false}" == "true" &&
          -n "${REFRESH_RUN_ID:-}" ]]; then
        console_err error "Error: refresh --run-id cannot process pending inputs. Process them with scan before retrying refresh."
        return 1
    fi
    (cd "$BASE_DIR" && flask --app src.bin.webapp db upgrade) || return $?

    local has_condition=false
    local _cmd_scan_exit=0
    local scanners_requested=false
    [[ -n "${MATCH_CONDITION:-}" ]]       && has_condition=true

    if [[ "${GRYPE_SCAN_REQUESTED:-false}" == "true" ||
          "${NVD_SCAN_REQUESTED:-false}" == "true" ||
          "${OSV_SCAN_REQUESTED:-false}" == "true" ||
          "${SBOM_CVE_CHECK_SCAN_REQUESTED:-false}" == "true" ]]; then
        scanners_requested=true
    fi

    # One ID per invocation, passed explicitly across Flask subprocesses.
    # Never persist it in config: later invocations must form separate runs.
    local scan_run_id=""
    if [[ "$scanners_requested" == "true" ]]; then
        scan_run_id=$(flask --app src.bin.webapp new-scan-run-id) || return $?
        INIT_APP_ARGS+=(--run-id "$scan_run_id")
    fi

    if [[ "$has_inputs" == "true" || "$has_condition" == "true" || "$scanners_requested" == "true" ]]; then
        if [[ "$has_inputs" == "true" ]]; then
            if [[ "${INTERACTIVE_MODE}" == "true" ]]; then
                set_status "1" "Merging inputs and processing vulnerabilities"
            fi
            (cd "$BASE_DIR" && flask --app src.bin.webapp merge "${INIT_APP_ARGS[@]}") || return $?
            if [[ "$scanners_requested" == "true" ]]; then
                # Merge registers files; process must persist packages before scanning.
                (cd "$BASE_DIR" && MATCH_CONDITION="" flask --app src.bin.webapp process) || return $?
            fi
        fi

        # If a Grype scan was requested, export the current DB as CycloneDX (which
        # already contains any just-merged inputs), run grype on it, then merge
        # the Grype results back in before running process.
        if [[ "${GRYPE_SCAN_REQUESTED:-false}" == "true" ]]; then
            local grype_tmp
            grype_tmp=$(mktemp -d)
            console_out info "Exporting current project as CycloneDX for Grype scan..."
            (cd "$BASE_DIR" && flask --app src.bin.webapp export --format cdx16 \
                --project "$PROJECT_NAME" --variant "${VARIANT_NAME:-default}" \
                --output-dir "$grype_tmp") || {
                rm -rf "$grype_tmp"; return 1
            }
            local exported_cdx="$grype_tmp/sbom_cyclonedx_v1_6.cdx.json"
            if [[ -f "$exported_cdx" ]]; then
                (cd "$BASE_DIR" && flask --app src.bin.webapp filter-grype-scan \
                    --project "$PROJECT_NAME" --variant "${VARIANT_NAME:-default}" \
                    --stage sbom "$exported_cdx") || {
                    rm -rf "$grype_tmp"; return 1
                }
                local grype_out="$grype_tmp/grype_from_db.grype.json"
                console_out info "Grype scan: $exported_cdx -> $grype_out"
                local _grype_gomemlimit
                _grype_gomemlimit=$(resolve_grype_memlimit)
                if [[ -n "$_grype_gomemlimit" ]]; then
                    console_out info "Grype memory limit (GOMEMLIMIT): $_grype_gomemlimit"
                    GOMEMLIMIT="$_grype_gomemlimit" grype "sbom:$exported_cdx" -o json > "$grype_out" || {
                        rm -rf "$grype_tmp"; return 1
                    }
                else
                    grype "sbom:$exported_cdx" -o json > "$grype_out" || {
                        rm -rf "$grype_tmp"; return 1
                    }
                fi
                (cd "$BASE_DIR" && flask --app src.bin.webapp filter-grype-scan \
                    --project "$PROJECT_NAME" --variant "${VARIANT_NAME:-default}" \
                    --stage matches --scanned-sbom "$exported_cdx" "$grype_out") || {
                    rm -rf "$grype_tmp"; return 1
                }
                console_out info "Merging Grype results..."
                (cd "$BASE_DIR" && flask --app src.bin.webapp merge \
                    --project "$PROJECT_NAME" --variant "$VARIANT_NAME" \
                    --run-id "$scan_run_id" --scoped-grype "$grype_out") || {
                    rm -rf "$grype_tmp"; return 1
                }
                # A later scanner creates a newer scan; ingest Grype while it is latest.
                (cd "$BASE_DIR" && MATCH_CONDITION="" flask --app src.bin.webapp process) || {
                    rm -rf "$grype_tmp"; return 1
                }
                has_inputs=true
            else
                console_out warning "Warning: CycloneDX export produced no file, skipping Grype scan."
            fi
            rm -rf "$grype_tmp"
        fi

        # If an NVD scan was requested, run it synchronously via the flask CLI.
        if [[ "${NVD_SCAN_REQUESTED:-false}" == "true" ]]; then
            console_out info "Running NVD scan for project '$PROJECT_NAME' variant '$VARIANT_NAME'..."
            (cd "$BASE_DIR" && flask --app src.bin.webapp nvd-scan \
                --project "$PROJECT_NAME" --variant "$VARIANT_NAME" \
                --run-id "$scan_run_id") || _cmd_scan_exit=$?
        fi

        # If an OSV scan was requested, run it synchronously via the flask CLI.
        if [[ "${OSV_SCAN_REQUESTED:-false}" == "true" ]]; then
            console_out info "Running OSV scan for project '$PROJECT_NAME' variant '$VARIANT_NAME'..."
            (cd "$BASE_DIR" && flask --app src.bin.webapp osv-scan \
                --project "$PROJECT_NAME" --variant "$VARIANT_NAME" \
                --run-id "$scan_run_id") || _cmd_scan_exit=$?
        fi

        # If an sbom-cve-check scan was requested, run it synchronously via the flask CLI.
        if [[ "${SBOM_CVE_CHECK_SCAN_REQUESTED:-false}" == "true" ]]; then
            console_out info "Running sbom-cve-check scan for project '$PROJECT_NAME' variant '$VARIANT_NAME'..."
            (cd "$BASE_DIR" && flask --app src.bin.webapp sbom-cve-check-scan \
                --project "$PROJECT_NAME" --variant "$VARIANT_NAME" \
                --run-id "$scan_run_id") || _cmd_scan_exit=$?
        fi

        # merger_ci.py emits lines of the form  ::STATUS::<step>::<message>
        # which are intercepted here to drive set_status; everything else is
        # passed through to stdout unchanged.
        # With set -o pipefail the non-zero exit code from flask (e.g. 2 for a
        # triggered fail condition) is still propagated through the pipeline.
        local -a process_args=()
        local _process_exit=0
        [[ "${REFRESH_VULNERABILITY_DATA:-false}" == "true" ]] && process_args+=(--refresh-vulnerability-data)
        [[ -n "${REFRESH_RUN_ID:-}" ]] && process_args+=(--refresh-run-id "$REFRESH_RUN_ID")
        if [[ -n "${MATCH_CONDITION:-}" ]]; then
            [[ "$PROJECT_SPECIFIED" == "true" ]] && process_args+=(--project "$PROJECT_NAME")
            [[ "$VARIANT_SPECIFIED" == "true" ]] && process_args+=(--variant "$VARIANT_NAME")
        fi
        (cd "$BASE_DIR" && flask --app src.bin.webapp process "${process_args[@]}") | \
            while IFS= read -r _line; do
                if [[ "$_line" =~ ^::STATUS::([0-9]+)::(.*)$ ]]; then
                    set_status "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
                else
                    echo "$_line"
                fi
            done || _process_exit=$?
        [[ "$_process_exit" -ne 0 ]] && _cmd_scan_exit=$_process_exit
        if [[ "$has_inputs" == "true" && ( "$_process_exit" -eq 0 || "$_process_exit" -eq 2 ) ]]; then
            # Clean up input files now that they are fully processed
            for _type in spdx cdx openvex yocto_cve_check yocto_vex grype osv; do
                rm -f "${INPUTS_DIR:?}/$_type"/*
            done
            # Also clean up any staged temp files
            rm -f /tmp/vulnscout_stage_*
        fi
    elif [[ "${REFRESH_VULNERABILITY_DATA:-false}" == "true" ]]; then
        local -a refresh_args=()
        [[ "$PROJECT_SPECIFIED" == "true" ]] && refresh_args+=(--project "$PROJECT_NAME")
        [[ "$VARIANT_SPECIFIED" == "true" ]] && refresh_args+=(--variant "$VARIANT_NAME")
        [[ -n "${REFRESH_RUN_ID:-}" ]] && refresh_args+=(--run-id "$REFRESH_RUN_ID")
        (cd "$BASE_DIR" && flask --app src.bin.webapp refresh-vulnerability-data "${refresh_args[@]}") || _cmd_scan_exit=$?
    elif [[ "${INTERACTIVE_MODE}" == "true" ]] && [[ "$has_inputs" == "false" ]]; then
        set_status "1" "No new input files to merge, skipping"
    fi

    if [[ "$_cmd_scan_exit" -ne 0 ]]; then
        return "$_cmd_scan_exit"
    fi
    if [[ "${INTERACTIVE_MODE}" == "true" ]]; then
        local _port="${FLASK_RUN_PORT:-7275}"
        local _host="${FLASK_RUN_HOST:-localhost}"
        # 0.0.0.0 means "all interfaces" — show localhost in the URL instead
        [[ "$_host" == "0.0.0.0" ]] && _host="localhost"
        local _url="http://${_host}:${_port}"
        set_status "2" "<!-- __END_OF_SCAN_SCRIPT__ -->"
        console_out info "------------------------------------------------------------------------------"
        console_out success "Initialization Done - Loading is over and WebUI is ready !!!"
        console_out info "Open  $_url in your browser to access VulnScout"
        print_nvd_status
        console_out info "------------------------------------------------------------------------------"
        fg %?flask 2>/dev/null || true # Bring back process named 'flask' (flask run) to foreground.
    fi
    return $_cmd_scan_exit
}

cmd_serve() {
    export INTERACTIVE_MODE="true"
}

cmd_report() {
    local template="$1"
    cd "$BASE_DIR"
    local output_dir="${OUTPUTS_DIR:-/scan/outputs}"
    local -a scope_args=(--project "$PROJECT_NAME")
    if [[ -n "$VARIANT_NAME" ]]; then
        scope_args+=(--variant "$VARIANT_NAME")
    fi
    flask --app src.bin.webapp db upgrade
    local -a format_args=()
    if [[ -n "$REPORT_FORMAT" ]]; then format_args+=(--format "$REPORT_FORMAT"); fi
    flask --app src.bin.webapp report "$template" --output-dir "$output_dir" "${scope_args[@]}" "${format_args[@]}"
    setup_user
}

cmd_export() {
    local fmt="$1"
    cd "$BASE_DIR"
    local output_dir="${OUTPUTS_DIR:-/scan/outputs}"
    local -a scope_args=(--project "$PROJECT_NAME")
    if [[ -n "$VARIANT_NAME" ]]; then
        scope_args+=(--variant "$VARIANT_NAME")
    fi
    flask --app src.bin.webapp db upgrade
    flask --app src.bin.webapp export --format "$fmt" --output-dir "$output_dir" "${scope_args[@]}"
    setup_user
}

cmd_export_custom_vulnscout_data() {
    export_args=(--project "$PROJECT_NAME")
    if [[ -n "$VARIANT_NAME" ]]; then
        export_args+=(--variant "$VARIANT_NAME")
    fi

    cd "$BASE_DIR"
    local output_dir="${OUTPUTS_DIR:-/scan/outputs}"
    export_args+=(--output-dir "$output_dir")
    [[ "${AMEND_REVIEW_EXPORT:-false}" == "true" ]] && export_args+=(--amend)

    flask --app src.bin.webapp db upgrade
    flask --app src.bin.webapp export-custom-vulnscout-data "${export_args[@]}"
    setup_user
}

cmd_import_custom_vulnscout_data() {
    local file="$1"

    import_args=(--project "$PROJECT_NAME")
    if [[ "${IMPORT_CUSTOM_TIMESTAMP_POLICY:-current}" == "original" ]]; then
        import_args+=(--use-original-timestamps)
    fi

    cd "$BASE_DIR"
    local raw_basename dest_name dest_file
    raw_basename="$(basename "$file")"
    dest_name="${raw_basename#vulnscout_stage_}"
    if [[ "$dest_name" != "$raw_basename" ]]; then
        # Strip the staging prefix added by the wrapper before importing.
        dest_file="$(dirname "$file")/$dest_name"
        mv "$file" "$dest_file"
        file="$dest_file"
    fi
    import_args+=("$file")

    flask --app src.bin.webapp db upgrade
    flask --app src.bin.webapp import-custom-vulnscout-data "${import_args[@]}"
    setup_user
}

# Scope for custom OpenVEX export/import. Without --variant, the legacy default
# is the "default" variant; --all-variants lets the Flask command choose.
custom_openvex_scope_args() {
    CUSTOM_OPENVEX_SCOPE=(--project "$PROJECT_NAME")
    if [[ -n "$VARIANT_NAME" ]]; then
        CUSTOM_OPENVEX_SCOPE+=(--variant "$VARIANT_NAME")
    elif [[ "$ALL_VARIANTS" != "true" ]]; then
        CUSTOM_OPENVEX_SCOPE+=(--variant default)
    fi
}

cmd_export_custom_openvex_assessments() {
    cd "$BASE_DIR"
    local output_dir="${OUTPUTS_DIR:-/scan/outputs}"
    local -a amend_args=()
    if [[ "${AMEND_REVIEW_EXPORT:-false}" == "true" ]]; then amend_args+=(--amend); fi
    custom_openvex_scope_args
    flask --app src.bin.webapp db upgrade
    flask --app src.bin.webapp export-custom-openvex-assessments \
        "${CUSTOM_OPENVEX_SCOPE[@]}" --output-dir "$output_dir" "${amend_args[@]}"
    setup_user
}

cmd_import_custom_openvex_assessments() {
    local file="$1"

    cd "$BASE_DIR"
    local raw_basename dest_name dest_file
    raw_basename="$(basename "$file")"
    dest_name="${raw_basename#vulnscout_stage_}"
    if [[ "$dest_name" != "$raw_basename" ]]; then
        # Strip the staging prefix added by the wrapper before importing.
        dest_file="$(dirname "$file")/$dest_name"
        mv "$file" "$dest_file"
        file="$dest_file"
    fi

    flask --app src.bin.webapp db upgrade
    custom_openvex_scope_args
    local -a import_args=("${CUSTOM_OPENVEX_SCOPE[@]}")
    if [[ "${IMPORT_CUSTOM_TIMESTAMP_POLICY:-original}" == "current" ]]; then
        import_args+=(--use-current-timestamps)
    fi
    import_args+=("$file")
    flask --app src.bin.webapp import-custom-openvex-assessments "${import_args[@]}"
    setup_user
}

cmd_export_context() {
    local -a export_args=(--project "$PROJECT_NAME")
    if [[ -n "$VARIANT_NAME" ]]; then
        export_args+=(--variant "$VARIANT_NAME")
    fi

    cd "$BASE_DIR"
    local output_dir="${OUTPUTS_DIR:-/scan/outputs}"
    export_args+=(--output "$output_dir/context-export.json")

    flask --app src.bin.webapp db upgrade
    flask --app src.bin.webapp export-context "${export_args[@]}"
    setup_user
}

cmd_import_context() {
    local file="$1"

    cd "$BASE_DIR"
    local raw_basename dest_name dest_file
    raw_basename="$(basename "$file")"
    dest_name="${raw_basename#vulnscout_stage_}"
    if [[ "$dest_name" != "$raw_basename" ]]; then
        # Strip the staging prefix added by the wrapper before importing.
        dest_file="$(dirname "$file")/$dest_name"
        mv "$file" "$dest_file"
        file="$dest_file"
    fi

    flask --app src.bin.webapp db upgrade
    local -a import_args=()
    if [[ "$RETARGET_CONTEXT" == "true" ]]; then
        import_args+=(--project "$PROJECT_NAME")
        if [[ -n "$VARIANT_NAME" ]]; then import_args+=(--variant "$VARIANT_NAME"); fi
    fi
    flask --app src.bin.webapp import-context "${import_args[@]}" "$file"
    setup_user
}

cmd_ai_command() {
    local command="$1"
    shift
    local -a scope_args=()
    if [[ "$PROJECT_SPECIFIED" == "true" ]]; then scope_args+=(--project "$PROJECT_NAME"); fi
    if [[ "$VARIANT_SPECIFIED" == "true" ]]; then scope_args+=(--variant "$VARIANT_NAME"); fi

    if [[ -n "${VULNSCOUT_RUN_ID:-}" ]]; then
        if [[ ! "$VULNSCOUT_RUN_ID" =~ ^[A-Za-z0-9_-]+$ ]]; then
            echo "Invalid VULNSCOUT_RUN_ID." >&2
            return 2
        fi
        # flask is exec'd below, so this PID is flask's: the host wrapper sends Ctrl-C to it.
        export VULNSCOUT_AI_ASSESS_PID_FILE="${TMPDIR:-/tmp}/vulnscout-ai-assess-$VULNSCOUT_RUN_ID.pid"
        echo "$$" > "$VULNSCOUT_AI_ASSESS_PID_FILE"
    fi
    # bash delays a trapped signal until the migration finishes, then stops before any AI call.
    trap 'if [[ -n "${VULNSCOUT_AI_ASSESS_PID_FILE:-}" ]]; then rm -f "$VULNSCOUT_AI_ASSESS_PID_FILE"; fi; exit 130' INT TERM

    cd "$BASE_DIR"
    # Keep stdout for the command's own output (--json).
    flask --app src.bin.webapp db upgrade >&2 || return $?
    exec flask --app src.bin.webapp "$command" "${scope_args[@]}" "$@"
}

cmd_config_list() {
    if [ -f "$CONFIG_FILE" ]; then
        console_out info "Config ($CONFIG_FILE):"
        sed 's/\(API_KEY\|PASSWORD\|SECRET\|AI_AUTH_CREDENTIALS\)=.*/\1=****/' "$CONFIG_FILE"
    else
        console_out info "No config file found at $CONFIG_FILE"
    fi
}

cmd_config_set() {
    local key="$1"
    local value="$2"
    mkdir -p "$(dirname "$CONFIG_FILE")"
    touch "$CONFIG_FILE"
    grep -v "^${key}=" "$CONFIG_FILE" > "${CONFIG_FILE}.tmp" && mv "${CONFIG_FILE}.tmp" "$CONFIG_FILE" || true
    echo "${key}=${value}" >> "$CONFIG_FILE"
    console_out success "Config: set ${key}"
}

cmd_config_clear() {
    local key="$1"
    if [ -f "$CONFIG_FILE" ]; then
        grep -v "^${key}=" "$CONFIG_FILE" > "${CONFIG_FILE}.tmp" && mv "${CONFIG_FILE}.tmp" "$CONFIG_FILE"
        console_out success "Config: removed ${key}"
    else
        console_out info "No config file found at $CONFIG_FILE"
    fi
}

# Process the arguments of a --list-xxx or --get-xxx command but do NOT do the
# operation right away so it waits until all arguments are processed before
# actually getting the data (in cmd_do_get_data).
# This way, all arguments are parsed first, especially the ones that the get
# data operations depend on (e.g. --json).
cmd_get_data() {
    flag="$1"
    if [[ "$DATA_REQUESTED" != "" ]]; then
        # Only 1 --list-xxx or --get-xxx command is allowed at the same time
        console_out error "Cannot use $flag and $DATA_REQUESTED together"
        exit 1
    fi
    DATA_REQUESTED="$flag"
}

cmd_do_get_data() {
    data_args=()
    if [[ "$JSON_OUTPUT" == true ]]; then data_args+=("--json"); fi

    flask --app src.bin.webapp "${DATA_REQUESTED#--}" "${data_args[@]}"
}

cmd_delete_scan() {
    local -a args=(delete-scan "$1")
    if [[ "$DRY_RUN" == "true" ]]; then args+=(--dry-run); fi
    flask --app src.bin.webapp "${args[@]}"
}

cmd_delete_outdated() {
    local -a args=(delete-outdated)
    if [[ "$DRY_RUN" == "true" ]]; then args+=(--dry-run); fi
    if [[ "$CLEAR_VULNERABILITY_HISTORY" == "true" ]]; then args+=(--clear-vulnerability-history); fi
    flask --app src.bin.webapp "${args[@]}"
}

cmd_delete_empty_scans() {
    local -a args=(delete-empty-scans)
    if [[ "$DRY_RUN" == "true" ]]; then args+=(--dry-run); fi
    flask --app src.bin.webapp "${args[@]}"
}

cmd_delete_orphaned_vulnerabilities() {
    local -a args=(delete-orphaned-vulns)
    if [[ "$DRY_RUN" == "true" ]]; then args+=(--dry-run); fi
    flask --app src.bin.webapp "${args[@]}"
}

#######################################
# Print a one-line NVD configuration summary
#######################################
print_nvd_status() {
    local nvd_db_dir="${SBOM_CVE_CHECK_DATABASES_DIR:-/cache/vulnscout/local_databases}"
    local auto_update="${SBOM_CVE_CHECK_AUTO_UPDATE:-1}"

    local db_status
    if [[ -d "$nvd_db_dir/nvd-fkie" ]] && [[ -d "$nvd_db_dir/cvelist" ]]; then
        db_status="databases present"
    else
        db_status="databases not yet cloned"
    fi
    local update_label
    [[ "$auto_update" == "1" ]] && update_label="auto-update on" || update_label="auto-update off"

    console_out info "  NVD local    : $nvd_db_dir  [$db_status, $update_label]"

    if [[ -n "${NVD_API_KEY:-}" ]]; then
        console_out info "  NVD API key  : configured (API mode available)"
    else
        console_out info "  NVD API key  : not set  (local mode is the default)"
    fi
}

cmd_daemon() {
    setup_user
    console_out success "VulnScout ready. Use '/scan/src/entrypoint.sh --help' for available commands."
    print_nvd_status
    tail -f /dev/null
}

request_scans() {
    local selection="$1" scan_type
    local -a scan_types
    IFS=',' read -r -a scan_types <<< "$selection"
    if [[ -z "$selection" || "$selection" == ,* || "$selection" == *, || "$selection" == *,,* ]]; then
        console_err error "Error: --perform-scans requires scan types: grype, nvd, osv, sbom-cve-check, or all."
        return 1
    fi
    for scan_type in "${scan_types[@]}"; do
        case "$scan_type" in
            grype) GRYPE_SCAN_REQUESTED=true ;;
            nvd) NVD_SCAN_REQUESTED=true ;;
            osv) OSV_SCAN_REQUESTED=true ;;
            sbom-cve-check) SBOM_CVE_CHECK_SCAN_REQUESTED=true ;;
            all)
                GRYPE_SCAN_REQUESTED=true
                NVD_SCAN_REQUESTED=true
                OSV_SCAN_REQUESTED=true
                SBOM_CVE_CHECK_SCAN_REQUESTED=true ;;
            *) console_err error "Error: unknown scan type '$scan_type'. Expected grype, nvd, osv, sbom-cve-check, or all."; return 1 ;;
        esac
    done
    SCAN_REQUIRED=true
}

#######################################
# Print status update to file + console
# Globals:
#   BASE_DIR
# Arguments:
#   Step number
#   Message to describe running step
# Outputs:
#   to /scan/status.txt and console
#######################################
function set_status() {
    local step=$1
    local message=$2

    echo "$step $message" >> "$BASE_DIR/status.txt"
    console_out info "Step ($step/2): $message"
}

MATCH_CONDITION=""
SERVE_REQUESTED=false
GRYPE_SCAN_REQUESTED=false
NVD_SCAN_REQUESTED=false
OSV_SCAN_REQUESTED=false
SBOM_CVE_CHECK_SCAN_REQUESTED=false
REFRESH_VULNERABILITY_DATA=false
REPORT_TEMPLATES=()
EXPORT_FORMATS=()
SCAN_REQUIRED=false
JSON_OUTPUT=false
DATA_REQUESTED=""
IMPORT_CUSTOM_TIMESTAMP_POLICY=""
DRY_RUN=false
CLEAR_VULNERABILITY_HISTORY=false
ALL_VARIANTS=false
RETARGET_CONTEXT=false
REPORT_FORMAT=""

if [[ $# -eq 0 ]]; then
    cmd_daemon
    exit 0
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        --help|-h)
            show_help; exit 0 ;;
        --version)
            echo "${VULNSCOUT_VERSION:-unknown}"; exit 0 ;;
        --project)
            PROJECT_NAME="$2"; PROJECT_SPECIFIED=true; shift 2 ;;
        --variant)
            VARIANT_NAME="$2"; VARIANT_SPECIFIED=true; shift 2 ;;
        --json)
            JSON_OUTPUT=true; shift ;;
        --ai-assess)
            # Consumes the remaining arguments, like --serve.
            shift; ai_exit=0; cmd_ai_command ai-assess "$@" || ai_exit=$?; exit "$ai_exit" ;;
        --ai-review)
            shift; ai_exit=0; cmd_ai_command ai-review "$@" || ai_exit=$?; exit "$ai_exit" ;;
        --ai-context-attach|--ai-context-list|--ai-context-detach)
            # Consumes the remaining arguments: alias=path pairs, aliases, or --json.
            context_command="${1#--}"; shift; ai_exit=0
            cmd_ai_command "$context_command" "$@" || ai_exit=$?; exit "$ai_exit" ;;
        --export-vulnerability-history)
            shift
            history_scope=()
            [[ "$PROJECT_SPECIFIED" == "true" ]] && history_scope+=(--project "$PROJECT_NAME")
            [[ "$VARIANT_SPECIFIED" == "true" ]] && history_scope+=(--variant "$VARIANT_NAME")
            cd "$BASE_DIR"
            exec flask --app src.bin.webapp export-vulnerability-history "${history_scope[@]}" "$@" ;;
        --match-condition)
            if [[ "$SERVE_REQUESTED" == "true" ]]; then
                console_out error "Error: --serve and --match-condition are incompatible."; exit 1
            fi
            MATCH_CONDITION="$2"; SCAN_REQUIRED=true; shift 2 ;;
        --add-spdx)
            cmd_add_file spdx "$2"; SCAN_REQUIRED=true; shift 2 ;;
        --add-cve-check)
            cmd_add_file yocto_cve_check "$2"; SCAN_REQUIRED=true; shift 2 ;;
        --add-openvex)
            cmd_add_file openvex "$2"; SCAN_REQUIRED=true; shift 2 ;;
        --add-cdx)
            cmd_add_file cdx "$2"; SCAN_REQUIRED=true; shift 2 ;;
        --add-yocto-vex)
            cmd_add_file yocto_vex "$2"; SCAN_REQUIRED=true; shift 2 ;;
        --add-grype)
            cmd_add_file grype "$2"; SCAN_REQUIRED=true; shift 2 ;;
        --add-asset)
            cmd_add_asset "$2"; shift 2 ;;
        --perform-scans)
            if [[ $# -lt 2 || "$2" == --* ]]; then
                console_err error "Error: --perform-scans requires a scan type."; exit 1
            fi
            request_scans "$2"; shift 2 ;;
        --perform-grype-scan)
            request_scans grype; shift ;;
        --perform-nvd-scan)
            request_scans nvd; shift ;;
        --perform-osv-scan)
            request_scans osv; shift ;;
        --perform-sbom-cve-check-scan)
            request_scans sbom-cve-check; shift ;;
        --refresh-vulnerability-data)
            REFRESH_VULNERABILITY_DATA=true; SCAN_REQUIRED=true; shift ;;
        --refresh-run-id)
            REFRESH_RUN_ID="$2"; shift 2 ;;
        --export-refresh-changes)
            EXPORT_REFRESH_RUN_ID="$2"; shift 2 ;;
        --refresh-changes-format)
            REFRESH_CHANGES_FORMAT="$2"; shift 2 ;;
        --dry-run)
            DRY_RUN=true; shift ;;
        --clear-vulnerability-history)
            CLEAR_VULNERABILITY_HISTORY=true; shift ;;
        --all-variants)
            ALL_VARIANTS=true; shift ;;
        --retarget-context)
            RETARGET_CONTEXT=true; shift ;;
        --report-format)
            if [[ "${2:-}" != "pdf" && "${2:-}" != "html" ]]; then
                console_err error "Error: --report-format must be pdf or html."; exit 1
            fi
            REPORT_FORMAT="$2"; shift 2 ;;
        --delete-scan)
            cmd_delete_scan "$2"; shift 2 ;;
        --delete-outdated)
            cmd_delete_outdated; shift ;;
        --delete-empty-scans)
            cmd_delete_empty_scans; shift ;;
        --delete-orphaned-vulns)
            cmd_delete_orphaned_vulnerabilities; shift ;;
        --serve)
            if [[ -n "$MATCH_CONDITION" ]]; then
                console_out error "Error: --serve and --match-condition are incompatible."; exit 1
            fi
            SERVE_REQUESTED=true; SCAN_REQUIRED=true
            shift; cmd_serve "$@" ;;
        daemon)
            cmd_daemon; exit 0 ;;
        --report)
            _staged_tpl="$(cmd_stage_report_template "$2")"
            REPORT_TEMPLATES+=("$_staged_tpl"); shift 2 ;;
        --export-spdx)
            EXPORT_FORMATS+=("spdx3"); shift ;;
        --export-cdx)
            EXPORT_FORMATS+=("cdx16"); shift ;;
        --export-openvex)
            EXPORT_FORMATS+=("openvex"); shift ;;
        --export-custom-vulnscout-data)
            EXPORT_CUSTOM_VULNSCOUT_DATA=true; shift ;;
        --import-custom-vulnscout-data)
            IMPORT_CUSTOM_VULNSCOUT_DATA_FILE="$2"; shift 2 ;;
        --export-custom-openvex-assessments)
            EXPORT_CUSTOM_OPENVEX_ASSESSMENTS=true; shift ;;
        --amend)
            AMEND_REVIEW_EXPORT=true; shift ;;
        --import-custom-openvex-assessments)
            IMPORT_CUSTOM_OPENVEX_ASSESSMENTS_FILE="$2"; shift 2 ;;
        --export-context)
            EXPORT_CONTEXT=true; shift ;;
        --import-context)
            IMPORT_CONTEXT_FILE="$2"; shift 2 ;;
        --use-original-timestamps)
            IMPORT_CUSTOM_TIMESTAMP_POLICY=original; shift ;;
        --use-current-timestamps)
            IMPORT_CUSTOM_TIMESTAMP_POLICY=current; shift ;;
        --list-projects|--list-scans)
            cmd_get_data "$1"; shift ;;
        --config)
            cmd_config_set "$2" "$3"; shift 3 ;;
        --config-list)
            cmd_config_list; exit 0 ;;
        --config-clear)
            cmd_config_clear "$2"; shift 2 ;;
        *)
            console_out error "Unknown command: $1"; console_out info "Run --help for usage."; exit 1 ;;
    esac
done

if [[ -n "${EXPORT_REFRESH_RUN_ID:-}" ]]; then
    refresh_export_args=(--run-id "$EXPORT_REFRESH_RUN_ID" --format "${REFRESH_CHANGES_FORMAT:-json}")
    [[ "$PROJECT_SPECIFIED" == "true" ]] && refresh_export_args+=(--project "$PROJECT_NAME")
    [[ "$VARIANT_SPECIFIED" == "true" ]] && refresh_export_args+=(--variant "$VARIANT_NAME")
    cd "$BASE_DIR"
    # Keep stdout for the exported JSON/CSV.
    flask --app src.bin.webapp db upgrade >&2 || exit $?
    exec flask --app src.bin.webapp export-refresh-changes "${refresh_export_args[@]}"
fi

if [[ -n "${IMPORT_CUSTOM_TIMESTAMP_POLICY:-}" && -z "${IMPORT_CUSTOM_VULNSCOUT_DATA_FILE:-}" && -z "${IMPORT_CUSTOM_OPENVEX_ASSESSMENTS_FILE:-}" ]]; then
    console_err error "Error: timestamp options require a custom VulnScout or OpenVEX import."
    exit 1
fi

# Step 1: Scan the new inputs/match condition if any
match_exit=0
if [[ "$SCAN_REQUIRED" == "true" ]]; then
    cmd_scan || match_exit=$?
fi
if [[ "$match_exit" -ne 0 && "$match_exit" -ne 2 ]]; then
    exit "$match_exit"
fi

# Step 2: Generate reports if requested (all in a single flask call to avoid re-evaluating condition)
if [[ ${#REPORT_TEMPLATES[@]} -gt 0 ]]; then
    _first_tpl="${REPORT_TEMPLATES[0]}"
    if [[ ${#REPORT_TEMPLATES[@]} -gt 1 ]]; then
        _extra="${REPORT_TEMPLATES[*]:1}"
        export GENERATE_DOCUMENTS="${_extra// /,}"
    fi
    cmd_report "$_first_tpl"
    unset GENERATE_DOCUMENTS
fi
rm -f /tmp/vulnscout_matched_vulns.json

# Step 3: Export SBOM in requested formats
for _fmt in "${EXPORT_FORMATS[@]:-}"; do
    [[ -n "$_fmt" ]] && cmd_export "$_fmt"
done

# Step 4: Export/import custom assessment data
if [[ "${EXPORT_CUSTOM_VULNSCOUT_DATA:-false}" == "true" ]]; then
    cmd_export_custom_vulnscout_data
fi
if [[ -n "${IMPORT_CUSTOM_VULNSCOUT_DATA_FILE:-}" ]]; then
    cmd_import_custom_vulnscout_data "$IMPORT_CUSTOM_VULNSCOUT_DATA_FILE"
fi
if [[ "${EXPORT_CUSTOM_OPENVEX_ASSESSMENTS:-false}" == "true" ]]; then
    cmd_export_custom_openvex_assessments
fi
if [[ -n "${IMPORT_CUSTOM_OPENVEX_ASSESSMENTS_FILE:-}" ]]; then
    cmd_import_custom_openvex_assessments "$IMPORT_CUSTOM_OPENVEX_ASSESSMENTS_FILE"
fi

# Step 4b: Export/import AI assessment context
if [[ "${EXPORT_CONTEXT:-false}" == "true" ]]; then
    cmd_export_context
fi
if [[ -n "${IMPORT_CONTEXT_FILE:-}" ]]; then
    cmd_import_context "$IMPORT_CONTEXT_FILE"
fi

# Step 5: Get data
if [[ "$DATA_REQUESTED" != "" ]]; then
    cmd_do_get_data
fi

exit $match_exit
