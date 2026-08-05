#!/usr/bin/env bash
#
# pipefail-dev.sh — Pipefail: multi-host network monitor (bash logic + Tcl/Tk GUI)
#   Features: per-host intervals, per-host SNMP version (v1/v2c/v3), parallel
#             probing, ping + SNMP printer checks, generic custom-OID SNMP
#             (switches/UPS/servers) with optional bytes->megabits or rate
#             (Mbps) conversion, UP<->DOWN state-change notifications + event
#             log.
#
# Architecture:
#   - bash drives a `wish` co-process for the GUI.
#   - bash -> wish : Tcl commands on wish's stdin.
#   - wish -> bash : TAB-delimited event lines on a FIFO.
#   - 1-second ticker decrements per-host countdowns; a host at zero launches
#     a BACKGROUND probe writing to a result file. A reaper collects finished
#     results, computes rates, repaints rows, and emits state-change alerts.
#
# Storage: hosts.txt = "host<TAB>interval<TAB>type<TAB>community<TAB>oid<TAB>conv<TAB>snmpver"
#          Legacy shorter lines are upgraded on load.
#   type is one of: ping | printer | snmp-oid
#   conv is none | mb | rate (applies to snmp-oid only).
#   snmpver is 1 | 2c | 3 (SNMP protocol version; applies to printer/snmp-oid;
#            defaults to DEFAULT_SNMP_VERSION when missing/invalid).
#   The "Settings" dialog (double-click a row, or select + click Settings)
#   lets you edit, per host: timing interval (all types), SNMP version
#   (printer/snmp-oid), and the custom OID being queried (snmp-oid only).
#
#   For printer/snmp-oid hosts, the SNMP sysDescr (1.3.6.1.2.1.1.1.0) is
#   queried once discovered and, if the device responds, is appended to the
#   Host column next to the host/IP (not persisted; re-fetched on restart).
#
#   The Event Log viewer ("View Event Log") has a "Clear Log" button that
#   truncates events.log on disk and refreshes the open viewer.
#
# Requirements: bash, wish (tk), ping, (snmpget/snmpwalk for SNMP),
#               (notify-send for desktop notifications)
#
set -uo pipefail

# ----------------------------------------------------------------------------
# Config
# ----------------------------------------------------------------------------
APP_NAME="Pipefail"
APP_RELEASE="Release 5"
CONFIG_DIR="${HOME}/.config/pipefail"
HOSTS_FILE="${CONFIG_DIR}/hosts.txt"
RESULT_DIR="${CONFIG_DIR}/results"
EVENT_LOG="${CONFIG_DIR}/events.log"
DEFAULT_INTERVAL=5
MIN_INTERVAL=1
DEFAULT_TYPE="ping"                      # ping | printer | snmp-oid
DEFAULT_COMMUNITY="public"

PING_COUNT=1
PING_TIMEOUT=2

DEFAULT_SNMP_VERSION="1"          # 1 | 2c | 3 (fallback when a host has none set)
SNMP_TIMEOUT=2
SNMP_RETRIES=3

# Printer OIDs (Printer-MIB / HOST-RESOURCES-MIB, first sub-unit assumed)
OID_PRINTER_STATUS="1.3.6.1.2.1.43.16.5.1.2.1.1"   # prtConsoleDisplayBufferText
OID_ALERT_DESC="1.3.6.1.2.1.43.18.1.1.8"
OID_SUPPLY_LEVEL="1.3.6.1.2.1.43.11.1.1.9.1.1"
OID_SUPPLY_MAX="1.3.6.1.2.1.43.11.1.1.8.1.1"

# MIB-2 system group (any SNMP agent) — queried for printer/snmp-oid hosts to
# label the Host column with the device's self-reported description.
OID_SYSDESCR="1.3.6.1.2.1.1.1.0"
SYSDESCR_MAX_DISPLAY=48                            # truncate before display

mkdir -p "${CONFIG_DIR}" "${RESULT_DIR}"
touch "${HOSTS_FILE}" "${EVENT_LOG}"

EVENT_FIFO="$(mktemp -u "${CONFIG_DIR}/events.XXXXXX")"
mkfifo "${EVENT_FIFO}"

WISH_PID=""
TICKER_PID=""
NOTIFY_OK=1

# In-memory state, keyed by host.
declare -A HOST_INTERVAL
declare -A HOST_COUNTDOWN
declare -A HOST_TYPE
declare -A HOST_COMMUNITY
declare -A HOST_OID          # custom OID for snmp-oid type
declare -A HOST_CONV         # "none" | "mb" | "rate"
declare -A HOST_SNMPVER      # "1" | "2c" | "3" (per-host SNMP protocol version)
declare -A HOST_SYSDESCR     # cached SNMP sysDescr text (printer/snmp-oid; not persisted)
declare -A HOST_PREVVAL      # previous raw counter value (for rate)
declare -A HOST_PREVTIME     # epoch seconds of previous sample (for rate)
declare -A HOST_INFLIGHT
declare -A HOST_LASTSTATUS   # previous UP/DOWN for change detection

cleanup() {
    [[ -n "${TICKER_PID}" ]] && kill "${TICKER_PID}" 2>/dev/null
    [[ -n "${WISH_PID}"   ]] && kill "${WISH_PID}"   2>/dev/null
    jobs -p 2>/dev/null | xargs -r kill 2>/dev/null
    rm -f "${EVENT_FIFO}"
    rm -rf "${RESULT_DIR}"
    exit 0
}
trap cleanup EXIT INT TERM

# ----------------------------------------------------------------------------
# Preflight
# ----------------------------------------------------------------------------
command -v wish >/dev/null 2>&1 || {
    echo "ERROR: 'wish' (Tcl/Tk) not installed. Install: sudo apt install tk" >&2
    exit 1
}
command -v ping >/dev/null 2>&1 || {
    echo "ERROR: 'ping' not installed." >&2
    exit 1
}
command -v snmpget >/dev/null 2>&1 || {
    echo "WARN: 'snmpget' not installed — SNMP checks report unavailable. Install: sudo apt install snmp" >&2
}
command -v notify-send >/dev/null 2>&1 || {
    echo "WARN: 'notify-send' not installed — desktop notifications disabled. Install: sudo apt install libnotify-bin" >&2
    NOTIFY_OK=0
}

# ----------------------------------------------------------------------------
# Host helpers
# ----------------------------------------------------------------------------
normalize_host() {
    local raw="$1"
    raw="${raw#*://}"; raw="${raw%%/*}"; raw="${raw##*@}"; raw="${raw%%:*}"
    printf '%s' "$raw"
}
host_key() { printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_'; }
sanitize_interval() {
    local v="$1"
    [[ "$v" =~ ^[0-9]+$ ]] || { printf '%s' "${DEFAULT_INTERVAL}"; return; }
    (( v < MIN_INTERVAL )) && v="${MIN_INTERVAL}"
    printf '%s' "$v"
}
sanitize_snmp_version() {
    local v="$1"
    case "$v" in
        1|2c|3) printf '%s' "$v" ;;
        *)      printf '%s' "${DEFAULT_SNMP_VERSION}" ;;
    esac
}
# Validate a dotted-numeric SNMP OID (optional leading dot). On invalid or
# empty input, silently keep the existing/fallback value rather than blanking
# out a working configuration.
sanitize_oid() {
    local v="$1" fallback="${2:-}"
    if [[ "$v" =~ ^\.?[0-9]+(\.[0-9]+)*$ ]]; then
        printf '%s' "$v"
    else
        printf '%s' "$fallback"
    fi
}

# Convert a raw byte count to megabits (bytes * 8 / 1,000,000).
bytes_to_megabits() {
    local raw="$1"
    if [[ "$raw" =~ ^[0-9]+$ ]]; then
        awk -v b="$raw" 'BEGIN { printf "%.2f Mb", (b * 8) / 1000000 }'
    else
        printf '%s' "$raw"
    fi
}

# Compute throughput in Mbps from two counter samples.
#   args: current_value previous_value elapsed_seconds
#   return 0 = rate computed (echoed), 1 = need (re)baseline
bytes_to_mbps() {
    local cur="$1" prev="$2" elapsed="$3"
    [[ "$cur" =~ ^[0-9]+$ && "$prev" =~ ^[0-9]+$ ]] || return 1
    (( elapsed > 0 )) || return 1
    # Counter rollback or reset -> re-baseline rather than report nonsense.
    awk -v c="$cur" -v p="$prev" 'BEGIN { exit (c < p) ? 0 : 1 }' && return 1
    awk -v c="$cur" -v p="$prev" -v t="$elapsed" \
        'BEGIN { printf "%.2f Mbps", ((c - p) * 8) / t / 1000000 }'
    return 0
}

# ----------------------------------------------------------------------------
# Probes — each echoes "UP <detail>" or "DOWN [<detail>]"
# ----------------------------------------------------------------------------
ping_host() {
    local host out ms
    host="$(normalize_host "$1")"
    out="$(ping -c "${PING_COUNT}" -W "${PING_TIMEOUT}" "${host}" 2>/dev/null)" || {
        printf 'DOWN'; return
    }
    ms="$(printf '%s' "$out" | sed -n 's/.*time=\([0-9.]*\).*/\1/p' | head -n1)"
    [[ -n "$ms" ]] && printf 'UP %s ms' "$ms" || printf 'UP'
}

snmp_check() {
    local host community ver disp alert level max toner detail
    host="$(normalize_host "$1")"; community="${2:-$DEFAULT_COMMUNITY}"
    ver="$(sanitize_snmp_version "${3:-$DEFAULT_SNMP_VERSION}")"
    command -v snmpget >/dev/null 2>&1 || { printf 'DOWN (no snmpget)'; return; }

    # prtConsoleDisplayBufferText returns the printer's front-panel text.
    disp="$(snmpget -v"${ver}" -c "${community}" \
        -t "${SNMP_TIMEOUT}" -r "${SNMP_RETRIES}" -Oqv \
        "${host}" "${OID_PRINTER_STATUS}" 2>/dev/null)"
    [[ -z "$disp" ]] && { printf 'DOWN'; return; }
    # Clean quotes and collapse whitespace from the display string.
    disp="$(printf '%s' "$disp" | sed 's/"//g; s/^[[:space:]]*//; s/[[:space:]]*$//')"
    [[ -z "$disp" || "$disp" == "No Such"* ]] && disp="ready"
    detail="$disp"

    alert="$(snmpwalk -v"${ver}" -c "${community}" \
        -t "${SNMP_TIMEOUT}" -r "${SNMP_RETRIES}" -Oqv \
        "${host}" "${OID_ALERT_DESC}" 2>/dev/null | sed 's/"//g' | tail -n1)"
    [[ -n "$alert" && "$alert" != "No Such"* ]] && detail="${detail}; ${alert}"

    level="$(snmpget -v"${ver}" -c "${community}" \
        -t "${SNMP_TIMEOUT}" -r "${SNMP_RETRIES}" -Oqv \
        "${host}" "${OID_SUPPLY_LEVEL}" 2>/dev/null)"
    max="$(snmpget -v"${ver}" -c "${community}" \
        -t "${SNMP_TIMEOUT}" -r "${SNMP_RETRIES}" -Oqv \
        "${host}" "${OID_SUPPLY_MAX}" 2>/dev/null)"
    if [[ "$level" =~ ^[0-9]+$ && "$max" =~ ^[0-9]+$ && "$max" -gt 0 ]]; then
        toner=$(( level * 100 / max ))
        detail="${detail}; toner ${toner}%"
    fi
    printf 'UP %s' "$detail"
}

# Generic custom-OID SNMP. 4th arg: conversion mode "none"|"mb"|"rate".
# 5th arg: SNMP version "1"|"2c"|"3" (defaults to DEFAULT_SNMP_VERSION).
# For rate mode, appends "__RATE__|RAW=<value>|TS=<epoch>" so the reaper (in
# the main process) can compute the delta against the stored baseline.
snmp_oid_check() {
    local host community oid conv ver val
    host="$(normalize_host "$1")"; community="${2:-$DEFAULT_COMMUNITY}"
    oid="$3"; conv="${4:-none}"
    ver="$(sanitize_snmp_version "${5:-$DEFAULT_SNMP_VERSION}")"
    command -v snmpget >/dev/null 2>&1 || { printf 'DOWN (no snmpget)'; return; }
    [[ -z "$oid" ]] && { printf 'DOWN (no OID set)'; return; }

    val="$(snmpget -v"${ver}" -c "${community}" \
        -t "${SNMP_TIMEOUT}" -r "${SNMP_RETRIES}" -Oqv \
        "${host}" "${oid}" 2>/dev/null)"

    if [[ -z "$val" || "$val" == "No Such"* || "$val" == *"No Response"* ]]; then
        printf 'DOWN'
        return
    fi
    val="$(printf '%s' "$val" | sed 's/^"//;s/"$//')"

    case "$conv" in
        mb)
            printf 'UP %s' "$(bytes_to_megabits "$val")"
            ;;
        rate)
            printf 'UP __RATE__|RAW=%s|TS=%s' "$val" "$(date +%s)"
            ;;
        *)
            printf 'UP %s' "$val"
            ;;
    esac
}

# Query MIB-2 sysDescr (1.3.6.1.2.1.1.1.0). Echoes the cleaned string, or
# nothing if unavailable/unreachable.
snmp_sysdescr() {
    local host community ver val
    host="$(normalize_host "$1")"; community="${2:-$DEFAULT_COMMUNITY}"
    ver="$(sanitize_snmp_version "${3:-$DEFAULT_SNMP_VERSION}")"
    command -v snmpget >/dev/null 2>&1 || return 0
    val="$(snmpget -v"${ver}" -c "${community}" \
        -t "${SNMP_TIMEOUT}" -r "${SNMP_RETRIES}" -Oqv \
        "${host}" "${OID_SYSDESCR}" 2>/dev/null)"
    [[ -z "$val" || "$val" == "No Such"* || "$val" == *"No Response"* ]] && return 0
    # Clean quotes, collapse embedded newlines/whitespace (some agents wrap
    # sysDescr across multiple lines).
    val="$(printf '%s' "$val" | tr '\n' ' ' | sed 's/"//g; s/[[:space:]]\+/ /g; s/^[[:space:]]*//; s/[[:space:]]*$//')"
    printf '%s' "$val"
}

probe_host() {
    local host="$1" type="${HOST_TYPE[$1]:-$DEFAULT_TYPE}"
    local ver="${HOST_SNMPVER[$1]:-$DEFAULT_SNMP_VERSION}"
    local main_result sysdescr
    case "$type" in
        printer)  main_result="$(snmp_check "$host" "${HOST_COMMUNITY[$host]:-$DEFAULT_COMMUNITY}" "$ver")" ;;
        snmp-oid) main_result="$(snmp_oid_check "$host" "${HOST_COMMUNITY[$host]:-$DEFAULT_COMMUNITY}" "${HOST_OID[$host]:-}" "${HOST_CONV[$host]:-none}" "$ver")" ;;
        *)        main_result="$(ping_host "$host")" ;;
    esac
    printf '%s' "$main_result"

    # sysDescr is essentially static (hardware/firmware banner), so only
    # query it until it's first learned rather than on every probe cycle.
    # A second output line "SYSDESCR:<text>" carries it back to the reaper.
    if [[ ( "$type" == "printer" || "$type" == "snmp-oid" ) && -z "${HOST_SYSDESCR[$host]:-}" ]]; then
        sysdescr="$(snmp_sysdescr "$host" "${HOST_COMMUNITY[$host]:-$DEFAULT_COMMUNITY}" "$ver")"
        [[ -n "$sysdescr" ]] && printf '\nSYSDESCR:%s' "$sysdescr"
    fi
}

# ----------------------------------------------------------------------------
# State-change alerting
# ----------------------------------------------------------------------------
log_event() {
    printf '%s  [%s]  %s -> %s  %s\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" "$1" "$2" "$3" "${4:-}" >> "${EVENT_LOG}"
}

clear_log() {
    : > "${EVENT_LOG}"
}

notify() {
    local urgency="$1" title="$2" body="$3"
    (( NOTIFY_OK == 1 )) || return
    notify-send -u "$urgency" "$title" "$body" 2>/dev/null || true
}

handle_state_change() {
    local host="$1" new="$2" detail="$3" prev
    prev="${HOST_LASTSTATUS[$host]:-}"
    if [[ -z "$prev" ]]; then
        HOST_LASTSTATUS["$host"]="$new"
        return
    fi
    [[ "$prev" == "$new" ]] && return

    HOST_LASTSTATUS["$host"]="$new"
    log_event "$host" "$prev" "$new" "$detail"
    if [[ "$new" == "DOWN" ]]; then
        notify "critical" "DOWN: $host" "Was UP, now DOWN. ${detail}"
    else
        notify "normal" "RECOVERED: $host" "Back UP. ${detail}"
    fi
}

# ----------------------------------------------------------------------------
# Tcl/Tk GUI program
# ----------------------------------------------------------------------------
tk_program() {
cat <<TCL
package require Tk
package require Ttk

set fifo "${EVENT_FIFO}"
set defInterval ${DEFAULT_INTERVAL}
set defCommunity "${DEFAULT_COMMUNITY}"
set defSnmpVersion "${DEFAULT_SNMP_VERSION}"
set sysdescrMaxLen ${SYSDESCR_MAX_DISPLAY}

wm title . "${APP_NAME}"
wm geometry . 1040x520
wm minsize . 860 400

proc emit {msg} {
    global fifo
    if {[catch {set ch [open \$fifo w]} err]} { return }
    puts \$ch \$msg
    close \$ch
}

# --- Top bar -----------------------------------------------------------------
ttk::frame .top -padding 8
pack .top -side top -fill x

ttk::label .top.lbl -text "Host:"
pack .top.lbl -side left
set hostEntry ""
ttk::entry .top.ent -textvariable hostEntry -width 20
pack .top.ent -side left -padx 6
bind .top.ent <Return> { doAdd }

ttk::label .top.tlbl -text "Type:"
pack .top.tlbl -side left -padx {6 2}
set typeSel "ping"
ttk::combobox .top.type -width 9 -state readonly \
    -values {ping printer snmp-oid} -textvariable typeSel
pack .top.type -side left

ttk::label .top.ilbl -text "Interval:"
pack .top.ilbl -side left -padx {6 2}
set intervalEntry \$defInterval
ttk::spinbox .top.int -from 1 -to 3600 -width 5 -textvariable intervalEntry
pack .top.int -side left

ttk::button .top.add -text "Add" -command { doAdd }
pack .top.add -side left -padx 6

proc doAdd {} {
    global hostEntry intervalEntry typeSel defInterval defCommunity defSnmpVersion
    set h [string trim \$hostEntry]
    if {\$h eq ""} return
    set iv [string trim \$intervalEntry]
    if {\$iv eq ""} { set iv \$defInterval }

    set community \$defCommunity
    set oid ""
    set conv "none"
    set snmpver \$defSnmpVersion
    if {\$typeSel eq "printer" || \$typeSel eq "snmp-oid"} {
        set community [promptText "SNMP Community" "SNMP read community string:" \$defCommunity]
        if {\$community eq ""} { set community \$defCommunity }
        set snmpver [promptSnmpVersion \$defSnmpVersion]
    }
    if {\$typeSel eq "snmp-oid"} {
        set oid [promptText "Custom OID" "OID to monitor (e.g. 1.3.6.1.2.1.1.3.0):" ""]
        if {\$oid eq ""} { return }
        set conv [promptConv]
    }
    emit "ADD\t\$h\t\$iv\t\$typeSel\t\$community\t\$oid\t\$conv\t\$snmpver"
    set hostEntry ""
}

# Reusable modal text prompt; returns entered text or "".
proc promptText {title label def} {
    set ::ptResult ""
    toplevel .pt
    wm title .pt \$title
    wm geometry .pt 380x120
    wm transient .pt .
    grab .pt
    ttk::label .pt.l -text \$label -padding 8
    pack .pt.l -side top -anchor w
    set ::ptEntry \$def
    ttk::entry .pt.e -textvariable ::ptEntry -width 40
    pack .pt.e -side top -padx 8
    ttk::frame .pt.b -padding 6
    pack .pt.b -side bottom
    ttk::button .pt.b.ok -text "OK" -command { set ::ptResult \$::ptEntry; destroy .pt }
    pack .pt.b.ok -side left -padx 4
    ttk::button .pt.b.cancel -text "Cancel" -command { destroy .pt }
    pack .pt.b.cancel -side left
    bind .pt.e <Return> { set ::ptResult \$::ptEntry; destroy .pt }
    focus .pt.e
    tkwait window .pt
    return \$::ptResult
}

# Modal radio prompt for value conversion. Returns "none"|"mb"|"rate".
proc promptConv {} {
    set ::cvResult "none"
    toplevel .cv
    wm title .cv "Value Conversion"
    wm geometry .cv 400x180
    wm transient .cv .
    grab .cv
    ttk::label .cv.l -text "How should this OID's value be displayed?" -padding 8
    pack .cv.l -side top -anchor w
    set ::cvVar "none"
    ttk::radiobutton .cv.r1 -text "Raw value (no conversion)" \
        -variable ::cvVar -value "none"
    ttk::radiobutton .cv.r2 -text "Bytes -> megabits, cumulative total (Mb)" \
        -variable ::cvVar -value "mb"
    ttk::radiobutton .cv.r3 -text "Rate: throughput between samples (Mbps)" \
        -variable ::cvVar -value "rate"
    pack .cv.r1 .cv.r2 .cv.r3 -side top -anchor w -padx 12
    ttk::frame .cv.b -padding 6
    pack .cv.b -side bottom
    ttk::button .cv.b.ok -text "OK" \
        -command { set ::cvResult \$::cvVar; destroy .cv }
    pack .cv.b.ok -side left -padx 4
    focus .cv.r1
    tkwait window .cv
    return \$::cvResult
}

# Modal radio prompt for SNMP protocol version. Returns "1"|"2c"|"3".
proc promptSnmpVersion {def} {
    set ::svResult \$def
    toplevel .sv
    wm title .sv "SNMP Version"
    wm geometry .sv 340x170
    wm transient .sv .
    grab .sv
    ttk::label .sv.l -text "SNMP protocol version to use:" -padding 8
    pack .sv.l -side top -anchor w
    set ::svVar \$def
    ttk::radiobutton .sv.r1 -text "v1" -variable ::svVar -value "1"
    ttk::radiobutton .sv.r2 -text "v2c" -variable ::svVar -value "2c"
    ttk::radiobutton .sv.r3 -text "v3 (community-based; limited)" \
        -variable ::svVar -value "3"
    pack .sv.r1 .sv.r2 .sv.r3 -side top -anchor w -padx 12
    ttk::frame .sv.b -padding 6
    pack .sv.b -side bottom
    ttk::button .sv.b.ok -text "OK" \
        -command { set ::svResult \$::svVar; destroy .sv }
    pack .sv.b.ok -side left -padx 4
    focus .sv.r1
    tkwait window .sv
    return \$::svResult
}

# --- Table -------------------------------------------------------------------
ttk::frame .mid -padding {8 0 8 0}
pack .mid -side top -fill both -expand 1

ttk::treeview .mid.tv -columns {status type detail interval snmpver checked} \
    -selectmode browse
.mid.tv heading status   -text "Status"
.mid.tv heading type     -text "Type"
.mid.tv heading detail   -text "Detail / Value"
.mid.tv heading interval -text "Interval"
.mid.tv heading snmpver  -text "SNMP Ver"
.mid.tv heading checked  -text "Last Checked"
.mid.tv column status   -width 70  -anchor center
.mid.tv column type     -width 80  -anchor center
.mid.tv column detail   -width 260 -anchor w
.mid.tv column interval -width 70  -anchor center
.mid.tv column snmpver  -width 70  -anchor center
.mid.tv column checked  -width 100 -anchor center

.mid.tv configure -show {tree headings}
.mid.tv heading #0 -text "Host"
.mid.tv column  #0 -width 260 -anchor w

ttk::scrollbar .mid.sb -orient vertical -command {.mid.tv yview}
.mid.tv configure -yscrollcommand {.mid.sb set}
pack .mid.sb -side right -fill y
pack .mid.tv -side left -fill both -expand 1

.mid.tv tag configure up      -foreground {#137333}
.mid.tv tag configure down    -foreground {#b3261e}
.mid.tv tag configure unknown -foreground {#5f6368}

bind .mid.tv <Double-1> { editSettings }

# --- Bottom bar --------------------------------------------------------------
ttk::frame .bot -padding 8
pack .bot -side bottom -fill x

ttk::button .bot.ping -text "Check Now" -command { doPingNow }
pack .bot.ping -side left
ttk::button .bot.rem -text "Remove" -command { doRemove }
pack .bot.rem -side left -padx 6
ttk::button .bot.edit -text "Settings" -command { editSettings }
pack .bot.edit -side left
ttk::button .bot.log -text "View Event Log" -command { emit "SHOWLOG" }
pack .bot.log -side left -padx 6

ttk::label .bot.status -text "${APP_RELEASE}" -foreground {#5f6368}
pack .bot.status -side right

proc selectedHost {} {
    set sel [.mid.tv selection]
    if {\$sel eq ""} { return "" }
    return [lindex \$sel 0]
}
proc doPingNow {} { set h [selectedHost]; if {\$h ne ""} { emit "PINGNOW\t\$h" } }
proc doRemove {}  { set h [selectedHost]; if {\$h ne ""} { emit "REMOVE\t\$h" } }

proc editSettings {} {
    global defSnmpVersion hostOid
    set h [selectedHost]
    if {\$h eq ""} return
    set vals [.mid.tv item \$h -values]
    set curType [lindex \$vals 1]
    set curIv [string map {" s" ""} [lindex \$vals 3]]
    set curVer [lindex \$vals 4]
    if {\$curVer eq "" || \$curVer eq "-"} { set curVer \$defSnmpVersion }
    set curOid ""
    if {[info exists hostOid(\$h)]} { set curOid \$hostOid(\$h) }
    set res [promptSettings \$h \$curType \$curIv \$curVer \$curOid]
    if {\$res eq ""} return
    set iv  [lindex \$res 0]
    set ver [lindex \$res 1]
    set oid [lindex \$res 2]
    emit "SETSETTINGS\t\$h\t\$iv\t\$ver\t\$oid"
}

# Modal settings dialog: timing interval + SNMP version + (for snmp-oid
# monitors) the custom OID being queried. Returns {interval snmpver oid} or
# "" if cancelled.
proc promptSettings {host type curIv curVer curOid} {
    set ::stResult ""
    toplevel .st
    wm title .st "Settings: \$host"
    wm geometry .st 420x290
    wm transient .st .
    grab .st

    ttk::label .st.il -text "Timing interval (seconds):" -padding {8 8 8 0}
    pack .st.il -side top -anchor w
    set ::stIv \$curIv
    ttk::spinbox .st.ie -from 1 -to 3600 -width 8 -textvariable ::stIv
    pack .st.ie -side top -anchor w -padx 8

    ttk::label .st.vl -text "SNMP version:" -padding {8 8 8 0}
    pack .st.vl -side top -anchor w
    set ::stVer \$curVer
    ttk::combobox .st.ve -width 8 -state readonly \
        -values {1 2c 3} -textvariable ::stVer
    pack .st.ve -side top -anchor w -padx 8
    if {\$type ne "printer" && \$type ne "snmp-oid"} {
        .st.ve state disabled
        ttk::label .st.vn -text "(not applicable to type: \$type)" -padding {8 2 8 0} -foreground {#5f6368}
        pack .st.vn -side top -anchor w
    }

    ttk::label .st.ol -text "Custom OID:" -padding {8 8 8 0}
    pack .st.ol -side top -anchor w
    set ::stOid \$curOid
    ttk::entry .st.oe -textvariable ::stOid -width 34
    pack .st.oe -side top -anchor w -padx 8
    if {\$type ne "snmp-oid"} {
        .st.oe state disabled
        ttk::label .st.on -text "(not applicable to type: \$type)" -padding {8 2 8 0} -foreground {#5f6368}
        pack .st.on -side top -anchor w
    }

    ttk::frame .st.b -padding 10
    pack .st.b -side bottom
    ttk::button .st.b.ok -text "OK" -command {
        set ::stResult [list \$::stIv \$::stVer \$::stOid]
        destroy .st
    }
    pack .st.b.ok -side left -padx 4
    ttk::button .st.b.cancel -text "Cancel" -command { destroy .st }
    pack .st.b.cancel -side left
    bind .st.ie <Return> { set ::stResult [list \$::stIv \$::stVer \$::stOid]; destroy .st }
    focus .st.ie
    tkwait window .st
    return \$::stResult
}

# --- Event log viewer --------------------------------------------------------
proc showLog {content} {
    if {[winfo exists .lg]} { destroy .lg }
    toplevel .lg
    wm title .lg "Event Log"
    wm geometry .lg 640x420
    wm minsize .lg 420 260

    # Pack the button bar FIRST (reserving its space from the bottom of the
    # cavity) so it always stays visible; the text area is packed afterward
    # and simply fills whatever space remains. Packing them in the opposite
    # order lets the expand+fill text frame claim the whole window, pushing
    # the buttons out of view until the window is manually resized taller.
    ttk::frame .lg.btns -padding 4
    pack .lg.btns -side bottom -fill x
    ttk::button .lg.btns.clear -text "Clear Log" -command { emit "CLEARLOG" }
    pack .lg.btns.clear -side left -padx 4 -pady 4
    ttk::button .lg.btns.close -text "Close" -command { destroy .lg }
    pack .lg.btns.close -side left -padx 4 -pady 4

    ttk::frame .lg.f -padding 6
    pack .lg.f -fill both -expand 1
    text .lg.f.t -wrap none -yscrollcommand {.lg.f.sb set}
    ttk::scrollbar .lg.f.sb -orient vertical -command {.lg.f.t yview}
    pack .lg.f.sb -side right -fill y
    pack .lg.f.t -side left -fill both -expand 1
    .lg.f.t insert end \$content
    .lg.f.t configure -state disabled
}

# --- Row update procs --------------------------------------------------------
# hostOid is not a visible column (like the SNMP community string); it's kept
# here purely so the Settings dialog can pre-fill the current custom OID.
array set hostOid {}

proc displaySnmpVer {type snmpver} {
    if {\$type ne "printer" && \$type ne "snmp-oid"} { return "-" }
    return \$snmpver
}
# Host column text: "<host>" or, once the device's SNMP sysDescr is known,
# "<host>  (<sysdescr, truncated>)".
proc displayHostText {host sysdescr} {
    global sysdescrMaxLen
    if {\$sysdescr eq ""} { return \$host }
    if {[string length \$sysdescr] > \$sysdescrMaxLen} {
        set sysdescr "[string range \$sysdescr 0 [expr {\$sysdescrMaxLen - 1}]]..."
    }
    return "\$host  (\$sysdescr)"
}
proc ensureRow {host type interval snmpver oid sysdescr} {
    global hostOid
    set hostOid(\$host) \$oid
    if {![.mid.tv exists \$host]} {
        set sv [displaySnmpVer \$type \$snmpver]
        .mid.tv insert {} end -id \$host -text [displayHostText \$host \$sysdescr] \
            -values [list UNKNOWN \$type "" "\${interval} s" \$sv ""] -tags unknown
    }
}
proc setRow {host status type detail interval snmpver oid sysdescr checked} {
    global hostOid
    ensureRow \$host \$type \$interval \$snmpver \$oid \$sysdescr
    set hostOid(\$host) \$oid
    set tag unknown
    if {\$status eq "UP"}   { set tag up }
    if {\$status eq "DOWN"} { set tag down }
    set sv [displaySnmpVer \$type \$snmpver]
    .mid.tv item \$host -text [displayHostText \$host \$sysdescr] \
        -values [list \$status \$type \$detail "\${interval} s" \$sv \$checked] -tags \$tag
}
proc setInterval {host interval} {
    if {![.mid.tv exists \$host]} return
    set vals [.mid.tv item \$host -values]
    set vals [lreplace \$vals 3 3 "\${interval} s"]
    .mid.tv item \$host -values \$vals
}
proc setSnmpVer {host type snmpver} {
    if {![.mid.tv exists \$host]} return
    set vals [.mid.tv item \$host -values]
    set vals [lreplace \$vals 4 4 [displaySnmpVer \$type \$snmpver]]
    .mid.tv item \$host -values \$vals
}
proc setOid {host oid} {
    global hostOid
    set hostOid(\$host) \$oid
}
proc dropRow {host} {
    global hostOid
    if {[.mid.tv exists \$host]} { .mid.tv delete \$host }
    if {[info exists hostOid(\$host)]} { unset hostOid(\$host) }
}

wm protocol . WM_DELETE_WINDOW { emit "QUIT"; after 150; exit }
emit "READY"
TCL
}

# ----------------------------------------------------------------------------
# GUI update helpers (bash -> wish stdin)
# ----------------------------------------------------------------------------
send_tcl() { printf '%s\n' "$1" >&"${WISH_IN}"; }
tcl_quote() { printf '{%s}' "$1"; }

gui_set_row() {
    local host="$1" status="$2" type="$3" detail="$4" interval="$5" snmpver="$6" oid="$7" sysdescr="$8" checked="$9"
    send_tcl "setRow $(tcl_quote "$host") $(tcl_quote "$status") $(tcl_quote "$type") $(tcl_quote "$detail") $(tcl_quote "$interval") $(tcl_quote "$snmpver") $(tcl_quote "$oid") $(tcl_quote "$sysdescr") $(tcl_quote "$checked")"
}
gui_ensure_row() {
    send_tcl "ensureRow $(tcl_quote "$1") $(tcl_quote "$2") $(tcl_quote "$3") $(tcl_quote "$4") $(tcl_quote "$5") $(tcl_quote "$6")"
}
gui_set_interval() { send_tcl "setInterval $(tcl_quote "$1") $(tcl_quote "$2")"; }
gui_set_snmpver() {
    send_tcl "setSnmpVer $(tcl_quote "$1") $(tcl_quote "$2") $(tcl_quote "$3")"
}
gui_set_oid() { send_tcl "setOid $(tcl_quote "$1") $(tcl_quote "$2")"; }
gui_drop_row() { send_tcl "dropRow $(tcl_quote "$1")"; }
gui_show_log() { send_tcl "showLog $(tcl_quote "$1")"; }

# ----------------------------------------------------------------------------
# Persistence: "host<TAB>interval<TAB>type<TAB>community<TAB>oid<TAB>conv<TAB>snmpver"
# ----------------------------------------------------------------------------
save_hosts() {
    local tmp host
    tmp="$(mktemp)"
    for host in "${!HOST_INTERVAL[@]}"; do
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$host" \
            "${HOST_INTERVAL[$host]}" \
            "${HOST_TYPE[$host]:-$DEFAULT_TYPE}" \
            "${HOST_COMMUNITY[$host]:-$DEFAULT_COMMUNITY}" \
            "${HOST_OID[$host]:-}" \
            "${HOST_CONV[$host]:-none}" \
            "${HOST_SNMPVER[$host]:-$DEFAULT_SNMP_VERSION}"
    done > "$tmp"
    mv "$tmp" "${HOSTS_FILE}"
}

load_hosts() {
    local line line_us host iv type community oid conv snmpver
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        # NOTE: bash's `read` collapses consecutive tabs (tab is one of the
        # IFS-whitespace chars), which would misalign fields whenever a
        # middle column (e.g. oid) is empty -- common for ping/printer
        # hosts. Swap tabs for a non-whitespace delimiter (\x1f) first so
        # empty fields are preserved correctly.
        line_us="${line//$'\t'/$'\x1f'}"
        IFS=$'\x1f' read -r host iv type community oid conv snmpver <<< "$line_us"
        host="$(printf '%s' "$host" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        [[ -z "$host" ]] && continue
        [[ -z "$iv" ]]        && iv="${DEFAULT_INTERVAL}"
        [[ -z "$type" ]]      && type="${DEFAULT_TYPE}"
        [[ -z "$community" ]] && community="${DEFAULT_COMMUNITY}"
        [[ "$type" == "snmp" ]] && type="printer"        # legacy type migration
        # Migrate legacy convert flag: "1" -> "mb", else validate word form.
        case "$conv" in
            1)       conv="mb" ;;
            mb|rate) : ;;
            *)       conv="none" ;;
        esac
        iv="$(sanitize_interval "$iv")"
        snmpver="$(sanitize_snmp_version "${snmpver:-$DEFAULT_SNMP_VERSION}")"
        HOST_INTERVAL["$host"]="$iv"
        HOST_COUNTDOWN["$host"]="$iv"
        HOST_TYPE["$host"]="$type"
        HOST_COMMUNITY["$host"]="$community"
        HOST_OID["$host"]="${oid:-}"
        HOST_CONV["$host"]="$conv"
        HOST_SNMPVER["$host"]="$snmpver"
        gui_ensure_row "$host" "$type" "$iv" "$snmpver" "${oid:-}" ""
    done < "${HOSTS_FILE}"
}

# ----------------------------------------------------------------------------
# Parallel probe engine
# ----------------------------------------------------------------------------
launch_probe() {
    local host="$1" key rf tmp
    key="$(host_key "$host")"
    rf="${RESULT_DIR}/${key}.done"; tmp="${RESULT_DIR}/${key}.tmp"
    [[ -n "${HOST_INFLIGHT[$host]:-}" ]] && return
    HOST_INFLIGHT["$host"]=1
    (
        result="$(probe_host "$host")"
        printf '%s' "$result" > "$tmp"
        mv "$tmp" "$rf"
    ) &
}

reap_results() {
    local rf key host result status detail type iv ver oid h
    local raw ts prev prevts elapsed rate
    local result_lines main_line sysline sysdescr
    shopt -s nullglob
    for rf in "${RESULT_DIR}"/*.done; do
        result="$(cat "$rf" 2>/dev/null)"
        rm -f "$rf"
        key="$(basename "$rf" .done)"
        host=""
        for h in "${!HOST_INTERVAL[@]}"; do
            [[ "$(host_key "$h")" == "$key" ]] && { host="$h"; break; }
        done
        [[ -z "$host" ]] && continue
        unset 'HOST_INFLIGHT[$host]'

        # Probe results are at most 2 lines: line 1 is the normal UP/DOWN
        # status, an optional line 2 is "SYSDESCR:<text>" (see probe_host()).
        mapfile -t result_lines <<< "$result"
        main_line="${result_lines[0]:-}"
        if [[ "${#result_lines[@]}" -gt 1 ]]; then
            sysline="${result_lines[1]:-}"
            if [[ "$sysline" == SYSDESCR:* ]]; then
                sysdescr="${sysline#SYSDESCR:}"
                [[ -n "$sysdescr" ]] && HOST_SYSDESCR["$host"]="$sysdescr"
            fi
        fi

        if [[ "$main_line" == UP* ]]; then
            status="UP"; detail="${main_line#UP}"; detail="${detail# }"
        else
            status="DOWN"; detail="${main_line#DOWN}"; detail="${detail# }"
        fi

        # --- Rate-mode post-processing (runs only for __RATE__ payloads) ---
        if [[ "$detail" == __RATE__* ]]; then
            raw="$(printf '%s' "$detail" | sed -n 's/.*|RAW=\([0-9]*\).*/\1/p')"
            ts="$(printf '%s' "$detail" | sed -n 's/.*|TS=\([0-9]*\).*/\1/p')"
            prev="${HOST_PREVVAL[$host]:-}"
            prevts="${HOST_PREVTIME[$host]:-}"

            if [[ -z "$prev" || -z "$prevts" ]]; then
                detail="sampling..."
            else
                elapsed=$(( ts - prevts ))
                if rate="$(bytes_to_mbps "$raw" "$prev" "$elapsed")"; then
                    detail="$rate"
                else
                    detail="sampling..."
                fi
            fi
            HOST_PREVVAL["$host"]="$raw"
            HOST_PREVTIME["$host"]="$ts"
        fi
        # -------------------------------------------------------------------

        type="${HOST_TYPE[$host]:-$DEFAULT_TYPE}"
        iv="${HOST_INTERVAL[$host]:-$DEFAULT_INTERVAL}"
        ver="${HOST_SNMPVER[$host]:-$DEFAULT_SNMP_VERSION}"
        oid="${HOST_OID[$host]:-}"
        gui_set_row "$host" "$status" "$type" "$detail" "$iv" "$ver" "$oid" "${HOST_SYSDESCR[$host]:-}" "$(date '+%H:%M:%S')"

        handle_state_change "$host" "$status" "$detail"
    done
    shopt -u nullglob
}

# ----------------------------------------------------------------------------
# Host management
# ----------------------------------------------------------------------------
add_host() {
    local host="$1" iv="$2" type="$3" community="$4" oid="$5" conv="${6:-none}" snmpver="${7:-$DEFAULT_SNMP_VERSION}"
    host="$(printf '%s' "$host" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    [[ -z "$host" ]] && return 1
    [[ -n "${HOST_INTERVAL[$host]+x}" ]] && return 2
    iv="$(sanitize_interval "$iv")"
    case "$type" in printer|snmp-oid) : ;; *) type="ping" ;; esac
    [[ -z "$community" ]] && community="${DEFAULT_COMMUNITY}"
    case "$conv" in mb|rate) : ;; *) conv="none" ;; esac
    snmpver="$(sanitize_snmp_version "$snmpver")"
    HOST_INTERVAL["$host"]="$iv"
    HOST_COUNTDOWN["$host"]="$iv"
    HOST_TYPE["$host"]="$type"
    HOST_COMMUNITY["$host"]="$community"
    HOST_OID["$host"]="${oid:-}"
    HOST_CONV["$host"]="$conv"
    HOST_SNMPVER["$host"]="$snmpver"
    save_hosts
    return 0
}

remove_host() {
    local host="$1" key
    key="$(host_key "$host")"
    unset 'HOST_INTERVAL[$host]' 'HOST_COUNTDOWN[$host]' 'HOST_TYPE[$host]'
    unset 'HOST_COMMUNITY[$host]' 'HOST_OID[$host]' 'HOST_CONV[$host]' 'HOST_SNMPVER[$host]'
    unset 'HOST_SYSDESCR[$host]'
    unset 'HOST_PREVVAL[$host]' 'HOST_PREVTIME[$host]'
    unset 'HOST_INFLIGHT[$host]' 'HOST_LASTSTATUS[$host]'
    rm -f "${RESULT_DIR}/${key}.done" "${RESULT_DIR}/${key}.tmp"
    save_hosts
}

set_settings() {
    local host="$1" iv="$2" ver="$3" oid="${4:-}"
    [[ -z "${HOST_INTERVAL[$host]+x}" ]] && return
    iv="$(sanitize_interval "$iv")"
    ver="$(sanitize_snmp_version "$ver")"
    HOST_INTERVAL["$host"]="$iv"
    HOST_COUNTDOWN["$host"]="$iv"
    HOST_SNMPVER["$host"]="$ver"
    if [[ "${HOST_TYPE[$host]:-$DEFAULT_TYPE}" == "snmp-oid" ]]; then
        oid="$(sanitize_oid "$oid" "${HOST_OID[$host]:-}")"
        HOST_OID["$host"]="$oid"
    fi
    save_hosts
    gui_set_interval "$host" "$iv"
    gui_set_snmpver "$host" "${HOST_TYPE[$host]:-$DEFAULT_TYPE}" "$ver"
    gui_set_oid "$host" "${HOST_OID[$host]:-}"
}

# ----------------------------------------------------------------------------
# 1-second tick: countdowns -> launch probes -> reap.
# ----------------------------------------------------------------------------
tick() {
    local host c
    for host in "${!HOST_COUNTDOWN[@]}"; do
        c="${HOST_COUNTDOWN[$host]}"; c=$(( c - 1 ))
        if (( c <= 0 )); then
            launch_probe "$host"
            HOST_COUNTDOWN["$host"]="${HOST_INTERVAL[$host]:-$DEFAULT_INTERVAL}"
        else
            HOST_COUNTDOWN["$host"]="$c"
        fi
    done
    reap_results
}

# ----------------------------------------------------------------------------
# Launch wish co-process
# ----------------------------------------------------------------------------
exec {WISH_IN}> >(wish 2>/dev/null)
WISH_PID=$!
tk_program >&"${WISH_IN}"

# 1-second ticker
trap 'tick' USR1
(
    while true; do sleep 1; kill -USR1 $$ 2>/dev/null || exit 0; done
) &
TICKER_PID=$!

# ----------------------------------------------------------------------------
# Main event loop (TAB-delimited events)
# ----------------------------------------------------------------------------
while true; do
    if IFS= read -r line < "${EVENT_FIFO}"; then
        # See load_hosts() note: swap tabs for \x1f before splitting so that
        # empty fields (e.g. oid for ping/printer ADD events) aren't
        # collapsed away by `read`, which would misalign later fields such
        # as the per-host SNMP version.
        line_us="${line//$'\t'/$'\x1f'}"
        IFS=$'\x1f' read -r cmd f1 f2 f3 f4 f5 f6 f7 <<< "$line_us"
        case "$cmd" in
            READY)
                load_hosts
                for h in "${!HOST_INTERVAL[@]}"; do launch_probe "$h"; done
                ;;
            ADD)
                # f1=host f2=interval f3=type f4=community f5=oid f6=conv f7=snmpver
                if add_host "$f1" "$f2" "$f3" "$f4" "$f5" "$f6" "$f7"; then
                    gui_ensure_row "$f1" "${HOST_TYPE[$f1]}" "${HOST_INTERVAL[$f1]}" "${HOST_SNMPVER[$f1]}" "${HOST_OID[$f1]:-}" ""
                    launch_probe "$f1"
                fi
                ;;
            SETSETTINGS) set_settings "$f1" "$f2" "$f3" "$f4" ;;
            REMOVE)      remove_host "$f1"; gui_drop_row "$f1" ;;
            PINGNOW)
                launch_probe "$f1"
                HOST_COUNTDOWN["$f1"]="${HOST_INTERVAL[$f1]:-$DEFAULT_INTERVAL}"
                ;;
            SHOWLOG)
                log_content="$(tail -n 200 "${EVENT_LOG}" 2>/dev/null)"
                [[ -z "$log_content" ]] && log_content="(no events logged yet)"
                gui_show_log "$log_content"
                ;;
            CLEARLOG)
                clear_log
                gui_show_log "(no events logged yet)"
                ;;
            QUIT) cleanup ;;
        esac
    fi
done
