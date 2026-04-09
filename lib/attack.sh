#!/bin/bash
#===============================================================================
# attack.sh - 攻防演练场景模块（主入口）
#===============================================================================

# 基础配置
EVIDENCE_DIR="evidence"
CAPTURE_DURATION=60

# 获取脚本所在目录
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}"

# 导入各攻击模块
source "${LIB_DIR}/attack/sniff.sh"
source "${LIB_DIR}/attack/timing.sh"
source "${LIB_DIR}/attack/controlscan.sh"

# 初始化目录结构
init_evidence_dir() {
    mkdir -p "${EVIDENCE_DIR}/sniff/pcap" "${EVIDENCE_DIR}/sniff/logs" "${EVIDENCE_DIR}/sniff/reports"
    mkdir -p "${EVIDENCE_DIR}/timing/pcap/entry" "${EVIDENCE_DIR}/timing/pcap/exit"
    mkdir -p "${EVIDENCE_DIR}/timing/logs/timestamps/entry" "${EVIDENCE_DIR}/timing/logs/timestamps/exit"
    mkdir -p "${EVIDENCE_DIR}/timing/logs/analysis"
    mkdir -p "${EVIDENCE_DIR}/timing/reports"
    mkdir -p "${EVIDENCE_DIR}/control/logs/scan" "${EVIDENCE_DIR}/control/logs/intel" "${EVIDENCE_DIR}/control/reports"
}

# ==================== 主入口 ====================
run_attack() {
    local scenario="${1:-${ATTACK_SCENARIO}}"
    [[ -z "$scenario" ]] && { echo "用法: --attack sniff|timing|controlscan [选项]"; exit 1; }
    
    init_evidence_dir
    
    case "$scenario" in
        sniff) attack_sniff ;;
        timing) attack_timing "${ATTACK_TARGET}" "${ATTACK_TARGET2}" "${ATTACK_DURATION}" ;;
        controlscan) attack_controlscan "${ATTACK_TARGET}" "${ATTACK_DURATION}" ;;
        *) echo "未知场景: $scenario (可用: sniff, timing, controlscan)"; exit 1 ;;
    esac
}
