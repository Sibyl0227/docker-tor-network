#!/bin/bash
# config.sh - 配置解析和IP分配

# 默认配置
DEFAULT_DIRAUTH_NUM=3
DEFAULT_RELAY_NUM=6
DEFAULT_HSDIR_NUM=2
DEFAULT_HS_NUM=1
DEFAULT_CLIENT_NUM=1
DEFAULT_TIMING_MODE="burst"

# 攻击功能默认配置
DEFAULT_ATTACK_SCENARIO=""
DEFAULT_ATTACK_TARGET=""
DEFAULT_ATTACK_TARGET2=""
DEFAULT_ATTACK_DURATION=60

# 网络配置
NETWORK_BASE="10.10.0"
NETWORK_MASK="24"

# 运行时配置（全局变量）
DIRAUTH_NUM=$DEFAULT_DIRAUTH_NUM
RELAY_NUM=$DEFAULT_RELAY_NUM
HSDIR_NUM=$DEFAULT_HSDIR_NUM
HS_NUM=$DEFAULT_HS_NUM
CLIENT_NUM=$DEFAULT_CLIENT_NUM

# 攻击功能运行时配置
ATTACK_SCENARIO=$DEFAULT_ATTACK_SCENARIO
ATTACK_TARGET=$DEFAULT_ATTACK_TARGET
ATTACK_TARGET2=$DEFAULT_ATTACK_TARGET2
ATTACK_DURATION=$DEFAULT_ATTACK_DURATION
TIMING_MODE=$DEFAULT_TIMING_MODE

# IP范围数组
declare -A IP_RANGES
# 目录权威指纹存储
declare -A DIRAUTH_FP
declare -A DIRAUTH_V3FP

# 解析命令行参数
parse_args() {
    while [[ $# -gt 0 ]]; do
        case $1 in
            --dirauth) DIRAUTH_NUM="$2"; shift 2 ;;
            --relay) RELAY_NUM="$2"; shift 2 ;;
            --hsdir) HSDIR_NUM="$2"; shift 2 ;;
            --hs) HS_NUM="$2"; shift 2 ;;
            --client) CLIENT_NUM="$2"; shift 2 ;;
            --attack) ATTACK_SCENARIO="$2"; shift 2 ;;     
            --target) ATTACK_TARGET="$2"; shift 2 ;;
            --target2) ATTACK_TARGET2="$2"; shift 2 ;;         
            --duration) ATTACK_DURATION="$2"; shift 2 ;;
            --timing-mode) TIMING_MODE="$2"; shift 2 ;;     
            --help|-h) show_help; exit 0 ;;
            *) echo "未知参数: $1"; show_help; exit 1 ;;
        esac
    done
}

show_help() {
    cat << EOF
===========================================================
🧅 Tor Lab 网络靶场 - 部署与攻击演练工具

用法: $0 [选项]

===========================================================
网络部署选项:
    --dirauth N      目录权威数量 (默认: $DEFAULT_DIRAUTH_NUM)
    --relay N        中继数量 (默认: $DEFAULT_RELAY_NUM)
    --hsdir N        隐藏服务目录服务器数量 (默认: $DEFAULT_HSDIR_NUM)
    --hs N           隐藏服务数量 (默认: $DEFAULT_HS_NUM)
    --client N       客户端数量 (默认: $DEFAULT_CLIENT_NUM)

===========================================================
攻击演练选项:
    --attack TYPE    执行攻击场景:
                     - sniff:      出口中继流量嗅探 (需指定 --target)
                     - timing:     时序分析攻击 (需指定 --target2)
                     - controlscan: Control Port 未授权访问扫描
    --target NAME    攻击目标1容器名 (如: tor-exitrelay)
    --target2 NAME   攻击目标2容器名（用于时序攻击的对端监控, 默认:tor-hs1）
    --duration SEC   攻击持续时间秒数 (默认: $DEFAULT_ATTACK_DURATION )
    --timing-mode MODE  时序分析攻击模式: normal(匀速) 或 burst(突发) (默认: burst)

===========================================================
拓扑可视化:
    部署后自动在 http://localhost:8080/topology.html 生成实时拓扑图
    
    查看拓扑:
        firefox http://localhost:8080/topology.html
        
    刷新指纹数据 (容器启动后):
        ./lib/update-topology.sh
        
    功能特性:
        - 悬停可实时显示节点名称、IP 和 指纹信息
        - 支持层级/环形/物理布局切换
        - 包含标准链路示例

===========================================================
其他选项:
    --help, -h       显示此帮助信息

使用示例:

    # 部署默认网络（3+6+2+1+1）
    $0
    
    # 部署并启动自定义规模网络
    $0 --dirauth 4 --relay 4 --client 2 --hs 2 --hsdir 2
    
    # 执行流量嗅探攻击
    $0 --attack sniff --target tor-exitrelay --duration 60
    
    # 执行时序分析攻击
    $0 --attack timing --target2 tor-hs1 --duration 60
    
    # 执行 Control Port 未授权访问扫描
    $0 --attack controlscan --duration 60

===========================================================
注意事项:
    - 使用 --attack 时会跳过网络部署，直接执行攻击演练
    - 如需新建网络并立即攻击，请分两步执行脚本
    - 总IP数不能超过254（当前子网限制）
    - 目录权威建议至少3个以保证共识稳定
    
===========================================================
文件结构:
    tor.sh                   主入口脚本
    lib/
      ├── config.sh          配置解析
      ├── generator.sh       生成 docker-compose.yml 等配置
      ├── crypto.sh          目录权威密钥生成
      └── attack/
          ├── sniff.sh       出口中继流量嗅探攻击
          ├── timing.sh      时序分析攻击 
          └── controlscan.sh Control Port 未授权访问扫描
    web-dashboard/           拓扑可视化文件
    tor-keys/                目录权威密钥
    configs/                 Tor 配置文件
    evidence/                攻击演练证据目录

===========================================================

EOF
}

# 计算并分配IP范围
calculate_ip_ranges() {
    local dirauth_ips=$DIRAUTH_NUM
    local relay_ips=$RELAY_NUM
    local hsdir_ips=$HSDIR_NUM
    local hs_ips=$((HS_NUM * 2))
    local client_ips=$CLIENT_NUM
    
    local total_ips=$((dirauth_ips + relay_ips + hsdir_ips + hs_ips + client_ips))
    
    echo "网络规划：总计需要 $total_ips 个IP"
    
    if [[ $total_ips -gt 254 ]]; then
        error_exit "所需IP数量超过254，请减少组件数量"
    fi
    
    local current_ip=10
    
    IP_RANGES[dirauth_start]=$current_ip
    IP_RANGES[dirauth_end]=$((current_ip + dirauth_ips - 1))
    current_ip=$((current_ip + dirauth_ips))
    
    IP_RANGES[relay_start]=$current_ip
    IP_RANGES[relay_end]=$((current_ip + relay_ips - 1))
    current_ip=$((current_ip + relay_ips))
    
    IP_RANGES[hsdir_start]=$current_ip
    IP_RANGES[hsdir_end]=$((current_ip + hsdir_ips - 1))
    current_ip=$((current_ip + hsdir_ips))
    
    IP_RANGES[hs_start]=$current_ip
    IP_RANGES[hs_end]=$((current_ip + hs_ips - 1))
    current_ip=$((current_ip + hs_ips))
    
    IP_RANGES[client_start]=$current_ip
    IP_RANGES[client_end]=$((current_ip + client_ips - 1))
    
    echo "IP分配方案："
    echo "  - 目录权威: ${NETWORK_BASE}.${IP_RANGES[dirauth_start]} - ${NETWORK_BASE}.${IP_RANGES[dirauth_end]}"
    echo "  - 中继: ${NETWORK_BASE}.${IP_RANGES[relay_start]} - ${NETWORK_BASE}.${IP_RANGES[relay_end]}"
    echo "  - 隐藏服务目录服务器: ${NETWORK_BASE}.${IP_RANGES[hsdir_start]} - ${NETWORK_BASE}.${IP_RANGES[hsdir_end]}"
    echo "  - 隐藏服务器: ${NETWORK_BASE}.${IP_RANGES[hs_start]} - ${NETWORK_BASE}.${IP_RANGES[hs_end]}"
    echo "  - 客户端: ${NETWORK_BASE}.${IP_RANGES[client_start]} - ${NETWORK_BASE}.${IP_RANGES[client_end]}"
}

# IP获取函数
get_dirauth_ip() { echo "${NETWORK_BASE}.$((IP_RANGES[dirauth_start] + $1 - 1))"; }
get_relay_ip() { echo "${NETWORK_BASE}.$((IP_RANGES[relay_start] + $1 - 1))"; }
get_hsdir_ip() { echo "${NETWORK_BASE}.$((IP_RANGES[hsdir_start] + $1 - 1))"; }
get_hs_tor_ip() { echo "${NETWORK_BASE}.$((IP_RANGES[hs_start] + ($1 - 1) * 2))"; }
get_hs_web_ip() { echo "${NETWORK_BASE}.$((IP_RANGES[hs_start] + ($1 - 1) * 2 + 1))"; }
get_client_ip() { echo "${NETWORK_BASE}.$((IP_RANGES[client_start] + $1 - 1))"; }
