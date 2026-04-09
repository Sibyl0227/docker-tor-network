#!/bin/bash
#===============================================================================
# Tor 靶场环境部署脚本 - 主入口
#===============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/lib"

source "${LIB_DIR}/utils.sh"
source "${LIB_DIR}/config.sh"
source "${LIB_DIR}/crypto.sh"
source "${LIB_DIR}/generator.sh"
source "${LIB_DIR}/attack.sh"

main() {
    parse_args "$@"
    
    if [[ -n "${ATTACK_SCENARIO}" ]]; then
        echo "=========================================="
        echo "🎯 进入攻击演练模式"
        echo "场景: ${ATTACK_SCENARIO}"
        echo "=========================================="
        run_attack "${ATTACK_SCENARIO}" "${ATTACK_TARGET}" "${ATTACK_DURATION:-60}"
        exit 0
    fi
    
    echo "开始设置Tor靶场环境..."
    
    check_docker
    
    mkdir -p configs/dirauth configs/relay configs/hsdir configs/hidden-service configs/client
    mkdir -p web-content
    
    calculate_ip_ranges
    
    for i in $(seq 1 $DIRAUTH_NUM); do
        mkdir -p "tor-keys/dirauth${i}"
    done
    
    generate_dockerfile
    
    echo "检查tor镜像..."
    if ! docker image inspect mytor3.16 >/dev/null 2>&1; then
        error_exit "tor镜像不存在，请先运行: docker build -t mytor3.16 ."
    fi
    
    generate_all_dirauth_keys
    
    local dirauth_lines=$(generate_dirauth_lines)
    echo "生成的DirAuthority配置："
    echo "$dirauth_lines"
    
    generate_docker_compose
    generate_torrc_configs "$dirauth_lines"
    generate_web_configs
    
    echo ""
    echo "Tor靶场环境设置完成！"
    echo "配置摘要：目录权威=$DIRAUTH_NUM, 中继=$RELAY_NUM, 隐藏服务目录服务器=$HSDIR_NUM, 隐藏服务器=$HS_NUM, 客户端=$CLIENT_NUM"
    echo ""
    echo "启动命令：docker-compose up"
    echo "查看脚本使用说明：$0 --help"
    echo ""
    echo "查看容器状态：docker-compose ps"
    generate_topology_view

}

main "$@"
