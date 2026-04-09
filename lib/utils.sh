#!/bin/bash
# utils.sh - 基础工具函数

set -e

# 颜色输出
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# 错误处理
error_exit() {
    log_error "$1"
    exit 1
}

# 检查命令是否存在
check_command() {
    if ! command -v "$1" &> /dev/null; then
        error_exit "$1 命令未找到，请先安装"
    fi
}

# 检查Docker
check_docker() {
    check_command docker
    if ! docker info &> /dev/null; then
        error_exit "Docker 未运行或无权限访问"
    fi
}
