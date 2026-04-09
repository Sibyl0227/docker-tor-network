#!/bin/bash
# crypto.sh - 目录权威密钥生成

# 生成单个目录权威的密钥
generate_dirauth_keys() {
    local num=$1
    local ip=$2
    local dir="tor-keys/dirauth${num}"
    
    echo "为dirauth${num}生成密钥 (IP: ${ip})..."
    
    rm -rf "${dir}"
    mkdir -p "${dir}/keys"
    
    # 步骤1: 生成 RSA 证书
    docker run --rm \
        --user root \
        --entrypoint /bin/sh \
        -v "$(pwd)/${dir}/keys:/var/lib/tor" \
        mytor3.16 \
        -c "
            cd /var/lib/tor
            printf '1234\n1234\n' | tor-gencert --create-identity-key
            printf '1234\n1234\n' | tor-gencert -a ${ip}:9030
        "
    
    # 步骤2: 生成 Ed25519 密钥
    cat > "${dir}/temp_torrc" << EOF
DataDirectory /var/lib/tor
Nickname dirauth${num}
Address ${ip}
ORPort 9001
DirPort 9030
ContactInfo test@test.com
AssumeReachable 1
ExitPolicy reject *:*
EOF
    
    docker run --rm \
        --user root \
        --entrypoint /bin/sh \
        -v "$(pwd)/${dir}:/var/lib/tor" \
        -v "$(pwd)/${dir}/temp_torrc:/etc/tor/torrc:ro" \
        mytor3.16 \
        -c '
            chown -R root:root /var/lib/tor
            chmod 700 /var/lib/tor /var/lib/tor/keys
            timeout 5 tor -f /etc/tor/torrc 2>&1 || true
        '
    
    # 步骤3: 修复权限
    sudo chown -R $(id -u):$(id -g) "${dir}" 2>/dev/null || true
    sudo chmod -R u+rwX "${dir}" 2>/dev/null || true
    
    # 步骤4: 检查并读取
    if [ ! -f "${dir}/fingerprint" ]; then
        echo "错误：fingerprint 未生成"
        return 1
    fi
    
    local identity_fp=$(cat "${dir}/fingerprint" | awk '{print $2}')
    local v3ident_fp=$(sed -n '3s/^fingerprint //p' "${dir}/keys/authority_certificate" | tr -d '\n ' | head -c 40)
    
    echo "生成成功: fp=${identity_fp}, v3ident=${v3ident_fp}"
    
    # 步骤5: 设置权限
    sudo chown -R 100:101 "${dir}"
    sudo chmod 700 "${dir}"
    sudo chmod 700 "${dir}/keys" 2>/dev/null || true
    if [[ -d "${dir}/keys" ]] && [[ -n "$(ls -A ${dir}/keys 2>/dev/null)" ]]; then
        sudo chmod 400 ${dir}/keys/* 2>/dev/null || true
    fi
    sudo chmod 444 "${dir}/fingerprint" 2>/dev/null || true
    sudo chmod 600 "${dir}/state" 2>/dev/null || true
    
    DIRAUTH_FP[$num]="$identity_fp"
    DIRAUTH_V3FP[$num]="$v3ident_fp"
    
    sudo rm -f "${dir}/temp_torrc" 2>/dev/null || rm -f "${dir}/temp_torrc" 2>/dev/null || true
    return 0
}

# 批量生成所有目录权威密钥
generate_all_dirauth_keys() {
    echo "生成目录权威密钥..."
    
    for i in $(seq 1 $DIRAUTH_NUM); do
        local ip=$(get_dirauth_ip $i)
        echo "dirauth${i} -> ${ip}"
        
        if ! generate_dirauth_keys $i "$ip"; then
            error_exit "dirauth${i}密钥生成失败"
        fi
    done
    
    # 验证
    echo "目录权威指纹验证："
    for i in $(seq 1 $DIRAUTH_NUM); do
        if [[ -z "${DIRAUTH_FP[$i]}" ]]; then
            error_exit "dirauth${i}指纹为空"
        fi
        echo "dirauth${i} ($(get_dirauth_ip $i)): ${DIRAUTH_FP[$i]}"
    done
}

# 生成DirAuthority配置行
generate_dirauth_lines() {
    local lines=""
    for i in $(seq 1 $DIRAUTH_NUM); do
        local ip=$(get_dirauth_ip $i)
        local fp="${DIRAUTH_FP[$i]}"
        local v3fp="${DIRAUTH_V3FP[$i]}"
        lines="${lines}DirAuthority dirauth${i} orport=9001 no-v2 v3ident=${v3fp} ${ip}:9030 ${fp}"$'\n'
    done
    echo "$lines"
}
