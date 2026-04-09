#!/bin/bash
# generator.sh - 生成docker-compose.yml等配置文件

# 生成docker-compose.yml
generate_docker_compose() {
    local output_file="docker-compose.yml"
    
    echo "生成 docker-compose.yml..."
    
    # 头部
    cat > "$output_file" << 'EOF'
version: '3.8'
EOF

    # Volume
    echo "volumes:" >> "$output_file"
    for i in $(seq 1 $RELAY_NUM); do
        echo "  relay${i}-data:" >> "$output_file"
    done
    for i in $(seq 1 $HSDIR_NUM); do
        echo "  hsdir${i}-data:" >> "$output_file"
    done
    for i in $(seq 1 $HS_NUM); do
        echo "  hs${i}-tor-data:" >> "$output_file"
    done
    for i in $(seq 1 $CLIENT_NUM); do
        echo "  client${i}-data:" >> "$output_file"
    done

    # Services
    echo "" >> "$output_file"
    echo "services:" >> "$output_file"

    # 目录权威
    for i in $(seq 1 $DIRAUTH_NUM); do
        local ip=$(get_dirauth_ip $i)
        echo "" >> "$output_file"
        echo "  dirauth${i}:" >> "$output_file"
        
        if [[ $i -eq 1 ]]; then
            echo "    &dirauth" >> "$output_file"
            echo "    image: mytor3.16" >> "$output_file"
            echo "    container_name: tor-dirauth${i}" >> "$output_file"
            echo "    networks:" >> "$output_file"
            echo "      tor-network:" >> "$output_file"
            echo "        ipv4_address: ${ip}" >> "$output_file"
            echo "    volumes:" >> "$output_file"
            echo "      - ./configs/dirauth/dirauth${i}.torrc:/etc/tor/torrc:ro" >> "$output_file"
            echo "      - ./tor-keys/dirauth${i}:/var/lib/tor" >> "$output_file"
            echo "    restart: unless-stopped" >> "$output_file"
        else
            echo "    <<: *dirauth" >> "$output_file"
            echo "    container_name: tor-dirauth${i}" >> "$output_file"
            echo "    networks:" >> "$output_file"
            echo "      tor-network:" >> "$output_file"
            echo "        ipv4_address: ${ip}" >> "$output_file"
            echo "    volumes:" >> "$output_file"
            echo "      - ./configs/dirauth/dirauth${i}.torrc:/etc/tor/torrc:ro" >> "$output_file"
            echo "      - ./tor-keys/dirauth${i}:/var/lib/tor" >> "$output_file"
        fi
    done

    # 中继
    for i in $(seq 1 $RELAY_NUM); do
        local ip=$(get_relay_ip $i)
        local container_name="tor-relay${i}"
        if [[ $i -eq $RELAY_NUM && $RELAY_NUM -gt 1 ]]; then
            container_name="tor-exitrelay"
        fi
        
        echo "" >> "$output_file"
        echo "  relay${i}:" >> "$output_file"
        
        if [[ $i -eq 1 ]]; then
            echo "    &relay" >> "$output_file"
            echo "    image: mytor3.16" >> "$output_file"
            echo "    container_name: ${container_name}" >> "$output_file"
            echo "    networks:" >> "$output_file"
            echo "      tor-network:" >> "$output_file"
            echo "        ipv4_address: ${ip}" >> "$output_file"
            echo "    volumes:" >> "$output_file"
            echo "      - ./configs/relay/relay${i}.torrc:/etc/tor/torrc:ro" >> "$output_file"
            echo "      - relay${i}-data:/var/lib/tor" >> "$output_file"
            echo "    user: \"100:101\"" >> "$output_file"
            echo "    depends_on:" >> "$output_file"
            for j in $(seq 1 $DIRAUTH_NUM); do
                echo "      - dirauth${j}" >> "$output_file"
            done
            echo "    restart: unless-stopped" >> "$output_file"
        else
            echo "    <<: *relay" >> "$output_file"
            echo "    container_name: ${container_name}" >> "$output_file"
            echo "    networks:" >> "$output_file"
            echo "      tor-network:" >> "$output_file"
            echo "        ipv4_address: ${ip}" >> "$output_file"
            echo "    volumes:" >> "$output_file"
            echo "      - ./configs/relay/relay${i}.torrc:/etc/tor/torrc:ro" >> "$output_file"
            echo "      - relay${i}-data:/var/lib/tor" >> "$output_file"
        fi
    done

    # HSDir
    for i in $(seq 1 $HSDIR_NUM); do
        local ip=$(get_hsdir_ip $i)
        echo "" >> "$output_file"
        echo "  hsdir${i}:" >> "$output_file"
        
        if [[ $i -eq 1 ]]; then
            echo "    &hsdir" >> "$output_file"
            echo "    image: mytor3.16" >> "$output_file"
            echo "    container_name: tor-hsdir${i}" >> "$output_file"
            echo "    networks:" >> "$output_file"
            echo "      tor-network:" >> "$output_file"
            echo "        ipv4_address: ${ip}" >> "$output_file"
            echo "    volumes:" >> "$output_file"
            echo "      - ./configs/hsdir/hsdir${i}.torrc:/etc/tor/torrc:ro" >> "$output_file"
            echo "      - hsdir${i}-data:/var/lib/tor" >> "$output_file"
            echo "    depends_on:" >> "$output_file"
            for j in $(seq 1 $DIRAUTH_NUM); do
                echo "      - dirauth${j}" >> "$output_file"
            done
            echo "    restart: unless-stopped" >> "$output_file"
        else
            echo "    <<: *hsdir" >> "$output_file"
            echo "    container_name: tor-hsdir${i}" >> "$output_file"
            echo "    networks:" >> "$output_file"
            echo "      tor-network:" >> "$output_file"
            echo "        ipv4_address: ${ip}" >> "$output_file"
            echo "    volumes:" >> "$output_file"
            echo "      - ./configs/hsdir/hsdir${i}.torrc:/etc/tor/torrc:ro" >> "$output_file"
            echo "      - hsdir${i}-data:/var/lib/tor" >> "$output_file"
        fi
    done

    # 隐藏服务
    for i in $(seq 1 $HS_NUM); do
        local tor_ip=$(get_hs_tor_ip $i)
        local web_ip=$(get_hs_web_ip $i)
        
        # Tor节点
        echo "" >> "$output_file"
        echo "  hs${i}-tor:" >> "$output_file"
        echo "    image: mytor3.16" >> "$output_file"
        echo "    container_name: tor-hs${i}" >> "$output_file"
        echo "    networks:" >> "$output_file"
        echo "      tor-network:" >> "$output_file"
        echo "        ipv4_address: ${tor_ip}" >> "$output_file"
        echo "    volumes:" >> "$output_file"
        echo "      - ./configs/hidden-service/hs${i}.torrc:/etc/tor/torrc:ro" >> "$output_file"
        echo "      - hs${i}-tor-data:/var/lib/tor" >> "$output_file"
        echo "    depends_on:" >> "$output_file"
        for j in $(seq 1 $RELAY_NUM); do
            if [[ $j -le $RELAY_NUM ]]; then
                echo "      - relay${j}" >> "$output_file"
            fi
        done
        echo "    restart: unless-stopped" >> "$output_file"
        
        # Web服务器
        echo "" >> "$output_file"
        echo "  hs${i}-web:" >> "$output_file"
        echo "    image: nginx:alpine" >> "$output_file"
        echo "    container_name: tor-hs${i}-web" >> "$output_file"
        echo "    networks:" >> "$output_file"
        echo "      tor-network:" >> "$output_file"
        echo "        ipv4_address: ${web_ip}" >> "$output_file"
        echo "    volumes:" >> "$output_file"
        echo "      - ./configs/hidden-service/nginx${i}.conf:/etc/nginx/nginx.conf:ro" >> "$output_file"
        echo "      - ./web-content/hs${i}:/usr/share/nginx/html:ro" >> "$output_file"
        echo "    restart: unless-stopped" >> "$output_file"
    done

    # 客户端
    for i in $(seq 1 $CLIENT_NUM); do
        local ip=$(get_client_ip $i)
        echo "" >> "$output_file"
        echo "  client${i}:" >> "$output_file"
        
        if [[ $i -eq 1 ]]; then
            echo "    &client" >> "$output_file"
            echo "    image: mytor3.16" >> "$output_file"
            echo "    container_name: tor-client${i}" >> "$output_file"
            echo "    networks:" >> "$output_file"
            echo "      tor-network:" >> "$output_file"
            echo "        ipv4_address: ${ip}" >> "$output_file"
            echo "    volumes:" >> "$output_file"
            echo "      - ./configs/client/client${i}.torrc:/etc/tor/torrc:ro" >> "$output_file"
            echo "      - client${i}-data:/var/lib/tor" >> "$output_file"
            echo "    ports:" >> "$output_file"
            echo "      - \"127.0.0.1:9050:9050\"" >> "$output_file"
            echo "    user: \"100:101\"" >> "$output_file"
            echo "    depends_on:" >> "$output_file"
            for j in $(seq 1 $RELAY_NUM); do
                echo "      - relay${j}" >> "$output_file"
            done
            echo "    tty: true" >> "$output_file"
            echo "    stdin_open: true" >> "$output_file"
            echo "    restart: unless-stopped" >> "$output_file"
        else
            echo "    <<: *client" >> "$output_file"
            echo "    container_name: tor-client${i}" >> "$output_file"
            echo "    networks:" >> "$output_file"
            echo "      tor-network:" >> "$output_file"
            echo "        ipv4_address: ${ip}" >> "$output_file"
            echo "    volumes:" >> "$output_file"
            echo "      - ./configs/client/client${i}.torrc:/etc/tor/torrc:ro" >> "$output_file"
            echo "      - client${i}-data:/var/lib/tor" >> "$output_file"
        fi
    done
    
    # 网络拓扑可视化Dashboard
    echo "" >> "$output_file"
    echo "  dashboard:" >> "$output_file"
    echo "    image: nginx:alpine" >> "$output_file"
    echo "    container_name: tor-dashboard" >> "$output_file"
    echo "    networks:" >> "$output_file"
    echo "      tor-network:" >> "$output_file"
    echo "        ipv4_address: ${NETWORK_BASE}.2" >> "$output_file"
    echo "    ports:" >> "$output_file"
    echo "      - \"8080:80\"" >> "$output_file"
    echo "    volumes:" >> "$output_file"
    echo "      - ./web-dashboard:/usr/share/nginx/html:ro" >> "$output_file"
    echo "    restart: unless-stopped" >> "$output_file"
    echo "    depends_on:" >> "$output_file"
    for i in $(seq 1 $DIRAUTH_NUM); do
        echo "      - dirauth${i}" >> "$output_file"
    done
    
    # 网络配置
    echo "" >> "$output_file"
    echo "networks:" >> "$output_file"
    echo "  tor-network:" >> "$output_file"
    echo "    driver: bridge" >> "$output_file"
    echo "    ipam:" >> "$output_file"
    echo "      config:" >> "$output_file"
    echo "        - subnet: ${NETWORK_BASE}.0/${NETWORK_MASK}" >> "$output_file"
    
    echo "docker-compose.yml 生成完成"
}

# 生成torrc配置文件
generate_torrc_configs() {
    local dirauth_lines="$1"
    
    echo "生成torrc配置文件..."
    
    # 客户端配置
    for i in $(seq 1 $CLIENT_NUM); do
        local ip=$(get_client_ip $i)
        cat > configs/client/client${i}.torrc << EOF
DataDirectory /var/lib/tor
SocksPort ${ip}:9050
UseDefaultFallbackDirs 0
ControlPort 127.0.0.1:9051
CookieAuthentication 1
TestingTorNetwork 1
Log notice file /var/log/tor/notice.log
Log info file /var/log/tor/info.log
Log debug file /var/log/tor/debug.log

${dirauth_lines}
EOF
    done

    # 目录权威配置
    for i in $(seq 1 $DIRAUTH_NUM); do
        local ip=$(get_dirauth_ip $i)
        cat > configs/dirauth/dirauth${i}.torrc << EOF
DataDirectory /var/lib/tor
AuthoritativeDirectory 1
V3AuthoritativeDirectory 1
Nickname dirauth${i}
Address ${ip}
ORPort 9001
DirPort 9030
ContactInfo 2947254792@qq.com
ControlPort 9051
CookieAuthentication 1
TestingTorNetwork 1
UseDefaultFallbackDirs 0
AssumeReachable 1
Log notice file /var/log/tor/notice.log
Log info file /var/log/tor/info.log
Log debug file /var/log/tor/debug.log

${dirauth_lines}
EOF
    done

    # 隐藏服务配置
    for i in $(seq 1 $HS_NUM); do
        local tor_ip=$(get_hs_tor_ip $i)
        cat > configs/hidden-service/hs${i}.torrc << EOF
DataDirectory /var/lib/tor
ORPort 9001
DirPort 9030
Address ${tor_ip}
ExitPolicy reject *:*
HiddenServiceDir /var/lib/tor/hidden_service
HiddenServicePort 80 hs${i}-web:80
HiddenServiceDirGroupReadable 1
ControlPort 9051
CookieAuthentication 1
TestingTorNetwork 1
Log notice file /var/log/tor/notice.log
Log info file /var/log/tor/info.log
Log debug file /var/log/tor/debug.log
AuthDirMaxServersPerAddr 0
AuthDirMaxServersPerAuthAddr 0

${dirauth_lines}
EOF
    done

    # HSDir配置
    for i in $(seq 1 $HSDIR_NUM); do
        local ip=$(get_hsdir_ip $i)
        cat > configs/hsdir/hsdir${i}.torrc << EOF
DataDirectory /var/lib/tor
Nickname hsdir${i}
Address ${ip}
SocksPort 0
ControlPort 0
ExitPolicy reject *:*
ContactInfo 2947254792@qq.com
TestingTorNetwork 1
ORPort 9001
DirPort 9030
AuthoritativeDirectory 0
VersioningAuthoritativeDirectory 0
CookieAuthentication 1
Log notice file /var/log/tor/notice.log
Log info file /var/log/tor/info.log
Log debug file /var/log/tor/debug.log

${dirauth_lines}
EOF
    done

    # 中继配置
    for i in $(seq 1 $RELAY_NUM); do
        local ip=$(get_relay_ip $i)
        local nickname="relay${i}"
        local exit_relay=""
        local exit_policy=""
        if [[ $i -eq $RELAY_NUM && $RELAY_NUM -gt 1 ]]; then
            nickname="exitrelay"
            exit_relay="ExitRelay 1"
            exit_policy="ExitPolicy accept 10.10.0.0/24:*,accept *:80,accept *:443,reject *:*"
        fi
        
        cat > configs/relay/relay${i}.torrc << EOF
DataDirectory /var/lib/tor
Nickname ${nickname}
Address ${ip}
ORPort 9001
ControlPort 9051
CookieAuthentication 1
TestingTorNetwork 1
ContactInfo 2947254792@qq.com
Log notice file /var/log/tor/notice.log
Log info file /var/log/tor/info.log
Log debug file /var/log/tor/debug.log
${exit_relay}
${exit_policy}

${dirauth_lines}
EOF
    done
}

# 生成Nginx配置和Web内容
generate_web_configs() {
    for i in $(seq 1 $HS_NUM); do
        # Nginx配置
        cat > configs/hidden-service/nginx${i}.conf << 'EOF'
worker_processes 1;
events {
    worker_connections 1024;
}
http {
    server {
        listen 80;
        root /usr/share/nginx/html;
        index index.html;
    }
}
EOF

        # Web内容
        mkdir -p web-content/hs${i}
        cat > web-content/hs${i}/index.html << EOF
<!DOCTYPE html>
<html>
<head>
    <title>Hidden Service ${i}</title>
</head>
<body>
    <h1>Welcome to Tor Hidden Service ${i}</h1>
    <p>This is hidden service instance ${i}.</p>
</body>
</html>
EOF
    done
}

# 生成Dockerfile
generate_dockerfile() {
    cat > Dockerfile << 'EOF'
FROM alpine:3.16
RUN sed -i 's/dl-cdn.alpinelinux.org/mirrors.ustc.edu.cn/g' /etc/apk/repositories && \
    apk add --no-cache tor curl netcat-openbsd iproute2 procps vim socat python3 tcpdump && \
    deluser tor 2>/dev/null || true && \
    addgroup -g 101 tor && \
    adduser -D -u 100 -G tor tor

RUN echo "TOR_UID=$(id -u tor)" > /etc/tor/userinfo && \
    echo "TOR_GID=$(id -g tor)" >> /etc/tor/userinfo

USER tor
EXPOSE 9001 9030 9050 9051
ENTRYPOINT ["tor"]
CMD ["-f", "/etc/tor/torrc"]
EOF
}

# 生成网络拓扑可视化页面
generate_topology_view() {
    echo "生成网络拓扑可视化..."
    mkdir -p web-dashboard lib
    
    # 颜色配置
    local color_dirauth="#ef4444"
    local color_relay="#3b82f6"
    local color_exit="#10b981"
    local color_hsdir="#f59e0b"
    local color_hs="#8b5cf6"
    local color_client="#ec4899"
    
    # 获取节点指纹
    get_node_fp() {
        local type="$1"
        local num="$2"
        local container_name="$3"
        

        if docker ps --format '{{.Names}}' 2>/dev/null | grep -q "^${container_name}$"; then
            local fp=$(docker exec ${container_name} cat /var/lib/tor/fingerprint 2>/dev/null | awk '{print $2}')
            if [[ -n "$fp" ]]; then
                echo "$fp"
                return 0
            fi
        fi
        
        local key_dir="tor-keys/${type}${num}"
        if [[ -f "${key_dir}/fingerprint" ]]; then
            cat "${key_dir}/fingerprint" | awk '{print $2}'
            return 0
        fi
        
        echo "[启动后自动生成]"
    }
    
    # 生成 JSON 数据文件
    generate_topology_json() {
        local nodes_json="["
        local edges_json="["
        
        # 1. 目录权威
        for i in $(seq 1 $DIRAUTH_NUM); do
            local ip=$(get_dirauth_ip $i)
            local fp="${DIRAUTH_FP[$i]:-未知}"
            nodes_json="${nodes_json}{\"id\":\"dirauth${i}\",\"label\":\"DirAuth${i}\",\"group\":\"dirauth\",\"title\":\"目录权威 DirAuth${i}\nIP: ${ip}\n指纹: ${fp}\"},"
            
            # DirAuth 间连接
            for j in $(seq 1 $DIRAUTH_NUM); do
                if [[ $i -lt $j ]]; then
                    edges_json="${edges_json}{\"from\":\"dirauth${i}\",\"to\":\"dirauth${j}\",\"color\":{\"color\":\"#94a3b8\"},\"dashes\":true},"
                fi
            done
        done
        
        # 2. 中继
        for i in $(seq 1 $RELAY_NUM); do
            local ip=$(get_relay_ip $i)
            local name="relay${i}"
            local group="relay"
            local label="Relay${i}"
            local role="普通中继 Relay${i}"
            local container="tor-relay${i}"
            
            if [[ $i -eq $RELAY_NUM && $RELAY_NUM -gt 1 ]]; then
                name="exitrelay"
                group="exit"
                label="ExitRelay"
                role="出口中继 ExitRelay"
                container="tor-exitrelay"
            elif [[ $i -eq 1 ]]; then
                role="入口中继 Relay${i} (Guard)"
            fi
            
            local fp=$(get_node_fp "relay" "${i}" "${container}")
            nodes_json="${nodes_json}{\"id\":\"${name}\",\"label\":\"${label}\",\"group\":\"${group}\",\"title\":\"${role}\nIP: ${ip}\n指纹: ${fp}\"},"
            
            # 连接
            edges_json="${edges_json}{\"from\":\"${name}\",\"to\":\"dirauth1\",\"color\":{\"color\":\"#cbd5e1\"}},"
 
        done
        
        # 3. HSDir
        for i in $(seq 1 $HSDIR_NUM); do
            local ip=$(get_hsdir_ip $i)
            local container="tor-hsdir${i}"
            local fp=$(get_node_fp "hsdir" "${i}" "${container}")
            nodes_json="${nodes_json}{\"id\":\"hsdir${i}\",\"label\":\"HSDir${i}\",\"group\":\"hsdir\",\"title\":\"隐藏服务目录 HSDir${i}\nIP: ${ip}\n指纹: ${fp}\"},"
            edges_json="${edges_json}{\"from\":\"hsdir${i}\",\"to\":\"dirauth1\",\"color\":{\"color\":\"#cbd5e1\"}},"
        done
        
        # 4. 隐藏服务
        for i in $(seq 1 $HS_NUM); do
            local tor_ip=$(get_hs_tor_ip $i)
            local web_ip=$(get_hs_web_ip $i)
            local container="tor-hs${i}"
            local fp=$(get_node_fp "hs" "${i}" "${container}")
            
            # Tor 节点
            nodes_json="${nodes_json}{\"id\":\"hs${i}\",\"label\":\"HS${i}\",\"group\":\"hs\",\"title\":\"隐藏服务 Tor节点 HS${i}\nTor IP: ${tor_ip}\n指纹: ${fp}\"},"
            # Web 后端
            nodes_json="${nodes_json}{\"id\":\"hs${i}web\",\"label\":\"HS${i}-Web\",\"group\":\"hs\",\"color\":\"#a78bfa\",\"title\":\"隐藏服务 Web后端 HS${i}\nWeb IP: ${web_ip}\n指纹: [不适用]\"},"
            
            if [[ $HSDIR_NUM -gt 0 ]]; then
                edges_json="${edges_json}{\"from\":\"hs${i}\",\"to\":\"hsdir1\",\"arrows\":\"to\",\"color\":{\"color\":\"#f59e0b\"},\"label\":\"publish\"},"
            fi
            edges_json="${edges_json}{\"from\":\"hs${i}\",\"to\":\"hs${i}web\",\"arrows\":\"to\",\"color\":{\"color\":\"#10b981\"},\"label\":\"80\"},"
        done
        
        # 5. 客户端
        for i in $(seq 1 $CLIENT_NUM); do
            local ip=$(get_client_ip $i)
            nodes_json="${nodes_json}{\"id\":\"client${i}\",\"label\":\"Client${i}\",\"group\":\"client\",\"title\":\"客户端 Client${i}\nIP: ${ip}\n指纹: [不适用]\"},"
            edges_json="${edges_json}{\"from\":\"client${i}\",\"to\":\"relay1\",\"arrows\":\"to\",\"color\":{\"color\":\"#ec4899\"},\"width\":2,\"label\":\"entry\"},"
        done
        
        if [[ $HS_NUM -gt 0 && $CLIENT_NUM -gt 0 && $RELAY_NUM -ge 3 ]]; then
            edges_json="${edges_json}{\"from\":\"client1\",\"to\":\"relay1\",\"arrows\":\"to\",\"color\":{\"color\":\"#e94560\"},\"width\":2,\"dashes\":true,\"label\":\"1.Guard\"},"
            edges_json="${edges_json}{\"from\":\"relay1\",\"to\":\"relay2\",\"arrows\":\"to\",\"color\":{\"color\":\"#e94560\"},\"width\":2,\"dashes\":true,\"label\":\"2.Middle\"},"
            edges_json="${edges_json}{\"from\":\"relay2\",\"to\":\"exitrelay\",\"arrows\":\"to\",\"color\":{\"color\":\"#e94560\"},\"width\":2,\"dashes\":true,\"label\":\"3.Exit\"},"
            edges_json="${edges_json}{\"from\":\"exitrelay\",\"to\":\"hs1\",\"arrows\":\"to\",\"color\":{\"color\":\"#e94560\"},\"width\":2,\"dashes\":true,\"label\":\"4.Rendezvous\"},"
            edges_json="${edges_json}{\"from\":\"hs1\",\"to\":\"hs1web\",\"arrows\":\"to\",\"color\":{\"color\":\"#e94560\"},\"width\":2,\"dashes\":true,\"label\":\"5.解密后\"},"
        fi
        
        nodes_json="${nodes_json%,}]"
        edges_json="${edges_json%,}]"
        
        echo "{\"nodes\":${nodes_json},\"edges\":${edges_json},\"generated\":\"$(date '+%Y-%m-%d %H:%M:%S')\"}"
    }
    
    # 生成初始 JSON 文件
    generate_topology_json > web-dashboard/topology-data.json
    echo "✓ 初始拓扑数据已生成: web-dashboard/topology-data.json"
    
    # 生成独立更新脚本（update-topology.sh）
    cat > lib/update-topology.sh << 'EOF'
#!/bin/bash
#===============================================================================
# update-topology.sh - 刷新拓扑图指纹数据
# 运行时机：容器启动后，想更新拓扑图显示真实指纹时
#===============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/.."

DATA_FILE="web-dashboard/topology-data.json"
TMP_FILE=$(mktemp)

echo "[*] 正在从运行中的 Tor 容器获取最新指纹..."
echo "    数据文件: ${DATA_FILE}"

if [[ ! -f "$DATA_FILE" ]]; then
    echo "[!] 错误: 找不到 ${DATA_FILE}"
    echo "    请先运行 ./tor.sh 进行首次部署"
    exit 1
fi

# 解析现有 JSON 并更新指纹字段
if ! command -v python3 &> /dev/null; then
    echo "[!] 错误: 需要 python3 来更新 JSON"
    exit 1
fi

python3 << PYTHON_SCRIPT
import json
import subprocess
import sys

def get_container_fingerprint(container):
    try:
        result = subprocess.run(
            ['docker', 'exec', container, 'cat', '/var/lib/tor/fingerprint'],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            parts = result.stdout.strip().split()
            return parts[1] if len(parts) > 1 else None
    except:
        pass
    return None

# 读取现有数据
with open('${DATA_FILE}', 'r') as f:
    data = json.load(f)

update_count = 0

# 遍历所有节点更新指纹
for node in data['nodes']:
    node_id = node['id']
    container_name = None
    
    if node_id.startswith('dirauth'):
        container_name = f"tor-{node_id}"
    elif node_id.startswith('relay') or node_id == 'exitrelay':
        if node_id == 'exitrelay':
            container_name = 'tor-exitrelay'
        else:
            container_name = f"tor-{node_id}"
    elif node_id.startswith('hsdir'):
        container_name = f"tor-{node_id}"
    elif node_id.startswith('hs') and not node_id.endswith('web'):
        container_name = f"tor-{node_id}"
    elif node_id.startswith('client'):
        container_name = f"tor-{node_id}"
    
    if container_name:
        fp = get_container_fingerprint(container_name)
        if fp:
            title_lines = node['title'].split('\n')
            if len(title_lines) >= 3 and title_lines[2].startswith('指纹:'):
                title_lines[2] = f"指纹: {fp}"
                node['title'] = '\n'.join(title_lines)
                update_count += 1
                print(f"  [+] {node_id}: {fp[:16]}...")

# 更新时间戳
data['generated'] = "$(date '+%Y-%m-%d %H:%M:%S')"
data['updated'] = True

# 写回文件
with open('${DATA_FILE}', 'w') as f:
    json.dump(data, f, indent=2)

print(f"\n[+] 完成: 更新了 {update_count} 个节点的指纹")
print(f"[+] 请刷新浏览器页面查看更新")
PYTHON_SCRIPT

rm -f "$TMP_FILE"
EOF
    chmod +x lib/update-topology.sh
    echo "✓ 独立更新脚本已生成: lib/update-topology.sh"
    echo "  使用方法: 容器启动后运行 ./lib/update-topology.sh"
    
    # 生成 HTML 页面
    cat > web-dashboard/topology.html << HTMLEOF
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>Tor Lab 网络拓扑 - 靶场可视化</title>
    <script src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script>
    <style>
        body { 
            margin: 0; 
            background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); 
            color: #e2e8f0; 
            font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
            overflow: hidden;
        }
        #header {
            position: fixed;
            top: 0;
            left: 0;
            right: 0;
            background: rgba(15, 23, 42, 0.95);
            backdrop-filter: blur(10px);
            padding: 12px 25px;
            border-bottom: 1px solid #334155;
            z-index: 1000;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        h1 { 
            margin: 0; 
            font-size: 18px; 
            font-weight: 600;
            background: linear-gradient(90deg, #60a5fa, #34d399);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        #stats {
            font-size: 12px;
            color: #94a3b8;
            display: flex;
            gap: 15px;
        }
        .stat-item span {
            color: #e2e8f0;
            font-weight: 600;
            margin-left: 4px;
        }
        #mynetwork { 
            width: 100vw; 
            height: 100vh; 
            margin-top: 55px;
        }
        .legend { 
            position: fixed; 
            bottom: 15px; 
            left: 15px; 
            background: rgba(15, 23, 42, 0.95);
            backdrop-filter: blur(10px);
            padding: 10px 12px;
            border-radius: 6px;
            border: 1px solid #334155;
            z-index: 1000;
            box-shadow: 0 4px 15px rgba(0, 0, 0, 0.3);
            font-size: 10px;
            max-width: 180px;
        }
        .legend h3 {
            margin: 0 0 6px 0;
            font-size: 10px;
            color: #94a3b8;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            border-bottom: 1px solid #334155;
            padding-bottom: 4px;
        }
        .legend-item { 
            display: flex; 
            align-items: center; 
            margin: 3px 0; 
            font-size: 10px;
            color: #cbd5e1;
            line-height: 1.2;
        }
        .dot { 
            display: inline-block; 
            width: 8px; 
            height: 8px; 
            border-radius: 50%; 
            margin-right: 6px;
            box-shadow: 0 0 3px currentColor;
        }
        .controls {
            position: fixed;
            bottom: 15px;
            right: 15px;
            background: rgba(15, 23, 42, 0.95);
            backdrop-filter: blur(10px);
            padding: 6px;
            border-radius: 6px;
            border: 1px solid #334155;
            z-index: 1000;
            display: flex;
            gap: 4px;
        }
        button {
            background: #334155;
            color: #e2e8f0;
            border: none;
            padding: 4px 10px;
            border-radius: 4px;
            cursor: pointer;
            font-size: 10px;
            transition: all 0.2s;
            white-space: nowrap;
        }
        button:hover {
            background: #475569;
        }
        button.primary {
            background: #3b82f6;
        }
        button.primary:hover {
            background: #2563eb;
        }
        #status-bar {
            position: fixed;
            top: 55px;
            right: 15px;
            background: rgba(15, 23, 42, 0.9);
            padding: 6px 12px;
            border-radius: 4px;
            font-size: 11px;
            color: #64748b;
            z-index: 999;
            border: 1px solid #334155;
        }
        .loading {
            position: fixed;
            top: 50%;
            left: 50%;
            transform: translate(-50%, -50%);
            font-size: 14px;
            color: #60a5fa;
            z-index: 9999;
        }
        .tooltip-hint {
            position: fixed;
            top: 55px;
            left: 50%;
            transform: translateX(-50%);
            background: rgba(245, 158, 11, 0.9);
            color: #000;
            padding: 6px 12px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 600;
            z-index: 1001;
            display: none;
        }
    </style>
</head>
<body>
    <div class="tooltip-hint" id="refresh-hint">请运行 ./update-topology.sh 获取真实指纹</div>
    
    <div id="header">
        <h1>🧅 Tor Lab 网络靶场拓扑</h1>
        <div id="stats">
            <div class="stat-item">目录权威<span>${DIRAUTH_NUM}</span></div>
            <div class="stat-item">中继<span>${RELAY_NUM}</span></div>
            <div class="stat-item">HSDir<span>${HSDIR_NUM}</span></div>
            <div class="stat-item">HS<span>${HS_NUM}</span></div>
            <div class="stat-item">客户端<span>${CLIENT_NUM}</span></div>
        </div>
    </div>

    <div id="status-bar">
        生成时间: <span id="gen-time">-</span> | 
        <span id="fp-status">检查指纹中...</span>
    </div>

    <div class="controls">
        <button onclick="refreshData()" class="primary" title="重新加载数据（如果已运行 update-topology.sh）">🔄 刷新数据</button>
        <button onclick="network.fit()">适应屏幕</button>
        <button onclick="layoutHierarchical()">层级布局</button>
        <button onclick="layoutCircular()">环形布局</button>
    </div>

    <div class="legend">
        <h3>节点图例</h3>
        <div class="legend-item"><span class="dot" style="background: ${color_dirauth};"></span>目录权威</div>
        <div class="legend-item"><span class="dot" style="background: ${color_relay};"></span>普通中继</div>
        <div class="legend-item"><span class="dot" style="background: ${color_exit};"></span>出口中继</div>
        <div class="legend-item"><span class="dot" style="background: ${color_hsdir};"></span>HS目录</div>
        <div class="legend-item"><span class="dot" style="background: ${color_hs};"></span>隐藏服务</div>
        <div class="legend-item"><span class="dot" style="background: ${color_client};"></span>客户端</div>
        <div style="margin-top:8px; padding-top:6px; border-top:1px solid #334155; color:#64748b; font-size:9px;">
            💡 悬停查看完整指纹
        </div>
    </div>

    <div class="loading" id="loading">正在加载网络拓扑...</div>
    <div id="mynetwork"></div>

    <script>
        let network = null;
        let nodesDataSet = null;
        let edgesDataSet = null;
        
        // 加载拓扑数据
        async function loadTopology() {
            try {
                const response = await fetch('topology-data.json?t=' + new Date().getTime());
                const data = await response.json();
                
                nodesDataSet = new vis.DataSet(data.nodes);
                edgesDataSet = new vis.DataSet(data.edges);
                
                const container = document.getElementById('mynetwork');
                const networkData = { nodes: nodesDataSet, edges: edgesDataSet };
                
                const options = {
                    nodes: {
                        shape: 'dot',
                        size: 22,
                        font: { size: 13, color: '#e2e8f0', face: 'Segoe UI', strokeWidth: 2, strokeColor: '#0f172a' },
                        borderWidth: 2,
                        borderWidthSelected: 3,
                        shadow: { enabled: true, color: 'rgba(0,0,0,0.5)', size: 8, x: 0, y: 0 }
                    },
                    groups: {
                        dirauth: { color: { background: '${color_dirauth}', border: '#b91c1c' }, size: 32 },
                        relay: { color: { background: '${color_relay}', border: '#1d4ed8' } },
                        exit: { color: { background: '${color_exit}', border: '#047857' }, size: 28 },
                        hsdir: { color: { background: '${color_hsdir}', border: '#b45309' } },
                        hs: { color: { background: '${color_hs}', border: '#6d28d9' } },
                        client: { color: { background: '${color_client}', border: '#be185d' }, shape: 'hexagon' }
                    },
                    edges: {
                        width: 1,
                        smooth: { type: 'continuous', roundness: 0.2 },
                        font: { size: 9, color: '#64748b', align: 'middle', background: '#0f172a' }
                    },
                    physics: {
                        enabled: true,
                        barnesHut: { gravitationalConstant: -8000, centralGravity: 0.3, springLength: 140, springConstant: 0.04, damping: 0.09 },
                        stabilization: { iterations: 150 }
                    },
                    interaction: {
                        hover: true,
                        tooltipDelay: 150,
                        hideEdgesOnDrag: true
                    }
                };
                
                network = new vis.Network(container, networkData, options);
                
                document.getElementById('gen-time').textContent = data.generated || '未知';
                
                const hasPlaceholder = data.nodes.some(n => n.title && n.title.includes('[启动后自动生成]'));
                const isUpdated = data.updated === true;
                
                if (hasPlaceholder && !isUpdated) {
                    document.getElementById('fp-status').innerHTML = '<span style="color:#f59e0b">⚠ 检测到占位符指纹</span>';
                    document.getElementById('fp-status').title = "请运行 ./update-topology.sh 获取真实指纹";
                    document.getElementById('refresh-hint').style.display = 'block';
                    setTimeout(() => document.getElementById('refresh-hint').style.display = 'none', 5000);
                } else if (isUpdated) {
                    document.getElementById('fp-status').innerHTML = '<span style="color:#10b981">✓ 已更新为真实指纹</span>';
                } else {
                    document.getElementById('fp-status').textContent = '指纹已加载';
                }
                
                network.once("stabilizationIterationsDone", function() {
                    document.getElementById('loading').style.display = 'none';
                    network.fit();
                });
                
            } catch (error) {
                console.error('加载拓扑数据失败:', error);
                document.getElementById('loading').textContent = '加载失败，请检查 topology-data.json 是否存在';
            }
        }
        
        // 刷新数据
        async function refreshData() {
            const btn = document.querySelector('button[onclick="refreshData()"]');
            const originalText = btn.textContent;
            btn.textContent = '⏳ 加载中...';
            btn.disabled = true;
            
            await loadTopology();
            
            btn.textContent = originalText;
            btn.disabled = false;
        }
        
        function layoutHierarchical() {
            network.setOptions({
                layout: {
                    hierarchical: {
                        enabled: true,
                        direction: 'LR',
                        sortMethod: 'directed',
                        levelSeparation: 180
                    }
                }
            });
        }
        
        function layoutCircular() {
            network.setOptions({ layout: { hierarchical: false } });
            const ids = nodesDataSet.getIds();
            const radius = 350;
            const center = { x: 0, y: 0 };
            const updates = [];
            
            ids.forEach((id, index) => {
                const angle = (2 * Math.PI * index) / ids.length;
                updates.push({
                    id: id,
                    x: center.x + radius * Math.cos(angle),
                    y: center.y + radius * Math.sin(angle)
                });
            });
            
            nodesDataSet.update(updates);
        }
        
        // 页面加载时自动加载
        window.onload = loadTopology;
    </script>
</body>
</html>
HTMLEOF

    echo ""
    echo "========================================"
    echo "✓ 网络拓扑系统部署完成！"
    echo "========================================"
    echo "访问地址: http://localhost:8080/topology.html"
    echo "访问命令: firefox http://localhost:8080/topology.html"
    echo ""
    echo "📋 使用流程："
    echo "1. 首次部署后，拓扑图悬停查看指纹时可能显示 [启动后自动生成]"
    echo "2. 此时启动容器: docker-compose up"
    echo "3. 运行刷新脚本: ./lib/update-topology.sh"
    echo "4. 点击页面上的 '🔄 刷新数据' 按钮查看真实指纹"
    echo "========================================"
}
