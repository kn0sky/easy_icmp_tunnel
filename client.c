/**
 * ICMP 隧道客户端（公网端）
 *
 * 工作模式：
 * 1. 监听来自内网 server 的心跳包 (Echo Request)
 * 2. 通过 Echo Reply 向 server 下发命令
 * 3. 从后续心跳中接收命令执行结果
 *
 * 需要 root 权限运行
 */

#include "icmp_tunnel.h"
#include <signal.h>

static volatile int g_running = 1;

// 待发送的命令队列（简化版，只保存一条）
static uint8_t g_pending_cmd_type = CMD_HEART;
static uint8_t g_pending_cmd_data[MAX_PAYLOAD_SIZE] = {0};
static int g_pending_cmd_len = 0;

void signal_handler(int sig) {
    (void)sig;
    g_running = 0;
    printf("\n");
    LOG_INFO("收到退出信号...");
}

/* ============ 客户端函数 ============ */

/**
 * 发送 Echo Reply（携带命令）
 * 
 * @return 0 on success, -1 on error
 */
int send_reply(int sock, struct in_addr dest_ip, uint16_t id, uint16_t seq,
               uint8_t cmd_type, const void* data, int data_len) {
    // 验证 data_len 在有效范围内 (0 到 MAX_PAYLOAD_SIZE)
    // 防止负数或超大值导致缓冲区溢出
    if (data_len < 0 || data_len > MAX_PAYLOAD_SIZE) {
        LOG_ERROR("Invalid data_len: %d (must be 0-%d)", data_len, MAX_PAYLOAD_SIZE);
        return -1;
    }
    
    // 确定实际要发送的数据长度（如果 data 为 NULL 或 data_len 为 0，则不发送数据）
    int payload_len = (data && data_len > 0) ? data_len : 0;
    int total_len = sizeof(struct icmphdr) + SELHDR_SIZE + payload_len;

    char *packet = (char*)calloc(1, total_len);
    if (!packet) {
        LOG_ERROR("calloc 失败");
        return -1;
    }

    // ICMP 头 - Echo Reply
    struct icmphdr *icmp = (struct icmphdr *)packet;
    icmp->type = ICMP_ECHOREPLY;
    icmp->code = 0;
    icmp->un.echo.id = id;      // 保持与请求相同
    icmp->un.echo.sequence = seq;

    // 隧道协议头
    selhdr *hdr = (selhdr*)(packet + sizeof(struct icmphdr));
    hdr->cmd_type = cmd_type;
    hdr->seq_num = 0;
    hdr->total = 1;
    hdr->data_len = (uint16_t)payload_len;

    if (payload_len > 0) {
        memcpy(hdr->data, data, payload_len);
    }

    // 校验和
    icmp->checksum = calc_checksum(packet, total_len);

    // 目标地址
    struct sockaddr_in dest = {
        .sin_family = AF_INET,
        .sin_addr = dest_ip
    };

    if (sendto(sock, packet, total_len, 0,
               (struct sockaddr *)&dest, sizeof(dest)) < 0) {
        LOG_ERROR("sendto 失败: %s", strerror(errno));
        free(packet);
        return -1;
    }

    free(packet);
    return 0;
}

/**
 * 接收心跳包 (Echo Request)
 * 
 * 返回值说明：
 * @return >0: 成功接收到的 payload 数据长度
 *          0: 超时或无效包（不是错误）
 *         -1: 系统错误（errno 已设置）
 *         -2: 普通 ICMP 包（非隧道包）
 */
int recv_heartbeat(int sock, struct in_addr* out_src, uint16_t* out_id,
                   uint16_t* out_seq, uint8_t* out_cmd_type,
                   uint8_t* out_data, int max_len) {
    char recv_buf[RECV_BUF_SIZE];

    struct sockaddr_in from;
    socklen_t from_len = sizeof(from);

    int recv_len = recvfrom(sock, recv_buf, sizeof(recv_buf), 0,
                            (struct sockaddr *)&from, &from_len);
    if (recv_len < 0) {
        if (errno == EINTR) {
            return 0;  // 被信号中断，不是错误
        }
        return -1;  // 系统错误
    }

    // 安全检查 1：验证包含完整 IP 头（最小 20 字节）
    if (recv_len < (int)sizeof(struct iphdr)) {
        return 0;  // 包太短，忽略
    }

    // 解析 IP 头
    struct iphdr *ip = (struct iphdr *)recv_buf;
    int ip_hdr_len = ip->ihl * 4;

    // 安全检查 2：验证 IP 头长度合法（20-60 字节，且不超过接收长度）
    // 防止恶意 ip->ihl 值导致越界访问
    if (ip_hdr_len < 20 || ip_hdr_len > recv_len) {
        return 0;  // IP 头长度无效，忽略
    }

    // 获取源 IP 地址
    out_src->s_addr = ip->saddr;

    // 解析 ICMP 头
    struct icmphdr *icmp = (struct icmphdr *)(recv_buf + ip_hdr_len);

    // 只处理 Echo Request 类型
    if (icmp->type != ICMP_ECHO) {
        return 0;
    }

    // 提取 ICMP ID 和序列号
    *out_id = icmp->un.echo.id;
    *out_seq = icmp->un.echo.sequence;

    // 计算 payload 起始位置（IP 头 + ICMP 头之后）
    int payload_offset = ip_hdr_len + sizeof(struct icmphdr);
    
    // 安全检查 3：验证 payload 偏移量不超过接收长度
    if (payload_offset > recv_len) {
        return 0;  // 偏移量无效，忽略
    }
    
    int payload_len = recv_len - payload_offset;

    // 安全检查 4：验证 payload 包含完整的隧道协议头
    if (payload_len < (int)SELHDR_SIZE) {
        return -2;  // 普通 ping，不是隧道包
    }

    // 解析隧道协议头
    selhdr *hdr = (selhdr*)(recv_buf + payload_offset);
    *out_cmd_type = hdr->cmd_type;

    int data_len = hdr->data_len;
    
    // 安全检查 5：验证 data_len 不超过可用空间和输出缓冲区
    // 防止 memcpy 缓冲区溢出
    int available_space = payload_len - SELHDR_SIZE;
    if (data_len > available_space || data_len > max_len) {
        return 0;  // data_len 无效，忽略
    }
    
    // 复制数据到输出缓冲区
    if (data_len > 0) {
        memcpy(out_data, hdr->data, data_len);
    }

    return data_len;
}

/**
 * 设置待发送的命令
 */
void set_pending_command(uint8_t cmd_type, const void* data, int len) {
    g_pending_cmd_type = cmd_type;
    if (data && len > 0) {
        if (len > MAX_PAYLOAD_SIZE) len = MAX_PAYLOAD_SIZE;
        memcpy(g_pending_cmd_data, data, len);
        g_pending_cmd_len = len;
    } else {
        g_pending_cmd_len = 0;
    }
}

/**
 * 交互式命令输入（非阻塞检查）
 * 
 * @return 1: 命令已加入队列
 *         0: 无输入或输入为空
 */
int check_user_input(void) {
    fd_set fds;
    struct timeval tv = { .tv_sec = 0, .tv_usec = 0 };

    FD_ZERO(&fds);
    FD_SET(STDIN_FILENO, &fds);

    // 非阻塞检查标准输入是否有数据
    if (select(STDIN_FILENO + 1, &fds, NULL, NULL, &tv) > 0) {
        char line[1024];
        if (fgets(line, sizeof(line), stdin)) {
            // 去掉末尾的换行符
            size_t len = strlen(line);
            if (len > 0 && line[len-1] == '\n') {
                line[len-1] = '\0';
                len--;
            }

            // 只处理非空命令
            if (len > 0) {
                set_pending_command(CMD_TEXT, line, len);
                LOG_INFO("命令已加入队列: \"%s\"", line);
                return 1;
            }
        }
    }
    return 0;
}

void print_usage(const char* prog) {
    printf("ICMP 隧道客户端（公网端）\n\n");
    printf("Usage: %s\n\n", prog);
    printf("启动后等待内网 server 连接，然后可以输入命令发送给 server。\n");
    printf("输入命令后按回车，命令将在下次收到心跳时发送。\n");
}

/* ============ 主函数 ============ */

int main(int argc, char *argv[]) {
    if (argc > 1 && strcmp(argv[1], "-h") == 0) {
        print_usage(argv[0]);
        return 0;
    }

    // 信号处理
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    LOG_INFO("=== ICMP 隧道客户端 (公网端) ===");
    LOG_INFO("等待内网 server 心跳连接...");
    LOG_INFO("连接后可输入命令发送给 server");
    LOG_INFO("按 Ctrl+C 退出");
    printf("\n");

    int sock = create_raw_socket();
    if (sock < 0) {
        return 1;
    }
    LOG_INFO("RAW socket 创建成功 (fd=%d)", sock);

    // 设置接收超时（用于检查用户输入）
    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct in_addr server_ip = {0};
    int connected = 0;

    while (g_running) {
        // 检查用户输入
        check_user_input();

        // 接收心跳
        struct in_addr src_ip;
        uint16_t pkt_id, pkt_seq;
        uint8_t recv_cmd_type = 0;
        uint8_t recv_data[MAX_PAYLOAD_SIZE] = {0};

        int recv_len = recv_heartbeat(sock, &src_ip, &pkt_id, &pkt_seq,
                                      &recv_cmd_type, recv_data, sizeof(recv_data));

        if (recv_len < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                LOG_ERROR("接收出错: %s", strerror(errno));
            }
            continue;
        }

        if (recv_len == 0 && recv_cmd_type == 0) {
            continue;  // 超时或非隧道包
        }

        // 收到心跳
        if (!connected || src_ip.s_addr != server_ip.s_addr) {
            server_ip = src_ip;
            connected = 1;
            LOG_INFO("=== Server 已连接: %s ===", inet_ntoa(server_ip));
            printf("\n> ");
            fflush(stdout);
        }

        // 显示心跳信息
        if (recv_cmd_type == CMD_HEART) {
            LOG_DEBUG("收到心跳 [seq=%u] from %s",
                      ntohs(pkt_seq), inet_ntoa(src_ip));
        } else {
            // 收到命令执行结果
            LOG_INFO("收到结果: cmd=%s, len=%d",
                     cmd_type_str(recv_cmd_type), recv_len);
            if (recv_len > 0) {
                LOG_INFO("内容: %.*s", recv_len, recv_data);
            }
            printf("\n> ");
            fflush(stdout);
        }

        // 发送 Reply
        // 如果有待发送命令，发送命令；否则发送空心跳
        uint8_t send_type;
        void* send_data;
        int send_len;

        if (g_pending_cmd_len > 0) {
            // 有命令要发送
            send_type = g_pending_cmd_type;
            send_data = g_pending_cmd_data;
            send_len = g_pending_cmd_len;
            LOG_DEBUG("准备发送命令: %.*s (g_pending_cmd_len=%d)", 
                      send_len, (char*)send_data, g_pending_cmd_len);
        } else {
            // 没有命令，发送空心跳（不回显数据，避免循环）
            send_type = CMD_HEART;
            send_data = NULL;
            send_len = 0;
        }

        int send_result = send_reply(sock, src_ip, pkt_id, pkt_seq,
                                      send_type, send_data, send_len);
        LOG_DEBUG("send_reply 返回: %d", send_result);
        
        if (send_result == 0) {
            if (g_pending_cmd_len > 0) {
                LOG_DEBUG("命令已发送: %.*s", send_len, (char*)send_data);
                // 清空已发送的命令
                g_pending_cmd_len = 0;
                LOG_DEBUG("命令已清空，g_pending_cmd_len=%d", g_pending_cmd_len);
            }
        } else {
            if (g_pending_cmd_len > 0) {
                LOG_WARN("命令发送失败，将在下次重试");
            }
        }
    }

    close(sock);
    LOG_INFO("客户端已退出");
    return 0;
}
