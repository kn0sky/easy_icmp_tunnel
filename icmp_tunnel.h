/**
 * ICMP 隧道协议 - 公共头文件
 *
 * 包含协议定义、常量和公共函数
 */

#ifndef ICMP_TUNNEL_H
#define ICMP_TUNNEL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/ip_icmp.h>
#include <netinet/ip.h>
#include <errno.h>

/* ============ 命令类型定义 ============ */
typedef enum {
    CMD_DATA  = 0,      // 普通数据
    CMD_HEART = 1,      // 心跳包
    CMD_CTRL  = 2,      // 控制命令
    CMD_TEXT  = 3       // 文本指令
} CMD_TYPE;

/* ============ 分片相关常量 ============ */
// MTU(1500) - IP头(20) - ICMP头(8) - 协议头(7) ≈ 1465，保守取 1400
#define MAX_PAYLOAD_SIZE    1400
#define RECV_BUF_SIZE       1500

/* ============ 日志宏 ============ */
#define LOG_INFO(fmt, ...)  printf("[+] " fmt "\n", ##__VA_ARGS__)
#define LOG_WARN(fmt, ...)  printf("[!] " fmt "\n", ##__VA_ARGS__)
#define LOG_ERROR(fmt, ...) fprintf(stderr, "[-] " fmt "\n", ##__VA_ARGS__)
#define LOG_DEBUG(fmt, ...) printf("[*] " fmt "\n", ##__VA_ARGS__)

/* ============ 协议头结构 ============ */
#pragma pack(push, 1)

/**
 * 隧道协议头（支持分片）
 *
 * 格式:
 * +----------+----------+----------+----------+-----------+
 * | cmd_type | seq_num  | total    | data_len | payload   |
 * | (1 byte) | (2 bytes)| (2 bytes)| (2 bytes)| (N bytes) |
 * +----------+----------+----------+----------+-----------+
 *
 * 总头部大小: 7 字节
 */
typedef struct selhdr_tag {
    uint8_t  cmd_type;      // 命令类型
    uint16_t seq_num;       // 当前分片序号 (从 0 开始)
    uint16_t total;         // 总分片数 (1 表示不分片)
    uint16_t data_len;      // 当前包 payload 长度
    uint8_t  data[];        // C99 柔性数组
} selhdr, *pselhdr;

#pragma pack(pop)

// 协议头大小（不含 data）
#define SELHDR_SIZE     sizeof(selhdr)

// 计算需要多少个分片
#define CALC_FRAGMENTS(total_len) \
    (((total_len) + MAX_PAYLOAD_SIZE - 1) / MAX_PAYLOAD_SIZE)

/* ============ 公共函数 ============ */

/**
 * 计算 ICMP 校验和（Internet Checksum 算法）
 */
static inline uint16_t calc_checksum(void* data, int len) {
    uint32_t sum = 0;
    uint16_t *p = (uint16_t*)data;

    while (len > 1) {
        sum += *p++;
        len -= 2;
    }

    if (len == 1) {
        uint16_t tmp = 0;
        *(uint8_t*)&tmp = *(uint8_t*)p;
        sum += tmp;
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return (uint16_t)(~sum);
}

/**
 * 创建 RAW socket
 * @return socket fd，失败返回 -1
 */
static inline int create_raw_socket(void) {
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sock < 0) {
        LOG_ERROR("创建 socket 失败: %s", strerror(errno));
        LOG_ERROR("请确保以 root 权限运行");
        return -1;
    }
    return sock;
}

/**
 * 获取命令类型的字符串描述
 */
static inline const char* cmd_type_str(uint8_t cmd) {
    switch (cmd) {
        case CMD_DATA:  return "DATA";
        case CMD_HEART: return "HEART";
        case CMD_CTRL:  return "CTRL";
        case CMD_TEXT:  return "TEXT";
        default:        return "UNKNOWN";
    }
}

/**
 * 打印十六进制数据
 */
static inline void hex_dump(const void* data, int len) {
    const uint8_t* p = (const uint8_t*)data;
    for (int i = 0; i < len; i++) {
        printf("%02X ", p[i]);
        if ((i + 1) % 16 == 0) printf("\n");
    }
    if (len % 16 != 0) printf("\n");
}

#endif // ICMP_TUNNEL_H
