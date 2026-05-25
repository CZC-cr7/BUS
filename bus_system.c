/*
 * ============================================================
 *   公交车智能换乘系统 v1.0  [VS2026 / MSVC 兼容版]
 *   数据结构：邻接表图 + BFS最少换乘 + 链表乘客管理
 *   编译器：Visual Studio 2022/2025/2026 (MSVC)
 * ============================================================
 */

/* ---- VS兼容：必须放在所有include之前，抑制C4996安全警告 ---- */
#define _CRT_SECURE_NO_WARNINGS
#define _WINSOCK_DEPRECATED_NO_WARNINGS

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ============================================================
 *  常量定义（系统全局参数）
 * ============================================================ */
#define MAX_STATIONS    100         /* 站点最大数量上限 */
#define MAX_LINES       20          /* 公交线路最大数量上限 */
#define MAX_NAME        64          /* 名称字符串最大长度 */
#define MAX_PWD         32          /* 密码明文最大长度 */
#define ENC_BUF_SIZE    ((MAX_PWD) * 2 + 8)   /* 密码加密后缓冲区长度（十六进制编码） */
#define MAX_USERS       200         /* 用户账号最大容量 */
#define MAX_PASSENGERS  200         /* 乘客最大容量 */
#define MAX_LINE_STOPS  50          /* 单条线路最大站点数 */
#define FARE_PER_STOP   2.0f        /* 每站票价（含始末站） */
#define SENIOR_AGE      60          /* 老年人年龄判定阈值 */
#define STUDENT_MAX_AGE 22          /* 学生年龄判定阈值 */
#define SENIOR_DISCOUNT 0.5f        /* 老年卡折扣率（五折） */
#define STUDENT_DISCOUNT 0.7f       /* 学生卡折扣率（七折） */

#define DATA_FILE       "bus_data.dat"  /* 数据持久化文件名 */

/* ============================================================
 *  密码加密模块（XOR + 十六进制编码）
 *  功能：对用户密码进行可逆加密存储，避免明文落盘
 *  解决原版XOR产生\0导致strlen截断的问题
 * ============================================================ */
static void encrypt_pwd(const char *plain, char *cipher)   /* plain:明文密码, cipher:输出密文缓冲区 */
{
    int len;            /* 明文密码长度 */
    int i;              /* 循环计数器 */
    unsigned char key;  /* 加密密钥（动态演化） */

    len = (int)strlen(plain);        /* 获取明文长度 */
    key = (unsigned char)0x5A;        /* 初始固定密钥 */
    for (i = 0; i < len; i++) {
        unsigned char enc;           /* 单字节加密中间结果 */
        enc = (unsigned char)plain[i] ^ key;     /* XOR异或加密 */
        key = enc ^ (unsigned char)0x33;          /* 密钥动态演化（防模式攻击） */
        /* 转为两位大写十六进制字符存入密文缓冲区 */
        sprintf(cipher + i * 2, "%02X", enc);
    }
    cipher[len * 2] = '\0';          /* 字符串末尾补空终止符 */
}

static void decrypt_pwd(const char *cipher, char *plain)  /* cipher:密文, plain:输出明文缓冲区 */
{
    int len;            /* 密文解码后实际字节数 */
    int i;              /* 循环计数器 */
    unsigned char key;  /* 解密密钥（与加密同步演化） */
    char tmp[4];        /* 临时存放两个hex字符用于转换 */

    len = (int)(strlen(cipher) / 2);  /* 十六进制→字节，长度减半 */
    key = (unsigned char)0x5A;
    for (i = 0; i < len; i++) {
        unsigned int val;             /* hex转数字的中间变量 */
        unsigned char enc;            /* 解密后的原始字节 */
        tmp[0] = cipher[i * 2];      /* 取高四位hex字符 */
        tmp[1] = cipher[i * 2 + 1];  /* 取低四位hex字符 */
        tmp[2] = '\0';
        sscanf(tmp, "%02X", &val);    /* hex字符串→整数 */
        enc = (unsigned char)val;
        plain[i] = (char)((enc ^ key));  /* XOR解密还原 */
        key = enc ^ (unsigned char)0x33;  /* 同步演化密钥 */
    }
    plain[len] = '\0';               /* 补终止符 */
}

/* ============================================================
 *  用户结构体（登录账号）
 * ============================================================ */
typedef enum { ROLE_ADMIN = 0, ROLE_PASSENGER = 1 } UserRole;  /* 用户角色枚举：管理员/普通乘客 */

typedef struct {
    int      uid;                    /* 用户唯一编号（自增ID） */
    char     username[MAX_NAME];     /* 登录用户名 */
    char     enc_pwd[ENC_BUF_SIZE];  /* 加密后的密码（十六进制存储） */
    UserRole role;                   /* 用户角色（管理员or乘客） */
    int      active;                 /* 账号状态：1=有效启用, 0=已禁用 */
} User;

static User   g_users[MAX_USERS];    /* 全局用户数组（静态内存） */
static int    g_user_count = 0;      /* 当前注册用户总数 */
static int    g_uid_counter = 1000;  /* 用户ID自增计数器（从1000起） */
static int    g_cur_uid = -1;        /* 当前登录用户的UID（-1表示未登录） */
static UserRole g_cur_role = ROLE_PASSENGER;  /* 当前登录用户的角色 */

/* ============================================================
 *  公交卡结构体 & 乘客信息（链表节点）
 * ============================================================ */
typedef enum { CARD_NORMAL = 0, CARD_STUDENT = 1, CARD_SENIOR = 2 } CardType;     /* 卡类型：普通卡/学生卡/老人卡 */
typedef enum { CARD_ACTIVE = 0, CARD_LOST = 1 } CardStatus;                        /* 卡状态：正常使用/已挂失 */

typedef struct Passenger {
    int          pid;                /* 乘客唯一编号（自增ID） */
    int          uid;                /* 所属用户账号UID（关联用户表） */
    char         name[MAX_NAME];     /* 乘客真实姓名 */
    int          age;                /* 乘客年龄（用于判断卡类型和优惠） */
    CardType     card_type;          /* 卡类型（根据年龄自动判定或手动设置） */
    CardStatus   card_status;        /* 卡状态：正常 or 已挂失 */
    double       balance;            /* 卡内余额（单位：元） */
    struct Passenger *next;          /* 链表下一节点指针 */
} Passenger;

static Passenger *g_passenger_head = NULL;  /* 乘客链表头指针 */
static int        g_pid_counter = 2000;     /* 乘客ID自增计数器（从2000起） */

/* ============================================================
 *  交通网络图结构（邻接表实现）
 *  用途：存储站点间的连接关系，支持BFS路径搜索
 * ============================================================ */
typedef struct EdgeNode {
    int          to_station;         /* 邻接的目标站点ID（边的终点） */
    int          line_id;            /* 该边所属的公交线路ID（用于判断换乘） */
    struct EdgeNode *next;           /* 下一条边指针（链表串联） */
} EdgeNode;                          /* 边结点：表示一条有向连接 */

typedef struct {
    int  station_id;                 /* 站点唯一编号 */
    char station_name[MAX_NAME];     /* 站点名称（如"火车站"、"中心广场"） */
    int  active;                     /* 站点状态：1=正常运营, 0=已删除(软删除) */
    EdgeNode *head;                  /* 邻接边链表头指针 */
} StationNode;                       /* 站点结点（图的顶点） */

typedef struct {
    int  line_id;                    /* 线路唯一编号 */
    char line_name[MAX_NAME];        /* 线路名称（如"1路"、"地铁1号线"） */
    int  stops[MAX_LINE_STOPS];      /* 该线路经过的所有站点ID数组（有序） */
    int  stop_count;                 /* 实际站点数量 */
    int  active;                     /* 线路状态：1=正常运营, 0=已停运 */
} BusLine;                           /* 公交线路信息 */

static StationNode g_stations[MAX_STATIONS];  /* 全局站点数组（邻接表顶点集合） */
static int         g_station_count = 0;        /* 当前有效站点总数 */
static int         g_sid_counter   = 1;        /* 站点ID自增计数器（从1起） */

static BusLine     g_lines[MAX_LINES];         /* 全局线路数组 */
static int         g_line_count = 0;           /* 当前有效线路总数 */
static int         g_lid_counter = 100;        /* 线路ID自增计数器（从100起） */

/* ============================================================
 *  工具函数集（清屏、暂停、输入安全处理）
 * ============================================================ */
static void clear_screen(void)
{
#ifdef _WIN32
    system("cls");           /* Windows下执行清屏命令 */
#else
    system("clear");         /* Linux/Mac下执行清屏命令 */
#endif
}

static void pause_enter(void)
{
    int c;                   /* 存储getchar()返回值 */
    printf("\n  按 Enter 键继续...");
    do {
        c = getchar();       /* 逐个读取输入字符直到遇到换行或文件结束 */
    } while (c != '\n' && c != EOF);
}

static void flush_input(void)
{
    int c;                   /* 用于丢弃输入缓冲区中残留字符 */
    do {
        c = getchar();       /* 循环读取直到清空行缓冲区（防止后续scanf读到脏数据） */
    } while (c != '\n' && c != EOF);
}

static int safe_int(void)    /* 安全读取整数（带错误检测和输入清理） */
{
    int v;                   /* 返回值：读取到的整数，失败返回-1 */
    v = 0;
    if (scanf("%d", &v) != 1) {  /* 尝试读取整数，失败说明输入不是数字 */
        flush_input();
        return -1;
    }
    flush_input();           /* 清除行尾残留的换行符等 */
    return v;
}

static double safe_double(void)  /* 安全读取浮点数（带错误检测和输入清理） */
{
    double v;                /* 返回值：读取到的浮点数，失败返回-1.0 */
    v = 0.0;
    if (scanf("%lf", &v) != 1) {
        flush_input();
        return -1.0;
    }
    flush_input();
    return v;
}

static void safe_str(char *buf, int size)  /* 安全读取字符串（自动去除尾部换行符） */
{
    int len;                 /* 字符串实际长度 */
    if (fgets(buf, size, stdin)) {  /* fgets读取一行，含换行符 */
        len = (int)strlen(buf);
        if (len > 0 && buf[len - 1] == '\n') {  /* 将尾部的\n替换为\0 */
            buf[len - 1] = '\0';
        }
    }
}

/* ============================================================
 *  ASCII 界面装饰（分隔线、标题栏、Banner横幅）
 * ============================================================ */
static void print_banner(void)  /* 打印程序顶部大标题Banner */
{
    printf("\n");
    printf("  +==================================================+\n");
    printf("  |          公交车智能换乘系统   v1.0                |\n");
    printf("  |        Bus Smart Transfer System                   |\n");
    printf("  +==================================================+\n\n");
}

static void print_line(void)    /* 打印一条水平分隔线 */
{
    printf("  ----------------------------------------------------\n");
}

static void print_title(const char *title)  /* 打印居中标题框 */
{
    int len;               /* 标题文字长度 */
    int pad;               /* 左侧填充空格数 */
    int total;             /* 框的总宽度 */

    len   = (int)strlen(title);
    total = 52;
    pad   = (total - len) / 2;  /* 居中计算左边距 */
    printf("\n  +--------------------------------------------------+\n");
    printf("  |%*s%s%*s|\n", pad + 1, "", title,
           total - pad - len + 1, "");  /* 左右对称留白 */
    printf("  +--------------------------------------------------+\n\n");
}

/* ============================================================
 *  站点查找工具函数
 * ============================================================ */
static int find_station_by_id(int id)   /* 根据站点ID在全局数组中查找索引 */
{
    int i;                  /* 数组遍历索引 */
    for (i = 0; i < g_station_count; i++) {
        if (g_stations[i].station_id == id && g_stations[i].active) {
            return i;       /* 匹配成功返回数组下标 */
        }
    }
    return -1;              /* 未找到返回-1 */
}

static int find_station_by_name(const char *name)  /* 根据站点名称查找数组索引 */
{
    int i;                  /* 数组遍历索引 */
    for (i = 0; i < g_station_count; i++) {
        if (g_stations[i].active &&
            strcmp(g_stations[i].station_name, name) == 0) {
            return i;
        }
    }
    return -1;
}

static int find_line_by_id(int id)   /* 根据线路ID在全局数组中查找索引 */
{
    int i;                  /* 数组遍历索引 */
    for (i = 0; i < g_line_count; i++) {
        if (g_lines[i].line_id == id && g_lines[i].active) {
            return i;
        }
    }
    return -1;
}

/* 向邻接表中添加一条有向边（from_idx是数组索引，to_sid是站点ID） */
static void graph_add_edge(int from_idx, int to_sid, int line_id)
{
    EdgeNode *e;            /* 新建的边结点 */

    e = (EdgeNode *)malloc(sizeof(EdgeNode));
    if (!e) {
        return;             /* 内存分配失败则直接返回 */
    }
    e->to_station = to_sid;  /* 边指向的目标站点 */
    e->line_id    = line_id; /* 边所属公交线路 */
    e->next       = g_stations[from_idx].head;  /* 头插法插入链表 */
    g_stations[from_idx].head = e;
}

/* 移除某条线路相关的所有邻接边（删线路时调用） */
static void graph_remove_line_edges(int line_id)
{
    int i;                  /* 站点数组遍历索引 */

    for (i = 0; i < g_station_count; i++) {
        EdgeNode *prev;     /* 前驱指针（用于链表删除操作） */
        EdgeNode *cur;      /* 当前遍历的边结点 */
        prev = NULL;
        cur  = g_stations[i].head;
        while (cur) {
            if (cur->line_id == line_id) {  /* 找到属于该线路的边 → 删除 */
                EdgeNode *tmp;              /* 暂存要释放的结点 */
                if (prev) {
                    prev->next = cur->next; /* 中间节点删除 */
                } else {
                    g_stations[i].head = cur->next;  /* 头结点删除 */
                }
                tmp = cur;
                cur = cur->next;
                free(tmp);             /* 释放被移除的边结点 */
            } else {
                prev = cur;            /* 不是目标边 → 继续向后遍历 */
                cur  = cur->next;
            }
        }
    }
}

/* ============================================================
 *  【管理端】站点管理 — 增、删、改、查 四个功能
 * ============================================================ */

/* 新增站点（向站点数组追加一个新顶点） */
static void admin_add_station(void)
{
    int idx;                /* 新站点在数组中的下标位置 */
    char name[MAX_NAME];    /* 用户输入的新站点名称 */

    if (g_station_count >= MAX_STATIONS) {
        printf("  [!] 站点数量已达上限！\n");
        return;
    }
    printf("  请输入新站点名称: ");
    safe_str(name, MAX_NAME);
    if (strlen(name) == 0) {
        printf("  [!] 名称不能为空！\n");
        return;
    }
    if (find_station_by_name(name) >= 0) {
        printf("  [!] 站点【%s】已存在，不能重复添加\n", name);
        return;
    }
    idx = g_station_count++;                     /* 占用下一个空闲位置 */
    g_stations[idx].station_id = g_sid_counter++; /* 分配自增ID */
    strncpy(g_stations[idx].station_name, name, MAX_NAME - 1);
    g_stations[idx].station_name[MAX_NAME - 1] = '\0';  /* 手动补终止符（VS兼容） */
    g_stations[idx].active = 1;                  /* 标记为正常运营 */
    g_stations[idx].head   = NULL;                /* 初始化邻接表为空 */
    printf("  [*] 站点【%s】添加成功，编号=%d\n",
           g_stations[idx].station_name, g_stations[idx].station_id);
}

/* 删除站点（软删除+清理邻接表边） */
static void admin_del_station(void)
{
    int sid;                /* 用户输入的要删除的站点ID */
    int idx;                /* 站点在数组中的索引 */
    int i, j;               /* 循环变量：i遍历线路，j遍历线路内的站点 */
    EdgeNode *cur;          /* 用于遍历和释放邻接表边 */

    printf("  请输入要删除的站点编号: ");
    sid = safe_int();
    idx = find_station_by_id(sid);
    if (idx < 0) {
        printf("  [!] 该站点不存在！\n");
        return;
    }

    /* 检查该站点是否被某条线路引用（有引用则禁止删除） */
    for (i = 0; i < g_line_count; i++) {
        if (!g_lines[i].active) continue;
        for (j = 0; j < g_lines[i].stop_count; j++) {
            if (g_lines[i].stops[j] == sid) {
                printf("  [!] 该站点正被线路【%s】使用，请先删除该线路！\n",
                       g_lines[i].line_name);
                return;
            }
        }
    }

    g_stations[idx].active = 0;  /* 软删除：标记为不可用 */

    /* 释放该站点的所有邻接边（防内存泄漏） */
    cur = g_stations[idx].head;
    while (cur) {
        EdgeNode *tmp;       /* 暂存待释放的边结点 */
        tmp = cur;
        cur = cur->next;
        free(tmp);
    }
    g_stations[idx].head = NULL;
    printf("  [*] 站点【%s】已删除\n", g_stations[idx].station_name);
}

/* 修改站点名称 */
static void admin_mod_station(void)
{
    int sid;                /* 要修改的站点ID */
    int idx;                /* 站点在数组中的索引 */
    char name[MAX_NAME];    /* 用户输入的新名称 */

    printf("  请输入要修改的站点编号: ");
    sid = safe_int();
    idx = find_station_by_id(sid);
    if (idx < 0) {
        printf("  [!] 该站点不存在！\n");
        return;
    }
    printf("  请输入新的站点名称: ");
    safe_str(name, MAX_NAME);
    if (strlen(name) == 0) {
        printf("  [!] 名称不能为空！\n");
        return;
    }
    strncpy(g_stations[idx].station_name, name, MAX_NAME - 1);
    g_stations[idx].station_name[MAX_NAME - 1] = '\0';
    printf("  [*] 站点名称更新完成\n");
}

/* 显示所有站点列表（含关联线路信息） */
static void admin_list_stations(void)
{
    int found;              /* 是否找到有效站点的标志位 */
    int i, l, j;            /* 循环变量：i=站点, l=线路, j=线路内站点 */
    char lines_str[128];    /* 拼接该站点途经的所有线路名称 */

    printf("\n  %-6s  %-20s  %s\n", "编号", "站点名称", "途经线路");
    print_line();
    found = 0;
    for (i = 0; i < g_station_count; i++) {
        if (!g_stations[i].active) continue;
        found++;

        /* 收集该站点被哪些线路经过 */
        memset(lines_str, 0, sizeof(lines_str));
        for (l = 0; l < g_line_count; l++) {
            if (!g_lines[l].active) continue;
            for (j = 0; j < g_lines[l].stop_count; j++) {
                if (g_lines[l].stops[j] == g_stations[i].station_id) {
                    if (strlen(lines_str) > 0) {
                        strcat(lines_str, ",");  /* 多条线路用逗号分隔 */
                    }
                    strncat(lines_str, g_lines[l].line_name,
                            sizeof(lines_str) - strlen(lines_str) - 1);
                    break;  /* 一条线路只记录一次 */
                }
            }
        }
        printf("  %-6d  %-20s  线路:[%s]\n",
               g_stations[i].station_id,
               g_stations[i].station_name,
               strlen(lines_str) ? lines_str : "无");
    }
    if (!found) {
        printf("  （暂无站点数据）\n");
    }
}

/* ============================================================
 *  【管理端】线路管理 — 增、删、改、查
 * ============================================================ */

/* 新建公交线路（交互式输入站点序列并构建邻接表） */
static void admin_add_line(void)
{
    int idx;                /* 新线路在数组中的下标 */
    char name[MAX_NAME];    /* 用户输入的线路名称 */
    int sc;                 /* 最终站点总数 */
    int lid;                /* 新分配的线路ID */
    int j;                  /* 循环变量（构建邻接表用） */

    if (g_line_count >= MAX_LINES) {
        printf("  [!] 线路数量已达上限！\n");
        return;
    }
    printf("  请输入线路名称（例如：1路、地铁1号线）: ");
    safe_str(name, MAX_NAME);
    if (strlen(name) == 0) {
        printf("  [!] 名称不能为空！\n");
        return;
    }

    printf("  逐一输入途经站点名称，输入 q 结束:\n");
    idx = g_line_count;                      /* 使用当前空闲位置 */
    g_lines[idx].stop_count = 0;             /* 初始化站点数为0 */
    g_lines[idx].line_id  = g_lid_counter++; /* 分配自增ID */
    strncpy(g_lines[idx].line_name, name, MAX_NAME - 1);
    g_lines[idx].line_name[MAX_NAME - 1] = '\0';
    g_lines[idx].active = 1;                 /* 标记为运营中 */

    /* 循环收集站点名称 */
    while (g_lines[idx].stop_count < MAX_LINE_STOPS) {
        char sname[MAX_NAME];   /* 用户输入的单个站点名 */
        int sidx;               /* 该站点在站点数组中的索引 */
        int sid;                /* 该站点的唯一ID */
        int dup;                /* 重复标记：该站点是否已在当前线路中出现 */
        int k;                  /* 内层循环变量 */

        printf("    第%d个站点: ", g_lines[idx].stop_count + 1);
        safe_str(sname, MAX_NAME);
        if (strcmp(sname, "q") == 0) break;  /* 输入q则结束录入 */

        sidx = find_station_by_name(sname);
        if (sidx < 0) {
            printf("    [!] 站点『%s』不存在，请先添加该站点！\n", sname);
            continue;
        }
        sid = g_stations[sidx].station_id;

        /* 检查是否在同一线路中重复添加 */
        dup = 0;
        for (k = 0; k < g_lines[idx].stop_count; k++) {
            if (g_lines[idx].stops[k] == sid) {
                dup = 1;
                break;
            }
        }
        if (dup) {
            printf("    [!] 重复站点，已跳过\n");
            continue;
        }
        g_lines[idx].stops[g_lines[idx].stop_count++] = sid;  /* 加入线路站点列表 */
        printf("    已添加: %s (编号=%d)\n", sname, sid);
    }

    if (g_lines[idx].stop_count < 2) {
        printf("  [!] 一条线路至少需要2个站点，创建取消！\n");
        g_lines[idx].active = 0;  /* 标记为无效 */
        return;
    }

    /* 构建邻接表（相邻站点间建立双向边） */
    sc  = g_lines[idx].stop_count;  /* 站点总数 */
    lid = g_lines[idx].line_id;    /* 本线路ID */
    for (j = 0; j < sc - 1; j++) {
        int a, b;                   /* 相邻两站的数组索引 */
        a = find_station_by_id(g_lines[idx].stops[j]);
        b = find_station_by_id(g_lines[idx].stops[j + 1]);
        if (a >= 0 && b >= 0) {
            graph_add_edge(a, g_lines[idx].stops[j + 1], lid);  /* 正向边 */
            graph_add_edge(b, g_lines[idx].stops[j],   lid);    /* 反向边 */
        }
    }
    g_line_count++;
    printf("  [*] 线路【%s】创建完成，共%d个站点\n", name, sc);
}

/* 删除线路（同时清理邻接表中相关边） */
static void admin_del_line(void)
{
    int lid;                /* 用户输入的要删除的线路ID */
    int idx;                /* 线路在数组中的索引 */

    printf("  请输入要删除的线路编号: ");
    lid = safe_int();
    idx = find_line_by_id(lid);
    if (idx < 0) {
        printf("  [!] 该线路不存在！\n");
        return;
    }
    graph_remove_line_edges(lid);  /* 清理该线路在邻接表中的所有边 */
    g_lines[idx].active = 0;      /* 软删除标记 */
    printf("  [*] 线路【%s】已删除\n", g_lines[idx].line_name);
}

/* 修改线路名称 */
static void admin_mod_line(void)
{
    int lid;                /* 要修改的线路ID */
    int idx;                /* 线路在数组中的索引 */
    char name[MAX_NAME];    /* 用户新输入的线路名称 */

    printf("  请输入要修改的线路编号: ");
    lid = safe_int();
    idx = find_line_by_id(lid);
    if (idx < 0) {
        printf("  [!] 该线路不存在！\n");
        return;
    }
    printf("  请输入新的线路名称: ");
    safe_str(name, MAX_NAME);
    if (strlen(name) == 0) {
        printf("  [!] 名称不能为空！\n");
        return;
    }
    strncpy(g_lines[idx].line_name, name, MAX_NAME - 1);
    g_lines[idx].line_name[MAX_NAME - 1] = '\0';
    printf("  [*] 线路名称更新完成\n");
}

/* 显示所有线路及各线路的站点序列 */
static void admin_list_lines(void)
{
    int found;              /* 是否找到有效线路的标志 */
    int i, j;               /* 循环变量：i=线路, j=站点 */
    int sidx;               /* 站点的数组索引（用于查名称） */

    printf("\n  %-6s  %-16s  %s\n", "编号", "线路名称", "途经站点");
    print_line();
    found = 0;
    for (i = 0; i < g_line_count; i++) {
        if (!g_lines[i].active) continue;
        found++;
        printf("  %-6d  %-16s  ",
               g_lines[i].line_id, g_lines[i].line_name);

        /* 依次打印该线路的每个站点名称，用 -> 连接 */
        for (j = 0; j < g_lines[i].stop_count; j++) {
            sidx = find_station_by_id(g_lines[i].stops[j]);
            if (sidx >= 0) {
                printf("%s", g_stations[sidx].station_name);
            } else {
                printf("(已删除)");
            }
            if (j < g_lines[i].stop_count - 1) {
                printf(" → ");
            }
        }
        printf("\n");
    }
    if (!found) {
        printf("  （暂无线路数据）\n");
    }
}

/* ============================================================
 *  BFS 最少换乘路径算法（核心算法）
 *
 *  算法思路：
 *    将搜索状态建模为 (当前站点ID, 当前乘坐线路ID) 二元组
 *    同一条线上连续行驶不算换乘；只有换了不同线路时 transfer + 1
 *    使用普通队列BFS，按换乘次数逐层扩展，保证找到的是最优解
 *
 *  为什么用邻接表而不用二维矩阵？
 *    邻接表只存储实际存在的边，空间复杂度O(V+E)，支持100+站点不爆内存
 *    二维邻接矩阵需要 O(V²)，100个站点就是10000个大小的数组
 * ============================================================ */
typedef struct {
    int station_id;         /* BFS状态中的当前位置（站点ID） */
    int line_id;            /* 当前正在乘坐的线路ID（-1=尚未上车） */
} BFSState;                 /* BFS搜索状态（二元组） */

typedef struct QNode {
    BFSState   state;       /* 当前搜索状态（站点+线路） */
    int        transfers;   /* 已经发生的换乘次数 */
    int        stop_count;  /* 已经过的站点总数（含起点） */
    int        path[MAX_STATIONS * 2];   /* 记录完整路径上的每个站点ID */
    int        path_len;    /* path数组中实际存储的元素个数 */
    int        lines[MAX_STATIONS * 2];  /* 记录每一步对应的线路ID */
    struct QNode *next;     /* 队列下一节点的指针 */
} QNode;                    /* BFS队列节点（携带完整路径信息） */

typedef struct {
    QNode *front, *rear;    /* 队列头尾指针 */
} Queue;                    /* BFS专用队列（链表实现） */

/* 入队操作：将一个新状态加入队列尾部 */
static void q_push(Queue *q, BFSState st, int tr, int sc,
                   int *path, int plen, int *lns)
{
    QNode *node;            /* 新创建的队列节点 */
    node = (QNode *)malloc(sizeof(QNode));
    if (!node) return;      /* 内存不足则放弃入队 */
    node->state      = st;
    node->transfers  = tr;          /* 携带的换乘次数 */
    node->stop_count = sc;          /* 携带的经过站点数 */
    node->path_len   = plen;        /* 携带的路径长度 */
    memcpy(node->path,  path,  (size_t)(plen * sizeof(int)));   /* 复制路径数据 */
    memcpy(node->lines, lns,    (size_t)(plen * sizeof(int)));   /* 复制线路数据 */
    node->next = NULL;
    if (!q->rear) {
        q->front = q->rear = node;  /* 空队列：头尾都指向新节点 */
    } else {
        q->rear->next = node;       /* 非空队列：挂到队尾 */
        q->rear = node;
    }
}

/* 出队操作：从队列头部取出一个节点 */
static QNode* q_pop(Queue *q)
{
    QNode *node;            /* 取出的节点 */
    if (!q->front) return NULL;  /* 空队列返回NULL */
    node = q->front;
    q->front = q->front->next;   /* 头指针后移 */
    if (!q->front) q->rear = NULL;  /* 如果出队后变空了，尾也置空 */
    return node;
}

/* BFS主查询函数：找出从src到dst的最少换乘路线 */
static void bfs_query(int src_id, int dst_id)  /* src:起点站ID, dst:终点站ID */
{
    int src_idx, dst_idx;     /* 起点和终点在站点数组中的索引 */
    int visited[MAX_STATIONS][MAX_LINES + 1];  /* 访问标记数组（防重复搜索） */
    Queue bfsq;               /* BFS搜索队列 */
    int init_path[1];         /* 初始路径（只包含起点） */
    int init_lns[1];          /* 初始线路数组（-1表示未上车） */
    BFSState init;            /* 初始搜索状态 */
    QNode *best;              /* 最优解节点指针（最终保留的那个） */
    QNode *cur;               /* 当前从队列取出的节点 */
    int freed_in_loop;        /* 标志位：cur是否已在边循环内部被释放（防double-free） */

    src_idx = find_station_by_id(src_id);
    dst_idx = find_station_by_id(dst_id);
    if (src_idx < 0 || dst_idx < 0) {
        printf("  [!] 站点未找到！\n");
        return;
    }
    if (src_id == dst_id) {
        printf("  [!] 起点和终点相同，无需查询！\n");
        return;
    }

    /*
     * visited[站点数组索引][线路数组索引]:
     *   记录到达该（站点，线路）组合时的最小换乘次数
     *   如果再次到达同一组合且换乘次数>=已有值，则剪枝跳过
     *   最后一列(MAX_LINES)用于存储"尚未上车"(-1)的状态
     */
    memset(visited, 0x3F, sizeof(visited));  /* 初始化为一个较大值(0x3F3F3F3F) */

    bfsq.front = NULL;       /* 初始化空队列 */
    bfsq.rear  = NULL;
    init_path[0]  = src_id;  /* 初始路径只有起点 */
    init_lns[0]   = -1;      /* 起步时尚未上车 */
    init.station_id = src_id;
    init.line_id   = -1;
    q_push(&bfsq, init, 0, 1, init_path, 1, init_lns);  /* 起点入队 */
    visited[src_idx][MAX_LINES] = 0;   /* 标记起点"未上车"状态的访问值 */

    best = NULL;             /* 还没找到任何可行解 */

    /* ===== BFS主循环：不断从队列取出节点进行扩展 ===== */
    while (bfsq.front) {
        cur = q_pop(&bfsq);

        /* 到达终点 → 更新最优解 */
        if (cur->state.station_id == dst_id) {
            if (!best ||                                    /* 还没有解 或... */
                cur->transfers < best->transfers ||         /* ...换乘更少 或... */
                (cur->transfers == best->transfers &&
                 cur->stop_count < best->stop_count)) {     /* ...换乘相同但站点更少 */
                if (best) free(best);   /* 释放之前次优的解 */
                best = cur;            /* 保留当前更优解 */
                /* 注意：best现在指向cur，此处不能free(cur)！ */
                continue;
            } else {
                free(cur);            /* 当前解不如已有的优，直接扔掉 */
                continue;
            }
        }

        /* 剪枝优化：当前换乘次数已经超过已知最优解 → 直接放弃 */
        if (best && cur->transfers > best->transfers) {
            free(cur);
            continue;
        }

        /* ===== 遍历当前站点所有邻接边，生成下一步状态 ===== */
        {
            int cidx;             /* 当前站点在数组中的索引 */
            EdgeNode *e;          /* 边遍历指针 */
            cidx = find_station_by_id(cur->state.station_id);
            if (cidx < 0) {
                free(cur);        /* 竑点异常 → 丢弃 */
                continue;
            }

            freed_in_loop = 0;    /* 重置标志：本轮还没释放cur */
            e = g_stations[cidx].head;
            while (e) {
                int nxt_sid;          /* 邻接边的目标站点ID */
                int nxt_lid;          /* 目标边所属的线路ID */
                int nxt_lidx;         /* 目标线路在线路数组中的索引 */
                int new_tr;           /* 新状态的累计换乘次数 */
                int nxt_idx;          /* 目标站点在数组中的索引 */
                int vkey;             /* visited数组的第二维索引（线路索引） */
                int new_path[MAX_STATIONS * 2];  /* 构建新路径的临时数组 */
                int new_lns[MAX_STATIONS * 2];   /* 构建新线路信息的临时数组 */
                BFSState ns;          /* 新生成的BFS状态 */

                nxt_sid  = e->to_station;   /* 取出邻接边的信息 */
                nxt_lid  = e->line_id;
                nxt_lidx = find_line_by_id(nxt_lid);
                if (nxt_lidx < 0) {
                    e = e->next;       /* 线路无效 → 跳过这条边 */
                    continue;
                }

                /* 计算换乘次数：
                 *   第一次上车(line_id==-1) → 不算换乘，new_tr=0
                 *   继续坐同一线路       → 不算换乘，new_tr不变
                 *   换了不同的线路       → new_tr++ */
                new_tr = cur->transfers;
                if (cur->state.line_id != -1 &&
                    cur->state.line_id != nxt_lid) {
                    new_tr++;          /* 换乘+1 */
                } else if (cur->state.line_id == -1) {
                    new_tr = 0;        /* 首次上车不算换乘 */
                }

                nxt_idx = find_station_by_id(nxt_sid);
                if (nxt_idx < 0) {
                    e = e->next;       /* 目标站点无效 → 跳过 */
                    continue;
                }

                vkey = nxt_lidx;       /* 用线路索引作为visited第二维key */
                if (visited[nxt_idx][vkey] <= new_tr) {
                    e = e->next;       /* 之前已用更少/相等换乘到过这里 → 剪枝 */
                    continue;
                }
                visited[nxt_idx][vkey] = new_tr;  /* 标记访问记录 */

                /* 构建新路径并加入队列（需检查路径长度上限） */
                if (cur->path_len < MAX_STATIONS * 2 - 1) {
                    memcpy(new_path, cur->path,
                           (size_t)(cur->path_len * sizeof(int)));   /* 复制旧路径 */
                    memcpy(new_lns, cur->lines,
                           (size_t)(cur->path_len * sizeof(int)));   /* 复制旧线路 */
                    new_path[cur->path_len] = nxt_sid;   /* 在末尾追加新站点 */
                    new_lns[cur->path_len]  = nxt_lid;   /* 在末尾追加对应线路 */

                    ns.station_id = nxt_sid;   /* 组装新状态 */
                    ns.line_id    = nxt_lid;
                    q_push(&bfsq, ns, new_tr, cur->stop_count + 1,
                           new_path, cur->path_len + 1, new_lns);
                }

                e = e->next;  /* 继续检查下一条邻接边 */
            } /* end while(e) -- 结束边遍历循环 */

            /* 在这里统一释放cur（而不是在循环体内），避免双重释放崩溃 */
            if (!freed_in_loop) {
                free(cur);
            }
        }
    } /* end while(bfsq) -- 结束BFS主循环 */

    /* 清理队列中剩余未处理的节点（防止内存泄漏） */
    while (bfsq.front) {
        QNode *tmp;            /* 待释放的队列节点 */
        tmp = q_pop(&bfsq);
        free(tmp);
    }

    /* 没找到任何可行路径 */
    if (!best) {
        printf("  [!] 从【%s】到【%s】没有可达路线！\n",
               g_stations[src_idx].station_name,
               g_stations[dst_idx].station_name);
        return;
    }

    /* ======== 输出查询结果（路线方案详情）======== */
    printf("\n");
    printf("  +==================== 查询结果 ===================+\n");
    printf("  |  起点: %-42s |\n", g_stations[src_idx].station_name);
    printf("  |  终点: %-42s |\n", g_stations[dst_idx].station_name);
    printf("  |  途经站数: %-2d站  换乘次数: %-2d次                   |\n",
           best->stop_count - 1, best->transfers);
    {
        float fare_val;        /* 原价票额 */
        fare_val = (float)(best->stop_count) * FARE_PER_STOP;  /* 每站2元 × 站数 */
        printf("  |  全价票: ¥%-39.1f 元 |\n", fare_val);
    }
    printf("  +======================================================+\n");

    /* 详细路径可视化输出（ASCII路线图） */
    {
        int cur_line;          /* 当前正在显示的线路ID */
        int i;                 /* 路径步骤循环变量 */

        printf("\n  【详细路线】\n  ");
        cur_line = -1;         /* 初始无线路 */
        for (i = 0; i < best->path_len; i++) {
            int sidx2;         /* 当前站点在数组中的索引 */
            int this_line;     /* 当前步骤所乘线路 */
            int lidx2;         /* 当前线路在数组中的索引 */

            sidx2 = find_station_by_id(best->path[i]);
            if (sidx2 < 0) continue;
            this_line = best->lines[i];

            if (i == 0) {
                printf("* %s", g_stations[sidx2].station_name);  /* 起点 */
            } else {
                /* 换乘判断：线路变了？ */
                if (this_line != cur_line && cur_line != -1) {
                    lidx2 = find_line_by_id(this_line);
                    printf("\n  >> 换乘【%s】\n  ",
                           (lidx2 >= 0) ? g_lines[lidx2].line_name : "?");  /* 换乘提示 */
                } else if (cur_line == -1) {
                    lidx2 = find_line_by_id(this_line);
                    printf("\n>> 乘坐【%s】\n  → ",   /* 首次上车提示 */
                           (lidx2 >= 0) ? g_lines[lidx2].line_name : "?");
                } else {
                    printf(" → ");  /* 同线直达 */
                }

                /* 区分终点和中间站 */
                if (i == best->path_len - 1) {
                    printf("# %s", g_stations[sidx2].station_name);  /* 终点 */
                } else {
                    printf("%s", g_stations[sidx2].station_name);   /* 中间站 */
                }
            }
            cur_line = this_line;  /* 更新当前线路记录 */
        }
        printf("\n\n");
    }

    free(best);   /* 释放最终保存的最优解节点 */
}

/* ============================================================
 *  公交卡 & 乘客管理模块
 * ============================================================ */

/* 根据用户UID在乘客链表中查找乘客节点 */
static Passenger* find_passenger_by_uid(int uid)
{
    Passenger *p;          /* 链表遍历指针 */
    p = g_passenger_head;
    while (p) {
        if (p->uid == uid) return p;   /* 找到了就返回节点指针 */
        p = p->next;
    }
    return NULL;           /* 未找到返回空 */
}

/* 根据乘客PID（乘客ID）在链表中查找 */
static Passenger* find_passenger_by_pid(int pid)
{
    Passenger *p;          /* 链表遍历指针 */
    p = g_passenger_head;
    while (p) {
        if (p->pid == pid) return p;
        p = p->next;
    }
    return NULL;
}

/* 根据年龄自动判断公交卡类型 */
static CardType age_to_card(int age)
{
    if (age >= SENIOR_AGE)    return CARD_SENIOR;    /* ≥60岁 → 老人卡 */
    if (age <= STUDENT_MAX_AGE) return CARD_STUDENT;  /* ≤22岁 → 学生卡 */
    return CARD_NORMAL;                              /* 其他 → 普通卡 */
}

/* 根据卡类型计算打折后票价 */
static float calc_fare(float base_fare, CardType ct)  /* base_fare:原价, ct:卡类型 */
{
    if (ct == CARD_SENIOR)  return base_fare * SENIOR_DISCOUNT;  /* 老人5折 */
    if (ct == CARD_STUDENT) return base_fare * STUDENT_DISCOUNT; /* 学生7折 */
    return base_fare;                                          /* 普通卡原价 */
}

/* 卡类型的中文描述字符串 */
static const char* card_type_str(CardType ct)
{
    if (ct == CARD_SENIOR)  return "老年卡(5折)";
    if (ct == CARD_STUDENT) return "学生卡(7折)";
    return "普通卡";
}

/* 卡状态的中文描述字符串 */
static const char* card_status_str(CardStatus cs)
{
    return cs == CARD_LOST ? "[已挂失]" : "正常";
}

/* 创建新乘客节点并插入链表头部（头插法） */
static Passenger* create_passenger(int uid, const char *name, int age)
                                   /* uid:所属用户ID, name:姓名, age:年龄 */
{
    Passenger *p;          /* 新创建的乘客节点 */
    p = (Passenger *)malloc(sizeof(Passenger));
    if (!p) return NULL;
    p->pid         = g_pid_counter++;    /* 分配自增乘客ID */
    p->uid         = uid;                /* 关联用户账号 */
    strncpy(p->name, name, MAX_NAME - 1);
    p->name[MAX_NAME - 1] = '\0';        /* 手动补终止符 */
    p->age         = age;
    p->card_type   = age_to_card(age);   /* 根据年龄自动设卡类型 */
    p->card_status = CARD_ACTIVE;        /* 默认正常可用 */
    p->balance     = 0.0;                /* 初始余额为零 */
    p->next        = g_passenger_head;   /* 头插法插入链表 */
    g_passenger_head = p;
    return p;
}

/* ============================================================
 *  【管理端】乘客管理 — 查看列表 / 删除 / 修改
 * ============================================================ */

/* 显示所有乘客列表（表格形式） */
static void admin_list_passengers(void)
{
    Passenger *p;          /* 链表遍历指针 */
    int found;             /* 找到的乘客计数 */

    printf("\n  %-6s  %-12s  %-4s  %-14s  %-10s  %s\n",
           "编号","姓名","年龄","卡类型","余额","状态");
    print_line();
    found = 0;
    p = g_passenger_head;
    while (p) {
        found++;
        printf("  %-6d  %-12s  %-4d  %-14s  ¥%-8.2f  %s\n",
               p->pid, p->name, p->age,
               card_type_str(p->card_type),
               p->balance,
               card_status_str(p->card_status));
        p = p->next;
    }
    if (!found) {
        printf("  （暂无乘客数据）\n");
    }
}

/* 删除指定乘客（从链表中摘除并释放内存） */
static void admin_del_passenger(void)
{
    int pid;                /* 用户输入的要删除的乘客PID */
    Passenger *prev;        /* 前驱节点指针（用于链表删除） */
    Passenger *cur;         /* 当前遍历节点 */

    printf("  请输入要删除的乘客编号: ");
    pid = safe_int();
    prev = NULL;
    cur  = g_passenger_head;
    while (cur) {
        if (cur->pid == pid) {   /* 找到目标乘客 */
            if (prev) {
                prev->next = cur->next;   /* 中间节点摘除 */
            } else {
                g_passenger_head = cur->next;  /* 头结点摘除 */
            }
            printf("  [*] 乘客『%s』已删除\n", cur->name);
            free(cur);
            return;
        }
        prev = cur;          /* 未找到 → 继续往后找 */
        cur  = cur->next;
    }
    printf("  [!] 该乘客不存在！\n");
}

/* 修改乘客姓名或年龄 */
static void admin_mod_passenger(void)
{
    int pid;                /* 要修改的乘客PID */
    Passenger *p;          /* 找到的乘客节点 */
    char name[MAX_NAME];    /* 新姓名 */
    int age;                /* 新年龄 */

    printf("  请输入要修改的乘客编号: ");
    pid = safe_int();
    p = find_passenger_by_pid(pid);
    if (!p) {
        printf("  [!] 该乘客不存在！\n");
        return;
    }
    printf("  新姓名（直接回车跳过）: ");
    safe_str(name, MAX_NAME);
    if (strlen(name) > 0) {
        strncpy(p->name, name, MAX_NAME - 1);
        p->name[MAX_NAME - 1] = '\0';
    }
    printf("  新年龄（输入0跳过）: ");
    age = safe_int();
    if (age > 0) {
        p->age = age;
        p->card_type = age_to_card(age);  /* 年龄变了可能影响卡类型 */
    }
    printf("  [*] 乘客信息更新完成\n");
}

/* ============================================================
 *  【乘客端】功能模块 — 查卡 / 充值 / 挂失 / 刷卡 / 路线查询
 * ============================================================ */

/* 查看我的公交卡详细信息 */
static void psg_view_card(Passenger *p)   /* p:当前登录乘客的卡片指针 */
{
    printf("\n");
    printf("  +==================== 我的公交卡 ====================+\n");
    printf("  |  姓名:   %-41s |\n", p->name);
    printf("  |  年龄:   %-41d 岁|\n", p->age);
    printf("  |  卡类型: %-41s |\n", card_type_str(p->card_type));
    printf("  |  状态:   %-41s |\n", card_status_str(p->card_status));
    printf("  |  余额:   ¥%-40.2f 元 |\n", p->balance);
    printf("  +======================================================+\n");
}

/* 余额充值 */
static void psg_recharge(Passenger *p)   /* p:当前乘客卡片指针 */
{
    double amount;           /* 充值金额 */

    if (p->card_status == CARD_LOST) {
        printf("  [!] 您的卡已挂失，请先恢复后再充值！\n");
        return;
    }
    printf("  请输入充值金额（元）: ¥");
    amount = safe_double();
    if (amount <= 0.0) {
        printf("  [!] 充值金额必须大于零！\n");
        return;
    }
    p->balance += amount;    /* 余额累加 */
    printf("  [*] 充值成功！当前余额: ¥%.2f 元\n", p->balance);
}

/* 挂失 / 解挂 操作 */
static void psg_report_loss(Passenger *p)  /* p:当前乘客卡片指针 */
{
    char c[4];               /* 用户选择(y/n)的输入缓冲区 */

    if (p->card_status == CARD_LOST) {
        /* 当前已是挂失状态 → 提供解挂选项 */
        printf("  [?] 您的卡目前处于【已挂失】状态\n");
        printf("  是否恢复使用？（y/n）: ");
        safe_str(c, 4);
        if (tolower((unsigned char)c[0]) == 'y') {
            p->card_status = CARD_ACTIVE;
            printf("  [*] 卡片已恢复正常，可以使用了！\n");
        }
    } else {
        /* 当前正常 → 提供挂失选项 */
        printf("  !! 确认挂失吗？挂失后将无法乘车！（y/n）: ");
        safe_str(c, 4);
        if (tolower((unsigned char)c[0]) == 'y') {
            p->card_status = CARD_LOST;
            printf("  [*] 卡片已挂失。如需恢复请在此处操作。\n");
        }
    }
}

/* 刷卡扣费乘车 */
static void psg_swipe_card(Passenger *p, float base_fare)
                                     /* p:乘客卡片, base_fare:本次行程原价 */
{
    float real_fare;         /* 折扣后实际扣费金额 */
    char c[4];               /* 用户确认输入 */

    if (p->card_status == CARD_LOST) {
        printf("  [!] 您的卡已挂失，无法刷卡！\n");
        return;
    }
    real_fare = calc_fare(base_fare, p->card_type);  /* 根据卡类型计算实付金额 */
    printf("\n  本次原价:  ¥%.2f 元\n", base_fare);
    printf("  %s 后: ¥%.2f 元\n",
           card_type_str(p->card_type), real_fare);
    if (p->balance < real_fare) {
        printf("  [!] 余额不足！当前: ¥%.2f, 需要: ¥%.2f\n",
               p->balance, real_fare);
        return;
    }
    printf("  确认刷卡扣费？（y/n）: ");
    safe_str(c, 4);
    if (tolower((unsigned char)c[0]) != 'y') {
        printf("  已取消操作。\n");
        return;
    }
    p->balance -= (double)real_fare;  /* 扣除费用 */
    printf("  [*] 扣费成功！扣除 ¥%.2f，剩余 ¥%.2f\n",
           real_fare, p->balance);
}

/* 路线查询（入口：选起终点 → BFS搜索 → 可选刷卡） */
static void psg_query_route(Passenger *p)  /* p:当前登录乘客 */
{
    char sname[MAX_NAME];    /* 起点站名称 */
    char dname[MAX_NAME];    /* 终点站名称 */
    int sidx, didx;          /* 起/终点的数组索引 */
    int src_id, dst_id;      /* 起/终点的站点ID */
    char c[4];               /* 用户选择输入 */
    int stops;               /* 用户输入的途径站点数 */
    float fare;              /* 计算出的票价 */

    if (p->card_status == CARD_LOST) {
        printf("  [!] 您的卡已挂失，无法查询！\n");
        return;
    }

    /* 先展示可选站点列表供参考 */
    printf("\n  当前可用站点列表:\n");
    admin_list_stations();

    /* 让用户输入起点和终点 */
    printf("\n  请输入出发站点: ");
    safe_str(sname, MAX_NAME);
    printf("  请输入目的站点:   ");
    safe_str(dname, MAX_NAME);

    sidx = find_station_by_name(sname);
    didx = find_station_by_name(dname);
    if (sidx < 0) {
        printf("  [!] 起点『%s』不存在！\n", sname);
        return;
    }
    if (didx < 0) {
        printf("  [!] 终点『%s』不存在！\n", dname);
        return;
    }

    src_id = g_stations[sidx].station_id;
    dst_id = g_stations[didx].station_id;
    bfs_query(src_id, dst_id);  /* 执行BFS搜索并输出结果 */

    /* 询问是否立即刷卡付费 */
    printf("  是否立即刷卡付费？（y/n）: ");
    safe_str(c, 4);
    if (tolower((unsigned char)c[0]) == 'y') {
        printf("  请输入途经站点数（含起点和终点）: ");
        stops = safe_int();
        if (stops < 2) {
            printf("  [!] 站点数至少为2！\n");
            return;
        }
        fare = (float)(stops) * FARE_PER_STOP;  /* 站数×每站单价=总价 */
        psg_swipe_card(p, fare);  /* 调用刷卡扣费 */
    }
}

/* ============================================================
 *  用户注册与登录模块
 * ============================================================ */

/* 根据用户名在全局用户数组中查找索引 */
static int find_user_by_name(const char *username)
{
    int i;                  /* 遍历索引 */
    for (i = 0; i < g_user_count; i++) {
        if (g_users[i].active &&
            strcmp(g_users[i].username, username) == 0) {
            return i;       /* 找到匹配用户 */
        }
    }
    return -1;              /* 未找到 */
}

/* 注册新用户（含乘客角色自动创建公交卡） */
static void do_register(void)
{
    int idx;                /* 新用户在数组中的下标 */
    char uname[MAX_NAME];   /* 用户输入的用户名 */
    char pwd[MAX_PWD];      /* 用户输入的密码 */
    char pwd2[MAX_PWD];     /* 确认密码 */
    int role;               /* 选择的角色（1=乘客, 2=管理员） */
    char rname[MAX_NAME];   /* 乘客真实姓名（仅乘客需要） */
    int age;                /* 乘客年龄（仅乘客需要） */

    print_title("用户注册");
    if (g_user_count >= MAX_USERS) {
        printf("  [!] 用户数量已达上限！\n");
        pause_enter();
        return;
    }
    printf("  请输入用户名: ");
    safe_str(uname, MAX_NAME);
    if (strlen(uname) == 0) {
        printf("  [!] 用户名不能为空！\n");
        pause_enter();
        return;
    }
    if (find_user_by_name(uname) >= 0) {
        printf("  [!] 该用户名已被注册！\n");
        pause_enter();
        return;
    }
    printf("  请输入密码（至少4位）: ");
    safe_str(pwd, MAX_PWD);
    if (strlen(pwd) < 4) {
        printf("  [!] 密码长度不能少于4位！\n");
        pause_enter();
        return;
    }
    printf("  请再次输入密码确认: ");
    safe_str(pwd2, MAX_PWD);
    if (strcmp(pwd, pwd2) != 0) {
        printf("  [!] 两次密码不一致！\n");
        pause_enter();
        return;
    }
    printf("  请选择身份  [1.普通乘客 / 2.管理员]: ");
    role = safe_int();

    /* 写入用户数组 */
    idx = g_user_count++;
    g_users[idx].uid = g_uid_counter++;       /* 分配自增UID */
    strncpy(g_users[idx].username, uname, MAX_NAME - 1);
    g_users[idx].username[MAX_NAME - 1] = '\0';
    encrypt_pwd(pwd, g_users[idx].enc_pwd);   /* 密码加密后存储 */
    g_users[idx].role   = (role == 2) ? ROLE_ADMIN : ROLE_PASSENGER;
    g_users[idx].active = 1;                  /* 账号激活 */

    /* 如果是乘客角色，额外收集信息并自动创建公交卡 */
    if (g_users[idx].role == ROLE_PASSENGER) {
        printf("  请输入真实姓名: ");
        safe_str(rname, MAX_NAME);
        printf("  请输入年龄: ");
        age = safe_int();
        if (age <= 0 || age > 120) age = 18;  /* 年龄不合理时默认18岁 */
        create_passenger(g_users[idx].uid, rname, age);  /* 创建乘客+公交卡 */
    }

    printf("  [*] 注册成功！用户名: %s, 身份: %s\n",
           uname,
           (g_users[idx].role == ROLE_ADMIN) ? "管理员" : "普通乘客");
    pause_enter();
}

/* 用户登录验证 */
static int do_login(void)    /* 返回值: 1=登录成功, 0=失败 */
{
    int idx;                /* 找到的用户在数组中的索引 */
    char uname[MAX_NAME];   /* 用户输入的用户名 */
    char pwd[MAX_PWD];      /* 用户输入的密码 */
    char dec[MAX_PWD + 8];  /* 解密后的明文密码（用于比对） */

    print_title("用户登录");
    printf("  请输入用户名: ");
    safe_str(uname, MAX_NAME);
    printf("  请输入密码: ");
    safe_str(pwd, MAX_PWD);

    idx = find_user_by_name(uname);
    if (idx < 0) {
        printf("  [!] 用户名不存在！\n");
        pause_enter();
        return 0;
    }
    decrypt_pwd(g_users[idx].enc_pwd, dec);  /* 解密存储的密码 */
    if (strcmp(dec, pwd) != 0) {
        printf("  [!] 密码错误！\n");
        pause_enter();
        return 0;
    }
    g_cur_uid  = g_users[idx].uid;    /* 设置全局当前用户ID */
    g_cur_role = g_users[idx].role;   /* 设置全局当前角色 */
    printf("  [*] 登录成功！欢迎您, %s (%s)\n",
           uname,
           (g_cur_role == ROLE_ADMIN) ? "管理员" : "普通乘客");
    pause_enter();
    return 1;
}

/* ============================================================
 *  菜单系统（多级嵌套菜单）
 * ============================================================ */

/* 管理员子菜单 — 站点管理（图结构的增删改查） */
static void menu_admin_station(void)
{
    int ch;                 /* 用户菜单选择 */

    while (1) {
        clear_screen();
        print_title("站点管理（图结构）");
        printf("  [1] 查看所有站点\n");
        printf("  [2] 添加站点\n");
        printf("  [3] 删除站点\n");
        printf("  [4] 修改站点名称\n");
        printf("  [0] 返回上级\n");
        print_line();
        printf("  请选择: ");
        ch = safe_int();
        switch (ch) {
        case 1: admin_list_stations();  pause_enter(); break;
        case 2: admin_add_station();    pause_enter(); break;
        case 3: admin_del_station();    pause_enter(); break;
        case 4: admin_mod_station();    pause_enter(); break;
        case 0: return;
        default:
            printf("  [!] 无效选择，请重新输入！\n");
            pause_enter();
            break;
        }
    }
}

/* 管理员子菜单 — 线路管理 */
static void menu_admin_line(void)
{
    int ch;                 /* 用户菜单选择 */

    while (1) {
        clear_screen();
        print_title("线路管理");
        printf("  [1] 查看所有线路\n");
        printf("  [2] 添加线路\n");
        printf("  [3] 删除线路\n");
        printf("  [4] 修改线路名称\n");
        printf("  [0] 返回上级\n");
        print_line();
        printf("  请选择: ");
        ch = safe_int();
        switch (ch) {
        case 1: admin_list_lines();  pause_enter(); break;
        case 2: admin_add_line();    pause_enter(); break;
        case 3: admin_del_line();    pause_enter(); break;
        case 4: admin_mod_line();    pause_enter(); break;
        case 0: return;
        default:
            printf("  [!] 无效选择，请重新输入！\n");
            pause_enter();
            break;
        }
    }
}

/* 管理员子菜单 — 乘客管理 */
static void menu_admin_passenger(void)
{
    int ch;                 /* 用户菜单选择 */

    while (1) {
        clear_screen();
        print_title("乘客管理");
        printf("  [1] 查看乘客列表\n");
        printf("  [2] 删除乘客\n");
        printf("  [3] 修改乘客信息\n");
        printf("  [0] 返回上级\n");
        print_line();
        printf("  请选择: ");
        ch = safe_int();
        switch (ch) {
        case 1: admin_list_passengers(); pause_enter(); break;
        case 2: admin_del_passenger();   pause_enter(); break;
        case 3: admin_mod_passenger();   pause_enter(); break;
        case 0: return;
        default:
            printf("  [!] 无效选择，请重新输入！\n");
            pause_enter();
            break;
        }
    }
}

/* 管理员主面板（总调度菜单） */
static void menu_admin(void)
{
    int ch;                 /* 用户菜单选择 */

    while (1) {
        clear_screen();
        print_title("管理员控制台");
        printf("  [1] 站点管理（图结构增删改查）\n");
        printf("  [2] 线路管理\n");
        printf("  [3] 乘客管理\n");
        printf("  [0] 退出登录\n");
        print_line();
        printf("  请选择: ");
        ch = safe_int();
        switch (ch) {
        case 1: menu_admin_station();   break;
        case 2: menu_admin_line();      break;
        case 3: menu_admin_passenger(); break;
        case 0: g_cur_uid = -1; return;  /* 清除登录状态并退出 */
        default:
            printf("  [!] 无效选择，请重新输入！\n");
            pause_enter();
            break;
        }
    }
}

/* 乘客主面板（个人中心） */
static void menu_passenger(void)
{
    Passenger *p;          /* 当前登录乘客的卡片指针 */
    int ch;                 /* 用户菜单选择 */

    p = find_passenger_by_uid(g_cur_uid);  /* 通过UID找到乘客节点 */
    if (!p) {
        printf("  [!] 未找到您的公交卡信息，请联系管理员开通！\n");
        pause_enter();
        g_cur_uid = -1;    /* 强制登出 */
        return;
    }
    while (1) {
        clear_screen();
        print_title("乘客自助服务");
        printf("  欢迎, %s  │  卡类型: %s  │  余额: ¥%.2f 元  │  状态: %s\n\n",
               p->name, card_type_str(p->card_type),
               p->balance, card_status_str(p->card_status));
        printf("  [1] 路线查询（BFS最少换乘）\n");
        printf("  [2] 查看我的公交卡\n");
        printf("  [3] 余额充值\n");
        printf("  [4] 挂失 / 解挂\n");
        printf("  [5] 查看所有线路\n");
        printf("  [0] 退出登录\n");
        print_line();
        printf("  请选择: ");
        ch = safe_int();
        switch (ch) {
        case 1: psg_query_route(p);  pause_enter(); break;
        case 2: psg_view_card(p);    pause_enter(); break;
        case 3: psg_recharge(p);     pause_enter(); break;
        case 4: psg_report_loss(p);  pause_enter(); break;
        case 5: admin_list_lines();  pause_enter(); break;
        case 0: g_cur_uid = -1; return;  /* 退出登录 */
        default:
            printf("  [!] 无效选择，请重新输入！\n");
            pause_enter();
            break;
        }
    }
}

/* ============================================================
 *  数据持久化模块（二进制文件读写）
 *  程序启动时加载，每次操作后自动保存
 * ============================================================ */

/* 保存全部数据到二进制文件 */
static void save_data(void)
{
    FILE *f;                /* 文件句柄 */
    Passenger *p;          /* 链表遍历指针 */
    int pcnt;              /* 乘客总人数（链表长度） */

    f = fopen(DATA_FILE, "wb");
    if (!f) {
        printf("  [!] 数据保存失败！\n");
        return;
    }

    /* 第1部分：写入全局自增计数器 */
    fwrite(&g_uid_counter, sizeof(int), 1, f);   /* 用户ID计数器 */
    fwrite(&g_pid_counter, sizeof(int), 1, f);   /* 乘客ID计数器 */
    fwrite(&g_sid_counter, sizeof(int), 1, f);   /* 站点ID计数器 */
    fwrite(&g_lid_counter, sizeof(int), 1, f);   /* 线路ID计数器 */

    /* 第2部分：写入用户数组 */
    fwrite(&g_user_count, sizeof(int), 1, f);
    fwrite(g_users, sizeof(User), (size_t)g_user_count, f);

    /* 第3部分：写入站点数组（不含指针成员head，单独处理） */
    fwrite(&g_station_count, sizeof(int), 1, f);
    {
        int i;              /* 遍历索引 */
        for (i = 0; i < g_station_count; i++) {
            fwrite(&g_stations[i].station_id,   sizeof(int), 1, f);
            fwrite( g_stations[i].station_name,  MAX_NAME,  1, f);
            fwrite(&g_stations[i].active,       sizeof(int), 1, f);
            /* head指针不需要保存，重启后由线路数据重建 */
        }
    }

    /* 第4部分：写入线路数组 */
    fwrite(&g_line_count, sizeof(int), 1, f);
    fwrite(g_lines, sizeof(BusLine), (size_t)g_line_count, f);

    /* 第5部分：写入乘客链表（不保存next指针） */
    pcnt = 0;
    p = g_passenger_head;
    while (p) { pcnt++; p = p->next; }  /* 先统计人数 */
    fwrite(&pcnt, sizeof(int), 1, f);
    p = g_passenger_head;
    while (p) {
        /* 减去sizeof(next指针)：只写数据成员，不写链表指针 */
        fwrite(p, sizeof(Passenger) - sizeof(struct Passenger *), 1, f);
        p = p->next;
    }

    fclose(f);             /* 关闭文件 */
}

/* 从二进制文件加载全部数据（程序启动时调用） */
static void load_data(void)
{
    FILE *f;                /* 文件句柄 */
    int pcnt;               /* 文件中存储的乘客人数 */
    int i;                  /* 遍历索引 */

    f = fopen(DATA_FILE, "rb");
    if (!f) return;         /* 首次运行时文件不存在，直接使用默认数据 */

    /* 读取全局计数器 */
    fread(&g_uid_counter, sizeof(int), 1, f);
    fread(&g_pid_counter, sizeof(int), 1, f);
    fread(&g_sid_counter, sizeof(int), 1, f);
    fread(&g_lid_counter, sizeof(int), 1, f);

    /* 读取用户数组 */
    fread(&g_user_count, sizeof(int), 1, f);
    fread(g_users, sizeof(User), (size_t)g_user_count, f);

    /* 读取站点数组 */
    fread(&g_station_count, sizeof(int), 1, f);
    for (i = 0; i < g_station_count; i++) {
        fread(&g_stations[i].station_id,  sizeof(int), 1, f);
        fread( g_stations[i].station_name,  MAX_NAME,    1, f);
        fread(&g_stations[i].active,      sizeof(int), 1, f);
        g_stations[i].head = NULL;        /* head指针初始化为空 */
    }

    /* 读取线路数组 */
    fread(&g_line_count, sizeof(int), 1, f);
    fread(g_lines, sizeof(BusLine), (size_t)g_line_count, f);

    /* 根据线路数据重建邻接表（因为head指针没持久化） */
    for (i = 0; i < g_line_count; i++) {
        int sc, lid, j;     /* sc:站点数, lid:线路ID, j:循环变量 */
        if (!g_lines[i].active) continue;
        sc  = g_lines[i].stop_count;
        lid = g_lines[i].line_id;
        for (j = 0; j < sc - 1; j++) {
            int a, b;       /* 相邻两站的数组索引 */
            a = find_station_by_id(g_lines[i].stops[j]);
            b = find_station_by_id(g_lines[i].stops[j + 1]);
            if (a >= 0 && b >= 0) {
                graph_add_edge(a, g_lines[i].stops[j + 1], lid);  /* 双向边 */
                graph_add_edge(b, g_lines[i].stops[j],   lid);
            }
        }
    }

    /* 读取乘客数据并用头插法重建链表 */
    fread(&pcnt, sizeof(int), 1, f);
    for (i = 0; i < pcnt; i++) {
        Passenger *pp;      /* 新创建的乘客节点 */
        pp = (Passenger *)malloc(sizeof(Passenger));
        if (!pp) break;    /* 内存不足则停止加载 */
        fread(pp, sizeof(Passenger) - sizeof(struct Passenger *), 1, f);
        pp->next = g_passenger_head;  /* 头插法插入链表 */
        g_passenger_head = pp;
    }

    fclose(f);
}

/* ============================================================
 *  初始化演示数据（首次运行时自动创建示例站点和线路）
 * ============================================================ */
static void init_demo_data(void)
{
    User *u;                /* 默认管理员用户指针 */
    const char *snames[] = {  /* 示例站点名称列表 */
        "火车站", "中心广场", "体育馆", "大学城",
        "科技园", "机场", "购物中心", "医院", "公园",
        "市政府大厦", "北环路", "南环路"
    };
    int n, i;               /* n:站点总数, i:循环变量 */

    /* 示例线路定义（每条线路由名称+途经站点名组成） */
    struct {
        const char *name;              /* 线路名称 */
        const char *stop_names[6];      /* 途经站点名称（最多6个） */
        int cnt;                        /* 实际站点数 */
    } demo_lines[] = {
        {"1路公交车",
         {"火车站","中心广场","体育馆","大学城",NULL,NULL}, 4},
        {"2路公交车",
         {"中心广场","科技园","机场","购物中心",NULL,NULL}, 4},
        {"3路公交车",
         {"火车站","医院","公园","市政府大厦",NULL,NULL}, 4},
        {"地铁1号线",
         {"大学城","科技园","市政府大厦","北环路","南环路",NULL}, 5},
        {"地铁2号线",
         {"火车站","中心广场","科技园","机场","北环路","南环路"}, 6},
    };
    int lc, li;              /* lc:线路总数, li:线路循环变量 */

    /* 创建默认管理员账号（admin / admin123） */
    u = &g_users[g_user_count++];
    u->uid    = g_uid_counter++;
    strcpy(u->username, "admin");
    encrypt_pwd("admin123", u->enc_pwd);  /* 密码加密存储 */
    u->role   = ROLE_ADMIN;
    u->active = 1;

    /* 初始化示例站点 */
    n = (int)(sizeof(snames) / sizeof(snames[0]));
    for (i = 0; i < n; i++) {
        int si;              /* 新站点的数组下标 */
        si = g_station_count;
        g_stations[si].station_id = g_sid_counter++;
        strncpy(g_stations[si].station_name, snames[i], MAX_NAME - 1);
        g_stations[si].station_name[MAX_NAME - 1] = '\0';
        g_stations[si].active = 1;
        g_stations[si].head   = NULL;
        g_station_count++;
    }

    /* 初始化示例线路（按名称查找站点ID，避免硬编码） */
    lc = (int)(sizeof(demo_lines) / sizeof(demo_lines[0]));
    for (li = 0; li < lc; li++) {
        BusLine *bl;         /* 当前正在初始化的线路 */
        int j;               /* 站点循环变量 */

        bl = &g_lines[g_line_count];
        bl->line_id    = g_lid_counter++;
        strncpy(bl->line_name, demo_lines[li].name, MAX_NAME - 1);
        bl->line_name[MAX_NAME - 1] = '\0';
        bl->stop_count = 0;
        bl->active     = 1;

        /* 逐个按名称查找站点并加入线路 */
        for (j = 0; j < demo_lines[li].cnt; j++) {
            int si2;         /* 查找到的站点数组索引 */
            si2 = find_station_by_name(demo_lines[li].stop_names[j]);
            if (si2 >= 0) {
                bl->stops[bl->stop_count++] = g_stations[si2].station_id;
            }
        }
        g_line_count++;

        /* 为该线路构建邻接表双向边 */
        for (j = 0; j < bl->stop_count - 1; j++) {
            int a, b;        /* 相邻两站的数组索引 */
            a = find_station_by_id(bl->stops[j]);
            b = find_station_by_id(bl->stops[j + 1]);
            if (a >= 0 && b >= 0) {
                graph_add_edge(a, bl->stops[j + 1], bl->line_id);
                graph_add_edge(b, bl->stops[j],   bl->line_id);
            }
        }
    }

    save_data();  /* 保存初始数据到磁盘 */
}

/* ============================================================
 *  主函数（程序入口）
 *  流程：加载/初始化数据 → 登录/注册 → 进入对应角色菜单
 * ============================================================ */
int main(void)
{
    int ch;                 /* 用户主菜单选择 */

#ifdef _WIN32
    /* Windows控制台设置为UTF-8编码（正确显示中文） */
    system("chcp 65001 >nul 2>&1");
#endif

    load_data();            /* 尝试从文件加载历史数据 */
    if (g_user_count == 0) {
        init_demo_data();   /* 首次运行：初始化示例数据 */
    }

    /* ===== 主循环：显示首页菜单 ===== */
    while (1) {
        clear_screen();
        print_banner();
        printf("  [1] 登 录\n");
        printf("  [2] 注 册\n");
        printf("  [0] 退出系统\n");
        print_line();
        printf("  请选择: ");
        ch = safe_int();

        switch (ch) {
        case 1:
            if (do_login()) {              /* 登录成功 */
                if (g_cur_role == ROLE_ADMIN) {
                    menu_admin();           /* 进入管理员面板 */
                } else {
                    menu_passenger();       /* 进入乘客面板 */
                }
                save_data();               /* 退出后自动保存数据 */
            }
            break;
        case 2:
            do_register();                  /* 执行注册流程 */
            save_data();                   /* 注册完自动保存 */
            break;
        case 0:
            save_data();                   /* 退出前保存数据 */
            clear_screen();
            printf("\n  感谢使用公交车换乘系统，再见！\n\n");
            return 0;                      /* 程序正常结束 */
        default:
            printf("  [!] 无效选择，请重新输入！\n");
            pause_enter();
            break;
        }
    }
    return 0;                               /* 规范要求：main必须有return */
}
