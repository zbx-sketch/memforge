"""插件/标签元数据：把 Volatility3 插件组织成 GUI 标签页。

phase=1 的插件在打开镜像后立刻跑（首屏可用），phase=2 在后台补。
args 为固定附加参数；需要动态参数的插件（如 printkey/dumpfiles）不自动跑。
"""
from __future__ import annotations

TABS = [
    {"id": "overview", "title": "概览", "phase": 1, "desc": "系统版本、内核基址、运行时间"},
    {"id": "process", "title": "进程", "phase": 1, "desc": "进程树、命令行、环境变量、SID、加载模块"},
    {"id": "network", "title": "网络", "phase": 1, "desc": "TCP/UDP 连接与监听端口、所属进程"},
    {"id": "system", "title": "服务驱动", "phase": 2, "desc": "内核模块、驱动、设备树、服务注册项"},
    {"id": "registry", "title": "注册表凭据", "phase": 2, "desc": "Hive 列表、SAM/LSA 哈希、用户痕迹"},
    {"id": "files", "title": "文件", "phase": 2, "desc": "内存中的文件对象（可导出内容）"},
    {"id": "malware", "title": "注入检测", "phase": 2, "desc": "malfind/镂空进程/异常线程/内核回调"},
    {"id": "misc", "title": "杂项时间线", "phase": 2, "desc": "控制台历史、时间线、剪贴板、浏览器痕迹"},
]

# plugin -> (tab, 中文名, phase, 附加参数, 说明)
WIN_PLUGINS = {
    "windows.info":            ("overview", "系统信息", 1, [], ""),
    "windows.pslist":          ("process", "进程列表", 1, [], ""),
    "windows.pstree":          ("process", "进程树", 1, [], ""),
    "windows.cmdline":         ("process", "命令行", 1, [], ""),
    "windows.envars":          ("process", "环境变量", 2, [], ""),
    "windows.getsids":         ("process", "进程 SID", 2, [], ""),
    "windows.privileges":      ("process", "进程权限", 2, [], ""),
    "windows.dlllist":         ("process", "进程模块", 2, [], ""),
    "windows.netscan":         ("network", "网络扫描", 1, [], ""),
    "windows.netstat":         ("network", "网络连接", 1, [], ""),
    "windows.modules":         ("system", "内核模块", 2, [], ""),
    "windows.driverscan":      ("system", "驱动扫描", 2, [], ""),
    "windows.drivermodule":    ("system", "驱动模块", 2, [], ""),
    "windows.modscan":         ("system", "模块扫描", 2, [], ""),
    "windows.devicetree":      ("system", "设备树", 2, [], ""),
    "windows.registry.hivelist":   ("registry", "注册表 Hive", 2, [], ""),
    "windows.registry.hashdump":   ("registry", "SAM 哈希", 2, [], ""),
    "windows.registry.lsadump":    ("registry", "LSA 机密", 2, [], ""),
    "windows.registry.cachedump":  ("registry", "缓存凭据", 2, [], ""),
    "windows.registry.userassist": ("registry", "用户运行痕迹", 2, [], ""),
    "windows.registry.amcache":    ("registry", "AmCache", 2, [], ""),
    "windows.filescan":        ("files", "文件对象", 2, [], ""),
    "windows.malfind":         ("malware", "内存注入", 2, [], ""),
    "windows.hollowprocesses": ("malware", "镂空进程", 2, [], ""),
    "windows.ldrmodules":      ("malware", "未链接模块", 2, [], ""),
    "windows.psxview":         ("malware", "进程交叉视图", 2, [], ""),
    "windows.suspicious_threads": ("malware", "可疑线程", 2, [], ""),
    "windows.callbacks":       ("malware", "内核回调", 2, [], ""),
    "windows.etwpatch":        ("malware", "ETW 补丁", 2, [], ""),
    "windows.consoles":        ("misc", "控制台历史", 2, [], ""),
    "windows.cmdscan":         ("misc", "命令行历史", 2, [], ""),
    "windows.timeliner":       ("misc", "时间线（很慢，手动跑）", 3, [], "全插件时间线，2GB 镜像可能 10 分钟以上"),
    "windows.scheduled_tasks": ("misc", "计划任务", 2, [], ""),
}

LINUX_PLUGINS = {
    "banners.banners":        ("overview", "系统横幅", 1, [], ""),
    "linux.pslist":           ("process", "进程列表", 1, [], ""),
    "linux.pstree":           ("process", "进程树", 1, [], ""),
    "linux.psaux":            ("process", "进程参数", 1, [], ""),
    "linux.envars":           ("process", "环境变量", 2, [], ""),
    "linux.bash":             ("process", "Bash 历史", 2, [], ""),
    "linux.sockstat":         ("network", "套接字", 1, [], ""),
    "linux.lsof":             ("files", "打开文件", 2, [], ""),
    "linux.lsmod":            ("system", "内核模块", 2, [], ""),
    "linux.kallsyms":         ("system", "内核符号", 2, [], ""),
    "linux.check_modules":    ("system", "模块校验", 2, [], ""),
    "linux.hidden_modules":   ("malware", "隐藏模块", 2, [], ""),
    "linux.malfind":          ("malware", "内存注入", 2, [], ""),
    "linux.check_creds":      ("malware", "凭据校验", 2, [], ""),
    "linux.check_syscall":    ("malware", "系统调用劫持", 2, [], ""),
    "linux.check_afinfo":     ("malware", "网络钩子", 2, [], ""),
    "linux.ebpf":             ("malware", "eBPF", 2, [], ""),
    "linux.mountinfo":        ("misc", "挂载信息", 2, [], ""),
    "linux.boottime":         ("misc", "启动时间", 2, [], ""),
    "linux.ip":               ("network", "网络接口", 2, [], ""),
}


def detect_os(meta_text: str) -> str:
    t = (meta_text or "").lower()
    for sig in ("windows", "win32", "win64", "ntkrnl", "win7", "win10"):
        if sig in t:
            return "windows"
    for sig in ("linux", "vmlinux", "kernel version"):
        if sig in t:
            return "linux"
    return "unknown"


def plugin_table(os_name: str) -> dict:
    if os_name == "linux":
        return dict(LINUX_PLUGINS)
    return dict(WIN_PLUGINS)


def tab_order(os_name: str) -> list:
    have = plugin_table(os_name)
    used = {v[0] for v in have.values()}
    return [t for t in TABS if t["id"] in used]


# ---------------- Volatility 2.6 后端（老内核：XP / Server 2003） ----------------
# 键 = Vol2 的真实插件名（不带 windows. 前缀），值 = (tab, 中文名, phase, 额外参数, 说明)
# phase 1 首屏 / 2 自动接续 / 3 手动重跑
# 实测依据：memory.img（Win2003SP1x86）上逐个跑过，括号里是耗时
VOL2_PLUGINS = {
    # --- 进程 ---
    "pslist":       ("process",  "进程列表",     1, [], "活动进程链表（4.6s）"),
    "pstree":       ("process",  "进程树",       0, [], "由 pslist 的 PID/PPID 重建（不单独跑）"),
    "psscan":       ("process",  "进程扫描",     2, [], "池扫描找隐藏/已退出进程（4.2s）"),
    "cmdline":      ("process",  "命令行",       1, [], "进程命令行参数（8.9s）"),
    "dlllist":      ("process",  "模块加载",     2, [], "每个进程加载的 DLL（7.8s）"),
    "modules":      ("process",  "内核模块",     2, [], "已加载内核驱动模块（7.0s）"),
    "ldrmodules":   ("process",  "模块链比对",   2, [], "PEB 三条链对比查未链接 DLL（15.0s）"),
    "envars":       ("process",  "环境变量",     2, [], "进程环境变量（10.2s）"),
    "getsids":      ("process",  "进程 SID",     2, [], "进程令牌里的 SID（12.6s）"),
    "handles":      ("process",  "句柄表",       3, [], "每进程句柄，很慢（43.9s）"),
    "psxview":      ("process",  "进程交叉视图", 3, [], "多来源对比查隐藏进程，很慢（51.5s）"),
    # --- 网络 ---
    "connscan":     ("network",  "连接扫描",     1, [], "池扫描 TCP 连接（2.3s）"),
    "sockets":      ("network",  "套接字",       1, [], "进程套接字（7.6s）"),
    "sockscan":     ("network",  "套接字扫描",   1, [], "套接字池扫描，能捞到没挂在进程上的（6.8s）"),
    # --- 服务 / 驱动 ---
    "svcscan":      ("system",   "服务",         1, [], "服务列表与可执行路径（8.2s）"),
    "driverscan":   ("system",   "驱动扫描",     2, [], "驱动对象池扫描（2.7s）"),
    "modscan":      ("system",   "模块扫描",     2, [], "内核模块池扫描（3.1s）"),
    "devicetree":   ("system",   "设备树",       2, [], "驱动对象/设备树（2.8s）"),
    "callbacks":    ("system",   "回调函数",     2, [], "内核通知回调（19.7s）"),
    # --- 注册表 / 凭据 ---
    "hivelist":     ("registry", "注册表配置单元", 2, [], "内存中的 hive 列表（3.2s）"),
    "hivescan":     ("registry", "hive 扫描",    2, [], "hive 池扫描（2.9s）"),
    "hashdump":     ("registry", "NTLM 哈希",    2, [], "SAM 里的账号哈希（4.0s）"),
    "cachedump":    ("registry", "缓存凭据",     2, [], "域缓存凭据（本镜像读不到）"),
    "lsadump":      ("registry", "LSA 密钥",     2, [], "LSA secrets（本镜像读不到）"),
    "userassist":   ("registry", "UserAssist",   2, [], "程序执行痕迹（9.5s）"),
    "shimcache":    ("registry", "ShimCache",    2, [], "应用兼容缓存（本镜像为空）"),
    "amcache":      ("registry", "AmCache",      2, [], "程序安装痕迹（本镜像为空）"),
    # --- 文件 ---
    "filescan":     ("files",    "文件对象",     2, [], "FILE_OBJECT 池扫描（7.2s）"),
    # --- 注入 / 内核完整性 ---
    "malfind":      ("malware",  "注入代码",     2, [], "可疑 RWX 内存段（13.5s）"),
    "ssdt":         ("malware",  "SSDT",         2, [], "系统服务描述符表挂钩（20.3s）"),
    "idt":          ("malware",  "IDT",          2, [], "中断描述符表（14.5s）"),
    "gdt":          ("malware",  "GDT",          2, [], "全局描述符表（7.2s）"),
    "apihooks":     ("malware",  "API 挂钩",     3, [], "用户态/内核态 API hook，非常慢（172s）"),
    # --- 杂项 ---
    "consoles":     ("misc",     "控制台历史",   2, [], "控制台命令历史（10.3s）"),
    "notepad":      ("misc",     "记事本内容",   2, [], "记事本编辑缓冲区（8.8s）"),
    "clipboard":    ("misc",     "剪贴板",       2, [], "剪贴板内容（本镜像为空）"),
    "cmdscan":      ("misc",     "命令扫描",     2, [], "cmdscan 历史（本镜像为空）"),
}

# Vol2 跑不了 / JSON 渲染不支持的插件，界面上不出现，避免无谓失败
VOL2_SKIP = {
    "netscan": "Vol2 的 netscan 不支持 Win2003 profile（用 connscan/sockets 代替）",
    "privileges": "Vol2 里该插件要求额外参数",
    "suspiciousthreads": "Vol2 里该插件要求额外参数",
    "connections": "Win2003 上无数据（26.6s 返回空）",
}


def vol2_table() -> dict:
    """返回和 WIN_PLUGINS 同结构的表，JobManager 可以直接用。"""
    return dict(VOL2_PLUGINS)


def vol2_tab_order() -> list:
    return [t["id"] for t in TABS]
