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
