# MemForge · 内存镜像取证分析

**v2.0.0** · Windows 内存镜像取证分析（Volatility 3 / Vol2 双后端 + MemProcFS 凭据提取）

给一个内存镜像（.vmem/.raw/.dmp/.lime），打开浏览器就能：
**先快后全地解析 → 多标签分类浏览 → 一个搜索框秒搜全量结果 → 搜不到再深挖原始字节**。

Windows 与 Linux 镜像都支持（Windows 走 Volatility3 `windows.*` 全套插件，Linux 走 `linux.*`）。

**下载现成 exe（不用装 Python）**：[Releases](https://github.com/zbx-sketch/memforge/releases/latest) → `MemForge-windows-x64.zip` → 解压 → 双击 `MemForge.exe`。

![主界面](docs/ui-main.png)

> 双击 exe 会先弹文件选择框：![选择镜像](docs/ui-open.png)
>
> 上图实测对象：Win7SP1 x64 的 2GB `.vmem`，8 个标签共 13,149 行。

## 依赖

| 组件 | 版本要求 | 说明 |
|---|---|---|
| Python | 3.10+ | 开发/源码运行需要 |
| [Volatility 3](https://github.com/volatilityfoundation/volatility3) | 2.20+ | `pip install volatility3`，主解析引擎 |
| [MemProcFS](https://github.com/ufrisk/MemProcFS) | 5.x | 可选，文件系统视图用；需配 [Dokan 2.x](https://github.com/dokan-dev/dokany) |
| fastapi / uvicorn | 最新 | `pip install fastapi uvicorn` |

undefined
set MEMFORGE_MEMPROCFS=D:\tools\MemProcFS\MemProcFS.exe   :: 可选
python app.py --image "C:\path\Target.vmem"
```

找不到 vol.exe 时，用环境变量 `MEMFORGE_VOL` 指定，或 `--vol` 参数。

## 怎么启动（三种）

**1. 双击 `MemForge.exe`** —— 弹出 Windows 原生文件框选镜像，选完自动用默认浏览器打开页面。
（没有参数时不会闪退；取消选择就退出。）

**2. 把镜像文件拖到 `MemForge.exe` 图标上** —— 直接分析，不弹文件框。

**3. 命令行**（开发、批处理、指定参数）：

```bat
python app.py --image "C:\path\Target.vmem"
```

浏览器会自动打开 <http://127.0.0.1:8765/>；打不开时会弹窗告诉你地址，手动粘也行。

> 实现细节：`os.startfile(url)`（Windows ShellExecute → 系统默认浏览器），失败再退 `webbrowser`，
> 都失败才弹 MessageBox。文件框是 ctypes 调 `comdlg32.GetOpenFileNameW`，不依赖 tkinter。

复用已经解析过的库（秒开）：

```bat
python app.py --db data\Target.vmem-2.00GB.db
```

常用参数：

| 参数 | 说明 |
|---|---|
| `--image` | 镜像路径（必填，除非用 --db） |
| `--db` | 复用已有 .db（缺省按「文件名-大小GB.db」自动生成） |
| `--port` | 端口，默认 8765 |
| `--workers` | 并发跑 Vol3 插件的进程数，默认 4（24 核可上 6-8） |
| `--vol` | vol.exe 路径；也可用环境变量 `MEMFORGE_VOL` |
| `--autostart 0` | 打开时不自动解析，只看已有结果 |
| `--no-browser` | 不自动开浏览器 |

## 界面交互（可拖拽的部分）

| 操作 | 效果 |
|---|---|
| 拖动列头右边缘 | 调列宽（每列独立，**自动记住**在 localStorage） |
| 双击列头分隔线 | 按当前内容自适应这一列宽度 |
| 拖动顶部标签 | 调整标签顺序（也记住） |
| 双击顶部标签 | 进入**聚焦模式**：隐藏副栏/搜索框，行高 30→24px，一屏多显示 20% 行；再双击还原 |
| 点行 | 弹原始 JSON（字段全量，可复制） |
| 鼠标移到「文件」标签的行上 | 行右端出现 **⬇** —— 点它就把这个文件从内存里 dump 出来（Vol3 `windows.dumpfiles`），几秒后弹窗列出恢复的文件，点击直接下载 |
| 「插件」下拉 | 切换标签下的具体插件。**打开标签时默认选中第一个有数据的插件**（列不会出现空列）；想跨插件看就在下拉里选「（全部插件）」 |
| 顶栏搜索框回车 | 全库跨标签搜索 |
| 「深挖镜像」 | 直接扫原始镜像字节 |

## 界面

- **顶部标签**：概览 / 进程 / 网络 / 服务驱动 / 注册表凭据 / 文件 / 注入检测 / 杂项时间线 / 深挖结果
- **首屏 30 秒**：`info / pslist / pstree / cmdline / netscan / netstat` 先跑，其余后台补，标签上的 `↻` 是还在跑的插件数
- **表格**：虚拟滚动，几十万行也不卡；点行看原始 JSON；列头点击排序
- **顶栏搜索框**：回车 = 全库搜索（跨标签），结果在右侧抽屉里，点一条直接看原始记录
- **「深挖镜像」按钮**：结构化结果搜不到时，直接按字节扫原始镜像（ASCII + UTF-16LE），命中带文件偏移与上下文
- **插件下拉 / 过滤框**：切到单个插件、在结果里做服务端 LIKE 过滤
- **导出 CSV**、**重跑本插件**

## 文件系统（MemProcFS 挂载视图）

`文件系统` 标签会把镜像挂成一个盘符（默认找 M: 之后的空闲盘），然后像资源管理器一样翻：

- `M:\sys\proc\proc.txt` — 进程树（含创建/退出时间）
- `M:\sys\net\netstat.txt` — 网络连接
- `M:\pid\<PID>\` — `win-cmdline.txt` / `win-path.txt` / `handles` / `modules`
- `M:\registry\` — 注册表 hive
- `M:\name\` / `M:\misc\` / `M:\forensic\`

点「挂载 MemProcFS」即可，2GB 镜像实测 **0.5 秒**挂载完成（`-forensic 0`）。
文本文件点开直接看（超过 256KB 会提示截断），二进制给下载。

需要 Dokan 2.x（本机已装，服务名 `dokan2`）。

**踩过的坑**：
1. 必须加 `-disable-python`。MemProcFS 会去链外部 Python 3 跑插件子系统；
   打包后的环境里它找到一个不完整的解释器就 `ModuleNotFoundError: No module named 'encodings'` 直接退出。
   我们只用文件系统视图，插件子系统关掉最稳。
2. 子进程环境必须白名单。PyInstaller 的父进程环境里有 `PYTHONHOME`/`PYTHONPATH`，
   会把这个链带歪。`core/memproc.py:_clean_env()` 只放行 SYSTEMROOT/PATH/TEMP 等十几项。
3. 不要用 `-forensic 1`：NTFS MFT + timeline 扫描，2GB 镜像 40 分钟都跑不完。

## 批量 dump

可 dump 的行前面有**复选框**，副栏有 **全选 / 取消全选** 和 **开始 dump** 两个按钮：

1. 勾选想要的行（或点「全选」——它会先把整张表全部加载进来，勾上**所有**行，不只是第一页）
2. 点「开始 dump (N)」→ 按物理地址去重后分批提交（每批 200 个，串行，按钮上显示进度 `200/1043`）

```bat
# Vol2
vol2 dumpfiles -Q 0x91600,0x93360,0x12f228,... -D <目录> -n
# Vol3
vol --physaddr 0x71e2bb0 0x71e5810 ... windows.dumpfiles
```

实测（HDCTF2019 memory.img，Vol2，1,047 行里 1,043 个有物理地址）：

| 勾选 | 耗时 | 产出 | 总量 | 成功率 |
|---|---|---|---|---|
| 30 | 3.3 s | 12 个 | ~1.5 MB | 40% |
| 200 | 11.8 s | 89 个 | 32.6 MB | 44% |
| **1043（全选）** | **75 s** | **500 个** | **169.4 MB** | **47.9%** |

切标签 / 换插件 / 改过滤条件会清空勾选，避免 dump 到别的列表里的对象。

产物落在 `%LOCALAPPDATA%\MemForge\extract\dump-<时间戳>\`，**会累积**——
200 个地址一次就是 30 MB 量级，跑多了记得清。

## 单文件 dump

「文件」标签每行右端有 **⬇** 按钮，点一下就把该文件对象的内容恢复出来。

```
filescan 的 Offset 是物理地址 → windows.dumpfiles --physaddr 0x...
malfind 的 Start VPN 是虚拟地址 → windows.dumpfiles --pid N --virtaddr 0x...
```

一个文件对象可能产出两份：

| 类型 | 后缀 | 含义 |
|---|---|---|
| DataSectionObject | `.dat` | 数据段（文件内容缓存） |
| ImageSectionObject | `.img` | 映像段（被映射执行的 PE） |

实测：`dhcpcsvc.dll` 两个都恢复出来了，各 88 KB，`.img` 开头是 `MZ`（PE 头正确）。

**两个坑**：
1. Vol3 的 `-o` 是**全局参数，必须放在插件名之前**，放后面报 `unrecognized arguments`。
2. `-o` 指向的目录**必须已存在**，Vol3 不会自己创建。

## 架构

```
app.py            FastAPI 入口 + 路由
core/volwrap.py   Vol3 子进程封装（-r json，进度解析，超时/错误捕获）
core/plugins.py   插件→标签映射（windows 33 个 / linux 20 个）
core/jobs.py      两阶段调度（phase1 首屏 / phase2 全量）+ 并发线程池
core/db.py        SQLite：artifacts 统一表 + FTS5 trigram 全文索引
core/scanner.py   原始镜像字节扫描（深挖）
core/memproc.py   MemProcFS 挂载 + 目录浏览（文件系统标签）
web/              单页前端（原生 JS，无构建）
%LOCALAPPDATA%\MemForge\data\<image>.db   每镜像一个库（见下）
extract/          dumpfiles 导出目录
```

设计要点：

1. **统一 artefacts 表**：所有插件结果摊平成 `(tab, plugin, pid, name, t, text, raw)`，
   `text` 是整行所有字段拼接，搜索只查这一列；`raw` 保留原始 JSON 供详情页。
2. **FTS5 trigram**：支持任意子串（含中文），3 字符以上走索引，短词自动降级 LIKE。
3. **并发靠多进程**：本机实测 Vol3 的 `--parallelism threads/processes` 会让插件需求验证失败
   （`Unable to validate ... kernel.layer_name`），所以每个插件一个独立 vol 进程并行。
4. **进度节流**：vol 的 stderr 每秒能吐几百行 `Progress:`，逐行写库会把 SQLite 拖死；
   现在 1.5 秒/5% 才落一次。

## 数据存在哪

默认 **`%LOCALAPPDATA%\MemForge\data\`**（形如 `Target.vmem-2.00GB.db`），不在 exe 目录里。
这样重新打包、换目录、升级 exe 都不会丢已经解析好的库——打开就秒进，不用重跑。

要换位置：`--data D:\my-data` 或复用一个现成库：`--db D:\xxx.db`。

## 网络视图（Vol2 后端）

Vol2 的 `netscan` 不支持 Win2003 profile，所以网络标签靠三个插件拼起来：

| 插件 | 来源 | 本镜像实测 |
|---|---|---|
| `sockets` | 进程句柄里的套接字 | 14 行（7.6s） |
| `sockscan` | 套接字对象池扫描（能捞到没挂在进程上的） | 16 行（6.8s） |
| `connscan` | TCP 连接池扫描 | 2 行（2.3s） |

合计 **32 行**。另外 `connections` 在这个镜像上返回空（26.6s），`connscan2` / `sockstat` /
`netstat` 在 Vol2 里根本不存在（报 "You must specify something to do"）。

**所有只有 PID 的行都会自动补一列 `Process`**（从 pslist 按 PID 关联），网络 / 注入检测 /
杂项标签都受益——不用再自己去进程表里对 PID。这个补充只在 API 返回时拼，不写库，
所以不影响搜索索引与分页一致性。

## Volatility 2 后端（老内核自动接管）

Vol3 拿不到内核 PDB 时（XP / Server 2003 等），MemForge 会**自动切到 Volatility 2**：

1. 先跑 `windows.info` 探符号 → 失败
2. 跑 `imageinfo` 定 profile（`Suggested Profile(s)` + Service Pack 匹配，结果写进库，下次秒开）
3. 用 Vol2 跑同一套标签（插件名去掉 `windows.` 前缀）

界面上 `WINDOWS · FTS` 那个 chip 会变成 `WIN2003SP1X86 · VOL2`，鼠标悬停有说明。

**实测（HDCTF2019 的 128MB memory.img，Win2003 SP1 x86）**：

| | Vol3 | Vol2（自动切换后） |
|---|---|---|
| 首屏可用 | 5 分钟 0 行，33 个插件全失败 | **15 秒 15 行** |
| 全量 | — | **90 秒 6,675 行** |
| 分布 | — | 进程 2,396 / 注入检测 1,347 / 杂项 1,200 / 文件 1,047 / 服务驱动 614 / 注册表 42 / 网络 16 |

**35 个 Vol2 插件**，按耗时分三档：

- phase 1（首屏）：`pslist` `cmdline` `connscan` `sockets` `svcscan`
- phase 2（自动接续，28 个）：`psscan` `dlllist` `modules` `ldrmodules` `envars` `getsids` `filescan` `driverscan` `modscan` `devicetree` `callbacks` `hivelist` `hivescan` `hashdump` `userassist` `malfind` `ssdt` `idt` `gdt` `consoles` `notepad` 等
- phase 3（手动重跑，很慢）：`handles`(44s) `psxview`(52s) `apihooks`(173s)

**Vol2 模式的单文件 dump**：`文件` 标签行尾同样有 **⬇**，走的是
`vol2 dumpfiles -Q <Offset(P)> -D <目录> -n`（filescan 的 `Offset(P)` 正好是它要的物理地址）。

实测（30 个地址批量）：**12 个 dump 成功，约 40%**，3.3 秒；产物形如
`file.None.0xfdc482f8.wbemess.dll.img`（`.img` = 映像段，`.dat` = 数据段）。
成功率比 Vol3 低是 Vol2 的机制决定的——它只能拿到还在缓存里的 section，
换一个进程正在跑的文件（DLL/exe）成功率明显更高。

**进程树是现算的**：Vol2 的 `pstree` 不支持 JSON 输出，
所以在 `pslist` 跑完后用 **PID / PPID 重建**一份（`core/jobs.py: build_tree`），
存成独立插件 `pstree`，界面上「进程」标签的插件下拉里选「进程树」即可，
Name 列按层级缩进显示：

```
System
  ├─ smss.exe
     ├─ csrss.exe
     ├─ winlogon.exe
        ├─ services.exe
           ├─ svchost.exe
              ├─ wmiprvse.exe
```

孤儿进程（PPID 指向不存在的进程）会被当成根节点平铺，环引用有 `seen` 保护不会死循环。

**Vol2 模式下做不到的**：
- `netscan`（Vol2 不支持 Win2003 profile），已用 `connscan` + `sockets` 代替

需要 `MEMFORGE_VOL2` 指向 vol2 standalone exe，或放在 `D:\tools\vol2\`。

## 哈希爆破：内置 rockyou + hashcat

副栏「爆破全部」打开的对话框里，**字典默认是 rockyou**（1434 万条），**引擎默认自动选 hashcat**。

### 内置词表

`data/rockyou.txt.gz` 随 exe 打包（**50.9 MB 压缩 → 解压 133 MB**），首次爆破时自动解到
`%LOCALAPPDATA%\MemForge\wordlists\rockyou.txt`（0.5 秒），之后复用。

| 项 | 值 |
|---|---|
| 条数 | 14,344,392 |
| 压缩后 | 50.9 MB（gzip） |
| 解压后 | 133.4 MB |
| 解压耗时 | 0.5 s |
| 来源 | Kali 官方 `wordlists` 包 |

### 为什么接 hashcat

**纯 Python 单线程算 NTLM 是 43,375 hash/s** —— rockyou 全跑完要 **330 秒**。
hashcat 在 RTX 5070 上是 **69,820 MH/s**（约 69.8 GH/s，NTLM 模式 1000）：

```
Speed.#01........: 67434.9 MH/s   (RTX 5070 Laptop, OpenCL)
Speed.#02........:  2385.4 MH/s   (Radeon 610M 核显)
Speed.#*.........: 69820.3 MH/s
```

**快 160 万倍**。实测 rockyou 全跑完 **4.3 秒**（绝大部分是 hashcat 启动 + 加载字典的开销，不是算力）。

hashcat 自动探测顺序：`MEMFORGE_HASHCAT` 环境变量 → `D:\tools\hashcat-7.0.0\hashcat.exe` →
`C:\Tools\hashcat\` → `%ProgramFiles%\hashcat\` → PATH。

**没装 hashcat 也能用** —— 自动退回纯 Python，只是慢（rockyou 会截断到 300 万条）。

### 实测

```
POST /api/crack  {"targets":[{user,hash}...], "mode":"rockyou", "engine":"auto"}
→ 4.3 s，engine=hashcat，试了 3 条，命中 2 个

test_password  8846f7ea...  → "password"
test_empty     31d6cfe0...  → ""        （空密码）
taqi7          7f21caca...  → null      （anxinqi 不在 rockyou 里，正常）
```

注意最后一条：**rockyou 只覆盖常见弱口令**，像 `anxinqi` 这种不在里面。
要打这类密码得上规则（`-r rules/best64.rule`）或者自己造字典。

## lsass 凭据提取（wdigest 明文）

副栏的 **提取 lsass 凭据** 按钮：从 lsass 进程内存里挖 wdigest 明文和 MSV 哈希。

**为什么不能只靠 `lsadump`**：`windows.registry.lsadump` 读的是 SECURITY hive 的
LSA secrets（DefaultPassword / DPAPI / NL$KM），和 lsass 内存里的 wdigest 缓存是两条完全不同的路径。
Windows 8.1 之前 wdigest **默认在内存里存明文密码**，这是 mimikatz `sekurlsa::logonpasswords` 吃的数据。

### 依赖

| 组件 | 用途 | 装法 |
|---|---|---|
| MemProcFS | 挂载镜像，提供 `pid\<pid>\vmemd\` 带地址的内存段 | 解压即用；需 Dokan 2.x |
| pypykatz | 解析 lsass 内存结构（mimikatz 的 Python 实现） | `pip install pypykatz` |

找不到 MemProcFS 时设环境变量 `MEMFORGE_MEMPROCFS` 指到 exe。

### 为什么不用 memmap / mimikatz 直连

实测（1 GB 的 Win7SP1x64 镜像）几条路都断过：

| 尝试 | 结果 |
|---|---|
| Vol2 `mimikatz` 插件 | standalone 版**没有**这个插件（报 `You must specify something to do`） |
| Vol3 `windows.memmap --dump` | 只导出 277 MB，**lsass.exe (0xffee0000) 和 wdigest (0x7fefd090000) 都越界** |
| 拿上面那块包单段 minidump 喂 mimikatz | `0xC0000005` ACCESS_VIOLATION |
| MemProcFS `-mount` + vmemd 段 → minidump | 能用，但要 Dokan 服务健康，**dokan2 一卡 STOP_PENDING 就全线瘫痪** |
| **MemProcFS Python bindings（vmm.dll）+ VAD → minidump** | **1.2 秒，不需要 Dokan** |

### 现在的实现：直接调 vmm.dll，不挂载

`core/lsa.py` 走 MemProcFS 自带的 Python bindings（`memprocfs.py` + `vmm.dll`）：

```python
import memprocfs
vmm = memprocfs.Vmm(["-device", image, "-disable-python"])
proc = vmm.process(544)
for v in proc.maps.vad():          # 115 个虚拟地址描述符
    data = proc.memory.read(v["start"], v["end"] - v["start"] + 1)
```

**完全不碰 Dokan 驱动** —— 这条路上没有挂载点、没有盘符、没有文件系统回调。
之前用 `-mount` 那套时，dokan2 服务一旦卡进 STOP_PENDING，MemProcFS 连启动都起不来；
换成 bindings 后这个风险整个消失。

### 实测数据（`计算机取证\1.dmp`，Win7SP1x64，1 GB）

```
打开镜像（vmm.dll）  0.1 s
读 VAD → 3876 段    0.7 s   （19.1 MB）
windows.dlllist     1.4 s   （62 个模块）
构造 minidump       ~0 s
pypykatz 解析       0.4 s
────────────────────────
合计                1.2 s

WIN-HATSULLQMF0\taqi7   明文 anxinqi   NT 7f21caca5685f10d9e849cc84c340528
```

对比之前的挂载方案：**21 秒 / 510.6 MB / 3322 段**，同一份数据。
VAD 只取真实提交的页，比 vmemd 的碎片集合小 27 倍，速度提升约 17 倍。
exe 里实测 3.6 秒（多了一次 `windows.dlllist` 的进程开销）。

产出的 minidump 落在 `%LOCALAPPDATA%\MemForge\extract\lsass-<时间戳>\lsass-<pid>.dmp`，
也可以自己拿去喂 mimikatz：`sekurlsa::minidump <文件>`。

### 限制

- **Win8.1 之后 wdigest 默认不再缓存明文**（需注册表 `UseLogonCredential=1`），那时只有 MSV 哈希
- 需要镜像里有完整的 lsass 内存；被裁剪的镜像会拿到空结果
- MemProcFS 是 **AGPL**，不随本工具的 Release 打包，要自己装

## 哈希爆破与 LSA 机密解码

「注册表凭据」标签里：

- **SAM 哈希**（`windows.registry.hashdump`）：点某一行 → 详情弹窗 → **爆破这个哈希**；
  或直接点副栏的 **爆破全部 (N)** 一次跑完当前列表
- **LSA 机密**（`windows.registry.lsadump`）：点某一行 → 详情弹窗 → **解码这个机密**

### 爆破不依赖 hashcat

内置纯 Python MD4（实测 **43,000 hash/s** 单线程，24 核下约 1M/s），不装任何东西就能跑。
字典三选一：

| 选项 | 内容 |
|---|---|
| 内置 | 131 条高频弱口令 + **用户名变体**（`ctf`/`CTF`/`Ctf` × `123`/`2024`/… 共 176 条） |
| 自己给密码 | 文本框，每行一个（或逗号分隔） |
| 字典文件 | 任意路径，UTF-8/GBK 自动回退，上限 300 万行 |

**算力对照**：

| 字典 | 耗时 |
|---|---|
| 内置 300 条 | 瞬间 |
| rockyou 1400 万（单线程 43k/s） | 约 5.4 分钟 |
| 同上，用 hashcat + GPU（`-m 1000`） | 秒级 |

字典过百万建议改用 hashcat——这个内置引擎是给「零依赖、随手破常见弱口令」用的。

### 更重要的是「验证」

爆破弹窗里的 **验证** 输入框：输一个密码 → 算 NTLM → 和目标比对，**瞬间出结果**。
CTF 里猜密码通常比爆破有效得多（题目提示、flag 片段、进程名都可能是线索）。

### LSA 机密多数不需要爆破

`lsadump` 出来的 `DefaultPassword` 之类**本身就是明文**，只是被包在结构里：

```
DWORD declared   明文长度（字节）
12 字节          未知/时间戳
data[declared]   明文，UTF-16LE
（之后的字节是加密/二进制部分，不是明文）
```

**必须按 `declared` 截断**——不截断就会把加密尾巴当文本一起解，出来一串乱码
（`貏ᓆ巬띭` 这种）。另外判断「解出来像不像文本」不能用 `str.isprintable()`，
它对中文乱码也返回 True，得看 ASCII + CJK 占比并且排除 Unicode 私用区。

实测四个镜像的 `DefaultPassword`：

| 镜像 | declared | 结果 |
|---|---|---|
| Target.vmem | 72 | `flag{W31C0M3 T0 THiS 34SY F0R3NSiCX}` |
| vol_easy.vmem | 16 | `ROOT#123`（真实密码） |
| 1.dmp | **0** | 没有明文载荷（纯二进制机密） |
| 1.dmp 的 DPAPI_SYSTEM / NL$KM | 44 / 64 | 二进制，正确标记为 `binary` |

实测 Target.vmem（Windows 7）：

```
DefaultPassword → flag{W31C0M3 T0 THiS 34SY F0R3NSiCX}
DPAPI_SYSTEM    → （二进制，正常）
```

## 老内核（XP / Server 2003 x86）怎么办

Volatility 3 靠微软符号服务器上的 PDB 定位内核结构。**部分老内核的 PDB 微软从未公开**，
这时 Vol3 会报：

```
WARNING volatility3.framework.symbols.windows.pdbutil: Symbol file could not be downloaded
Unable to validate the plugin requirements: ['plugins.Info.kernel.symbol_table_name']
```

MemForge 现在会**先只跑 windows.info 探一次符号**，失败就立刻停止（几秒内），
并在页面顶部写明原因，不会让 30 多个插件挨个白跑。

这类镜像请改用 **Volatility 2**（本仓库不驱动 vol2，只是给你命令）：

```bat
:: 1. 先定 profile
volatility_2.6_win64_standalone.exe -f memory.img imageinfo

:: 2. 用 imageinfo 给的 profile 跑插件
volatility_2.6_win64_standalone.exe -f memory.img --profile=Win2003SP1x86 pslist
volatility_2.6_win64_standalone.exe -f memory.img --profile=Win2003SP1x86 filescan
```

实测（HDCTF2019 的 128MB memory.img，Win2003 x86）：pslist 6.1 秒 / filescan 6.0 秒。

## 已知限制

- `windows.timeliner` 默认不跑（2GB 镜像可能 10 分钟以上），需要时在「杂项时间线」里手动重跑
- 剪贴板与浏览器历史没有原生 Vol3 插件：这两项靠「文件」标签里的对象 + 深挖搜索间接覆盖
- dump 能不能成功取决于该文件的页面是否还在内存里：进程正在用的 DLL/exe 成功率最高，早就关掉的文件经常「取不到内容」
- 全镜像深挖要读整个文件（2GB 约 10-20 秒），不建持久索引

## 许可证

本项目代码：**MIT**（见 LICENSE）。

### 第三方组件

- **Volatility 3** 是 **Volatility Software License 1.0 (VSL)**，允许免费使用与修改，
  但对「执行 Volatility 的软件、解析其结果的 wrapper」有 copyleft 要求 —— 本项目属于此类，
  因此**以源码形式公开**，满足 VSL 的 Additions 条款。分发衍生版本时同样需要公开源码。
- **MemProcFS** 是 **AGPL-3.0**。本仓库**不包含**其二进制；自行下载使用即可。
  如果你把 MemProcFS 打进自己的分发包，需要遵守 AGPL（提供源码/许可声明）。
- 分析对象的合法性由使用者自行负责。

## 免责声明

内存取证涉及他人数据。请只分析你有权分析的对象（自己的机器、CTF 靶机、授权范围内的取证目标）。

## 更新日志

### v2.0.7

**① 新增「取网络」：MemProcFS 重建 TCP/UDP 连接**

Vol2 的 `connscan` / `sockets` / `sockscan` 在 OtterCTF 上全是 0 行（TCP 结构被覆盖）。
改用 MemProcFS 的库内 VFS：

```python
vmm = memprocfs.Vmm(["-device", image, "-disable-python"])
vmm.vfs.read("/sys/net/netstat.txt", 4<<20)
```

`vmm.vfs` 是库内 VFS，**不需要 Dokan、不需要 -mount**。实测同一镜像：

```
PID   Process           LocalAddr             ForeignAddr  State      Proto
4     System            [::]:445              ***          LISTENING  TCPv6
500   lsass.exe         0.0.0.0:49155         ***          LISTENING  TCPv4
2836  BitTorrent.exe    0.0.0.0:20830         ***          LISTENING  TCPv4
4     System            192.168.202.131:1...  ***          UDPv4
（58 行）
```

没装 MemProcFS 时回退 Vol2 的三个网络插件，仍然空就给出可操作的提示。

**② 新增「扫 hive 残留」：自己扫 regf 签名**

Vol2 的 `hivescan` 只认「已挂载」的 hive（OtterCTF 上 13 个），内存里被卸载的 hive 一分钱扫不到。
这里直接按平铺 raw 扫 `regf` 魔数，再按 hive base block 头解析：

| 偏移 | 字段 |
|---|---|
| 0x000 | `regf` 签名 |
| 0x004 / 0x008 | primary / secondary sequence |
| 0x00C | last write time（FILETIME）|
| 0x014 / 0x018 | major / minor version |
| 0x01C | file type（0=primary, 1=log）|
| 0x024 | root cell offset |
| 0x028 | hive bins data size |
| 0x030 | 文件名（UTF-16LE，**固定 64 字节，没有长度字段**）|

**判定有效 hive**：`major ∈ [1,5]` 且 `ftype ∈ {0,1}`，再看 `seq1 == seq2`：

| Status | 含义 |
|---|---|
| 已加载 | seq1==seq2 且 bins≥4096 |
| 未初始化 | bins < 4096 |
| 写入中（seq 不一致）| hive 正在写（或假命中）|

**实测 OtterCTF（2 GB）**：扫描 **2.9 秒**，13 命中 / **11 个有效 hive**（+2 个未初始化 = 13，与 hivelist 完全对上）。

> 注意：**OtterCTF 这个镜像本身没有卸载残留**，所以这个功能在这里不会比 hivescan 多扫出东西 ——
> 它的价值在**内存里有被卸载 hive** 的镜像上（hive 被删/换出后 base block 还留在池里）。

**③ 顺手修的**

- `api_rows` 的 hivescan 增强（v2.0.6 加的 Name/Status 反查）保留。
- 新增虚拟视图模式（`S.virtualMode`）：扫 hive / 取网络 的结果不会被后台轮询的 `reload()` 覆盖。

### v2.0.6

**① 修 pstree 永远 0 行**

Vol2 的 `pstree` **不支持 `--output=json`**：

```
$ volatility_2.6_win64_standalone.exe -f X.vmem --profile=Win7SP1x64 pstree --output=json --output-file=o.json
exit code = 1，输出文件 0 字节
```

所以它在插件表里的 phase 是 0（从不单独跑），本该由 `_ensure_tree()` 从 pslist 的
PID/PPID 重建。但 `_ensure_tree` 只在 `_try_vol2` 里被调一次 —— 那一刻 **pslist 还没跑**，
`count(pslist) == 0` 直接 return，于是 pstree 永远空。

改成：`api_tabs` / `api_jobs` 每次查询时顺手补一次（用 `meta.tree_built` 保证只算一遍）。
实测 pstree 从 **0 → 63 行**，带 `_depth` 缩进，UI 里有 ├─ 树形。

**② hivescan 补名字**

Vol2 的 `hivescan` 只吐物理偏移，**一列数字没有任何 hive 名**：

```
Offset(P)
------------------
0x000000000b92b010
0x000000000db41410
...
```

看着像「扫出来的东西很少」，其实是没信息量。现在用 `hivelist` 的 `Physical → Name`
反查一遍，多出 `Name` 和 `Status` 两列：

| Name | Offset(P) | Status |
|---|---|---|
| \??\C:\Users\Rick\ntuser.dat | 194162704 | 已加载 |
| \SystemRoot\System32\Config\SAM | 558764048 | 已加载 |
| [no name] | 759959568 | 已加载（无名字） |
| — | … | 已卸载 / 内存残留 |

**注意 13 行是 Vol2 的真实上限**，不是解析丢失：原生 `hivescan` 在 OtterCTF 上也只有 13 行
（`hivelist` 也是 13）。Vol2 的 hivescan 只认「已挂载」的 hive，扫不到卸载残留；
要看残留得上 Vol3 或做原始字节扫描（「深挖镜像」）。

**③ 全面核对 25 个 Vol2 插件的行数**

对照过原生命令，其余「行数不一致」都是**我一开始的对比方法错了** —— 文本输出里
hexdump、反汇编、描述是**多行一块**，JSON 是**一行一条结构化记录**：

| 插件 | JSON 行 | 文本行 | 说明 |
|---|---|---|---|
| svcscan | 413 | 3716 | 每服务 9 行字段 → 413×9 |
| malfind | 33 | 1174 | 每命中含 hexdump+反汇编 → 33×35 |
| userassist | 56 | 817 | 每条含 Raw Data hexdump |
| devicetree | 124 | 924 | 树形缩进行 |
| cmdline | 63 | 181 | 长命令行折行 |
| dlllist | 2582 | 2874 | 表头/分组行 |
| **pstree** | **0** | 63 | **真 bug，已修** |

### v2.0.5

**① 修「爆破全部」按钮消失**

`updateCrackBar()` 判断的是 `r.raw.nthash`（Vol3 的字段名），但 **Vol2 的 `hashdump`
只输出一列 `Hash`**，值是 pwdump 整行：

```
{"Hash": "Rick:1000:aad3b435b51404eeaad3b435b51404ee:518172d012f97d3a8fcc089615283940:::"}
```

于是 `pool.length === 0` → 按钮 hidden。OtterCTF 这类 Vol2 镜像上，3 行哈希摆在那儿
却一个爆破入口都没有。

现在统一成 `crackEntries(raw)`，两种格式都认：Vol3 的 `{User, RID, NTHash}` 和
Vol2 的 `{Hash: "user:rid:lm:nt:::"}`（按 `:` 切第 4 段）。四处调用（按钮显示、
单行爆破、批量爆破、详情面板）全走这一个函数。

**② 新增「编解码」**

工具栏多一个按钮，支持 15 种：

| 类别 | 算法 |
|---|---|
| 编码 | Base64 / Base64 URL 安全 / Base32 / Hex / Hex Dump（带偏移和 ASCII 列）|
| 文本编码 | UTF-16LE / UTF-16BE / URL 百分号 / HTML 实体 / ROT13 |
| 单向哈希 | MD5 / SHA1 / SHA256 / **NTLM** / CRC32 |

- 解码结果优先按 utf-8 → utf-16-le → gbk → latin-1 试，能读出 85% 可打印字符才当文本，
  否则给 hex，不硬塞乱码。
- UTF-16 解码会按 4 字符对齐截断（少一个 `00` 时不吐 U+FFFD）。
- 打开时自动把当前表格首行的 `Data` / `Hash` / `Value` 带进输入框，
  省得从表格复制粘贴。
- 切算法/切模式自动重算，结果可一键复制。

**实测**

```
base64  decode  TW9ydHlJc1JlYWxseUFuT3R0ZXI=            → MortyIsReallyAnOtter
hex     decode  4d6f72747949735265616c6c79416e4f74746572 → MortyIsReallyAnOtter
utf16le decode  4d006f00...72 00（80 字符）             → MortyIsReallyAnOtter
ntlm    encode  anxinqi                                 → 7f21caca5685f10d9e849cc84c340528
md5     encode  anxinqi                                 → ec01d1f3ce57de74460a1c2764a1728f
```

### v2.0.4

**修两个让「LSA 密钥」白屏的 bug**（OtterCTF 的 `lsadump` 一行都看不到）

**① 前端：少于 3 行的结果集，所有列都被过滤掉**

`buildCols()` 里原来是：

```js
const minHit = Math.max(3, Math.floor(rows.slice(0, 400).length * 0.12));
const keys = [...score.keys()].filter((k) => score.get(k) >= minHit || pref.includes(k));
```

`lsadump` 只有 2 行 → `minHit = max(3, 0) = 3` → 每个字段的出现次数都是 2 < 3
→ **所有列被滤掉** → 表头空、表格全空，但状态栏还写着「2 行 · 已载入 2」。
`cachedump` 只有 1 行时更明显。改成：

```js
const nSample = Math.min(rows.length, 400);
const minHit = nSample < 25 ? 1 : Math.max(3, Math.floor(nSample * 0.12));
```

**② 后端：LSA secret 只给 hex，不给明文**

Vol2 的 `lsadump` 吐的是 `{Item: "DefaultPassword", Data: "28000000...4d006f00..."}`，
界面原样显示 128 个 hex 字符，得自己拿计算器看 `4d 00 6f 00 72 00 74 00 79 00` 是什么。

现在 `api_rows` 会调 `decode_lsa_secret()` 自动解一遍，多出一列 **Decoded**：

| Item | Decoded | Data |
|---|---|---|
| DefaultPassword | **MortyIsReallyAnOtter** | 28000000... |
| DPAPI_SYSTEM | （44 字节二进制，需 DPAPI_SYSTEM 解密） | 2c000000... |

解码规则：DWORD `declared` 长度 + 跳过 12 字节头 + 后面按 UTF-16LE 试解；
解不出可读文本时退回显示「N 字节二进制」，不会像之前那样吐乱码。

**实测（OtterCTF.vmem / Vol2 后端）**

```
Item            Decoded                                Data
DefaultPassword MortyIsReallyAnOtter                    280000000000000000000000000000004d006f0072...
DPAPI_SYSTEM    （44 字节二进制，需 DPAPI_SYSTEM 解密）  2c0000000000000000000000000000000100000036...
```

### v2.0.3

**修「好多东西都解析不出来」**（OtterCTF.vmem 这类镜像）

根因：**VMware 快照只导出了 `.vmem`，没带 `.vmss` 元数据**。Volatility 3 遇到这种文件行为很迷惑 ——

```
$ vol -f OtterCTF.vmem windows.info      # 看起来一切正常
Kernel Base   0xf80002a09000
DTB           0x187000
Symbols       ...ntkrnlmp.pdb/3844DBB9...-2.json.xz
Is64Bit       True

$ vol -f OtterCTF.vmem windows.pslist    # 但这里就空了
（0 条，1 秒返回）
```

`windows.info` **能"成功"**（内核基址、DTB、PDB 符号都认得出来），但 pslist 遍历
`ActiveProcessLinks` 时读到的每一页都是空的 → 返回 0 条。于是界面上所有标签全空。

顺带还有个假象：`windows.info` 里的 `Major/Minor = 33036.65506`、`MachineType = 19597`
都是**读错的值**（正常应是 15.7601 / 34404），也是同一个原因 —— 内存读出来是垃圾。

**Volatility 2 对这文件完全正常**：

```
$ volatility_2.6_win64_standalone.exe -f OtterCTF.vmem --profile=Win7SP1x64 pslist
（2 秒出 44 个进程：BitTorrent.exe / LunarMS.exe / WebCompanion.exe ...）
```

它把 `.vmem` 当平铺 raw 直读，不需要 `.vmss`。**所以这个文件其实不是 sparse 的，
只是扩展名叫 .vmem 而已**（Vol2 的 imageinfo 显示 `AS Layer2: FileAddressSpace` 就是证据）。

**改了什么**

1. **自动探测回退**：`windows.info` 成功之后，再同步跑一次 `windows.pslist`；
   **0 条 → 判定 Vol3 引擎对这个镜像不可用 → 自动切 Vol2**，不再让 30 多个插件全跑空。
2. **新增 `--vol2` 参数**：强制用 Vol2 后端起（省掉那 1 秒探测，也方便沟通）。
3. **Vol2 打进 exe**：`vol2/volatility_2.6_win64_standalone.exe`（15.1 MB，GPLv2）随包分发，
   开箱即用，不需要用户自己装。dist 从 124 MB → **139 MB**。
4. 切后端时清掉 Vol3 残留的 overview 行（否则会混着 `Major/Minor 33036.65506` 这种错值）。

**实测（OtterCTF.vmem，2 GB，Win7SP1x64）**

| 后端 | 结果 |
|---|---|
| Vol3（默认）| windows.info 成功、**pslist 0 条、1 秒**、所有标签全空 |
| Vol2（自动回退后）| **14,308 行** |

```
概览 14 / 进程 8,975 / 网络 0 / 服务驱动 881 / 注册表凭据 307 /
文件 2,865 / 注入检测 1,261 / 杂项 5 / 文件系统 0
└─ pslist=63 pstree=63 psscan=66 cmdline=63 dlllist=2582 ldrmodules=3438
   svcscan=413 driverscan=124 filescan=2865 malfind=33 ssdt=1228 hashdump=3 lsadump=2
```

**网络 和 文件系统 这两个标签在 Vol2 后端下是空的** —— Vol2 没有 netstat / 挂载相关插件，
不是解析失败。要这两项得能跑通 Vol3（也就是镜像得带 `.vmss`）。

### v2.0.2

只改一件事：`/api/meta` 里的 `version` 之前忘了跟着发版号走，v2.0.1 的包里还显示 2.0.0。

### v2.0.1

**修了两个 Release 阻断问题**（v2.0.0 的 zip 里这两条都是坏的）

- **打包漏了 pypykatz**：`requirements.txt` 里没写，CI 装依赖时跳过了，导致 v2.0.0 的
  exe 里「提取 lsass 凭据」按钮直接报没装 pypykatz。已补进 requirements。
- **hashcat 单实例锁**：hashcat 自己维护一把锁，上一个实例没退干净时新实例会
  报 `Already an instance ... running on pid N` 然后 **0.08 秒退出**，界面上表现为
  「爆破瞬间完成但一个都没中」。现在每次爆破用独立的 `--session mf<uuid>` +
  `--restore-disable`，互不干扰。
- 顺带：hashcat 的输出改成重定向到文件（不再用 `capture_output`）——
  PyInstaller 出来的 exe 里给子进程开管道偶尔拿不到退出码，报 4294967295(-1)。

修完实测：exe 里爆破 rockyou **2.2 秒**命中，lsass 提取 **3.0 秒**出 `anxinqi`。

### v2.0.0

**新增**

- **lsass 凭据提取**：从 lsass 进程内存直接挖 wdigest 明文和 MSV 哈希。
  走 MemProcFS 的 **Python bindings（vmm.dll）**读 VAD，**不需要 Dokan 挂载**。
  实测 1 GB 的 Win7 镜像：**1.2 秒 / 19 MB 内存段**，解出 `taqi7 / anxinqi`。
- **内置 rockyou.txt**（1434 万条，50.9 MB gzip 随 exe 打包，首次解压 0.5 秒）。
- **hashcat 后端**：NTLM 爆破从纯 Python 的 **330 秒降到 4.3 秒**（69.8 GH/s @ RTX 5070）。
  没装 hashcat 自动退回纯 Python。
- **批量 dump**：勾选多行 → 「开始 dump」，带全选按钮；实测 1043 个地址 500 个成功（47.9 %）。
- **Volatility 2 后端**：老系统（XP/2003）用 Vol2 standalone，15 秒出首屏，网络视图有 32 行。
- **LSA 机密解码**：把 `lsadump` 的 Hex 解成明文，修掉了之前的乱码 bug。

**修复**

- exe 双击闪退：`ctypes.wintypes` 是延迟 import，PyInstaller 扫不到 → 打包后文件选择框
  静默返回空、进程直接退出。已在 spec 里补 hiddenimport，并加了 `startup.log`。
- 进程树从 `pslist` 的 PPID 在前端重建。
- 表格列宽可拖拽调整。

**打包体积**

| 版本 | 解压后 |
|---|---|
| v1.0.0 | 60 MB |
| v2.0.0 | **124 MB**（+ rockyou 50.9 MB + pypykatz 依赖链 18 MB） |
