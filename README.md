# CTR 分块正文记录

`chunked_transfer_records` 是离线采集组件，提供分片输入的 Python 库和本地文件转换命令。格式为自有 CTR v1 和 CTP v1，作用范围是采集记录，独立于 HTTP 互操作。使用 Python 3.11 及以上的标准库。在支持 `flock`、同目录原子替换与目录 `fsync` 的本地 POSIX 文件系统使用 CLI。

## 运行

```sh
work=$(mktemp -d)
python3 -B -c 'import sys; sys.stdout.buffer.write(b"CTP\x01x-kind:sample\r\n\r\n\x03\x00\x00\x00A\x00Z\r\n")' > "$work/in.ctp"
python3 -B -m chunked_transfer_records encode "$work/in.ctp" -o "$work/out.ctr"
python3 -B -m chunked_transfer_records verify "$work/out.ctr"
cat "$work/out.ctr" | python3 -B -m chunked_transfer_records decode - -o "$work/back.ctp"
cmp "$work/in.ctp" "$work/back.ctp"
python3 -B -m unittest discover -s tests
python3 -B tools/verify_baseline.py --report-dir "$work/evidence"
python3 -B tools/verify_archive.py --report-dir "$work/archive-evidence"
```

成功的命令在 stdout 输出 `records`、`body_bytes`、`raw_bytes` 和规范 CTP 流的 `ctp_sha256`。`verify` 读取 CTR，`encode` 读取 CTP，`decode` 读取 CTR 并输出规范 CTP。`-` 可用于各命令的输入。输入流应提供数据或关闭写端送出 EOF。基线对受控子进程设置各阶段期限，超时强杀并回收。失败命令在 stderr 输出 JSON 分类、适用的偏移和详情，退出码非零。

## 字节格式

两个格式都允许空流及连续记录。`CRLF` 为 `0d 0a`，下述版本字节为二进制 `01`。

| 格式 | 记录布局 |
| --- | --- |
| CTR | `CTR` + `01` + 头区 + 正块序列 + `0\r\n` + 尾区 + 32 字节原始 SHA-256 |
| CTP | `CTP` + `01` + 头区 + 4 字节小端无符号正文长度 + 正文 + 尾区 |

头区和尾区均由 `name:value\r\n` 行组成，以空 `CRLF` 结束。名称是 1 至 64 个 ASCII 字母、数字或连字符，读取时转为小写，禁止 `content-length`、`transfer-encoding`、`trailer`。值可长 0 至 1024 字节，每字节来自 `20` 至 `7e`，冒号后原样保留，包括空格、冒号及空值。每区保留重复项和顺序，上限 64 项和 16 KiB（含终止空行）。非法控制字节、折叠和错误换行均拒绝。

正块以 1 至 8 个 ASCII 十六进制数字开始，可有前导零，可用大写或小写。后接任意合法扩展、CRLF、声明长度的原样正文和 CRLF。编码每 4096 字节形成一个正块，最后不足 4096 字节单独形成一块。写最短小写长度，无扩展。空正文直接写字面零块，解码也只接受这个零块写法。

每个扩展形如 `;key=value`。键与 token 均使用 ASCII 字母、数字、连字符或下划线。键长 1 至 32 字节，大小写不敏感，同一行唯一。值由长 1 至 64 字节的 token、双引号字符串、或由逗号分隔值的非空圆括号列表构成。引号内允许可打印 ASCII，转义仅允许 `\"` 和 `\\`，展开后可为空，最多 128 字节。语法位置禁止额外空白。每行上限 8 个扩展、32 个值节点（列表本身也计数）、3 层列表和 512 字节（含 CRLF）。扩展只在扫描时校验。例 `01;x=(tok,"a\"b",(nested))\r\n` 声明一字节正块。

每个正块最多 64 KiB，每条最多 2048 个正块、1 MiB 正文及 3 MiB CTR 线路字节；每流最多 4096 条，CTR 和 CTP 的输入、输出分别最多 32 MiB。CTR 摘要覆盖从魔数到尾区空行结束的实际字节，检测记录损坏。EOF 只在记录之间有效。移除末尾完整记录仍可能产生合法流，需要调用方提供独立清单来验证文件完整性。

## 库接口与偏移

```python
from chunked_transfer_records import Decoder, Encoder, RawReader

parts, records = [], []
encoder = Encoder(parts.append)
encoder.begin([(b'X-Kind', b'sample')])
encoder.feed(b'A\x00')
encoder.feed(b'Z')
encoder.end([(b'X-End', b'ok')])
encoder.finish()

decoder = Decoder(records.append)
for piece in parts:
    decoder.feed(piece)
decoder.finish()
assert records[0].body == b'A\x00Z'
```

`Decoder` 和 `RawReader` 的同步回调分别在 CTR 摘要通过、CTP 尾区结束后得到一个 `Record`。字段用有序二元组表示，正文为 `bytes`，`start`、`end` 是相对于输入流的零基半开区间。既往成功记录继续有效。编码器的同步回调收到有界字节段，最终摘要发出前的字节属于未完成记录。每次新流调用 `reset(receiver)` 可重新绑定回调，清除偏移、状态、错误及限额；失败与成功结束之后均禁止继续 `feed`，回调期间也禁止重入同一实例。不同实例可交错调用。`offset` 是扫描器已消费字节数，编码器以已接受的规范 CTP 逻辑字节计数，`output_bytes` 是成功交付给编码回调的线路字节数。

错误遵循线路扫描顺序。当前位置先判输入字节预算，再判魔数、版本或换行边界。字段及块长行先判行与字段区字节限额、换行和字符范围，行结束后应用字段或块语法及声明的累计限制。字段语义和块长错误指向行开始，字符、换行错误指向被拒字节，扩展语法指向相应位置，缺失字符可以指向行尾的 CR。CTP 长度声明错误指向长度字段第一字节，CTR 摘要错误指向摘要第一字节。已消费位置可能在报错点之后，例如已读完摘要才发现不符。`finish()` 从部分记录报 `truncated`，偏移是实际 EOF。回调异常使会话失败，普通异常包装为 `receiver`，坐标为调用回调时的消费进度。库使用同步回调，调用者负责其等待时限及自行留存的记录。

读取器留存当前正文、两区字段及有界扫描状态。交付时最多短暂共存一份正文副本；编码器待写的正文缓存不足一块，CLI 的每次 I/O 上限为 16 KiB。暂存文件每目标每写者最多一个，每份上限 32 MiB。写者在受信任的本地父目录中用持久的私有锁文件做非阻塞排他锁，`.ctr-` 命名空间保留给协议实现。输出须为普通文件或尚未存在的路径，拒绝符号链接及与已打开输入同设备同 inode 的目标。只在持锁时按记录的暂存名、所有者、权限与设备、inode 清理已确认归属的残留。进程在登记暂存身份之前中止时，可能需要人工核实并清理孤立暂存。

## 归档验收与批量调阅

```python
from chunked_transfer_records import Archive

archive = Archive()
archive.accept('collection.ctr')          # 整份文件通过 CTR v1 校验后生效
stream = archive.retrieve([63, 1, 2, 1])  # 规范 CTP v1 字节，重复序号重复交付
assert archive.retrieve(()) == b''        # 空请求返回空流
```

`Archive` 面向本地可寻址的普通 CTR v1 文件，供嵌入式调用方使用。`accept(path)` 用现有 `Decoder` 从头扫描至合法 EOF，包含以后可能永不被调阅的记录；空文件可作为空档案验收。校验失败沿用现有错误类别与从候选文件开头算起的零基偏移，已经生效的版本继续服务。验收结束后每条记录只留存起止偏移和 32 字节线路 SHA-256，定位与核验信息随记录数线性增长；不留存正文、完整线路记录或归档副本。成功验收以原子替换发布新版本，允许在调阅期间验收另一份文件。

`retrieve(indices)` 接收零至 16 个零基记录序号，按请求顺序返回可直接交给 `RawReader` 的规范 CTP v1 字节流；字段空格、空值与重复项次序与整流解码结果一致。每次调阅在开始时绑定当时生效的版本并全程使用该版本：切换前开始的调阅用旧版，切换后开始的调阅用新版。调阅重新打开文件，用 `pread` 按验收坐标重读每条被请求记录（单次读取不超过 16 KiB），先经完整 `Decoder` 校验，再比对验收时记录的线路摘要。磁盘字节变化后，畸形记录沿用原 CTR 文件坐标报错；正文被改动后即使重新封出合法记录摘要，也在该记录摘要第一字节处报 `checksum`。只涉及未请求记录的等长在位改动不影响其他记录调阅。局部核验失败不使版本失效，同一版本可再次发起请求。任一号越界或任一被请求记录核验失败时整次请求不交付结果。`read_bytes` 与 `last_read_limit` 分别记录最近一次调阅读取的归档字节合计（重复读取照计）与最大单次读取请求。

`tools/verify_archive.py` 用基线种子 583021 的 worker 0 大正文组非规范副本（64 条、每条正文 65,537 字节、整份 4,219,584 字节）做离线回归：夹具准备与首次验收在计量窗外，预热一轮后以新进程和新工作目录实测三轮，每轮一次 `[63, 1, 2, 1]` 调阅，取读取字节最大值并断言不超过 197,793（恰为三条唯一记录各读一次）；输出与独立参考向量逐字节比对。再把末条摘要末字节翻转最低位作为候选新版，断言在偏移 4,219,552 报 `checksum` 且旧版本仍能完成原请求。

发布先通过正常读取入口扫描暂存，核对规范原始流摘要、正文长度、原始流长度与记录数，再同步暂存，原子替换目标，最后同步父目录。替换前异常保留已有目标或缺席状态。`publication_uncertain` 表明替换已执行，但父目录同步失败，掉电持久性待确认。可用 `verify` 检查 CTR 目标，或将 CTP 目标编码到另一个路径并核对 JSON 摘要与期望值。目录同步和原子替换依赖文件系统对这些语义的实际支持。

基线只使用标准库，编译产物和运行文件在临时目录。每轮两个直接工作进程同时起跑，分别完成三组输入的编码、解码和发布。预置输入与独立核验均在计时窗外。另有两个真实 CLI 在暂存同步后、替换前被强杀，验证同目标锁争用、原输出保持和重启恢复。报告的末行是 `systems-baseline-v1` JSON，包含完整捕获日志、输入摘要、工作进程退出状态、恢复证据与环境；峰值 RSS 为三次实测的六个工作 PID 中最大的 `wait4` 生命周期峰值。
