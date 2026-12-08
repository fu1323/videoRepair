# HTTP-FLV (HEVC) 二进制结构损坏分析与流式无损恢复复盘

本文档记录了自研直播下载器因缓冲区写入未截断导致的 FLV 二进制损坏问题、取证推导过程、四类边界碰撞案例，以及流式 `O(1)` 内存恢复程序 [recover_flv.py](file:///Volumes/KIOXIA/%E6%9C%AA%E5%91%BD%E5%90%8D%E6%96%87%E4%BB%B6%E5%A4%B9%203/Douyin_LiveFlv_Downloads/recover_flv.py) 的算法与工程实现细节。

---

## 1. 问题背景与 Bug 根因

### 1.1 故障现象
下载保存的抖音 HTTP-FLV 直播文件（视频编码为国内 CDN 扩展的 `CodecID = 12` HEVC，音频为 44.1kHz AAC）：
- 文件体积异常膨胀（实际有效数据仅占 `43% ~ 93%`），且所有损坏文件的字节总大小均为 **`4096` 的整数倍**。
- `ffprobe` / `ffmpeg` 解析在第二个 Tag 之后立刻报 `Packet mismatch`、`No start code is found`，无法正常解码与播放。

### 1.2 下载程序 Bug 还原
下载器在循环外分配了固定长度的复用缓冲区 `byte[] buffer = new byte[4096]`，每次调用 `inputStream.read(buffer)` 后，误调用了 `outputStream.write(buffer)`（写出了整块 `4096` 字节），而未传入本次实际读取字节数 `len`：

```java
// ❌ 导致损坏的写法
byte[] buffer = new byte[4096];
int len;
while ((len = inputStream.read(buffer)) != -1) {
    outputStream.write(buffer); // 未截断！把 [len .. 4095] 区间内的旧残留数据一并写入了磁盘
}

// ✅ 正确写法
byte[] buffer = new byte[4096];
int len;
while ((len = inputStream.read(buffer)) != -1) {
    outputStream.write(buffer, 0, len);
}
```

> [!IMPORTANT]
> `InputStream.read(byte[] b)` **不保证填满缓冲区**。在 HTTP `Transfer-Encoding: chunked` 或 TLS/TCP 分段传输下，只要底层 Socket 缓冲区当前可读数据少于 `4096` 字节（例如单帧 AAC 音频 Chunk 仅约 `170` 字节，或单个 TCP MSS 分段仅 `1400` 字节），`read()` 就会立即返回 `len < 4096`，导致每次短读都在文件中掺入 `4096 - len` 字节的历史脏数据。

---

## 2. 二进制取证分析

### 2.1 缓冲区残留污染机制
以样本 `outputFileMon Jan 27 01:56:19 CST 2025.flv`（`178,421,760` 字节 = `43,560 × 4096`）的前 3 个 `4096` 字节块为例：

```mermaid
flowchart TD
    init["初始状态 B[-1]: 4096 字节全 0x00"] --> r0["第 0 次 read: 返回 L_0 = 2025 字节<br/>(FLV头 13B + ScriptTag 1993B + AudioHeader 19B)"]
    r0 --> b0["写入 Block 0 (4096B):<br/>[0..2024] 新数据 | [2025..4095] 残留 0x00"]
    b0 --> r1["第 1 次 read: 返回 L_1 = 128 字节<br/>(HEVC Video Sequence Header Tag)"]
    r1 --> b1["写入 Block 1 (4096B):<br/>[0..127] 新数据 | [128..2024] 残留 Block 0 的 ScriptTag | [2025..4095] 残留 0x00"]
    b1 --> r2["第 2 次 read: 返回 L_2 = 177 字节<br/>(首帧 AAC Audio Tag)"]
    r2 --> b2["写入 Block 2 (4096B):<br/>[0..176] 新数据 | [177..2024] 残留 Block 0 数据 | [2025..4095] 残留 0x00"]
```

### 2.2 网络分段特征在块长分布中的印记
对多份数 GB 损坏文件的真实读取长度 $L_k$ 做频次统计后，可以清晰看到底层网络栈的传输指纹：
- **小块（`165 ~ 260` 字节）**：对应 CDN 按单帧推送的 AAC 音频 FLV Tag。
- **TCP / HTTP Chunk 特征长度**：
  - `1400` 字节：恰好为 1 个 **TCP MSS**（`1400` 字节净荷），`2800` 为 2 个合并的 TCP 分段。
  - `1391` 字节：`1400 - 9 = 1391`（首个 TCP 分段扣除了 `9` 字节的 HTTP Chunk 帧头，如 `\r\n1000\r\n` 或 `\r\n2000\r\n`）。
  - `1391 + 1400 + 1305 = 4096`：服务端下发的一个 `4096` 字节 HTTP Chunk 被拆分为 3 次 `read()` 返回。
  - `1391 + 1400 × 4 + 1201 = 8192`：服务端下发的一个 `8192` 字节 HTTP Chunk 被拆分为 6 次 `read()` 返回。

---

## 3. 核心难点：为什么简单“尾部比对去重”会失败？

设损坏文件的第 $k$ 个块为 $B_k[0 \dots 4095]$（$k \ge 0$，规定虚拟初始块 $B_{-1} = \mathbf{0}$），第 $k$ 次 `read()` 的真实读取长度为 $L_k \in [1, 4096]$。

根据复用缓冲区的覆盖规则，区间 $[L_k, 4095]$ 未被本次读取触碰，必然满足：

$$
\forall i \in [L_k, 4095], \quad B_k[i] = B_{k-1}[i]
$$

将 $B_k$ 与 $B_{k-1}$ 按 4096 字节大端整数做异或 $D_k = B_k \oplus B_{k-1}$，统计最低非零位即可在常数时间内得到相同后缀长度 $S_k$，从而得出真实长度的**严格物理下界**：

$$
\text{min\_len}_k = 4096 - S_k \le L_k
$$

> [!WARNING]
> **后缀碰撞陷阱（$\text{min\_len}_k < L_k$）**：只要本次新读入的末尾若干字节 $B_k[L_k - \delta \dots L_k - 1]$ **恰好等于**缓冲区同一位置残留的旧字节 $B_{k-1}[L_k - \delta \dots L_k - 1]$，异或后缀就会多吞掉 $\delta$ 个真实有效字节（即 $L_k = \text{min\_len}_k + \delta$）。一旦某块少恢复 1 个字节，后续所有 FLV Tag 边界与 HEVC CABAC 算术编码流将全部错位损坏。

在实测的 4 个样本（共约 7 GB、逾 176 万个数据块）中，共检出并消解了 **7,128 处后缀碰撞**，涵盖以下 4 种典型场景：

### 场景 A：满块与短块的单字节随机碰撞（$\delta = 1$）
- **满块末尾碰撞**：在 `Mon Jan 27` 样本的 `15,293` 个 `4096` 满块中，有 `58` 个块满足 $B_k[4095] = B_{k-1}[4095]$（理论期望 $15293 / 256 \approx 59.74$），导致 `min_len = 4095`。
- **NALU 长度高位零字节碰撞**：在 `Tue Jan 28` 第 `2613` 块（`off = 1383`）中，`read()` 实际读入了 `1400` 字节，其第 `1399` 字节恰好是 4 字节 HEVC NALU 长度 `00 00 13 7a` 的最高位 `0x00`，而上一块 `B[2612][1399]` 也恰好为 `0x00`，导致 `min_len = 1399`，下一块 `2614` 开头只剩后 3 字节 `00 13 7a`。

### 场景 B：连续等长音频帧的 `PreviousTagSize` 结构性碰撞（$\delta = 4 \sim 8$）
- 当连续两个块各自承载一帧**字节数完全相同**的 AAC 音频 Tag（例如总长均为 `177` 字节，`DataSize = 162`）时，两块在偏移 `173..176` 处的 4 字节 `PreviousTagSize` 均为 `00 00 00 ad`，必然发生至少 `4` 字节碰撞。
- 若两帧 AAC 码流尾部的字节对齐填充位也相同，碰撞可达 `8` 字节（如 `Mon Jan 27` 第 `40635` 块：`min_len = 165`，真实 $L = 173$，$\delta = 8$）。

### 场景 C：跨块 Video Tag Header 同偏移重合碰撞（$\delta = 7 \sim 14$）
- 在 `Wed Jan 29` 第 `780,890` 块中，当前块与上一块 `780,889` **恰好都在块内偏移 `1377` 处开启了一个新的 HEVC P 帧 Tag**，且当前块在 `L = 1391`（TCP 首包特征值）处截断：
  ```text
  Block 780889 [1377..1390]: 09 000d77 357320 | 00 000000 2c 01 00
  Block 780890 [1377..1390]: 09 001165 35734d | 00 000000 2c 01 00
                                                ^^^^^^^^^^^^^^^^^^^^
                                        偏移 1384..1390 共 7 字节完全相同！
  ```
- 由于 `TimestampExtended (00)` + `StreamID (000000)` + `HEVC Interframe Header (2c 01)` + `CTS 高位 (00)` 全部固定相同，`min_len` 退化到了 `1384`（$\delta = 7$）；极端情况下若时间戳高位与 `CTS` 全部相同，帧头重合最高可达 `14` 字节。

### 场景 D：直播流中途重连（时间戳归零）与 EOF 残帧截断
- **推流重连时间戳跳变**：`20250102` 样本在第 `77,950` 块时间戳已达 `1,579,516 ms`（26 分 19 秒），第 `77,953` 块主播端重连下发新 `onMetaData` 后，首个关键帧时间戳跳回 `909 ms`（`0x00038d`）。帧头校验不能假设全局时间戳单调或相邻差值小于固定阈值。
- **EOF 尾部截断**：`20250102` 在最后 3 块（`226,281..226,283`）下载结束时差最后 4 字节未写完 `PreviousTagSize`，恢复器需在文件末尾识别残帧并干净截断在最后一个完整 Tag 处。

---

## 4. 恢复程序架构与 V1 → V2 代码改动详解

第一版（V1）针对 `170 MB` 单段无重连样本编写，耗时 `0.35s`；但在处理 `884 MB ~ 3.37 GB` 的长直播样本时暴露出了报错、高内存与卡死问题。第二版（V2）对 **6 个核心模块**进行了重构。

### 4.1 V1 与 V2 核心改动总览表

| 模块 | V1（初版全内存 DFS） | V2（流式 `O(1)` 内存 + MAP 线性版） | 解决的实际问题 |
| :--- | :--- | :--- | :--- |
| **1. I/O 与内存模型** | `f.read()` 全量读入 + `blocks` 列表 + `solved_L` 数组 + `out_buf` 内存拼接（两遍扫描） | `SlidingBlockStream` `16 MB` 滑动窗口 + `drop_before` 即时释放 + `8 MB` 缓冲单遍直接落盘 | `3.37 GB` 文件内存占用从 **`8~10 GB` 降至 `75 MB`**，消除 Swap 卡顿 |
| **2. 帧头时间戳校验** | `if abs(ts - prev_ts) > 300_000: return False`（限制相邻帧跳变 ≤ 5 分钟） | 移除 `prev_ts` 差值硬限制，完全依靠 `StreamID`、编码头、`PreviousTagSize` 与 NALU 结构校验 | 修复 `20250102` 在第 `77,953` 块因主播推流重连（`1,579,516ms → 909ms`）抛 `RuntimeError` |
| **3. 跨块 Tag 求解器** | 未记忆化递归 `dfs(j, ...)`，盲目枚举每个中间短块的 `min_len + 0..4` | `solve_multi_block_tag`：按已知 `DataSize` 线性锁定终点块 + 块长频次 MAP 先验 Top-8 Beam Search | 解决 `Wed Jan 29` 单个关键帧跨 **35～53 个 TCP 短包**时的指数级组合爆炸卡死，并精准定位碰撞块 |
| **4. 碰撞搜索窗口** | 帧头切分仅检查 `< 13` 字节，`can_start_tag` 仅允许 `delta_max=4`，预算 `(3, 8)` | 帧头切分扩展至 `< 16` 字节，全局碰撞窗口提升至 `16` 字节，非首块内部按频次先验剪枝 | 修复 `Wed Jan 29` 第 `780,890` 块连续两块同偏移启动 Video Tag 导致的 **`7` 字节帧头重合** |
| **5. 时间轴与时长修正** | `rebase_timestamps_and_duration`：全内存第二遍扫描，简单做 `ts - first_ts` | `TimestampLinearizer`：单遍流式状态机无缝拼接多段重连时间轴，末尾 `seek` 原地回填 8 字节 `duration` | 防止重连后 `ts - first_ts` 出现负数下溢或回退，无需二次遍历输出文件 |
| **6. 块大小自动探测** | 仅检测首段 `0x00` 填充（首帧跨满块时失效；若用 `% cand == 0` 易误判为因子 `512`） | 仅读前 `2 MB`：区分“首块短读（`scan == cand`）”与“首块满读（相邻块末尾 32B 重复后缀最小周期）” | 兼容首帧即超 `4096B` 的大关键帧文件，彻底杜绝将 `4096` 误判为 `512/1024/2048` |

---

### 4.2 六处代码级 Before / After 对照

#### 改动 1：流式 `O(1)` 内存读写替代全量内存驻留
- **V1**：输入、分块列表、块长结果、输出缓冲全部同时驻留在内存中：
  ```python
  # V1: 3.37 GB 文件会产生 ~8-10 GB 峰值内存
  data = f.read()
  blocks = [data[k * bsize : (k + 1) * bsize] for k in range(num_blocks)]
  solved_L = [None] * num_blocks
  ...
  out_buf = bytearray()
  for idx, blk in enumerate(blocks):
      out_buf.extend(blk[:solved_L[idx]])
  rebase_timestamps_and_duration(out_buf) # 第二遍在内存中原地扫一遍
  ```
- **V2**：新增 [`SlidingBlockStream`](file:///Users/fuchunming/.gemini/antigravity/scratch/flv-recovery/recover_flv.py#L147-L201)，窗口每次只保留当前块附近的活跃块，解出一个 Tag 立即写入 `io.BufferedWriter`：
  ```python
  # V2: 16MB 增量读取 + 滑过 2048 块即销毁旧块，单遍直接落盘
  win.drop_before(k)
  ...
  out_f.write(tag_bytes) # 解出完整 Tag 后立刻写入磁盘缓冲流，不驻留内存
  ```

#### 改动 2：移除帧头校验中的时间戳跳变拦截
- **V1**：假设整场直播时间戳连续，超过 `300,000 ms`（5 分钟）直接判为伪造帧头：
  ```python
  # V1: 主播中途断流重连、时间戳归零时直接误杀合法帧
  if prev_ts is not None and prev_ts > 0 and ts > 0:
      if abs(ts - prev_ts) > 300_000:
          return False
  ```
- **V2**（[`validate_tag_header`](file:///Users/fuchunming/.gemini/antigravity/scratch/flv-recovery/recover_flv.py#L89-L119)）：删除 `prev_ts` 阈值判断，同时将单帧最大允许 `DataSize` 从 `8 MB` 放宽至 `16 MB`，结构真伪交由后续 32 位 `PreviousTagSize == 11 + DataSize` 与 NALU 长度链严格把关。

#### 改动 3：跨块 Tag 求解从“盲目递归 DFS”改为“定长终点锁定 + MAP 先验 Beam Search”
- **V1**：不知道终点在何处，每一层对短包做多分支递归，且未按 `(块号, 剩余字节)` 去重：
  ```python
  # V1: 当 1 个 216KB 关键帧跨越 53 个短包 (1391/1400/1305) 时，分支数呈指数爆炸
  def dfs(j, cur_off, rem_needed, assigned, budget):
      for L_j in candidate_L(j, cur_off, delta_max=min(4, budget)):
          assigned[j] = L_j
          dfs(j + 1, 0, rem_needed - (L_j - cur_off), assigned, budget - d_cost)
  ```
- **V2**（[`solve_multi_block_tag`](file:///Users/fuchunming/.gemini/antigravity/scratch/flv-recovery/recover_flv.py#L248-L376)）：
  1. 利用 `needed = 11 + ds + 4` 累加 `prev_sum_min`，**单向线性扫描**直接锁定唯一可能的终点块 `j`（碰撞总量 `delta_prev` 仅需枚举 `0..16`）。
  2. 先核对终点块末尾 `PreviousTagSize` 字节与下一帧头，绝大多数无效 `delta_prev` 在 `O(1)` 时间内直接跳过。
  3. 需要把 `delta_prev` 分配给中间块时，利用 `SlidingBlockStream` 实时统计的**块长频次先验 `win.freq`**（自动学出 `4096`、`1400`、`1391`、`1305` 等网络分段峰值）做对数似然排序与 Top-8 Beam Search：
  ```python
  # V2: delta_prev == 1 时，按实测块长频次从高到低尝试 (如 1390->1391、1399->1400 一步命中)
  order = [idx for idx in range(span_len) if base_L[idx] + 1 <= bsize]
  order.sort(key=lambda idx: win.freq[base_L[idx] + 1], reverse=True)
  ```

#### 改动 4：碰撞窗口扩展至 `16` 字节以覆盖同偏移帧头重合
- **V1**：仅当 `bsize - off < 13` 或 `min_lens[k] - off < 13` 时才枚举跨块帧头，`can_start_tag` 最大只看 `+4` 字节。
- **V2**：扩展为 `< 16` 字节，`candidate_L`、`can_start_tag` 与 `solve_multi_block_tag` 统一支持最高 **`16` 字节**碰撞预算，同时在 Beam Search 内对非帧头切分的普通载荷块限制单块 `add <= 3`（除非命中满块 `bsize` 或高频块长 `win.freq[bL + add] > 0`），既能解开 `Wed Jan 29` 第 `780,890` 块的 `7` 字节帧头碰撞，又不会增加搜索开销。

#### 改动 5：多段重连时间戳无缝线性拼接 + `O(1)` 磁盘 `seek` 回填时长
- **V1**：`new_ts = ts - first_ts`，遇到中途重连归零（`ts < first_ts`）无法处理。
- **V2**（[`TimestampLinearizer`](file:///Users/fuchunming/.gemini/antigravity/scratch/flv-recovery/recover_flv.py#L204-L245)）：
  - 中途 `onMetaData`（`tt == 18`）以及 `raw_ts == 0` 的重连配置头（`PacketType == 0`）直接对齐到当前 `max_out_ts`，不破坏分段基准。
  - 真实音视频帧一旦出现 `delta < -5000` 或 `delta > 60000` 跳变，自动累加 `self.accum_ms = self.max_out_ts + 33` 无缝拼接下一段。
  - 写出 Script Tag 时记下 `duration` 字段在输出文件中的字节位置 `duration_patch_offsets`，文件写完后直接 `raw_out.seek(patch_pos)` 回填 8 字节 IEEE-754 浮点数。

#### 改动 6：块大小自动探测防因子误判 + EOF 截断放宽 + 实时进度条
- **V1**：当首块满读时缺乏通用探测，且若用 `scan % cand == 0` 从小到大试探会把 `scan = 4096` 误判为 `512`。
- **V2**（[`detect_block_size`](file:///Users/fuchunming/.gemini/antigravity/scratch/flv-recovery/recover_flv.py#L36-L86)）：首块短读要求严格相等 `scan == cand`；首块满读则统计前 `2 MB` 内相邻块末尾 32 字节完全相等的最小周期 `cand`。此外将文件末尾残帧干净截断容忍度从 `32` 块提升到 `64` 块，并增加了每秒刷新的进度百分比与 `MB/s` 吞吐率提示。

---

### 4.3 V2 整体数据流架构图

```mermaid
flowchart LR
    inFile["损坏 FLV 文件<br/>(支持 10GB+ 大文件)"] --> win["SlidingBlockStream<br/>16MB 滑动窗口 + 大整数 XOR 下界"]
    win --> solver["Tag 边界求解器<br/>单块快路径 / 多块定长终点锁定"]
    solver --> verify["三重结构校验<br/>1. 32位 PreviousTagSize<br/>2. HEVC 4字节 NALU 长度链<br/>3. 下一 Tag 13字节合法头"]
    verify --> map["MAP 块长频次先验消歧<br/>(识别 4096 / 1400 / 1391 等网络特征)"]
    map --> ts["TimestampLinearizer<br/>多段重连时间戳无缝线性化"]
    ts --> out["8MB BufferedWriter 直接落盘<br/>结束时 O(1) seek 回填 duration"]
```

---

## 5. 实测恢复指标汇总

| 样本文件 | 原始大小（块数） | 恢复后大小（有效率） | 恢复 Tag 数 | 消解碰撞数 | 视频时长（重连拼接） | 耗时（吞吐率） | 峰值内存 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `outputFileMon Jan 27 01:56:19 CST 2025.flv` | `170.2 MB` (`43,560`) | `79.2 MB` (`46.5%`) | `28,414` | `598` | `00:07:43` (`0` 次) | `0.35s` (`486 MB/s`) | `~70 MB` |
| `outputFile_20250102.flv` | `883.9 MB` (`226,284`) | `826.7 MB` (`93.5%`) | `251,253` | `899` | `01:04:26` (`1` 次) | `4.41s` (`200.5 MB/s`) | `71.9 MB` |
| `outputFileTue Jan 28 16:37:33 CST 2025.flv` | `2.47 GB` (`631,837`) | `1.07 GB` (`43.4%`) | `311,979` | `2,492` | `01:20:13` (`2` 次) | `13.71s` (`180.1 MB/s`) | `72.0 MB` |
| `outputFileWed Jan 29 00:37:39 CST 2025.flv` | `3.37 GB` (`861,910`) | `1.46 GB` (`43.4%`) | `238,422` | `3,139` | `01:03:00` (`0` 次) | `17.31s` (`194.5 MB/s`) | `75.1 MB` |

---

## 6. 常用命令速查

> [!TIP]
> 国内直播流使用的 `CodecID = 12` 属于非标准扩展 HEVC-in-FLV，`mpv` / `IINA` / `VLC` / `ffplay` 可直接播放恢复后的 `.flv`；若需在 macOS Finder 预览或 QuickTime Player 中原生硬解播放，可用下方第二条命令零重编码秒级转封装为 `hvc1` MP4。

### 单文件恢复
```bash
python3 '/Volumes/KIOXIA/未命名文件夹 3/Douyin_LiveFlv_Downloads/recover_flv.py' \
  input_corrupted.flv \
  output_recovered.flv
```
- `--keep-raw-timestamps`：不改写原始直播流时间戳与 `onMetaData` 时长。
- `--block-size 8192`：手动指定下载器缓冲区字节数（默认自动探测）。
- `--no-progress`：关闭终端实时进度条输出（适合批量后台脚本日志）。

### 无损转封装为 macOS / iOS 原生兼容的 HEVC MP4（不重新编码）
```bash
ffmpeg -i output_recovered.flv -c copy -tag:v hvc1 -movflags +faststart output_recovered.mp4
```

### 全量解码完整性自检（验证无花屏 / 码流错误）
```bash
ffmpeg -hide_banner -v warning -i output_recovered.flv -fps_mode passthrough -enc_time_base 1:1000 -f null -
```
