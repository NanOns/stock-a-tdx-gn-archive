# Stock A｜通达信 GN 概念每日静默自动归档库 (`stock-a-tdx-gn-archive`)

> 独立于 Stock A 源码主仓库的纯数据自动归档仓库，100% 对齐 Stock A 最新通达信中心方案（`STOCK-A-TDX-HOSTS/R1` 49 台官方多云双线 7709 主站池），通过 GitHub Actions 免费额度每日盘后自动抓取、校验并不可变沉淀 `infoharbor_block.dat`（GN 概念成分），逐步构建**零前视偏差（PIT）的历史概念库**。

## 特性（与 Stock A 中心方案完全同步）
- **零外部停更清单依赖、零第三方库**：纯 Python 标准库实现，彻底移除停更的外部 GitHub 主站清单依赖；内置与 Stock A 同源的 **49 台官方多云双线 7709 主站池**（深圳 13 / 上海 17 / 北京 10 / 广州 8 / 武汉 1），支持通过环境变量 `STOCK_A_TDX_HOSTS`（或 GitHub Variables `vars.STOCK_A_TDX_HOSTS`）随时应急追加。
- **16 线程业务级真验活**：并发对全池发 `0x000D` 握手 + `0x02C5` 校验 `infoharbor_block.dat` 合法字节数 > 0，过滤“TCP 连通但返回空壳”的坏节点，按实测 RTT 优选最快主站下载。
- **协议安全护栏**：公网 IPv4 校验防 SSRF、流式 `zlib.decompressobj` + EOF 校验防 zip bomb、分块上限 + 总耗时 `deadline` 保护、与 Stock A 100% 一致的 GN 概念解析校验。
- **双保险幂等定时**：每个工作日北京时间 **16:05 主抓** + **18:35 幂等补漏**（当日已成功归档则秒级跳过）。
- **不可变分区 + SHA-256 清单**：
  - 压缩归档：`data/raw/YYYY/YYYY-MM-DD_infoharbor_block.dat.gz`（固定 `mtime=0` 确定性压缩，单日约 178 KB）；
  - 索引清单：`data/manifest.json`（记录每日 `raw_sha256`、`gzip_sha256`、概念数、标的数、成员数、验活节点数、来源主站与捕获时间）。

## 快速上线步骤（3 步）

1. 在 GitHub 上新建一个 **Private（私有）** 空仓库，例如 `stock-a-tdx-gn-archive`（不要勾选初始化 README/.gitignore）。
2. 在本目录执行首次推送：
   ```powershell
   cd "G:\codex work\stock-a-tdx-gn-archive"
   git remote add origin https://github.com/NanOns/stock-a-tdx-gn-archive.git
   git push -u origin main
   ```
3. 打开 GitHub 仓库 → **Actions** → **Daily TDX GN Concept Archive** → 点击 **Run workflow** 手动触发一次实测，绿勾且 `data/manifest.json` 自动生成即上线完成。
