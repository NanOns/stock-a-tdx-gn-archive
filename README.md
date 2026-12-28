# Stock A｜通达信 GN 概念每日静默自动归档库 (`stock-a-tdx-gn-archive`)

> 独立于 Stock A 源码主仓库的纯数据自动归档仓库，用于通过 GitHub Actions 免费额度每日盘后全自动抓取、校验并不可变沉淀通达信 `infoharbor_block.dat`（GN 概念成分），逐步构建**零前视偏差（PIT）的历史概念库**，并支持 Stock A 本地按 `data/manifest.json` 执行断档补齐。

## 特性
- **零第三方依赖**：纯 Python 标准库实现，Actions 每次运行仅约 15 秒，月耗免费额度 `< 0.5%`。
- **四层动态主站探测 + 并发 BestIP 测速**：从 `config/tdx-hosts.json` 拉取公开主站清单（仅正则静态提取公网 IPv4+7709，不执行远端代码，防 SSRF）与兜底种子池，8 线程并发验活优选最快节点。
- **双保险幂等定时**：每个工作日北京时间 **16:05 主抓** + **18:35 幂等补漏**（当日已成功归档则秒级跳过，避免重复提交）。
- **不可变分区 + SHA-256 清单**：
  - 原始文件压缩存放：`data/raw/YYYY/YYYY-MM-DD_infoharbor_block.dat.gz`（固定 `mtime=0` 保证哈希确定性，单日约 190 KB）；
  - 索引清单：`data/manifest.json`（记录每日 `raw_sha256`、`gzip_sha256`、概念数、标的数、成员数、来源主站与捕获时间）。

## 快速上线步骤（仅需 3 步）

1. 在 GitHub 上新建一个 **Private（私有）** 空仓库，例如 `stock-a-tdx-gn-archive`（不要勾选初始化 README/.gitignore）。
2. 在本目录执行首次推送：
   ```powershell
   git remote add origin https://github.com/<你的用户名>/stock-a-tdx-gn-archive.git
   git push -u origin main
   ```
3. 打开 GitHub 仓库 → **Actions** → 选择 **Daily TDX GN Concept Archive** → 点击 **Run workflow** 手动触发一次实测，看到绿勾且 `data/` 自动生成当日归档即全部上线完成。

## 本地手动调试命令
```powershell
# 仅动态探测下载并校验解析，不写盘
python scripts/archive_tdx_gn.py --dry-run

# 归档今日（若已存在则幂等跳过）
python scripts/archive_tdx_gn.py

# 强制重抓指定日期
python scripts/archive_tdx_gn.py --date 2026-12-28 --force
```
