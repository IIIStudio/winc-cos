# Winc COS 上传 / 下载

纯 Python 标准库实现的 Winc 代码插件：非空工作区增量上传到腾讯云 COS 并清理旧对象，空工作区从 COS 下载恢复。详细使用说明见 [`plugins/cos-upload/README.md`](plugins/cos-upload/README.md)。

## 安装与配置

Winc 0.4.0+ 与 Python 3.9+（macOS / Linux 使用 `python3`，Windows 使用 `python`）。在「设置 → 插件 → 添加插件」中选择本仓库或 `plugins/cos-upload`；安装时 Winc 会按系统和架构下载 `main.binaries` 对应的 Release ZIP 到 `.winc-bin`。原地加载开发插件前运行 `python3 scripts/build_binaries.py --stage-local`。

批准 `file`（当前工作区）与启动 `python3` / `python` 权限，在设置中填写存储桶（含 APPID）、地域与 `SecretId` / `SecretKey`（保存在系统凭据库）。密钥需具备目标前缀读取、写入、列举（`cos:GetBucket`）、复制、删除、分片上传权限；上传校验和下载都需要列举权限。父级前缀可留空；内容位于 `<父级前缀><工作区文件夹名>/`，远端清单为 `.winc-cos-upload/state.json`。

| 设置 | 默认 | 说明 |
| --- | --- | --- |
| 同步远端删除 `mirrorDeletes` | 开 | 本地删除或移走的纳管对象同步清理；关闭后只上传不删除 |
| 保存后自动上传 `autoUpload` | 关 | 保存工作区文件后立即增量上传 |
| 冲突策略 `conflictPolicy` | `skip` | `skip` 跳过并报告；`localWins` 以本地为准 |
| 排除规则 `exclude` | `.git/`、`.DS_Store`、`Thumbs.db` | gitignore 风格规则，`!` 表示重新包含 |
| 并发数 `concurrency` | `4` | 上传、复制、删除、下载并发数（1–8） |

## 行为

- 侧栏「上传 / 下载」按钮自动判断方向：空工作区下载，非空上传；只上传已保存文件，跳过 `.winc-cos-download-*` 临时文件，下载不覆盖本地已有文件。
- 只清理清单中的纳管对象；删除 2 个及以上或删除上一份清单全部对象（即使只有 1 个）时先确认并默认保留。
- 下载保护标记在下载未被取消、失败或中止时清除（本地已有同名文件等跳过项不会让标记残留）；标记存在时上传不删除远端对象。下载中断会通知清空文件夹后再次点击；此时工作区非空不会上传。
- 上传前列举一次目标前缀校验未变化文件，远端缺失自动补传，外部修改默认跳过。
- 自动上传默认关闭；有变更时才通知。关闭窗口会终止进程，不支持关闭前上传。
- 本地状态在应用数据目录（`WINC_COS_UPLOAD_STATE_DIR` 可覆盖）；仅向配置的 COS 端点发请求，无遥测。
- 不支持 SSH 远端工作区、双向同步、非空工作区覆盖下载、断点续传。

## 预编译与发布

`main.binaries` 列出 macOS / Linux / Windows 的 `arm64` 与 `x64` 共 6 个 ZIP，指向本仓库 `v<version>` Release。升级版本时运行：

```sh
python3 scripts/build_binaries.py --write-manifest plugins/cos-upload/plugin.json
```

提交并推送到 `main` 后，GitHub Actions 校验 manifest 并创建对应 Release。

## 许可证

MIT License，版权归 IIIStudio 所有，见 [`plugins/cos-upload/LICENSE`](plugins/cos-upload/LICENSE)。
