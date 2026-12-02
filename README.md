# adguard-rules

面向 **AdGuard for Windows** 的两类规则产物：常规过滤器（过滤器编辑器）与 DNS 过滤器（DNS 过滤器编辑器）。
所有文件由 `scripts/build.mjs` 从 6 个上游源自动构建、清洗、去重，并通过 `scripts/validate.mjs`（`@adguard/agtree` + `@adguard/aglint` + `@adguard/hostlist-compiler`）校验后发布。

## 订阅地址

| 文件 | 适用编辑器 | Raw 订阅直链 |
| --- | --- | --- |
| `adguard/Anti-AdBlock-Filter.txt` | 过滤器编辑器 | `https://raw.githubusercontent.com/karllagerfeld-cn/adguard-rules/refs/heads/main/adguard/Anti-AdBlock-Filter.txt` |
| `adguard/Anti-Adblock-Dns.txt` | DNS 过滤器编辑器 | `https://raw.githubusercontent.com/karllagerfeld-cn/adguard-rules/refs/heads/main/adguard/Anti-Adblock-Dns.txt` |
| `adguard/AD-Tracking.txt` | 过滤器编辑器 | `https://raw.githubusercontent.com/karllagerfeld-cn/adguard-rules/refs/heads/main/adguard/AD-Tracking.txt` |
| `adguard/SW-Tracking.txt` | DNS 过滤器编辑器 | `https://raw.githubusercontent.com/karllagerfeld-cn/adguard-rules/refs/heads/main/adguard/SW-Tracking.txt` |

国内网络可用 jsDelivr 镜像，把 `https://raw.githubusercontent.com/karllagerfeld-cn/adguard-rules/refs/heads/main/` 换成 `https://cdn.jsdelivr.net/gh/karllagerfeld-cn/adguard-rules@main/` 即可。

## 上游源

| 产物 | 上游 |
| --- | --- |
| `Anti-AdBlock-Filter.txt` | AdBlock Filter (217heidai) + anti-AD for AdGuard |
| `Anti-Adblock-Dns.txt` | AdBlock DNS (217heidai) + anti-AD easylist |
| `AD-Tracking.txt` | AdGuard Spyware filter（单独转换） |
| `SW-Tracking.txt` | ShadowWhisperer BlockLists `RAW/Tracking`（裸域名清单） |

## 构建与校验

```bash
npm ci
node scripts/build.mjs --fresh   # 重新拉取上游并生成 adguard/ 下 4 个文件
node scripts/validate.mjs        # 语法校验，失败时退出码非 0
```

统计与校验结果分别写入 `reports/build-stats.json`、`reports/validation-report.json`。

构建要点：

1. **常规过滤器**：展开 `!#if` / `!#else` / `!#endif`（按 AdGuard for Windows 平台求值）、读取 `!+ PLATFORM()` 提示、剔除注释与空行、用 agtree 逐行解析、用 aglint 剔除未知修饰符与非法 CSS，再做完全去重；统一生成 `Title / Description / Version / Last modified / Expires / Homepage / Total count` 头部。
2. **DNS 过滤器**：走 `@adguard/hostlist-compiler` 的 `RemoveComments → TrimLines → RemoveEmptyLines → Validate → Deduplicate → Compress`，再按 DNS 引擎语法白名单复核（只保留 `||domain^`、`@@||domain^`、`/regex/` 及 `$important/$badfilter/$denyallow/$dnstype/$dnsrewrite/$client/$ctag/$respgeo`）。
3. **裸域名清单**：逐条清洗（去注释、去 IP、去 localhost、IDN 转 Punycode、域名合法性校验）后统一转成 `||domain^`，再交给 hostlist-compiler 复核压缩。
4. 规则体没有变化时不重写文件，也不刷新 `Last modified`，避免每次定时任务都产生空提交。

## 定时更新

`.github/workflows/update-adguard-rules.yml`：

- 触发：`workflow_dispatch`（手动）+ `schedule: 0 4,10,16,22 * * *`（对应北京时间 00:00 / 06:00 / 12:00 / 18:00）。
- 流程：检出代码 → 安装依赖 → 重新拉取上游并构建 → 校验（不通过直接失败，不提交）→ 检测 `adguard/` 变更 → 自动 commit & push。
- 权限：`permissions: contents: write`。

## 许可证与免责

规则内容版权归各自上游项目所有；本仓库仅做合并、转换与去重。使用前请自行评估对目标站点的影响。
