# Ad-Tracking-Filters

面向 **AdGuard for Windows** 的两类规则产物：常规过滤器（过滤器编辑器）与 DNS 过滤器（DNS 过滤器编辑器）；另附一份供 **Quantumult X** `[filter_remote]` 使用的拦截清单。
所有文件由 `scripts/build.mjs` / `scripts/qx/build.mjs` 从上游源自动构建、清洗、去重，并通过各自的 `validate.mjs`（`@adguard/agtree` + `@adguard/aglint` + `@adguard/hostlist-compiler` + `tldts`）校验后发布。

## 订阅地址

| 文件 | 适用编辑器 | Raw 订阅直链 |
| --- | --- | --- |
| `adguard/Anti-AdBlock-Filter.txt` | 过滤器编辑器 | `https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/Anti-AdBlock-Filter.txt` |
| `adguard/Anti-Adblock-Dns.txt` | DNS 过滤器编辑器 | `https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/Anti-Adblock-Dns.txt` |
| `adguard/AD-Tracking.txt` | 过滤器编辑器 | `https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/AD-Tracking.txt` |
| `adguard/SW-Tracking.txt` | DNS 过滤器编辑器 | `https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/SW-Tracking.txt` |

国内网络可用 jsDelivr 镜像，把 `https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/` 换成 `https://cdn.jsdelivr.net/gh/karllagerfeld-cn/Ad-Tracking-Filters@main/` 即可。

## Quantumult X 清单

| 文件 | 适用 | Raw 订阅直链 |
| --- | --- | --- |
| `Quantumult-X/Anti-AdTracking-QX.list` | Quantumult X `[filter_remote]` | `https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/Quantumult-X/Anti-AdTracking-QX.list` |

`[filter_remote]` 配置行（策略统一 `reject`，6 小时更新一次）：

```
https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/Quantumult-X/Anti-AdTracking-QX.list, tag=Anti-AdTracking-QX, force-policy=reject, update-interval=21600, opt-parser=false, enabled=true
```

该清单合并 4 个上游（anti-AD QX、AdBlock QX 217heidai、ShadowWhisperer Tracking、AdGuard Spyware filter），只输出 QX 原生类型且策略固定 `reject`；不残留 `!` 注释、`||`、`^`、`@@`、`##`、`$` 修饰符与 URL 路径；`@@||domain^` 例外进白名单并从拦截列表剔除；经 `tldts` 拦截公共后缀整段规则，再做精确去重与父域压缩。当前约 33.7 万条、13 MB，老机型在 QX 中首次同步会偏慢。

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
node scripts/build.mjs --fresh      # 重新拉取上游并生成 adguard/ 下 4 个文件
node scripts/validate.mjs           # 语法校验，失败时退出码非 0
node scripts/qx/build.mjs --fresh   # 重新拉取 4 个上游并生成 Quantumult-X/Anti-AdTracking-QX.list
node scripts/qx/validate.mjs        # QX 语法 + 零残留 + 统计口径校验，失败退出码非 0
```

统计与校验结果分别写入 `reports/build-stats.json`、`reports/validation-report.json`（AdGuard 侧）与 `reports/qx/build-stats.json`、`reports/qx/validation-report.json`（Quantumult X 侧）。

构建要点：

1. **常规过滤器**：展开 `!#if` / `!#else` / `!#endif`（按 AdGuard for Windows 平台求值）、读取 `!+ PLATFORM()` 提示、剔除注释与空行、用 agtree 逐行解析、用 aglint 剔除未知修饰符与非法 CSS，再做完全去重；统一生成 `Title / Description / Version / Last modified / Expires / Homepage / Total count` 头部。
2. **DNS 过滤器**：走 `@adguard/hostlist-compiler` 的 `RemoveComments → TrimLines → RemoveEmptyLines → Validate → Deduplicate → Compress`，再按 DNS 引擎语法白名单复核（只保留 `||domain^`、`@@||domain^`、`/regex/` 及 `$important/$badfilter/$denyallow/$dnstype/$dnsrewrite`）。仅 AdGuard Home / Private DNS 支持的 `$client/$ctag/$respgeo` 会被判为非法并剔除。
3. **裸域名清单**：逐条清洗（去注释、去 IP、去 localhost、IDN 转 Punycode、域名合法性校验）后统一转成 `||domain^`，再交给 hostlist-compiler 复核压缩。
4. **确定性排序**：所有产物按「`@@` 例外 → 普通网络规则 → 元素隐藏规则」分组，组内按字符串逐码位升序，保证同样输入永远得到同样顺序，把每次更新的 diff 压到最小。
5. **只比对规则正文**：`writeRulesFile()` 忽略整个 `!` 注释头（`Last modified`、`Version`、`Total count` 等），正文完全一致就原样保留文件、不刷新时间戳，CI 判定无变更后直接跳过提交。
6. **AGLint 兼容性放行**：`$urltransform`、`$xmlprune` 是 AdGuard for Windows（CoreLibs）正式支持、但 AGLint/AGTree 修饰符表尚未收录的修饰符，构建与校验都会显式放行，不再误删（计入 `ignoredFalsePositives`）。
7. **统计口径**：`reports/build-stats.json` 中每个产物都满足 `candidates - duplicates - invalidRules = total`，`validate.mjs` 会重新计算并交叉校验该等式，同时核对 `total` 与文件实际规则数一致。

## 定时更新

两个独立工作流，互不影响：

- `.github/workflows/update-adguard-rules.yml`：AdGuard 4 个产物。
- `.github/workflows/update-qx-rules.yml`：`Quantumult-X/Anti-AdTracking-QX.list`。

- 触发：`workflow_dispatch`（手动）+ `schedule: 0 4,10,16,22 * * *`（对应北京时间 00:00 / 06:00 / 12:00 / 18:00）。
- 流程：检出代码 → 安装依赖 → 重新拉取上游并构建 → 校验（不通过直接失败，不提交）→ 检测对应目录变更 → 自动 commit & push。
- 权限：`permissions: contents: write`。

## 许可证与免责

规则内容版权归各自上游项目所有；本仓库仅做合并、转换与去重。使用前请自行评估对目标站点的影响。
