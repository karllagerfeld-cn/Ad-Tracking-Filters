# Ad-Tracking-Filters
去广告、反追踪规则合并库，每 6 小时更新一次。  
平时要给自己和几台设备维护 AdGuard 与 Quantumult X 的拦截清单，一个个源手动加太麻烦，于是写了这套构建脚本，定时从上游拉取、清洗、去重、校验后自动发布。

## 重要公告
1. 20261203：仓库已由 `adguard-rules` 更名为 `Ad-Tracking-Filters`，GitHub 对旧地址和旧订阅链接做 301 跳转，已有订阅可以继续用，想换成新地址见下方表格。
2. 20261203：Quantumult X 清单已并入本仓库 `Quantumult-X/` 目录，原先的独立仓库已删除。

## 说明
1. 定时从上游各规则源获取更新，展开平台条件、剔除非法规则、合并去重后生成 5 个 AdGuard 产物与 1 个 Quantumult X 清单。
2. 每个产物在提交前都过一遍语法校验（`@adguard/agtree` + `@adguard/aglint` + `@adguard/hostlist-compiler` + `tldts`），校验不通过直接失败、不提交。统计口径强制满足 `候选数 - 去重数 - 非法数 = 总数`。
3. 本项目仅对上游规则做合并、去重与格式转换，不修改规则内容。如遇误拦截，可临时添加放行规则（如 `@@||www.example.com^$important`），并向对应上游反馈。
4. 规则文件托管于 GitHub `main` 分支，加速通道为 gh-proxy.com / ghfast.top / github.boki.moe，请根据网络情况选择。手机浏览器（Via、X）订阅失败时请改用直链列。
5. 产物内规则顺序固定（`@@` 例外 → 普通网络规则 → 元素隐藏规则，组内按字符串升序），同样输入永远得到同样输出，把每次更新的 diff 压到最小；规则正文无变化时不重写文件、不产生提交。

## 订阅链接
1. AdGuard for Windows：过滤器编辑器用「规则1 + 规则2」，DNS 过滤器编辑器用「规则3 + 规则4」（两者合并去重后的版本是规则5，只用一条也能覆盖同样的域名）。
2. 规则6 为 Quantumult X 专用清单，走 `[filter_remote]`，策略统一 `reject`。

| 规则 | 内容 | 条数 | 原始链接 | 加速链接1 | 加速链接2 | 加速链接3 | 适配说明 |
|:-|:-|:-|:-|:-|:-|:-|:-|
| 规则1 | 网页 / App 广告与拦截对抗 | 206,416 | [原始链接](https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/Anti-AdBlock-Filter.txt) | [加速链接1](https://gh-proxy.com/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/Anti-AdBlock-Filter.txt) | [加速链接2](https://ghfast.top/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/Anti-AdBlock-Filter.txt) | [加速链接3](https://github.boki.moe/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/Anti-AdBlock-Filter.txt) | AdGuard for Windows 过滤器编辑器 |
| 规则2 | 间谍软件与追踪器 | 503,471 | [原始链接](https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/AD-Tracking.txt) | [加速链接1](https://gh-proxy.com/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/AD-Tracking.txt) | [加速链接2](https://ghfast.top/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/AD-Tracking.txt) | [加速链接3](https://github.boki.moe/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/AD-Tracking.txt) | AdGuard for Windows 过滤器编辑器 |
| 规则3 | DNS 层广告域名（国内源合并） | 280,552 | [原始链接](https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/Anti-Adblock-Dns.txt) | [加速链接1](https://gh-proxy.com/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/Anti-Adblock-Dns.txt) | [加速链接2](https://ghfast.top/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/Anti-Adblock-Dns.txt) | [加速链接3](https://github.boki.moe/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/Anti-Adblock-Dns.txt) | AdGuard for Windows DNS 过滤器编辑器 |
| 规则4 | 追踪域名（ShadowWhisperer） | 132,260 | [原始链接](https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/SW-Tracking.txt) | [加速链接1](https://gh-proxy.com/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/SW-Tracking.txt) | [加速链接2](https://ghfast.top/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/SW-Tracking.txt) | [加速链接3](https://github.boki.moe/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/SW-Tracking.txt) | AdGuard for Windows DNS 过滤器编辑器 |
| 规则5 | DNS 层广告 + 追踪域名（合并去重） | 334,680 | [原始链接](https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/Anti-AdTracking-Dns.txt) | [加速链接1](https://gh-proxy.com/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/Anti-AdTracking-Dns.txt) | [加速链接2](https://ghfast.top/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/Anti-AdTracking-Dns.txt) | [加速链接3](https://github.boki.moe/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/adguard/Anti-AdTracking-Dns.txt) | AdGuard for Windows DNS 过滤器编辑器（规则3 + 规则4 合并版） |
| 规则6 | 去广告 / 反追踪合集 | 336,989 | [原始链接](https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/Quantumult-X/Anti-AdTracking-QX.list) | [加速链接1](https://gh-proxy.com/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/Quantumult-X/Anti-AdTracking-QX.list) | [加速链接2](https://ghfast.top/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/Quantumult-X/Anti-AdTracking-QX.list) | [加速链接3](https://github.boki.moe/https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/Quantumult-X/Anti-AdTracking-QX.list) | Quantumult X `[filter_remote]` |

条数随上游变动，以产物头部 `! Total count` / 实际行数为准。

## Quantumult X 配置

在 `[filter_remote]` 中加入（6 小时更新一次，策略锁定 `reject`）：

```
https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/Quantumult-X/Anti-AdTracking-QX.list, tag=Anti-AdTracking-QX, force-policy=reject, update-interval=21600, opt-parser=false, enabled=true
```

清单只输出 QX 原生类型（`host-suffix`），不残留 `!` 注释、`||`、`^`、`@@`、`##`、`$` 修饰符与 URL 路径；父域已压缩，`@@||domain^` 例外会进白名单并从拦截列表剔除。文件约 13 MB，老机型在 QX 中首次同步会偏慢。

## 上游规则源
1. 感谢各位广告过滤规则维护者的辛苦付出。
2. 所有上游均通过 jsDelivr 或加速镜像做备用拉取，单源失败会自动重试，不会中断整次构建。

| 规则 | 类型 | 原始链接 | 用于 |
|:-|:-|:-|:-|
| AdBlock Filters (217heidai) | filter | [原始链接](https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockfilters.txt) | 规则1 |
| anti-AD for AdGuard | filter | [原始链接](https://anti-ad.net/adguard.txt) | 规则1 |
| AdBlock DNS (217heidai) | dns | [原始链接](https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockdns.txt) | 规则3、规则5 |
| anti-AD easylist | dns | [原始链接](https://anti-ad.net/easylist.txt) | 规则3、规则5 |
| AdGuard Spyware filter | filter | [原始链接](https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/refs/heads/master/filters/filter_3_Spyware/filter.txt) | 规则2、规则6 |
| ShadowWhisperer BlockLists (Tracking) | host | [原始链接](https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/RAW/Tracking) | 规则4、规则5、规则6 |
| anti-AD Quantumult X | qx | [原始链接](https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-quanx.txt) | 规则6 |
| AdBlock QX (217heidai) | qx | [原始链接](https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockqx.conf) | 规则6 |

## 构建与校验

```bash
npm ci
node scripts/build.mjs --fresh      # 重新拉取上游并生成 adguard/ 下 5 个文件
node scripts/validate.mjs           # 语法校验，失败时退出码非 0
node scripts/qx/build.mjs --fresh   # 重新拉取 4 个上游并生成 Quantumult-X/Anti-AdTracking-QX.list
node scripts/qx/validate.mjs        # QX 语法 + 零残留 + 统计口径校验，失败退出码非 0
```

1. **常规过滤器**：展开 `!#if` / `!#else` / `!#endif`（按 AdGuard for Windows 平台求值）、读取 `!+ PLATFORM()` 提示、剔除注释与空行，用 agtree 逐行解析、aglint 剔除未知修饰符与非法 CSS，再完全去重。
2. **DNS 过滤器**：走 `hostlist-compiler` 的 `RemoveComments → TrimLines → RemoveEmptyLines → Validate → Deduplicate → Compress`，再按 DNS 引擎语法白名单复核（只保留 `||domain^`、`@@||domain^`、`/regex/` 及 `$important/$badfilter/$denyallow/$dnstype/$dnsrewrite`）；仅 AdGuard Home / Private DNS 支持的 `$client/$ctag/$respgeo` 判为非法剔除。
3. **裸域名清单**：逐条清洗（去注释、去 IP、去 localhost、IDN 转 Punycode、域名合法性校验）后转成 `||domain^`，再交给 hostlist-compiler 复核压缩。
4. **AGLint 兼容性放行**：`$urltransform`、`$xmlprune` 是 AdGuard for Windows 正式支持、但 AGLint / AGTree 修饰符表尚未收录的修饰符，构建与校验显式放行，计入 `ignoredFalsePositives`。
5. **报告**：统计与校验结果写入 `reports/build-stats.json`、`reports/validation-report.json` 与 `reports/qx/` 下的同名文件。

## 定时更新

两个工作流互不影响，均由 `workflow_dispatch` 与 `schedule: 0 4,10,16,22 * * *`（北京时间 00:00 / 06:00 / 12:00 / 18:00）触发，权限 `contents: write`：

- `.github/workflows/update-adguard-rules.yml`：AdGuard 5 个产物。
- `.github/workflows/update-qx-rules.yml`：`Quantumult-X/Anti-AdTracking-QX.list`。

流程为：检出 → 安装依赖 → 拉取上游并构建 → 校验（不通过直接失败，不提交）→ 检测目标目录正文变更 → 有变更才 commit & push。

## Star History
[![Star History Chart](https://star-history.dera.page/svg?repos=karllagerfeld-cn/Ad-Tracking-Filters)](https://star-history.dera.page/#karllagerfeld-cn/Ad-Tracking-Filters)

## 许可证与免责

规则内容版权归各自上游项目所有；本仓库仅做合并、转换与去重。使用前请自行评估对目标站点的影响。
