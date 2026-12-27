# dsh-windows-medium-sandbox

让 DSH 的 Windows ACL 沙箱保持 Medium 完整性，并且**从一开始就不写入 Low 完整性标签**。

这是一个独立安全策略，不是标签清理工具，也不是 official DSH 插件。

## 行为

- **不写标签**：拦截 `SetNamedSecurityInfoW`，始终移除 `LABEL_SECURITY_INFORMATION`，保留 `DACL_SECURITY_INFORMATION` 并提交 DACL；不再尝试“先完整写入，失败再降级”。
- **Token 固定为 Medium**：只对 `TokenIntegrityLevel (25)` 替换为显式的 Medium SID `S-1-16-8192`；其他 `SetTokenInformation` 调用原样执行。
- **保留写隔离**：不修改 `WRITE_RESTRICTED`、Capability SID、Everyone 的 `FILE_DELETE_CHILD` 拒绝规则。
- **SACL 兼容层**：仅对 DSH 自身的幂等查询返回“已有精确 Low 标签”的内存态结果，避免重复传播整个目录树；不会把标签写回文件系统。
- **无后台任务**：不扫描目录、不启定时器、不需要退出清理、不读写降级状态文件。

## 安全代价（必须读）

原版以 Low Integrity 作为纵深防御。本插件去掉这一层后：

- `workspace-write` 与 `read-only` 的受限令牌都是 **Medium**。
- 如果工作区外的某个对象在 DACL 中明确授予 **Everyone 写权限**，Medium 令牌可以写入；原版会被 Low MIC 阻止。诊断会实际验证这一风险。
- `read-only` 因此不再等同于原始隔离强度。它仍通过 restricting SID 限制普通对象，但失去 MIC 提供的额外边界。
- 不增强读隔离、网络或进程可见性，这些本来就不在原版 Windows ACL 沙箱范围内。

**已有的 Low 标签不会被移除。** 插件只停止写入新的标签；如果工作区此前已被旧版 DSH 标成 Low，该标签会保留。请在干净工作区启用，或先用独立的 Windows 安全工具处理已有标签。

## 安装与启用

1. 打开 DSH 的 **插件 / Plugins**，选择 **添加本地插件**，指向此目录。
2. 启用 `dsh-windows-medium-sandbox`，然后启动一个新会话。
3. 确认插件状态为已激活。不要同时启用 `dsh-acl-sandbox-patch`，两者会争用同一组 Hook 和 `NODE_OPTIONS`。

插件只在 Windows 生效；在其他平台为空操作。禁用插件后，新命令恢复 DSH 原始行为；已启动的 runner 会在其退出前继续使用已加载的策略。

## 诊断

在 DSH shell 或已配置 `DSH_NODE_EXECUTABLE` 的终端中运行：

```powershell
node diagnose.cjs --full
```

它会使用隔离的临时目录，检查：

- DSH/沙箱包版本与上游源码指纹；
- 真实 SACL 是否仍没有 Low 标签；
- 工作区 Capability Allow ACE 与 Everyone Delete Deny；
- 宿主侧重复授权的幂等跳过；
- `workspace-write` / `read-only` 子进程令牌实际回读的完整性级别；
- 工作区内写入、普通工作区外写入被拒、以及 Everyone 可写目录上的已知 MIC 缺口。

其他选项：`--json` 输出机器可读结果；`--keep` 保留临时目录；`--help` 查看说明。

## 兼容性

仅支持当前已审阅的：

- DSH `0.4.0-rc.1`
- `@deepseek-ai/dsh-sandbox-windows-acl` `0.4.0-rc.1`
- 上游 7 个关键源文件的精确指纹
- 三个目标 FFI 的绑定签名

版本、源码指纹或绑定签名任意一项不匹配时，Host 会拒绝激活，runner 预加载也会拒绝启动，不会静默只 Hook 一半。DSH 升级后需要重新审阅并更新插件，不能假定兼容。

## 测试

```powershell
node --test tests/unit.test.cjs
```

真实运行时的集成测试在打包后的 DSH Electron runtime 下运行：

```powershell
$env:ELECTRON_RUN_AS_NODE = '1'
& $env:DSH_NODE_EXECUTABLE --test tests/integration.test.cjs
```

## 文件

| 文件 | 作用 |
|---|---|
| `index.js` | DSH Host 插件入口，激活并传播预加载路径 |
| `preload.cjs` | Koffi/API 表 Hook，强制 Medium 与合成 SACL |
| `diagnose.cjs` | 真实 Win32 行为诊断 |
| `cordis.patch.yml` | DSH Bundle 声明 |
| `tests/` | 单元与真实 runtime 集成验证 |

## 许可与致谢

MIT。实现思路受 [dsh-acl-sandbox-patch](https://github.com/masknull/dsh-acl-sandbox-patch) 启发；本插件采用不同的强制 Medium 策略，详见 `NOTICE`。
