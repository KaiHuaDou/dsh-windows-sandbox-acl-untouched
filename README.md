# dsh-windows-sandbox-acl-untouched

让 DSH 的 Windows ACL 沙箱**绝不修改工作区文件夹（及其子项）的任何权限**：不写 Low 标签，不加 Capability ACE，不加 Everyone 拒绝 ACE，也不撤销任何现有权限。

这是一个独立安全策略，不是 ACL 清理工具，也不是 official DSH 插件。

## 行为

- **权限零写入**：拦截沙箱的全部 `SetNamedSecurityInfoW` 调用并直接返回成功，调用不会到达 Win32。覆盖宿主授权、runner 临时授权、撤销和标签清理；工作区 DACL、SACL、owner、group 均保持原样。
- **覆盖已加载的 API 表**：Host 激活时异步修补 DSH 实际使用的 ESM 沙箱模块和本地绑定表；即使沙箱先于插件加载，宿主授权也会被拦截。任一目标绑定未包装时拒绝激活。
- **Token 设为 Medium**：只替换 `SetTokenInformation(TokenIntegrityLevel = 25)` 为 `S-1-16-8192`，其他令牌信息调用原样执行。这是为了配合未标注工作区的现有权限；Token 调整本身不修改文件权限。
- **workspace-write 沿用现有 DACL**：在创建受限令牌时把当前用户 SID 加入 restricting SID 列表，工作区写入依赖调用者本来已有的权限，不再依赖插件写入的 Capability ACE 或拒绝 ACE。
- **read-only 保持拒绝写工作区**：restricting SID 仍只有 logon SID 与 Everyone，不加入当前用户 SID。
- **只读 SACL 兼容层**：DSH 的幂等查询会在内存中得到“已有精确 Low 标签”的结果，便于上游流程继续执行；不会把标签写到磁盘。真实 DACL 仍照常读取。
- 不启后台任务、不扫描目录、不写降级状态文件。

## 安全代价（必须读）

不修改工作区权限意味着无法再用 Capability SID 表达“只允许写这个工作区”：

- `workspace-write` 可以写入**登录用户可以写入的任何位置**，包括工作区外；它不再是仅限工作区与私有临时目录的沙箱。
- `read-only` 仍通过 restricting SID 拒绝写工作区和普通外部目录，但同样失去 Low MIC 纵深防御；DACL 明确授予 Everyone 写权限的外部对象可被写入。
- 不增强读隔离、网络或进程可见性，这些本来也不在原版 Windows ACL 沙箱范围内。

**本插件不会清理旧权限残留。** 如果工作区此前被旧版 DSH、旧版本插件或其他工具加过 Low 标签、Capability ACE 或拒绝 ACE，它们都会保留。请在干净工作区启用，或用独立的 Windows 安全工具处理已有 ACL。

## 安装与启用

1. 打开 DSH 的 **插件 / Plugins**，选择 **添加本地插件**，指向此目录。
2. 启用 `dsh-windows-sandbox-acl-untouched`，然后启动一个新会话。
3. 确认插件状态为已激活。不要同时启用 `dsh-acl-sandbox-patch`，两者会争用同一组 Hook 和 `NODE_OPTIONS`。

插件只在 Windows 生效；在其他平台为空操作。禁用插件后，新命令恢复 DSH 原始行为；已启动的 runner 会在其退出前继续使用已加载的策略。

## 诊断

在 DSH shell 或已配置 `DSH_NODE_EXECUTABLE` 的终端中运行：

```powershell
node diagnose.cjs --full
```

它会使用隔离的临时目录，检查：

- DSH/沙箱包版本与上游源码指纹；
- 工作区根目录及预置子文件的 owner、group、DACL、SACL 在宿主授权和两种 runner 前后完全一致；
- 宿主与 runner 的所有 `SetNamedSecurityInfoW` 调用均被拦截，未到达 Win32；
- `workspace-write` 可写工作区，`read-only` 拒绝写工作区；
- 子进程令牌实际回读为 Medium，以及 `workspace-write` 可写用户可写外部目录、`read-only` 可写 Everyone 可写外部目录的已知代价。

其他选项：`--json` 输出机器可读结果；`--keep` 保留临时目录；`--help` 查看说明。

## 兼容性

仅支持当前已审阅的 DSH `0.4.0-rc.1` 与 `@deepseek-ai/dsh-sandbox-windows-acl` `0.4.0-rc.1`，以及上游 7 个关键源文件的精确指纹和四个目标 FFI 的绑定签名。版本、源码指纹或绑定签名任意一项不匹配时，Host 会拒绝激活，runner 预加载也会拒绝启动，不会静默只 Hook 一半。DSH 升级后需要重新审阅并更新插件，不能假定兼容。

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
| `preload.cjs` | Koffi/API 表 Hook，拦截权限写入、在令牌侧沿用现有 DACL、强制 Medium、合成 SACL |
| `diagnose.cjs` | 真实 Win32 行为诊断 |
| `cordis.patch.yml` | DSH Bundle 声明 |
| `tests/` | 最小单元与真实 runtime 集成验证 |

## 许可与致谢

MIT。实现思路受 [dsh-acl-sandbox-patch](https://github.com/masknull/dsh-acl-sandbox-patch) 启发；本插件采用不同的权限零修改策略，详见 `NOTICE`。
