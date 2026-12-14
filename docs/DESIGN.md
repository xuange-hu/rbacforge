# rbacforge · 设计说明

## 定位
对照授予的 Role 与实际访问日志，反推最小权限 Role，量化「从未使用的授权」和「未覆盖的操作」。

## 核心机制
8 个授权对中 7 个从未观测到 → reduction 88%；生成最小 Role YAML

## 数据流
输入 → 解析/归一 → 规则匹配/状态机 → Report（单一数据源） → text/json 两种渲染。

## 约定
- 两格式同结论：渲染层只读同一个 Report，不各自判断。
- 静默可见：无 finding 时写 note 说明检测边界。
- 零第三方依赖：全部用 Python 标准库实现解析器。

## 后续
接入 audit log / OpenTelemetry；生成 Crossplane/Helm 模板；权限变更工单自动化
