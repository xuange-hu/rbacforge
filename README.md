# rbacforge

[![ci](https://github.com/xuange-hu/rbacforge/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/rbacforge/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

> **Kubernetes 权限治理** · 零依赖 · 证据式输出 · 两种格式同一结论

## 定位（一句话）
对照授予的 Role 与实际访问日志，反推最小权限 Role，量化「从未使用的授权」和「未覆盖的操作」。

## 市场痛点
K8s Role 越用越宽，没人敢删权限；静态审计不知道哪些权限真被用到。

## 安装

```bash
git clone https://github.com/xuange-hu/rbacforge
cd rbacforge
pip install -e .
rbacforge --help
```

装完就有 `rbacforge` 命令；也可以不装，直接 `python -m rbacforge`。PyPI 上还没有发布，`pip install rbacforge` 目前会 404；要钉版本就用 `pip install "rbacforge @ git+https://github.com/xuange-hu/rbacforge@v1"`。

## 三步跑通

```bash
cd rbacforge
python -m rbacforge demo --dir demo-out --format json --emit-role role.json
```

真实输出（本机实跑）：

```text
rbacforge report
  accesses parsed : 4
  granted pairs   : 16
  over-granted    : 14 (reduction 88%)
  missing grants  : 2
  [high    ] RF001 14 granted verb/resource pairs never observed in logs
             evidence: get:configmaps, create:deployments, delete:deployments, get:deployments, list:deployments
  [critical] RF002 2 observed actions not covered by grants (or logs show denials)
             evidence: patch:configmaps, delete:deployments
  note: log window is finite: an unused grant may be needed for rare operations
```

16 个授权对里 14 个在日志中从未出现，2 个观测到的动作反而没被授权——两个错误方向同时出现，才是「Role 越用越宽」的真实形状。

不传 `--format` 默认 text；传 `--format json` 得到结构化结果，两种格式**共用同一 Report**，结论一致。
`--fail-on` 可设门禁（默认 none，不拦截）；有发现时按严重级返回 exit 1。

## 配置文件
`config/example.yaml` 给出关键可调参数（本工具本体零依赖，配置示例用于说明可调维度与集成方式）。

## 验证标准

```bash
PYTHONPATH=src python -m pytest -q -o addopts=
```

- 全部测试通过（本仓 8 项）
- text 与 json 的 finding 数与规则号一致
- demo 在干净目录可复现，输出含真实证据行
- 空输入必须产出可见 note（「无发现 ≠ 安全」）

## 设计身份

1. **证据可复核**：每条结论带行号 + 原始证据行，能自己验证而非被信任。
2. **静默即失败**：无命中时显式说明检测边界，不让用户误以为通过即安全。
3. **异常兜底宽**：解析失败给明确错误，不吞掉、不裸栈。

## 可扩展方向
接入 audit log / OpenTelemetry；生成 Crossplane/Helm 模板；权限变更工单自动化

## 许可
MIT · xuange-hu

## 同一支工具箱

单点工具各自好用，合起来才是流程：[seclint](https://github.com/xuange-hu/seclint)
按文件名把配置分派给十个审计器，把各自的 SARIF 归并成一份报告，并标出「两个不共享代码的引擎在同一行上都反对」的那几行。

其余工具：`entropy-lens`、`jwt-forensics`、`gitscrub`、`constant-time-audit`、
`blast-radius`、`attest-chain`、`policy-ce-engine`、`prompt-inject-lint` / `mnemovet`、
`sbom-poison-diff`、`pqscope`、`ctwatch`、`bpfwarden`、`workflowlint`、`rbacforge`、
`rustfence`、`taintpath`。

全库索引在 [@xuange-hu](https://github.com/xuange-hu)。
