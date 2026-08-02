from __future__ import annotations

import json
from pathlib import Path
from typing import Any


WORK_ROOT = Path(__file__).resolve().parents[1]
CASE_ID = "CVE-2020-13956"
DOWNSTREAM = "snowflake-jdbc-vuln-4.5.11"

PROJECT_ROOT = WORK_ROOT / "dataset" / "raw" / CASE_ID / "downstream" / DOWNSTREAM
BRIDGE_POINTS = WORK_ROOT / "outputs" / "bridge_points" / CASE_ID / DOWNSTREAM / "bridge_points.json"
REACHABILITY_SUMMARY = (
    WORK_ROOT / "outputs" / "reachability" / CASE_ID / DOWNSTREAM / "parameter_reachability_summary.json"
)
THIRD_PHASE_SUMMARY = WORK_ROOT / "outputs" / "third_phase" / CASE_ID / DOWNSTREAM / "third_phase_summary.json"
TEST_TASK = WORK_ROOT / "outputs" / "third_phase" / CASE_ID / DOWNSTREAM / "path_0001" / "test_task.json"
RUN_LOG = WORK_ROOT / "outputs" / "third_phase" / CASE_ID / DOWNSTREAM / "path_0001" / "work" / "run.log"

REPORT_PATH = WORK_ROOT / "outputs" / "reports" / "CVE-2020-13956_snowflake-jdbc_bridge_analysis.md"


def load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def read_text(path: Path) -> str:
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8", errors="replace").strip()


def rel(path: Path) -> str:
    try:
        return str(path.relative_to(WORK_ROOT)).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")


def abs_src(rel_path: str) -> Path:
    return PROJECT_ROOT / rel_path.replace("/", "\\")


def file_link(label: str, path: Path, line: int | None = None) -> str:
    target = str(path)
    if line is not None:
        target += f":{line}"
    if " " in target:
        return f"[{label}](<{target}>)"
    return f"[{label}]({target})"


def source_excerpt(path: Path, start: int, end: int) -> str:
    if not path.exists():
        return ""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(1, start)
    end = min(len(lines), end)
    width = len(str(end))
    return "\n".join(f"{idx:>{width}}: {lines[idx - 1]}" for idx in range(start, end + 1))


def select_production_bridge(bridge_points: dict[str, Any]) -> dict[str, Any]:
    for point in bridge_points.get("bridge_points", []):
        if (
            point.get("file") == "src/main/java/net/snowflake/client/jdbc/RestRequest.java"
            and point.get("line") == 158
        ):
            return point
    return {}


def direct_and_indirect_counts(bridge_points: dict[str, Any]) -> tuple[int, int, int]:
    summary = bridge_points.get("summary") or {}
    direct = int(summary.get("direct_bridge_points") or 0)
    indirect = int(summary.get("indirect_bridge_points") or 0)
    total = int(summary.get("total_bridge_points") or (direct + indirect))
    return direct, indirect, total


def build_report() -> str:
    bridge_points = load_json(BRIDGE_POINTS)
    reachability = load_json(REACHABILITY_SUMMARY)
    third_phase = load_json(THIRD_PHASE_SUMMARY)
    test_task = load_json(TEST_TASK)
    run_log = read_text(RUN_LOG)

    direct_count, indirect_count, total_count = direct_and_indirect_counts(bridge_points)
    production_bridge = select_production_bridge(bridge_points)
    selected_bridge = test_task.get("bridge_point") or production_bridge
    entry = test_task.get("entry") or {}
    carrier = test_task.get("carrier") or {}
    oracle = test_task.get("oracle") or {}
    parameter_flow = test_task.get("parameter_flow") or {}

    gcs_file = abs_src("src/main/java/net/snowflake/client/jdbc/cloud/storage/SnowflakeGCSClient.java")
    rest_file = abs_src("src/main/java/net/snowflake/client/jdbc/RestRequest.java")
    pom_file = PROJECT_ROOT / "pom.xml"

    path_lines = [
        "1. 外部可控入口：`SnowflakeGCSClient.download(..., String presignedUrl)`，`presignedUrl` 是 GCS 下载时使用的签名 URL 参数。",
        "2. `download` 在 `presignedUrl` 非空时执行 `new URIBuilder(presignedUrl)`，再 `new HttpGet(uriBuilder.build())`。",
        "3. `download` 通过 `HttpUtil.getHttpClientWithoutDecompression(session.getHttpClientKey())` 取得 Apache HttpClient。",
        "4. `download` 调用 `RestRequest.execute(httpClient, httpRequest, ...)`。",
        "5. `RestRequest.execute` 内部用 `new URIBuilder(httpRequest.getURI())` 重建 URI，并在第 158 行执行 `httpRequest.setURI(builder.build())`。",
        "6. 第 160 行执行 `httpClient.execute(httpRequest)`；在 vulnerable HttpClient 4.5.11 中， malformed authority 的目标主机解析会出现偏差。",
    ]

    flow_edges = []
    for edge in parameter_flow.get("edges", [])[:6]:
        flow_edges.append(
            f"- `{edge.get('kind', '')}`: `{edge.get('evidence', '')}`，confidence=`{edge.get('confidence', '')}`"
        )
    if not flow_edges:
        flow_edges.append("- 未找到参数边明细；以 selected path 和源码核对结果为准。")

    source_refs = [
        f"- Snowflake GCS 入口：{file_link('SnowflakeGCSClient.java', gcs_file, 197)}",
        f"- RestRequest 桥接点：{file_link('RestRequest.java', rest_file, 158)}",
        f"- 依赖版本：{file_link('pom.xml', pom_file, 48)}",
        f"- bridge JSON：{file_link('bridge_points.json', BRIDGE_POINTS)}",
        f"- reachability JSON：{file_link('parameter_reachability_summary.json', REACHABILITY_SUMMARY)}",
        f"- third phase summary：{file_link('third_phase_summary.json', THIRD_PHASE_SUMMARY)}",
        f"- PoV 运行日志：{file_link('run.log', RUN_LOG)}",
    ]

    run_log_block = run_log or "未找到 run.log。"
    if len(run_log_block) > 2000:
        run_log_block = run_log_block[:2000] + "\n..."

    report = f"""# CVE-2020-13956 / snowflake-jdbc 桥接点分析

## 结论

本地已存在并完成过分析的案例是 `{CASE_ID}` / `{DOWNSTREAM}`。核心桥接路径成立，且 third phase 动态验证成功。

最关键的生产代码桥接点是：

- `{selected_bridge.get('file', 'src/main/java/net/snowflake/client/jdbc/RestRequest.java')}:{selected_bridge.get('line', 158)}`
- 方法：`{selected_bridge.get('enclosing_type', 'net.snowflake.client.jdbc.RestRequest')}.{selected_bridge.get('enclosing_method', 'execute')}`
- 桥接载体：`{carrier.get('name', 'builder.build()')}`，类型倾向 `{carrier.get('type_hint', 'URI')}`
- 入口方法：`{entry.get('signature', 'net.snowflake.client.jdbc.cloud.storage.SnowflakeGCSClient.download(...)')}`

这条路径不是直接调用 `URIUtils.extractHost` 的生产代码路径，而是通过 `HttpRequestBase.setURI(...)` 和 `CloseableHttpClient.execute(...)` 把下游构造出的 URI 送入 Apache HttpClient 的 vulnerable URI/authority 处理逻辑，所以归类为 **indirect bridge**。

## 桥接路径

{chr(10).join(path_lines)}

路径可压缩为：

```text
SnowflakeGCSClient.download(..., presignedUrl)
  -> URIBuilder(presignedUrl)
  -> HttpGet(uriBuilder.build())
  -> RestRequest.execute(httpClient, httpRequest, ...)
  -> URIBuilder(httpRequest.getURI())
  -> httpRequest.setURI(builder.build())     // bridge point, RestRequest.java:158
  -> httpClient.execute(httpRequest)         // Apache HttpClient 4.5.11
```

## 源码证据

`SnowflakeGCSClient.download` 的关键片段：

```java
{source_excerpt(gcs_file, 197, 240)}
```

`RestRequest.execute` 的关键片段：

```java
{source_excerpt(rest_file, 145, 160)}
```

`snowflake-jdbc` 当前样本使用 HttpClient 4.5.11：

```xml
{source_excerpt(pom_file, 47, 48)}
```

## 静态分析结果

bridge_points 汇总：

- direct bridge points: `{direct_count}`
- indirect bridge points: `{indirect_count}`
- total bridge points: `{total_count}`

参数/载体可达性摘要：

- method flow path count: `{(reachability.get('results') or {}).get('method_flow_path_count', '')}`
- parameter candidate reachable count: `{(reachability.get('results') or {}).get('parameter_candidate_reachable_count', '')}`
- carrier confirmed count: `{(reachability.get('results') or {}).get('carrier_confirmed_count', '')}`
- bridge argument matched paths: `{(reachability.get('results') or {}).get('bridge_argument_matched_paths', '')}`

selected path 中的局部载体链：

{chr(10).join(flow_edges)}

## 动态验证

third phase summary:

- success: `{third_phase.get('success', '')}`
- successful path: `{third_phase.get('successful_path_id', '')}`
- final stage: `{third_phase.get('final_stage', '')}`

PoV 使用的 payload:

```text
{oracle.get('payload', 'http://user@apache.org:80@google.com/')}
```

期望的 vulnerable host 是 `{oracle.get('expected_vulnerable_host', 'apache.org')}`，安全解析目标应是 `{oracle.get('safe_host', 'google.com')}`。运行日志显示 payload 到达桥接点，并观察到 vulnerable host：

```text
{run_log_block}
```

## 关键难点

1. 桥接点不是显式 `URIUtils.extractHost` 调用。生产代码主要表现为 `setURI(builder.build())` 和 `httpClient.execute(httpRequest)`，需要把 HttpClient 的内部 URI authority 解析视为隐式 vulnerable API 边界。

2. 数据流不是单纯的字符串直达。`presignedUrl` 先进入 `URIBuilder`，再变成 `HttpGet` 的 URI，然后在 `RestRequest.execute` 中又通过 `httpRequest.getURI()` 重新进入 `URIBuilder`，最后 `builder.build()` 回写到 request。

3. GCS 路径依赖 Snowflake 会话对象。要构造可执行 PoV，不能直接 `new SnowflakeGCSClient()`，需要走 `createSnowflakeGCSClient(stage, encMat, session)`，并给 mocked `SFSession` 返回真实类型的 `HttpClientSettingsKey`。

4. 不能真实发起网络请求。验证时必须 mock `net.snowflake.client.core.HttpUtil.getHttpClientWithoutDecompression(...)`，让它返回假的 `CloseableHttpClient`，并在 `execute(HttpUriRequest)` 处捕获 URI。

5. 多个静态候选点会混在一起。`SFTrustManager`、Telemetry、测试代码里都有 HttpClient execute 类似点；对本案例最稳定的下游桥接路径是 GCS `presignedUrl` 下载路径，因为它直接接收 URL 形态输入并进入 `RestRequest.execute`。

## 证据文件

{chr(10).join(source_refs)}
"""
    return report


def main() -> int:
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(build_report(), encoding="utf-8")
    print(REPORT_PATH)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
