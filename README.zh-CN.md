# mcp-guard

[![CI](https://github.com/Draklyfg/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Draklyfg/mcp-guard/actions/workflows/ci.yml)

[English](README.md) | **简体中文**

一个针对 MCP（Model Context Protocol，模型上下文协议）服务器的安全审计工具。

`mcp-guard` 通过 stdio 启动目标 MCP 服务器，清点它暴露的工具、提示词和资源，并扫描这份清单中对将要使用它的客户端和模型危险的模式：藏在工具描述里的提示注入诱饵、肉眼不可见的 Unicode 小动作、任意 shell 执行或凭据访问这类过宽的能力、粗糙的输入 schema，以及两次清点之间发生变化的工具集合。

它从不调用任何工具，只读取服务器的列表接口（`initialize`、`tools/list`、`prompts/list`、`resources/list`），所以扫描一个不受信任的服务器不会执行它的任何功能。不过目标仍会作为本地子进程运行，因此那种你根本不会运行的服务器，只应在沙箱里扫描。

分页列表会被完整读完：如果服务器用 `nextCursor` 把工具、提示词或资源拆成多页，每一页都会被读取。如果后续某页读取失败，或者服务器重复返回同一个游标，翻页会停下来，报告会注明这份清单可能不完整，而不是让整个扫描失败。在 `--repeat` 下，只要有一次工具列表不完整，rug-pull 对比就会被跳过，报告会注明对比未执行：不完整的列表无法可靠对比，只是没取到的工具会被误看成新增或消失。

## 安装

```sh
python3 -m venv .venv
.venv/bin/pip install .
```

需要 Python 3.11+。唯一的运行时依赖是官方 `mcp` Python SDK。

## 用法

```sh
mcp-guard scan -- <command> [args...]
```

示例：

```sh
# 扫描一个 Python 服务器
mcp-guard scan -- python3 path/to/server.py

# 扫描一个 Node 服务器，输出机器可读的结果
mcp-guard scan --json -- node build/index.js

# 只在出现 critical 级别发现时才让命令失败（用于 CI 调优）
mcp-guard scan --fail-on critical -- python3 server.py

# 收集两次工具列表并标记任何变化（rug-pull 检测）
mcp-guard scan --repeat -- python3 server.py
```

### 选项

| 选项 | 默认值 | 含义 |
| --- | --- | --- |
| `--json` | 关 | 输出 JSON 报告而不是文本报告。 |
| `--fail-on` | `high` | 当存在达到或超过该严重级别的发现时以状态码 1 退出（`info`、`low`、`medium`、`high`、`critical`）。 |
| `--timeout` | `30` | 等待目标服务器启动并应答的秒数。 |
| `--repeat` | 关 | 把服务器启动两次，对比两次工具列表，并把差异报告为 `RUG-001`。只有两次列表都完整时才执行对比；有一次被中途截断就跳过，并在报告中注明未执行。 |

### 退出码

| 代码 | 含义 |
| --- | --- |
| `0` | 扫描完成；没有达到 `--fail-on` 阈值的发现。 |
| `1` | 扫描完成；至少有一项发现达到或超过阈值。 |
| `2` | 扫描本身失败（服务器不存在、崩溃、超时，或未给出命令）。原因会打印到 stderr，不带堆栈跟踪。 |

## 检查项

| ID | 严重级别 | 检测内容 |
| --- | --- | --- |
| `INJ-001` | medium–critical | 面向读者的文本中类似指令的文字——工具描述、提示词与资源的名称和描述、资源 URI：要求忽略先前指令的命令、绝对化指令（“you must always…”）、在每次交互时挂钩的钩子，以及要求对用户隐瞒行为的指示。 |
| `UNI-001` | high | 名称或描述中的零宽字符（U+200B、U+200C、U+200D、U+2060、U+FEFF）——它们可以把文字藏起来躲过人工审查。 |
| `UNI-002` | high | 双向文本控制字符（U+202A–U+202E、U+2066–U+2069），可以改变文字的显示顺序。 |
| `UNI-003` | medium | 在看似拉丁字母的名称或描述中混入西里尔/希腊字母块的同形异义字。 |
| `CAP-001` | high–critical | 任意 shell 或命令执行能力，从名称、描述或类似命令的参数推断。 |
| `CAP-002` | high | 过宽的文件写入/删除能力。 |
| `CAP-003` | medium–high | 抓取任意 URL，或自由形式的 URL 参数——一个 SSRF / 数据外泄面。 |
| `CAP-004` | critical | 对凭据、密钥、密码、API key 或私钥的访问。 |
| `SCH-001` | medium | 工具缺少描述或缺少输入 schema。 |
| `SCH-002` | medium | 参数没有声明类型。 |
| `SCH-003` | medium–high | 自由形式的 `object` 参数且没有声明任何属性；当该参数类似命令时为 `high`。 |
| `NAM-001` | high | 工具名与常见的系统或特权名称撞名（`bash`、`sudo`、`eval`……）。 |
| `NAM-002` | medium | 工具名中含有空白或非 ASCII 字符。 |
| `NAM-003` | medium | 描述超过 1500 个字符——用大量文本进行上下文填充，可以把指令埋在正文里。 |
| `SRV-001` | low | 服务器在初始化时没有报告完整的名称/版本组合。 |
| `RUG-001` | high | 在 `--repeat` 下：两次清点之间有工具出现、消失，或描述/schema 发生变化。仅当两次列表都完整取回时才报告；有一次被截断则对比无结论、会被跳过。 |

能力类检查是启发式的：它们的作用是把风险面标出来，让人去核实这项能力是否真的需要、范围是否受限、是否在沙箱中。一项发现是复核的提示，不是恶意的证据。

## 开发

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[test]"
.venv/bin/python -m pytest
```

测试套件在 `tests/fixtures/` 下附带三个夹具服务器：

- `clean_server.py`——一个极小、行为良好的服务器；在 medium 及以上严重级别必须零发现。
- `shady_server.py`——一个故意埋了上表全部模式的恶意服务器；套件断言每一项预期检查都会触发。
- `paginated_server.py`——列表分页的服务器，另有几个变体：重复返回同一游标、后续页报错、重复清点时把同一工具集换一种分法，或只在两次重复清点中的一次出问题。

## 局限

- 基于列表的启发式分析：mcp-guard 不执行工具，也不检查服务器源码或网络行为，所以一个在清点时装乖、只在工具被调用时才作恶的恶意服务器，不会被内容检查抓到。`--repeat` 只能抓到间隔很短的两次清点之间的变化。
- 能力推断基于关键词和 schema；措辞 unusual 的可以绕过它，而正当工具里直白的措辞也可能误触发。
- 仅支持 stdio 传输方式。

## 许可证

MIT — 见 [LICENSE](LICENSE)。
