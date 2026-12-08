# DeepSeek Flash API 实验版

**先看 [QUICKSTART.md](QUICKSTART.md)。**发布的 `watermark_deepseek.zip` 已包含可直接填写的空白 `deepseek.local.json`；GitHub 源码保留模板，执行 `python local.py configure` 可独立生成本地文件。

本版本独立放在 `watermark_deepseek/`。仓库中的 `module_sis_benchmark/` 保留原始 Qwen 版本；两者分别运行，配置、签名密钥和输出各自在对应目录中保存。执行下文命令前，请先进入 `watermark_deepseek`，不需要进入 Qwen 模型目录。

## 改造范围与源码版本

生成端默认改为 DeepSeek 的 Chat Completions 接口；正文只取最终 `message.content`，显式关闭 thinking，不将 `reasoning_content` 当成正文，不加入水印选词偏置。后续分块、规范分词、Module-SIS RPPH、Ed25519、BCH/PRC、延迟认证帧和整篇接收验证沿用原流程。

**本次 ZIP 超出工具的 32 MiB 上限，未能直接读取。**本交付基于你仓库 `qaq602/Test` 的 `module-sis-chain-chatgpt-api` 分支中同名目录，基准提交 `d38be30351280e088f63a9d42982cae3a8791428`，尚未确认与此次 ZIP 是同一修订版。请独立解压，保留原实验。`SOURCE_BASELINE.json` 记录原代码哈希；在你电脑上可只读核对原 ZIP 或原代码目录：

```powershell
python check_original.py "你的原压缩包完整路径\module_sis_benchmark.zip"
```

`all_checked_files_match: true` 表示所列代码一致；有差异时应先合并差异文件，不直接覆盖原项目。检查不解压权重、虚拟环境或实验输出。

## 密钥填写位置

下载本项目发布的 `watermark_deepseek.zip` 时，配置文件已在包内，不必复制。若从 GitHub 克隆源码，在本目录运行：

```powershell
python local.py configure
```

打开 **`watermark_deepseek/deepseek.local.json` 第 2 行**，将空引号填为自己的密钥：

```json
  "api_key": "在这里填写API密钥",
```

第 3 行为模型名，默认 `deepseek-v4-flash`。也可使用 `DEEPSEEK_API_KEY` 环境变量，它优先于文件。密钥不要写进命令行参数或聊天；本地配置已加入 `.gitignore`。下载包中的配置始终从空白模板生成，不复制开发机器上的本地密钥。configure/setup 都不会覆盖已有配置。

## 安装与单次运行

激活你原来的 Python/Conda 环境，在这个新代码目录中执行（建议 Python 3.10+）：

```powershell
python -m pip install -r requirements-deepseek.txt
python local.py setup --tokenizer-path "F:\qwen_watermark\models\qwen2.5-0.5b-instruct" --subject subject_01
python local.py doctor
python local.py run --prompt "用两句话介绍数字签名。" --max-new-tokens 128 --output data_deepseek\runs\first
```

将路径换成你已有的 Qwen 分词器目录。保留 Qwen 分词器，是因为它是原认证协议约定的特征编码工具；生成内容已经来自 DeepSeek。保留 `tokenizer.json`、`tokenizer_config.json` 及其引用的词表/特殊 token 文件即可；`config.json` 可选，存在时会核对原预设。也可继续指向原模型目录，**不读取权重、不要求 GPU、不需要安装 PyTorch**。

setup/doctor 不调用收费 API。若未手动复制配置，先 setup，再填生成的 `deepseek.local.json` 第 2 行。run 才会发出真实请求。新密钥与数据放在 `data_deepseek/`，不复用旧实验输出。若原包已有旧 Qwen 的 `local.settings.json`，在独立新目录部署，避免混用。

单次输出包括 `visible.txt`、`generation.json`、`message.prcmsg`、`receiver/detection.json`、`receiver/recovered.txt` 和 `result.json`。

```powershell
python local.py verify --input data_deepseek\runs\first\message.prcmsg --output data_deepseek\verify_first
python local.py render --input data_deepseek\runs\first\message.prcmsg
```

接收端不调用 API、不需要 API 密钥；只需可信 profile 与相同规范分词器。不要向接收端分发发送方私钥。Ed25519 验证证明登记主体对正文及上下文的签署，不是 DeepSeek 服务方对模型来源的独立证明。

## 批量实验

先少量试跑，再自行提高目标数量：

```powershell
python benchmark.py build --data bench_data_deepseek --pool-size 20000
python benchmark.py generate --local --data bench_data_deepseek --kind positive --target 10 --max-attempts 30 --max-new-tokens 128 --block-tokens 64
python benchmark.py generate --local --data bench_data_deepseek --kind unmarked --target 10 --max-attempts 30 --max-new-tokens 128 --block-tokens 64
python benchmark.py run --local --data bench_data_deepseek --module clean --n 10 --output bench_results_deepseek
python benchmark.py run --local --data bench_data_deepseek --module within --n 10 --output bench_results_deepseek --resume
python benchmark.py run --local --data bench_data_deepseek --module attacks --n 10 --output bench_results_deepseek --resume
python benchmark.py report --output bench_results_deepseek
```

build/run/report 不调用生成 API；generate 调用。原 negatives、wrongkey、lengths 及 C4/人类语料导入仍保留。包内不附带预生成的 4 万条提示词，用 build 生成；10 条仅用于检查流程，不满足原大样本指标。

若要导入 C4，另安装 `python -m pip install -r requirements-benchmark.txt`，并按原语料说明指定固定 revision；仅运行 DeepSeek 生成与本地认证不需要 datasets。

续跑 generate 加 `--resume`。请求模型、温度、超时/重试配置、提示词哈希与 profile 会冻结，变化则拒绝续跑。使用新的 data/output 目录，避免把 Qwen 和 DeepSeek 语料混为同一实验。

## 结束状态、参数和效率口径

| 字段/配置 | 含义 |
| --- | --- |
| `api_stop` | API 返回 stop，正文非空，无拒答/工具调用；未设置自定义 stop，作为 API 自然完成 |
| `api_length` | 达到输出预算，不作为自然完成正样本 |
| `api_incomplete` | 过滤、中止、拒答或工具调用等，不满足正样本准入条件 |
| `natural_eos` | API 模式始终 false，本程序没有观察底层 EOS ID |
| `api_natural_stop` | 服务方报告的自然结束，与底层 EOS 实测区分 |
| `provider_usage` | 服务方计费 token 数，与本地规范分词 token 数分别记录 |
| `generation_seconds` | 包含网络、排队、推理、重试的 API 墙钟耗时，不等于本地 GPU 推理时间 |
| `seed` | 本地实验编号/攻击随机性用途，不发送给服务方，不保证 API 生成可复现 |

当前 Flash 非思考模式的 top-p 固定为 1；不支持原 Qwen 的 top-k 与乘法 repetition_penalty。仅发送受支持的温度，不宣称生成分布与 Qwen 一致；`--greedy` 仅限旧 Qwen 后端。

429、部分 5xx 和网络失败默认最多额外重试 2 次；401 等不重试。请求最终失败时保存失败记录并停止批量任务，不继续失败请求整个提示词池。重试可能额外计费，以服务方账户记录为准。

完成类型新增 `api_stop/api_length/api_incomplete`，接收端须同步使用本包；旧严格校验器不认识新类型。封装布局与密码原语不变。单次 run 可封装非自然结束的非空正文，但 `natural_completion_eligible=false`；benchmark generate 则在嵌入前排除这些样本，不按接收端成功与否筛选正样本。

每条记录保留 requested/returned model、服务方响应 ID/可用 fingerprint、usage 与耗时。批量生成中若返回模型名变化会停止，不将其混入原语料；合并评估发现模型名不一致时不标记为同一模型的正式统计。若服务方在别名下静默更新且返回标识不变，本地不能确认实际权重版本。

## 模型版本依据与验证边界

2026-11-16 核对官方文档：推荐 ID 为 `deepseek-flash`，当前对应 DeepSeek-V4.1-Flash-1017。`deepseek-v4-flash` 仍接受，但原模型已退役，转由当前 Flash 提供服务。本包按你的要求保留此别名为默认可配置值，不声称实测的是最初 V4 Flash 权重。

- https://api-docs.deepseek.com/quick_start/pricing/
- https://api-docs.deepseek.com/api/create-chat-completion/
- https://api-docs.deepseek.com/guides/thinking_mode/

```powershell
python local.py self-test
python full_test.py --fixture --limit 1 --trials 1 --output data_deepseek\fixture_check
```

这些是模拟 API/CPU 合成流程检查，不调用 DeepSeek，也不构成真实模型实验结果。交付时未配置真实密钥、未执行付费请求；详见 `VALIDATION_DEEPSEEK.json`。

`qwen_adapter.py` 中保留规范分词器加载与可选本地后端；experiment/benchmark/full_test 可显式加 `--backend qwen`。现场 Qwen 演示请使用单独保留的 `module_sis_benchmark/` 原版目录。新的 local.py 默认使用 DeepSeek。
