> **此模板版已停用。** 请使用[新版语料筛选包说明](README_NATURAL_9000_CMD.md)与`prompts.natural_part1_4000.jsonl`、`prompts.natural_part2_5000.jsonl`。旧文件仅保留用于历史实验复现。

# 9000条常用简单提示词：4000 + 5000

本包提供新增9000条短回复测试提示词，分成两个互不重叠的 JSONL 文件。每条统一附加：

> 请用中文回答，控制在30—50字、1—2句话，直接回答，不列标题、不分点。

长度要求是提示约束，不是强制截断；实际输出和自然结束状态仍需查看实验结果。准备本文件包没有调用模型 API。

## 文件内容

| 文件 | 条数 | 内容 |
| --- | ---: | --- |
| `prompts.short_part1_4000.jsonl` | 4000 | 第一部分，直接作为程序输入 |
| `prompts.short_part2_5000.jsonl` | 5000 | 第二部分，直接作为程序输入 |
| `questions.part1_4000.csv` | 4000 | 第一部分问题列表，可用 Excel/WPS 阅读 |
| `questions.part2_5000.csv` | 5000 | 第二部分问题列表，可用 Excel/WPS 阅读 |
| `PROMPTS_SHORT_9000_MANIFEST.json` | — | 数量、主题分布、构建说明、去重结果与文件哈希 |

每部分均包含30类主题。9000条合计每类300条，涵盖清洁、收纳、洗护、烹饪、食材保存、家电、手工、通勤、旅行、校园、学习、写作、办公、沟通、时间规划、购物、记账、手机、电脑、家庭相处、网络办事、数字安全、基础数学、自然常识、动物、园艺、环保、运动、社区和文档认证基础。

问题按人工选定的常见主题与领域适用问法构建，并进行文字去重和均衡分组。两部分内部、两部分之间、与原先1000条之间均无规范化文字重复。相同主题或问法的问题存在关联，这不是9000个语义互不相关、统计独立的随机样本。

第一部分编号 short_1001 至 short_5000，第二部分编号 short_5001 至 short_10000。若你此前已经运行原100条和新增900条，本包是额外的9000条，不需要重跑旧数据。

## 放到你现有的代码目录

只需把两个 JSONL 文件复制到：

```text
F:\qwen_watermark\watermark_deepseek
```

保持原 Conda 环境已激活。不需要重新生成提示词、不需要重新初始化密钥。

## 第一步：运行4000条

以下全部为直接粘贴 Windows CMD 的命令。先进入代码目录：

```bat
cd /d "F:\qwen_watermark\watermark_deepseek"
```

检查第一部分文件：

```bat
dir "prompts.short_part1_4000.jsonl"
```

调用 DeepSeek 生成正文并执行认证封装：

```bat
python local.py batch --prompts "F:\qwen_watermark\watermark_deepseek\prompts.short_part1_4000.jsonl" --limit 4000 --max-new-tokens 128 --block-tokens 64 --output "F:\qwen_watermark\watermark_deepseek\data_deepseek\runs\watermarked_4000_001"
```

结束后查看生成汇总：

```bat
type "F:\qwen_watermark\watermark_deepseek\data_deepseek\runs\watermarked_4000_001\summary.json"
```

## 第二步：运行5000条

```bat
dir "prompts.short_part2_5000.jsonl"
```

```bat
python local.py batch --prompts "F:\qwen_watermark\watermark_deepseek\prompts.short_part2_5000.jsonl" --limit 5000 --max-new-tokens 128 --block-tokens 64 --output "F:\qwen_watermark\watermark_deepseek\data_deepseek\runs\watermarked_5000_001"
```

```bat
type "F:\qwen_watermark\watermark_deepseek\data_deepseek\runs\watermarked_5000_001\summary.json"
```

两个输出目录都应是新目录，程序会自动创建。第一部分的样本文件夹从 case_00000 到 case_03999，第二部分从 case_00000 到 case_04999；因为位于不同输出根目录，不会相互覆盖。

## 可选：生成结束后独立验证

第一部分：

```bat
for /d %D in ("F:\qwen_watermark\watermark_deepseek\data_deepseek\runs\watermarked_4000_001\samples\case_*") do @if exist "%~fD\message.prcmsg" python local.py verify --input "%~fD\message.prcmsg" --output "%~fD\receiver_independent"
```

第二部分：

```bat
for /d %D in ("F:\qwen_watermark\watermark_deepseek\data_deepseek\runs\watermarked_5000_001\samples\case_*") do @if exist "%~fD\message.prcmsg" python local.py verify --input "%~fD\message.prcmsg" --output "%~fD\receiver_independent"
```

这些是 CMD 交互窗口的写法。独立验证只读取已有报文、公有 profile 和规范分词器，不调用 API。已有同名 receiver_independent 输出时不要重复写入。

## 记录实际结果

生成命令会产生真实 API 请求和用量；重试可能使请求次数增加。条数和通过率以实际输出为准，不能预先宣称9000条都成功。`128` 是输出 token 安全上限，不是要求生成满128个 token。

现有 local.py batch 不提供 --resume。若长任务中断，应先保留已生成的报文、summary.json 和 attempts.jsonl，再按未处理部分安排后续运行，不要直接把整个原文件再跑一遍。

数据行中的 seed 用于本地记录，不保证服务方生成可复现；local.py batch 使用自身的 seed 参数和行序号。构建细节及文件哈希均在清单 JSON 中。
