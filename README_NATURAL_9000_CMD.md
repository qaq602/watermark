# 9000条跨领域短回答提示词：语料筛选版（4000 + 5000）

本版替换此前按主题和问法组合的9000条数据。问题来自已发布的中文指令/问答语料，保留原问题的含义，仅清理空白和HTML实体，并统一附加短回答要求，没有通过替换主题词批量拼接问题。

## 下载后使用哪些文件

| 文件 | 条数 | 用途 |
| --- | ---: | --- |
| `prompts.natural_part1_4000.jsonl` | 4000 | 第一部分，直接输入现有水印程序 |
| `prompts.natural_part2_5000.jsonl` | 5000 | 第二部分，直接输入现有水印程序 |
| `questions.natural_part1_4000.csv` / `questions.natural_part2_5000.csv` | 4000 / 5000 | 用Excel或WPS查看问题与来源 |
| `questions.natural_part1_4000.txt` / `questions.natural_part2_5000.txt` | 4000 / 5000 | 逐行查看问题 |
| `prompt_provenance.jsonl` | 9000 | 原始指令、原始记录ID、来源版本、许可与文件链接 |
| `PROMPTS_NATURAL_9000_MANIFEST.json` | — | 数量、领域分布、筛选信息、SHA-256校验值 |
| `SOURCES_AND_LICENSES.md` | — | 来源、引用和许可说明 |

JSONL每行是一个完整JSON对象。现有程序读取其中的`prompt`字段；其余字段用于查看问题和追溯来源，不需要修改程序。

## 本版数据怎样整理

- 从`alpaca_gpt4_data_zh.json`筛选6400条能够独立理解的简短指令或问题。这是含合成与翻译指令的语料，**不是6400条真实用户提问**。
- 从`Chinese SimpleQA`筛选2600条事实问答题，覆盖多种知识领域。其中部分为专业知识题，不等同于全部都是生活常识题。
- 排除缺少输入材料的任务、占位符、图像或网页依赖、长篇写作、代码生成、明显过时或表述异常等记录；另做抽样审阅和定向剔除。
- 对问题做文字规范化去重、常见同概念问法去重、字符三元组相似度检查，并排除与本工作区原先100条及900条数据的规范化文字重复。不能据此声称所有问题在语义上完全独立。
- 分组时兼顾来源与主题比例，随后打乱顺序。两部分均覆盖17类主题；领域标签为关键词粗分，存在交叉，不是专家逐条标注。

本版共9000条，第一部分编号`natural_01001`至`natural_05000`，第二部分编号`natural_05001`至`natural_10000`。原先100条及900条提示词不包含在本包中。旧的模板版9000条不建议继续用于此次测试。

每条附加的短回答要求为：

> 请用中文直接回答，尽量控制在30—50字、1—2句话，不列标题、不分点；答案很简单时不必凑字数。

这是生成提示，不是长度保证，也不强制截断正文。实际长度、停止原因、水印封装及认证情况以你的运行结果为准。本包准备与检查没有调用DeepSeek，也没有产生9000条水印输出。

## 放到你的现有目录

将压缩包解压，把两个`.jsonl`文件放到：

```text
F:\qwen_watermark\watermark_deepseek
```

不需要重新生成提示词或初始化密钥。确保原DeepSeek配置已可用。以下命令均用于Windows CMD，每条Python命令保持一行。

## 第一步：激活环境并进入目录

```bat
conda activate watermark_deepseek
cd /d "F:\qwen_watermark\watermark_deepseek"
dir "prompts.natural_part1_4000.jsonl"
dir "prompts.natural_part2_5000.jsonl"
```

## 第二步：运行第一部分4000条

```bat
python local.py batch --prompts "F:\qwen_watermark\watermark_deepseek\prompts.natural_part1_4000.jsonl" --limit 4000 --max-new-tokens 128 --block-tokens 64 --output "F:\qwen_watermark\watermark_deepseek\data_deepseek\runs\natural_4000_001"
```

运行完成后查看汇总：

```bat
type "F:\qwen_watermark\watermark_deepseek\data_deepseek\runs\natural_4000_001\summary.json"
```

## 第三步：运行第二部分5000条

```bat
python local.py batch --prompts "F:\qwen_watermark\watermark_deepseek\prompts.natural_part2_5000.jsonl" --limit 5000 --max-new-tokens 128 --block-tokens 64 --output "F:\qwen_watermark\watermark_deepseek\data_deepseek\runs\natural_5000_001"
```

```bat
type "F:\qwen_watermark\watermark_deepseek\data_deepseek\runs\natural_5000_001\summary.json"
```

输出目录`natural_4000_001`和`natural_5000_001`必须此前不存在。若已用过，改用新的后缀，例如`002`。现有批量命令不支持`--resume`，不要添加该参数。`--max-new-tokens 128`是生成预算，实际回答仍可能更短或因达到上限而被截断。

批量运行会调用你配置的付费API；数据准备没有调用API。遇到认证、余额或其他后端错误时，先查看具体报错及`summary.json`，不能仅由输入行数推断已完成9000次成功实验。

## 第四步：生成完成后另行独立验证

此步骤重新读取已保存的`.prcmsg`，不调用生成API。先完成相应部分的生成，再在CMD执行：

```bat
for /d %D in ("F:\qwen_watermark\watermark_deepseek\data_deepseek\runs\natural_4000_001\samples\case_*") do @if exist "%~fD\message.prcmsg" python local.py verify --input "%~fD\message.prcmsg" --output "%~fD\receiver_independent"
```

```bat
for /d %D in ("F:\qwen_watermark\watermark_deepseek\data_deepseek\runs\natural_5000_001\samples\case_*") do @if exist "%~fD\message.prcmsg" python local.py verify --input "%~fD\message.prcmsg" --output "%~fD\receiver_independent"
```

这里的`%D`写法用于直接粘贴CMD。若你改成`.bat`文件，需将`%D`与`%~fD`分别改成`%%D`与`%%~fD`。输出到新建的`receiver_independent`目录；生成时自动产生的`receiver`是另一轮检查。只对已存在的文件执行验证，不把生成失败的样本计为成功。

本说明不包含RPPH扰动测试命令。
