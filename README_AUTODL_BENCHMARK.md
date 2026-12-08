# AutoDL Jupyter：仅5000条生成、水印封装计时与完整结果保存

本版仅运行`prompts.natural_part2_5000.jsonl`，共5000条。完整部署包包含原DeepSeek项目代码、AutoDL工具与这份提示词，不包含模型权重、实际API密钥或签名私钥。建议在AutoDL解压到新目录，再进入其中的`watermark_deepseek`目录打开Notebook。

如果要更新已有AutoDL项目，仅复制Notebook、此说明和5000条提示词到`local.py`旁边；`autodl_benchmark.py`沿用上一版，不覆盖你已填写的配置文件和原密钥目录。所附`deepseek.local.json`由公开示例生成，密钥为空。

## 1．需要放到AutoDL的文件

1. 完整部署包中的`watermark_deepseek`代码目录，保留其中的`vendor`等依赖代码。
2. 原认证分词器目录，包括`tokenizer.json`、`tokenizer_config.json`及其引用的词表文件。无需Qwen模型权重。
3. 本包的`autodl_benchmark.py`和`AutoDL_5000条水印速度测试.ipynb`，放到`local.py`旁边。本包附带第二部分5000条提示词JSONL。
4. 若要沿用Windows上的签署主体及参数，将原`data_deepseek/keys`一并上传。该目录已有时只校验复用，不重新生成；整个目录不存在时，Notebook才初始化一套新的独立实验参数与签名密钥。

示例目录如下，实际文件夹名称可以不同：

```text
/root/autodl-tmp/
  watermark_deepseek/
    local.py
    experiment.py
    hidden_tail.py
    chain_watermark.py
    generation_backend.py
    deepseek_adapter.py
    requirements-deepseek.txt
    vendor/
    autodl_benchmark.py
    AutoDL_5000条水印速度测试.ipynb
    prompts.natural_part2_5000.jsonl
    data_deepseek/keys/             沿用原实验时上传
  Qwen2.5-0.5B-Instruct/             只需认证分词器文件
```

这里的Qwen目录用于收发双方一致的本地分词和二进制特征构造。正文由DeepSeek API生成。两种分词器的token计数不能混用。

## 2．在Jupyter里运行

打开项目目录中的`AutoDL_5000条水印速度测试.ipynb`，依次执行第1至第4个代码单元格。也可在该项目目录中新建Notebook，用以下单元格执行所附Notebook：

```python
%run ./AutoDL_5000条水印速度测试.ipynb
```

Notebook先定位项目和分词器、安装当前内核所需依赖、配置API、校验/初始化实验，然后后台启动批量任务。分词器自动查找失败时，修改第1格的`TOKENIZER_PATH`为AutoDL上的实际路径，再重新运行。

该工具显式传入Linux路径，不使用原`local.settings.json`中Windows的解释器和数据目录路径。安装与启动都使用`sys.executable`，避免Jupyter内核与`!python`指向不同环境。

API配置默认使用项目目录的`deepseek.local.json`。文件不存在时自动按原示例创建；已有有效密钥时复用，否则使用隐藏输入框。隐藏输入框的密钥通过环境变量交给进程，不写入Notebook正文和日志。

`PROMPT_FILES`只有`prompts.natural_part2_5000.jsonl`这一个文件；`LIMIT_PER_FILE=None`表示运行该文件全部5000条。改为`3`只检查该文件前3条。不会额外自动发起预热API请求。

每次启动自动新建如下目录，旧实验不覆盖：

```text
watermark_deepseek/data_deepseek/runs/autodl_speed_5000_日期时间_随机后缀/
```

再次运行第4格会启动新一轮请求；查看进度请运行第5格。浏览器断开后，只要AutoDL实例与进程仍在运行，后台任务可继续；这不是跨实例或自动断点续跑机制。

## 3．完整水印封装速度怎样测

测试入口在工作进程内包装`experiment.seal_body`，调用原算法并用`time.perf_counter()`记录完整调用时间。原生成与密码算法文件不修改。

定义：

```text
T_embed = T_seal + T_serialization
```

- `T_seal`：正文分块、逐块重新分词与检查、二进制特征构造、RPPH摘要、签名消息构造与Ed25519签名、BCH/SeedPRC编码及延迟认证帧构造。
- `T_serialization`：把完整帧序列序列化成准备写盘的`.prcmsg`字节。
- 该口径不包括API生成、磁盘写入和接收端验证；这些耗时单独记录。

原代码的`digest_seconds`同时包含特征构造和RPPH，不能把它称作单独的RPPH数学计算时间；`signature_seconds`还包含签名消息构造；`prc_encode_seconds`是BCH/SeedPRC组合编码时间。这些都是`T_seal`中的子阶段，不能再加到`T_embed`上。

`generation_seconds`是API请求墙钟时间，包含网络、服务端排队/推理与重试，不是DeepSeek服务端纯计算耗时。当前本地封装主要使用CPU；分配更大的AutoDL显卡不等同于本地封装会按显存大小加速。

汇总提供平均值、P50、P95、最小/最大、总时间和每项实际计时样本数。P50为中位数，P95按`(n-1)×0.95`的位置线性插值。CSV/JSON统一以秒记录，Notebook换算为毫秒显示。

报告分别给出三组：全部封装完成样本、自然结束且认证通过样本、排除每个批次首个完成样本的样本。最后一组便于观察首次调用影响，不代替包含首个样本的原始统计。

`active_embedding_documents_per_second`等于有完整计时的文档数除以这些文档的封装时间之和；`observed_pipeline_documents_per_second`还计入API、验证、进程初始化和读写等整批开销。前者不是5000条在线请求的实际完成速率。认证token吞吐量使用本地登记分词器的逐块token数，不使用DeepSeek的计费token数。

## 4．会保存什么

每条已经返回的正常或截断正文都按原样保存在`visible.txt`，不强制截断、不追加EOS。成功完成封装的样本保存`message.prcmsg`。失败时记录错误；不存在的正文或水印文件不会伪造出来。

```text
运行目录/
  benchmark_metadata.json      CPU、Python/依赖、公共API配置、参数与计时定义
  trusted_profile.json         本次所用公开参数副本
  inputs/                      实际运行的提示词快照
  logs/                        本批次的完整逐条日志
  progress.json                最新进度
  generated_outputs.jsonl      全部输入的状态、生成正文、元数据、结果路径
  watermark_files.csv          样本与水印文件对应表
  speed_samples.csv            每条样本的耗时与状态
  speed_summary.json           速度和样本数量汇总
  speed_summary.csv            Excel/WPS可读的速度表
  part1_5000/
    run_settings.json
    attempts.jsonl
    summary.json
    samples/case_00000/
      request.json
      generation.json
      visible.txt
      message.prcmsg
      result.json
      receiver/detection.json
      receiver/recovered_signatures.json
      receiver/recovered.txt
```

`part1_5000`是本轮唯一批次的目录名，实际读取第二部分5000条文件。`generated_outputs.jsonl`保留所有计划输入的状态：包括完成、生成但封装未完成、失败/中断、未尝试。不能把这个文件的5000行当成5000个成功输出；请同时查看`complete`、`generated_bodies_saved`和`watermark_files_saved`等数量。

程序原有的`receiver`是在生成后对保存文件的自动验证。它与另起接收进程的独立验证实验应区分；本次速度报告给它单独列项，不把它计入水印封装时间。

任务结束后自动生成同名ZIP；ZIP在打包完成后才以最终文件名出现。它包含整个运行目录及启动日志，不包含API密钥文件和签名私钥。去AutoDL左侧文件浏览器找到ZIP，右键下载。原密钥目录及分词器另行保留，以便之后继续实验。

## 5．补做汇总与打包的命令

通常无需手工执行，Notebook已自动汇总和打包。若只需对现有运行目录重做汇总，可在项目目录的Jupyter单元格中执行下面代码，只改`RUN_DIR`：

```python
import sys, subprocess
from pathlib import Path
RUN_DIR = Path('/root/autodl-tmp/watermark_deepseek/data_deepseek/runs/你的实际运行目录')
subprocess.run([sys.executable, 'autodl_benchmark.py', 'report', '--run-dir', str(RUN_DIR)], check=True)
```

独立打包命令（必须报告已就绪且最终ZIP不存在）：

```python
subprocess.run([sys.executable, 'autodl_benchmark.py', 'archive', '--run-dir', str(RUN_DIR)], check=True)
```

以上两条命令不调用API。旧运行缺少`sender_seal_seconds`时，不会用子阶段总和冒充完整封装计时。

## 6．本次验证范围

新增工具已用离线测试检查：真实认证容器封装及恢复、批量工作入口、自然/截断/失败/未尝试记录保留、完整计时边界、缺失计时不估填、百分位计算、输入快照一致性、压缩包文件字节一致性。离线输入标明测试用途，不作为DeepSeek实测结果。

本工具包准备过程没有调用你的DeepSeek API，也没有替你完成5000条在线实验。实际耗时和成功率应以AutoDL运行后保存的报告为准。提示词来源与许可见`SOURCES_AND_LICENSES.md`和`prompt_provenance.jsonl`。
