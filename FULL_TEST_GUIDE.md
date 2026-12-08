> 历史 Qwen 版本说明：DeepSeek API 版的密钥位置和命令请先看 README_DEEPSEEK.md。

> **Conda命令已更新：**先按 [CONDA_COMMANDS.md](CONDA_COMMANDS.md) 激活你的Conda环境、设置`$Python`并用`--python-exe $Python`绑定启动器。下方示例统一在PowerShell运行，Python命令使用同一个Conda解释器。自然提示词、10000条合计攻击和续跑的最新完整流程以该文档为准。

请优先阅读 [签名恢复及纠错失败诊断说明](SIGNATURE_TESTS.md)，其中包括完整命令、逐块结果和纠错前候选。

# 签名恢复是主要观测结果

本次修正：此前 `recovered.txt` 保存的是正文，不是签名。真正的签名恢复链路是：受损 PRC/BCH 载荷 -> 解码出摘要与64字节 Ed25519 签名 -> 验证签名 -> 检查内容块的 RPPH 关系。

运行 `full_test.py` 后请优先查看：

- 每个样本的 `original_signatures.json`：从干净原始报文解码并验签得到的原签名，按块编号保存。
- 每个案例的 `recovered_signatures.json`：从该受扰动报文实际解码、验签得到的签名；`signature_hex` 是128个十六进制字符，代表64字节签名，`signature_sha256` 是其指纹。
- 记录中同时附 `signed_context` 和 `signed_digest_bits`，可以用可信公钥独立重新验签。失败时不导出无效候选作为已恢复签名。每个成功恢复的块还输出 `signature_b000.sig` 形式的64字节二进制签名；干净原签名在样本的 `original_signatures/` 中。
- `target_signature_recovered`：目标块的有效签名是否从收到的载荷中恢复出来。
- `target_signature_verified`：恢复的签名是否通过 Ed25519 验证。
- `target_signature_matches_original`：实验评分时，恢复签名是否与原签名字节完全相同；无法恢复时为 null。
- `signatures_recovered` / `signatures_verified`：本次接收过程中已经恢复/验签通过的签名数量。
- `all_signatures_match_original`：所有块的签名是否均恢复且与原签名相同。
- `accepted`：还需要全部内容块和链式结束检查通过，因此签名恢复成功不必然意味着整段认证成功。

`report.md` 和 `summary.csv` 现已将签名恢复、验签、与原签名一致三个指标置于主要位置。`recovered.txt` 和正文恢复指标作为兼容性的辅助输出保留，不能拿它们证明签名恢复。

原签名对比仅发生在检测完成后，接收端未使用原签名帮助恢复。`original_signatures.json` 中的签名是公开认证信息，不是私钥。超纠错范围不保证一定拒绝，仍记录实际结果。

---

# 五组 prompt 的完整实测

请下载更新后的 ZIP 并解压到新目录。本次新增 `full_test.py` 和 `prompts.full_test.jsonl`，之前下载的旧 ZIP 没有这两个文件。此处给出真实本地 Qwen 的运行方法；随包样例数据明确标记为 CPU fixture，不代表 Qwen 实测。

## 1. 本地准备

在你已有的 Qwen Python 环境中，进入解压后的代码目录。新目录需要重新 setup；这不会覆盖旧目录的密钥和结果：

```powershell
& $Python local.py setup --model-path "F:\qwen_watermark\models\qwen2.5-0.5b-instruct" --subject subject_01 --runtime existing --python-exe $Python
```

把模型路径改成你电脑上的实际路径。也可加 `--python-exe "你的python.exe路径"` 指定已有推理环境。不得用旧版 v1 的 profile 替代 v2 profile。

## 2. 先跑一组，再跑全部五组

```powershell
& $Python full_test.py --local --limit 1 --block-tokens 64 --max-new-tokens 1536 --output data_local\runs\smoke_001
& $Python full_test.py --local --limit 5 --block-tokens 64 --max-new-tokens 1536 --trials 3 --output data_local\runs\full_001
```

不要使用已存在的输出目录；重新运行时改成 `full_002` 等。`--local` 自动读取 `local.settings.json`，并使用其 Python、模型路径和密钥。模型在一次实测中只加载一次。使用 GPU 可加 `--device cuda`；需要 CPU 可加 `--device cpu`。

默认使用五组 prompt：科普解释、短篇故事、实验规范、中文英文数字混合、概念比较。完整原文在 `prompts.full_test.jsonl`，可以直接修改。`--prompts 你的文件.jsonl` 可替换 prompt 文件，每行一个包含 `prompt` 的 JSON 对象。

生成是否自然 EOS 单独记录在各样本的 `generation.json`。达到 `--max-new-tokens` 后，仍能认证已生成的这些块，但不能据此宣称回答已自然完成。汇总中的 `natural_eos_samples` 和 `generation_limit_samples` 会区分两种情况。prompt 不能保证模型一定输出足够长；请确认 `block_count>=2` 和汇总中的 `multi_block_samples`。

## 3. 每个样本自动运行的检测

|案例|施加扰动|判定方式|
|---|---|---|
|clean|无扰动|整段通过，恢复文本与原文完全一致|
|signature_b..._001flips|签名编码载荷的 BCH 区翻转 1 bit|整段通过，BCH 报告实际纠错数，恢复与原文一致|
|signature_b..._190flips|同一区翻转 190 bits|在当前保证半径内，应通过并恢复原文|
|signature_b..._191flips|翻转 191 bits|超出保证半径，记录实际通过或失败|
|forged_signature_b...|换成全零的无效 Ed25519 签名，再正确编码成新纠错载荷|应拒绝，证明纠错编码不能替代来源认证|
|body_within_radius|自动寻找一个 token 数不变、特征比特差分为 1..18 的正文修改|应认证并恢复原文；记录实际差分数|
|combined_within_radius|上述正文修改 + 190 bits 签名编码载荷扰动|应同时纠错认证并恢复原文|
|body_outside_radius|正文增改，实测 token 数改变或特征距离大于18|应拒绝该被扰动样本|
|missing_END|删除最后终止帧|整段拒绝，即使前面的块全部通过|
|byte_truncation|截断文件最后一个字节|整段拒绝|
|deleted_block / reordered_blocks|删除或交换内容帧|整段拒绝|

签名载荷翻转和无效签名测试覆盖**首块和最后一块**，后者的签名载体就是 END。单块样本只测一次该唯一签名。`--trials 3` 对每个指定翻转数生成三种不同的随机位置组合，不会筛选攻击结果；每次位置保存在 `mutation.json`。

注意：纠错半径不意味着超过边界就数学上一定失败。超范围案例没有预设通过/失败预期，汇总 `outside_radius_observations` 保存真实结果；`all_required_checks_passed` 只汇总有明确预期的检查。若边界外居然通过，应检查恢复是否仍等于原文，再扩大测试样本量，不能仅凭超出半径就断言发生伪造。

这里的“签名扰动”是存储/传输中的**编码认证载荷扰动**，不是直接改 Ed25519 签名后还要求签名有效。190 的保证只针对 BCH 负载区，测试保持 PRC 种子区和 JSON 帧结构不变。真正修改签名内容后重新编码的案例应被验签拒绝。

正文范围内的修改通过可信 tokenizer 测量，不按“改了几个汉字”估算。若找不到合适的合法文本修改，脚本明确标记 skipped，不能计作通过；可以换一个 prompt 或在已有文本中加入英文数字后重新测试。正文修改不会改变任何签名，也不会调用验证器筛选攻击。

## 4. 在哪里看恢复文本和验证结果

```text
full_001/
  run_settings.json
  trusted_profile.json                 # 公开验证配置，无私钥
  summary.json                         # 所有样本、扰动和统计
  summary.csv                          # Excel 可读的 UTF-8 BOM 表格
  report.md                            # 可直接阅读的结果表
  sample_000/
    request.json                       # prompt
    generation.json                    # 真实模型生成信息/EOS/耗时
    original.txt                       # 模型输出原文
    message.prcmsg                     # 原始链式认证报文
    cases/
      clean/
      signature_b000_190flips_t00/
      signature_b000_191flips_t00/
      body_within_radius/
      combined_within_radius/
      missing_END/
      ...
```

每个扰动目录包含：

- `message.prcmsg`：实际送入接收端的报文。
- `received.txt`：收到的可见正文；若文件截断到无法完整解析，则不输出该文件。
- `recovered.txt`：**仅在整段认证成功时存在**，表示认证恢复后的正文。拒绝时不伪造恢复文本、不复制原文充当恢复结果。
- `detection.json`：接收端的整段结果和逐块结果，包括 `accepted`、`blocks_verified`、`terminal_received`、每块的 `signature_stage`、`BCH_corrected_bits` 和 `recovered_feature_bit_changes`。
- `mutation.json`：修改了哪块、实际翻转位置和数量、正文 token 数/比特距离。
- `comparison.json`：认证之后，实验端将恢复文本与原文比较，记录 `recovered_equals_original`。此比较只用于评分，不参与认证。

典型成功结果是 `accepted=true`、`blocks_verified=total_blocks`、`terminal_received=true`、`recovered_equals_original=true`。正文范围内修改时，`received_equals_original=false`，而恢复与原文一致，才展示了真正的正文恢复。

`detection.json` 中可能保留已经通过认证的前缀块报告；整段失败时，这些前缀不构成整段认证成功。`recovered_equals_original=null` 表示未产生整段恢复文本，不是“恢复为空文本”。

## 5. 对已经生成的报文实测（不重新生成）

```powershell
& $Python full_test.py --local --input data_local\runs\chain_001\message.prcmsg --output data_local\runs\existing_001
```

需要初始报文正文和 BCH 载荷本身未受损，否则不能将新增翻转数当作总翻转数。这里仍需要匹配的 tokenizer 和可信 profile，但不读取签名私钥。`original.txt` 此时指原始收到的、已经认证通过的报文正文；脚本不会宣称这是本次重新生成的模型输出。

## 6. 不加载模型的 CPU 流程检查

```powershell
& $Python -m pip install -r requirements.txt
& $Python full_test.py --fixture --limit 1 --output fixture_full_001
```

fixture 使用字节 tokenizer 和固定合成文本，并在所有报告中明确标识。随包 `example_fixture_results/` 是这条流程的实际运行产物，仅用于演示文件格式、扰动和恢复结果。真实本地 Qwen 结果必须由第2节命令生成。

