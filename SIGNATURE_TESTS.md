> 历史 Qwen 版本说明：DeepSeek API 版的密钥位置和命令请先看 README_DEEPSEEK.md。

> **Conda命令已更新：**先按 [CONDA_COMMANDS.md](CONDA_COMMANDS.md) 激活你的Conda环境、设置`$Python`并用`--python-exe $Python`绑定启动器。下方示例统一在PowerShell运行，Python命令使用同一个Conda解释器。自然提示词、10000条合计攻击和续跑的最新完整流程以该文档为准。

# 分块签名恢复、纠错失败诊断与最终认证

本次实验主要恢复的是签名。`recovered.txt` 是旧版保留的正文辅助输出，不是签名文件。

## 运行环境与下载

请下载本分支最新的 `dist/module_sis_chain_watermark_v2.zip` 并解压到新目录，在解压后的 `module_sis_chain_watermark` 目录打开终端。包内 `example_fixture_results/` 是实际跑出的 CPU 合成测试结果，不代表真实 Qwen 推理结果；未携带任何私钥或旧机器配置。

## 1. 不加载模型，先验证整套实验能运行

Python 3.10+，依赖安装与测试命令：

```powershell
& $Python -m pip install -r requirements.txt
& $Python -m unittest -v test_chain_watermark
& $Python full_test.py --fixture --limit 1 --block-tokens 64 --trials 1 --output fixture_signature_001
```

最后一条默认执行22个案例，覆盖首块/末块签名、仅签名系统位的扰动、整个BCH区域扰动、无效签名、正文扰动及链式结构破坏。测试结果保存在 `fixture_signature_001`。重复运行必须换一个尚不存在的输出目录。

## 2. 真实本地 Qwen：先测一个 prompt

在已有 Qwen 推理环境中运行，将模型路径替换为你的真实本地目录：

```powershell
& $Python local.py setup --model-path "F:\qwen_watermark\models\qwen2.5-0.5b-instruct" --subject subject_01 --runtime existing --python-exe $Python
& $Python full_test.py --local --limit 1 --block-tokens 64 --max-new-tokens 1536 --trials 1 --output data_local\runs\signature_smoke_001
```

setup已通过 `--python-exe $Python` 显式绑定当前Conda解释器，不需要填写venv的Scripts路径。

## 3. 真实本地 Qwen：完整五组 prompt

```powershell
& $Python full_test.py --local --limit 5 --block-tokens 64 --max-new-tokens 1536 --trials 3 --output data_local\runs\signature_full_001
```

使用GPU可追加 `--device cuda`，CPU可追加 `--device cpu`。五组 prompt 在 `prompts.full_test.jsonl`。每次生成只加载一次模型；随机位置由 `--seed` 和案例编号决定，并把实际翻转位置保存下来。

`max-new-tokens` 是安全上限。请在每个样本的 `generation.json` 确认 `natural_eos=true`；达到上限时仍可对收到的片段认证，但不能声称模型已经自然结束。汇总独立记录 `natural_eos_samples`、`generation_limit_samples`。当前协议 `accepted` 判断所有收到的块及链结束是否通过，不把自然EOS强制并入该字段。

## 4. 测试已经生成的报文，不重新生成

```powershell
& $Python full_test.py --local --input data_local\runs\chain_001\message.prcmsg --trials 3 --output data_local\runs\signature_existing_001
```

已有报文需要使用相同可信profile和tokenizer。初始报文必须通过验证，正文与BCH载荷本身未受损，否则新增扰动数不能代表总扰动数。该模式不读取签名私钥。

## 5. 对一个攻击报文独立复核

```powershell
& $Python local.py verify --input data_local\runs\signature_full_001\sample_000\cases\signature_only_b000_190flips_t00\message.prcmsg --output data_local\runs\signature_reverify_001
& $Python local.py verify --input data_local\runs\signature_full_001\sample_000\cases\signature_only_b000_191flips_t00\message.prcmsg --output data_local\runs\signature_reverify_002
```

退出码0表示认证通过，2表示认证失败；超纠错范围不预设一定失败，以上191bit案例以实际结果为准。接收报告 `detection.json` 保留纠错前候选，即使认证失败。另有 `recovered_signatures.json` 保存通过验签的签名信息。

## 输出在哪里

```text
signature_full_001/
  report.md                         主要结果表
  summary.csv                       Excel可读汇总
  summary.json                      完整统计
  sample_000/
    generation.json                 真实生成或fixture标签
    original_signatures.json        从干净报文解码并验证得到的原签名
    original_signatures/
      signature_b000.sig            原签名，64字节
      ...
    cases/
      signature_only_b000_190flips_t00/
        message.prcmsg
        mutation.json
        detection.json
        recovered_signatures.json
        block_signature_results.json    每个块的签名结果，包括未处理的块
        final_authentication.json       整段最终认证结论
        block_signatures/
          block_000/
            result.json
            attempt_00_pre_ecc_UNVERIFIED.sig
            attempt_00_input_bch.bits.txt
            attempt_00_post_ecc_candidate.sig
            post_ecc_VERIFIED.sig
          ...
      signature_only_b000_191flips_t00/
        block_signatures/
          block_000/
            result.json
            attempt_00_pre_ecc_UNVERIFIED.sig
            attempt_00_input_bch.bits.txt
            ...
```

所有 `.sig` 文件都是64字节的签名或签名候选，不是正文，不是私钥。`result.json` 同时包含十六进制表示。

## 纠错失败前到底导出了什么

实际顺序是：

```text
接收PRC码字
  -> 逆置换
  -> 从收到的种子区解码/推断候选种子
  -> 去PRG掩码
  -> 取系统BCH消息部分的签名位：保存 pre_ecc_UNVERIFIED.sig
  -> BCH纠错
  -> 保存 post_ecc_candidate.sig（仅BCH返回消息时）
  -> 验证Ed25519签名
  -> 保存 post_ecc_VERIFIED.sig（仅验签通过时）
  -> 检查该内容块与签名摘要的RPPH关系
  -> 链式整段认证判定
```

BCH是系统码，消息位在前、校验位在后，因此在去掉PRG掩码后，确实可以提取“纠错前的签名候选”，无需BCH先成功。若种子不确定，则每个尝试都分别保存；不能假定第0个候选就是发送端真实种子。代码不使用发送端原种子、原签名帮助解码。

- **BCH返回失败**：保留 `pre_ecc_UNVERIFIED.sig` 和实际BCH输入，`bch_returned_payload=false`、`failure_stage=BCH_decode`；不存在纠错后的有效签名。
- **BCH返回了消息但验签失败**：同时保留 `post_ecc_candidate.sig`，标记 `failure_stage=signature_verification`；不能将这个候选当成有效恢复结果。
- **签名验签通过但正文认证失败**：有效签名仍保留，整段 `accepted=false`，以免把“恢复签名”和“认证内容”混为一谈。
- **帧截断，缺少完整码字**：只能报告framing失败，不能凭空补出64字节候选。
- **接收端遇到第一处失败后停止**：之后的块在 `block_signature_results.json` 标记 `processing_status=not_reached`，不是假称这些块也已测试失败。

`pre_ecc_ed25519_valid` 是对纠错前候选进行的额外诊断验签，不影响BCH解码过程和最终协议判定。若只损坏校验位，签名候选可能仍正确，但BCH仍可能因大量校验位错误而失败，必须查看全部阶段。

## 指标如何解读

|字段|含义|
|---|---|
|`pre_ecc_signature_hex`|纠错前签名候选，128个十六进制字符|
|`pre_ecc_signature_bit_errors_vs_original`|实验端事后与原签名比较的比特差异，仅用于评分|
|`bch_returned_payload`|该候选种子下BCH是否返回消息|
|`post_ecc_signature_hex`|BCH返回消息中的签名候选；可能验签失败|
|`post_ecc_signature_verified`|纠错后候选是否通过Ed25519验证|
|`target_signature_recovered`|目标块是否取得通过验签的恢复签名|
|`target_signature_matches_original`|恢复签名是否与干净报文中的原签名逐字节一致|
|`failure_stage`|BCH解码失败、验签失败，或无失败|
|`accepted`|所有块及链结束检查是否通过；单个签名恢复成功不足以让它为true|

`original_signatures.json` 和签名比特错误数只用于解码结束后的实验评分，不提供给接收端。`report.md` 内纠错前比特差异选用成功候选；若全部失败则展示第一个尝试，全部候选应打开 `block_signature_results.json` 查看。

## 扰动如何进行

- `signature_only_b000_190flips_t00`：只在第0块签名的512个系统位中随机翻转190位，摘要位、校验位、种子区均不改。可以直接观察190个签名错误位被纠回原签名。
- `signature_only_...191flips...`：同一区域翻转191位，超出当前BCH保证半径。实际失败时仍保留纠错前的191bit受损候选。
- `signature_b...190flips...`：在整个BCH负载区随机翻转190位，可能同时落在摘要、签名或校验位；不应把190全部称为签名字节错误。
- 首块和末块均测试；末块签名载体是END。`--trials 3`换三组随机位置，每个案例都从干净报文独立复制，不累计扰动。

随包CPU结果中，签名系统位190bit翻转后恢复签名与原签名完全一致并通过验签；191bit翻转未恢复有效签名，保留了纠错前候选。超范围拒绝是本次观察结果，不是对任意超范围扰动的保证。

## 当前实现范围

本包仍采用带 `auth` 字段的链式报文载体，展示时只输出正文；未实现把PRC映射为模型token再由tokenizer隐藏的另一种机制。Module-SIS RPPH参数是功能实验参数；来源签名使用Ed25519。该说明避免把签名恢复实验误称为完整的token级水印实验。

