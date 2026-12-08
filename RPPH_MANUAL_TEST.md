# 自己改正文块的二进制特征，检查 RPPH

本工具使用已有干净 `message.prcmsg`，不调用 DeepSeek，不读签名私钥，不重新签名，不更改原认证载荷。原摘要从已通过公钥验证的载荷取得；之后固定此摘要，仅改变候选特征。

## 1. 导出第一块

在 `watermark_deepseek` 目录和原 Python 环境中执行；输入路径换成你已有的真实报文：

```powershell
python rpph_manual_test.py export --input data_deepseek\runs\single_001\message.prcmsg --block-index 0 --output data_deepseek\rpph_manual_001
```

`block-index` 从 0 开始，0 为第一个正文块。程序读取原来的 local.settings.json，定位可信 profile 和规范分词器。导出目录必须是新目录。

| 文件 | 用途 |
| --- | --- |
| `original.body.txt` | 原始块的正文 |
| `tokens.csv` | 每个 token ID、等宽二进制表示及起止位编号 |
| `original.bits.txt` | 正文 token-ID 二进制串，作为固定参考 |
| **`candidate.bits.txt`** | **你可以修改的候选串** |
| `original.feature.bits.txt` | 补零后的完整 RPPH 特征，仅供查看 |
| `reference.prcmsg` | 固定原认证报文，用于重新验证签名参考 |
| `reference.json` | 块编号、分词宽度、特征维度、原报文哈希等 |

只修改 candidate.bits.txt。不要同时修改原参考、摘要、profile 或 auth 字段。

## 2. 手工修改

```powershell
notepad data_deepseek\rpph_manual_001\candidate.bits.txt
```

只将 0 改为 1 或将 1 改为 0；不要插入或删除比特。可换行或添加空格便于阅读，程序会忽略空白。

当前每个 token ID 为 18 位。第一个 ID 占位置 0—17，第二个占 18—35，依次类推。位编号从 0 开始，每个 ID 按高位到低位排列。`tokens.csv` 给出准确对应关系。

文件只包含正文 token 的有效位。程序会在末尾自动补 0 到完整特征维度 100548；不需要手动编辑补零区域。UTF-8 文本字节与 token-ID 特征是两种不同表示，不要在十六进制编辑器中随意改整个 prcmsg 文件来代替本测试。

## 3. 检查恢复

```powershell
python rpph_manual_test.py check --work-dir data_deepseek\rpph_manual_001 --label manual_01
```

结果位于 `results/manual_01/`。每次用不同 label，保留上一次的实验。主要查看 result.json：

- `actual_flipped_bits`：与原有效位相比，真正改变的位数。
- `within_radius`：是否不超过当前半径 18。
- `candidate_digest_equals_reference`：候选摘要是否仍等于原摘要；有差异时不应把摘要相等作为恢复成功条件。
- `recovery_returned_mask`：RPPH 是否返回了纠错掩码。
- `exact_feature_recovery`：恢复结果是否逐位等于原始完整特征。
- `recovered_hash_matches_reference`：恢复后重新计算的摘要是否等于固定原摘要。

算法调用本身只有 recover_difference(固定原摘要,候选特征)，不把原始特征或已知翻转坐标提供给恢复算法。原始特征只在调用返回后用于评分。

恢复函数返回的是掩码，掩码中 1 表示对应位置需要翻转。恢复特征必须再计算 `候选特征 XOR 掩码`。RPPH 的两部分差分也保存于 result.json，分别为 `grs_syndrome_delta` 和 `module_sis_delta`。

## 4. 用工具精确控制翻转位置或数量

翻转指定位置（下面三个位置必须位于导出块的有效位范围内）：

```powershell
python rpph_manual_test.py flip --work-dir data_deepseek\rpph_manual_001 --positions 0 7 17
python rpph_manual_test.py check --work-dir data_deepseek\rpph_manual_001 --label three_bits
```

或者随机选择 18 个不同位置，固定 seed 便于重复选择同一组位置：

```powershell
python rpph_manual_test.py flip --work-dir data_deepseek\rpph_manual_001 --count 18 --seed 1
python rpph_manual_test.py check --work-dir data_deepseek\rpph_manual_001 --label radius_18
```

再测试 19 位：

```powershell
python rpph_manual_test.py flip --work-dir data_deepseek\rpph_manual_001 --count 19 --seed 1
python rpph_manual_test.py check --work-dir data_deepseek\rpph_manual_001 --label outside_19
```

每次 flip 都从 original.bits.txt 重新构造候选，不是在上次结果上累加。原块至少需要有相应数量的有效位。0 位对照可用 --count 0。

范围内应检查逐位恢复及摘要复核均成功；超出半径只记录实际结果，不能把 19 位预先规定为“一定失败”。恢复功能成功不等于对 Module-SIS 参数安全级别的证明。

## 5. 可选：写回实际认证报文

```powershell
python rpph_manual_test.py check --work-dir data_deepseek\rpph_manual_001 --label with_receiver --write-message
```

任意翻转 token ID 位，可能得到超出词表范围的 ID，或者无法无损解码并重新分词的序列。这种候选仍可用于 RPPH 数学模块测试，但不能作为合法接收正文。`candidate_text_usable` 会说明是否满足文本条件。

可表示为规范文本时，程序只替换原报文的目标 body，保留所有 auth 字段，自动重建帧长度并调用接收端。输出 `candidate.prcmsg`、`receiver.json`，接受时还输出 `receiver.recovered.txt`。关注 `auth_fields_unchanged`、`integrated_accepted` 和 `integrated_recovered_equals_original`。

不可表示为规范文本时，`integrated_test_status=not_representable_as_canonical_text`，这不是 RPPH 恢复失败；数学部分结果仍在同一个 result.json 中。

本工具新增检查使用 CPU 字节分词夹具，不涉及真实 API 调用；实际正文结果请使用你自己的干净报文执行上述步骤后记录。
