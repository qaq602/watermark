# 从这里开始

解压后的 `watermark_deepseek` 文件夹就是运行目录。请不要进入模型目录执行命令。

1. 下载包已经包含 **`deepseek.local.json`**，打开它，在 **第 2 行** `"api_key": ""` 的空引号中填写密钥并保存。不要将内容改成中文占位文字。
2. 如果通过 GitHub 克隆或“Download ZIP”取得源码，本地密钥文件不会纳入 Git；先执行 `python local.py configure`，即可在当前代码目录生成该文件。Windows 也可双击 `configure_api.cmd`，它会创建并打开文件。该操作不需要先安装分词器或加载模型。
3. 在本文件夹打开 PowerShell，激活你选定的 Python/Conda 环境，再依次执行：

```powershell
python -m pip install -r requirements-deepseek.txt
python local.py setup --tokenizer-path "你的认证分词器目录"
python local.py doctor
python local.py run --prompt "用两句话介绍数字签名。" --max-new-tokens 128
```

认证分词器目录可以是你原来的 Qwen 模型目录，也可以是只含 tokenizer 文件的独立目录。API 模式不加载 Qwen 权重，不要求 GPU。分词器至少需要 `tokenizer_config.json` 与它引用的 tokenizer/词表文件；保留原目录的相关文件最方便。若目录中有 `config.json`，它应匹配原注册的 Qwen2 特征预设。

`configure`、`setup`、`doctor` 不调用 DeepSeek；`run` 和批量生成会调用收费 API。doctor 可在 setup 之前运行，会列出缺失依赖或配置，并以非零退出码表示尚未就绪。

setup 只需执行一次，再次执行会核对现有配置和密钥，不重置实验。运行输出保存在 `data_deepseek/runs/`，终端会显示本次的绝对路径。每次指定新 output 目录，避免覆盖已有结果。

发送方初始化生成的 `data_deepseek/keys/signer_private.json` 是签名私钥，与 DeepSeek API 密钥不同。API 密钥只填入 `deepseek.local.json`；两个密钥文件都不应上传到 GitHub。

更完整的批量实验、验证与模型版本说明见 `README_DEEPSEEK.md`。原始 Qwen 代码位于另一个目录 `module_sis_benchmark/`。

## 凭证编号与正文的独立核验

本地 SQLite 模拟可信第三方。完成原有 setup 后，签发会将完整 `prcmsg` 登记到 `data_deepseek/credentials.sqlite3`。登记成功后，`run` 的终端输出和 `result.json` 会显示 `credential_id`，同一目录也会生成 `credential_id.txt`。批量签发在各样本目录生成对应编号。把 `visible.txt` 和 `credential_id.txt` 发给用户即可。

```powershell
python local.py run --prompt "请用一句话解释植物的光合作用。" --output run_demo
$credentialId = (Get-Content run_demo/credential_id.txt -Raw).Trim()
python local.py verify-text --credential-id "$credentialId" --text-file run_demo/visible.txt --output run_demo/receiver_query_01
```

验证时也可以把 `--text-file` 指向用户修改后的正文，或使用 `--text "待核验正文"`。编号就是凭证签名上下文中的 `document_id`，已有登记凭证可以直接使用其原编号。编号查询只核验命中的那一条记录。验证端先校验库中的原始凭证及其签名绑定的编号，再把提交的正文放进内存副本中的 DATA 块核验，SQLite 连接为只读。

- `credential_not_found` 表示库中没有该编号。
- `credential_found: true` 和 `no_verified_match` 表示编号定位成功，但凭证或正文核验失败。查看 `outcomes` 可区分两者。
- `exact_text_match` 或 `bounded_recovery_match` 表示原文或有界恢复通过整篇认证。查看 `matches` 中的签发主体和恢复原文。

使用 `--output` 后，终端上的 `report_file` 会给出本次完整 `detection.json` 的绝对路径。每次核验选择一个新的结果目录。签发目录自带的 `receiver/detection.json` 是签发时的回读报告。

- 按编号核验时，`detection.json` 的 `blocks` 延续凭证回读报告的逐块结构。每块的 `prc_receiver` 记录 PRC/BCH 解码及纠错数据，`signature_stage` 和 `signature_recovery` 记录 Ed25519 验签和恢复的签名，`rpph_receiver` 记录 RPPH 状态、token 数和恢复的特征比特。整篇通过时还会保存恢复正文。
- `receiver_stage` 标明逐块明细来自用户提交正文的核验，或来自被拒绝的库内凭证。逐块验证遇到失败后结束，报告记录实际执行到的块。`receiver_status` 是报文验证结果，`status` 是包含查库在内的总体结果。纯正文查询有多条候选时，各候选的逐块结果在 `candidate_reports` 中。
- 同目录的 `recovered_signatures.json` 保存实际恢复的签名及逐块验签结果。有唯一通过的凭证时，还会保存 `recovered.txt`。终端显示查询摘要。

按编号找到凭证、但提交正文未通过时，可查看 `submitted_text_failure`。分块核验失败时，输出包括失败块编号（从 0 开始）、验签状态、签发和提交的 token 数及 RPPH 比特上限。若 token 数相同，还会显示提交和签发正文的特征比特距离。`body_length_mismatch` 表示块内 token 数有变化，`body_recovery_failed` 表示该块特征未能恢复。字符编辑次数属于文本检索信息。

### 只提交正文

省略 `--credential-id` 时，仍可按正文查询同一个数据库。

```bash
python local.py verify-text --text-file run_demo/visible.txt
python local.py verify-text --text "在这里粘贴完整正文"
```

最后一条中请换成实际待核验的文字。文件模式逐字保留 UTF-8 文本中的空格、换行和标点，`--text-file -` 可从标准输入读到 EOF。这里只上传正文，凭证和配置由验证端从受信库读取。查询成功退出码为 0，未匹配、核验失败或运行错误为 2；运行错误写入标准错误。原来的文件验证命令仍可用。

**两台机器演示。** 签发机的 `local.py run/batch` 支持 `--registry PATH` 来指定服务端数据库。在单机模拟中只有受信签发进程和管理员拥有写权限。独立验证机使用该库的只读一致副本和匹配的认证分词器，安装项目依赖后执行下列命令。无需签名私钥、API 密钥或签发机的 local.settings.json。多机在线更新需要可信库服务或一致快照同步；当前交付的是命令行与 SQLite 实现。

```bash
python experiment.py verify-text --registry credentials.sqlite3 --tokenizer-path PATH_TO_TOKENIZER --text-file received.txt
```

按编号核验时，在同一命令中加上 `--credential-id` 和用户提供的编号。

**已有凭证。** 管理员可将历史 .prcmsg 登记进同一数据库。`trust-dir` 指向独立信任的登记配置，仅需该目录中的 `trusted_profile.json`。导入先验证整篇和原文一致性，再返回原有的 `credential_id`。重复导入同一记录会保留原编号。数据库保存完整凭证和公开配置。

```bash
python experiment.py register-file --registry credentials.sqlite3 --trust-dir TRUSTED_PROFILE_DIR --tokenizer-path PATH_TO_TOKENIZER --input message.prcmsg
```

**没有编号时，怎样从改过的正文找到凭证？**

1. 签发端登记凭证原始字节、公开配置指纹、文档 ID、原文 SHA-256 和分块字符数。验证端按用户提交全文的 SHA-256 查库。有精确命中时，验证全部同文登记记录。
2. 精确查询无结果时，验证端使用 SQLite 字符数索引，读取与输入长度相差至多 2 个字符的记录。逐字比较后，替换、插入或删除合计至多两次的有效凭证会显示在 `nearby_credentials`。其中 `character_edits` 是字符编辑次数，`submitted_text_verified` 表示用户提交的内容是否通过验证。同长度记录还会逐条送验，以覆盖字符改动较多但特征仍可恢复的情况。查询开销取决于该长度范围内的记录数。
3. 验证端使用登记的公钥和配置独立核验候选的完整凭证，检查文档 ID 及恢复全文的 SHA-256。随后在内存副本中将用户实际提交的文字放入 DATA 块，保留原凭证的认证字段。等字符数时沿用登记分块，字符数不同时依据编辑位置调整边界。所有提交字符原样参与核验。如果两次核验的报文完全相同，直接复用首次结果。
4. 当分块对应、各块 token 数相同且特征差在可恢复范围内，验证端可恢复并认证签发正文。在 `matches` 中查看通过整篇核验的文档、主体和恢复全文。若分块边界附近有重复字符，编辑对齐可能存在歧义。


- `exact_text_match` 和 `bounded_recovery_match` 分别为与登记原文逐字匹配、验证后恢复到登记版本。matches 返回全部通过的候选及各自的主体和文档 ID。同文多签不能唯一确定所粘贴副本的来源。
- `no_candidate` 表示本次检索无候选；`no_verified_match` 表示有候选但无人通过。outcomes 中 credential_rejected 与 submitted_text_rejected 区分凭证失败和用户正文失败。登记库的写权限、主体登记和元数据属于信任前提。
- RPPH 针对正文特征的有界变化。PRC/BCH 针对认证码字的部分误码。Ed25519 验证摘要和上下文的签发来源；伪造者将无效签名重新正确编码仍会在验签时失败。用户编辑纯文本不会改动服务器上的码字；分帧损坏、删除凭证、替换可信登记库整体和任意插删文字都不在纠错承诺内。
