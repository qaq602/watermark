> 历史 Qwen 版本说明：DeepSeek API 版的密钥位置和命令请先看 README_DEEPSEEK.md。

> **Conda命令已更新：**先按 [CONDA_COMMANDS.md](CONDA_COMMANDS.md) 激活你的Conda环境、设置`$Python`并用`--python-exe $Python`绑定启动器。下方示例统一在PowerShell运行，Python命令使用同一个Conda解释器。自然提示词、10000条合计攻击和续跑的最新完整流程以该文档为准。

# ①—⑤大样本测试：独立模块、相同原始输出、短prompt

## 已构建与尚未完成的部分

- `benchmark_dataset/prepared/positive_prompts.jsonl`：20000条不重复短prompt。
- `benchmark_dataset/prepared/unmarked_prompts.jsonl`：另外20000条，与前一集合无prompt交叉。
- prompt要求约30—50字、两句话；默认生成上限128 token，默认块上限64 token。模型一次加载后逐条生成，不为后续模块重复推理。
- 这是模板组合的测试prompt池，不等同于40000条独立真实文本。实际水印文本需要用本地模型生成并保存。
- 随包仅附CPU合成小样本的实际流程结果，未完成10000条真实Qwen实测，不能宣称①—⑤达标。
- C4使用流式导入，由你本地执行；它是独立网页/人类代理文本，未经逐条核实不能称为已审计人类文本。

## 测试目标与实测结果如何分开

|目标|预注册样本和分母|目标值|实测时记录|
|---|---|---|---|
|①|至少10000条自然EOS、非重复、成功签封的完整报文；不按检测结果筛选|载荷精确恢复、全部分块签名验证、主体映射各≥99%|三个独立比例，以及整段链式通过率|
|②|复用①的完整报文，每条ζ与其原文等token数、保持所有帧和块边界；正文特征距离1..t1且码字错误数≤t2的有效案例至少10000条|载荷恢复和完整认证各≥90%|实际汉明距离、错误数、有效样本数、每块签名恢复、整段结果|
|③|至少10000条另外生成的未加水印模型正文|FAR≤0.1%|裸正文FAR；另测格式合法随机认证尾部FAR|
|④|随机签名替换、超过半径一个值的码字破坏、等长远距离正文伪造；三类合计至少10000条有效攻击，默认3334/3333/3333|合计完整签名水印认证拒绝率≥99.9%；字面Ed25519验签拒绝另列|合计及各类完整拒绝率、实际有效总数、到达验签阶段的分母、纯验签拒绝率|
|⑤|C4网页代理、可选已审计人类文本、未加水印模型文本、错误密钥|测量，不预设统计结论|FAR、授权签封配对正对照FRR、长度曲线、区间、分块与对齐元数据|

**关于④的字面“签名拒绝率”：**远距离正文若保留原签名，原签名仍可能通过Ed25519验证，而RPPH关系检查拒绝。这时整段拒绝，但纯验签不拒绝；二者绝不混记。码字破坏导致BCH失败时没有到达验签阶段，不能伪称Ed25519拒绝。报告同时保留你提出的字面99.9%目标，此类目标可能显示失败或无法测量，而不是篡改其名称后宣布通过。

## 分块、等长和纠错半径的口径

- 生成到自然EOS停止。达到128 token安全上限而未EOS的记录会写入attempt日志，不计入完整样本；不强行补正文。
- 使用原项目的Unicode字符边界分块，再逐块独立tokenize，签名绑定该块token数。接收不做滑动窗口搜索，不用发送端原文进行对齐，不支持增删后的重新同步。
- 你确认的“定长”是每一对ζ/y等长，不是强迫10000条自然生成的正文长度统一。扰动第一块，其余块及原签名不变；对每块固定宽token-ID比特特征计算汉明距离。未受扰块的距离为0，因此整段特征差异等于目标块差异。
- t1从可信profile读取，当前18，单位是特征bit，不是18个token或汉字。合法正文小修改必须满足token数相同、无损往返、测得距离1..18。找不到时记录不合格，不能算作成功，也不能悄悄换成原文。
- t2从可信profile读取，当前190。②默认在实际BCH负载区翻转正好190个不同位置，保留PRC种子区、上下文和帧头。此结果不能外推为整个PRC码字任意位置190bit的保证。
- 超范围只用一个数值 `t2+1=191`，在签名系统位中翻转191位，不再测试200、256、512等一串数值；不同样本的随机位置不同，错误数相同。
- 当前容器将PRC放在auth字段、展示时不输出；不是从裸TXT可提取的token级水印。原始未加水印正文FAR为零，也不能证明语义水印检测性能。
- 主体映射是“匹配一个本地可信profile的subject_id”；不是多主体身份分类准确率。

## A. 安装与准备（只做一次）

以下命令在Windows PowerShell运行，进入解压后的 `module_sis_benchmark` 目录。将模型路径替换为真实本地路径。

```powershell
& $Python local.py setup --model-path "F:\qwen_watermark\models\qwen2.5-0.5b-instruct" --subject subject_01 --runtime existing --python-exe $Python
& $Python local.py self-test
& $Python benchmark.py build --data bench_data --pool-size 20000 --seed 20261020
```

`build`创建新的工作数据目录。随包prepared目录是同一种构建方式的已生成文件，可以用于核对prompt、哈希和规划；这里重新构建是为了避免把生成结果写进发行包的只读参考目录。

运行时用 `--local` 自动选择setup记录的Python、模型、密钥。除生成、授权正对照和长度重签封外，检测/扰动/伪造/错误密钥模块不读取原始签名私钥。接收端本身始终只接收报文、可信profile和tokenizer；原签名只用于事后的评分。

## B. 生成一次10000条完整水印文本

```powershell
& $Python benchmark.py generate --local --data bench_data --kind positive --target 10000 --max-attempts 20000 --max-new-tokens 128 --block-tokens 64
```

GPU可追加 `--device cuda`，CPU可追加 `--device cpu`。模型只加载一次。程序不因为解码失败而重编码，不按验证结果补样本。

输出：

- `bench_data/positive.jsonl`：真实正文、自然结束信息、种子、文本哈希、实际发送端签名字节与摘要参考值。
- `bench_data/watermarked/*.prcmsg`：原始完整水印报文，不要修改这些文件。
- `bench_data/positive_attempts.jsonl`：所有尝试、达到上限、重复、生成/嵌入异常。
- `bench_data/positive_generation_summary.json`：目标是否达到、实际完整嵌入数。

若自然结束/去重后的数量不足10000，返回退出码2。先检查日志；不能把未EOS的片段充作完整输出。若要改变生成上限或prompt池，请使用新数据目录，避免前后配置混杂。若只是断电/中断，追加 `--resume` 恢复，配置必须保持一致。

## C. 模块①：独立无扰动检测

```powershell
& $Python benchmark.py run --local --data bench_data --module clean --n 10000 --output bench_results
```

无扰动检测使用B中已保存的原始报文，读取发送端实际签名参考值作事后对比，不重新调用模型、不重新嵌入。所有嵌入成功样本均进入分母，验证失败也保留。

直观看结果：

```powershell
Start-Process .\bench_results\report.html
```

## D. 模块②：对完全相同的10000条报文做扰动与恢复

```powershell
& $Python benchmark.py run --local --data bench_data --module within --n 10000 --output bench_results --resume
```

程序从每个原始报文复制一份：对首块正文寻找一个合法等长小修改，逐次测量token特征距离；同时在其签名所在的下一帧翻转190个BCH负载比特。不改签名、不重新签封、不再调用模型。

`records.jsonl` 中这一组记录 `feature_bit_hamming`、`reference_tokens`、`candidate_tokens`、`extracted_codeword_errors`；必须满足差异≤18、错误数≤190、token数相同。

找不到符合约束的修改时，行中 `eligible=false` 和原因可见。有效样本少于10000时，②显示样本不足，不能通过重复同一样本凑数。需要更多来源时，应事前生成更大的批次，例如12000条，并让①②使用同一批12000条；请使用新的结果目录，不能修改已冻结的来源集合。

## E. 模块④：三类攻击合计10000条

```powershell
& $Python benchmark.py run --local --data bench_data --module attacks --n 10000 --output bench_results --resume
```

- `random_signature`：将首块原签名替换为随机512bit，保留摘要，再进行一次合法PRC编码。这测的是签名伪造，不是信道误码。
- `codeword_destroy`：原始码字中只翻转191个签名系统位；超范围仅这一错误值。失败时仍输出纠错前签名候选。
- `far_forgery`：用另一条模型输出的等token数前缀替换首块正文，确认特征汉明距离>18，原签名保留。其他帧不变。

`--n 10000`是三类合计的攻击预算；按照原文顺序轮流分配，每条原报文只做其中一种攻击，得到3334条随机签名替换、3333条191bit码字破坏、3333条远距离伪造。分配在接收端检测前确定，不根据成功或失败调换类别，不重新调用模型。

总体拒绝率=三类拒绝总数/三类有效攻击总数，不对三类百分比直接取算术平均。有效总数10000时，至少拒绝9990条才达到99.9%的经验目标；95%区间是否支持该阈值另列。各类结果仍单独显示，但不再各自要求10000条或单独作为99.9%达标门槛。远距构造失败和执行错误不能充作有效攻击；有效总数不足10000时显示样本不足。

`summary.json`的`attack_summary`包含计划分配、三类实际行数、有效总数和合计拒绝率；`targets_vs_results.csv`的`attack_total`行及HTML的“三类合计”行是总体结果。字面Ed25519验签拒绝只在到达验签阶段的样本中计算，未到验签不能算作验签拒绝；它仍单列99.9%字面目标，是否满足如实显示，不能用正文距离检查的拒绝替代。

若已用旧版跑过攻击，不要在原结果目录混入新分配；换一个`--output`目录即可，`--data`仍用已有完整报文，无需重新生成。若旧结果目录仅含clean/within/其他组而没有攻击记录，新版可在原目录使用`--resume`继续。

## F. 模块③：另外生成10000条未加水印模型文本

只需要生成一次，使用另外的prompt和随机种子：

```powershell
& $Python benchmark.py generate --local --data bench_data --kind unmarked --target 10000 --max-attempts 20000 --max-new-tokens 128 --block-tokens 64
```

此集合不签封，且与positive集合做全文哈希去重。之后可先运行负样本模块，也可以先导入C4再一次运行：

```powershell
& $Python benchmark.py run --local --data bench_data --module negatives --n 10000 --output bench_results --resume
```

它同时测未加水印模型正文、格式合法随机尾部和同源授权签封正对照。追加正对照只用于FRR测量，不改变原始未加水印集合。

## G. 模块⑤：C4流式抽样与独立人类语料

C4不是已审计人工语料。使用固定版本的 `allenai/c4`、`en`、`validation`，随机缓冲区10000，种子固定，并保留URL、timestamp、原文哈希、截取后哈希和预处理记录。为了加速，不下载整个C4；每条默认保留前512个Unicode字符，不做补齐。

下面仍为PowerShell，确保datasets安装在setup选定的解释器中：

```powershell
$benchPython = $Python
& $benchPython -m pip install -r requirements-benchmark.txt
$c4Revision = (& $benchPython -c "from huggingface_hub import HfApi; print(HfApi().dataset_info('allenai/c4').sha)").Trim()
& $benchPython benchmark.py import-c4 --data bench_data --revision $c4Revision --target 10000 --split validation --c4-config en --seed 20261020 --buffer-size 10000 --max-chars 512
& $Python benchmark.py run --local --data bench_data --module negatives --n 10000 --output bench_results --resume
```

C4抽样需要本地能访问Hugging Face。实际40位commit写入 `c4_import_config.json`，不能用一个随时间变化的 `main` 作为最终版本记录。恢复抽样时，使用原配置里的revision和 `--resume`，而不是重新获取最新revision。

negative模块会跳过已经测过的模型负样本，新增C4组。报告显示 `c4_raw`、`c4_framed`、`c4_signed_control`；`human_*` 仍是待测。C4与本次实验去重不意味着其未被Qwen预训练使用。

若以后有经审计的人类文本，输入JSONL每行需含：

```json
{"id":"human_000001","text":"真实、已审计的人类文本","source":"可追溯来源URL","license":"来源授权信息","author_type":"human","independent":true,"audited":true}
```

```powershell
& $Python benchmark.py import-human --data bench_data --input human_audited.jsonl --target 10000
& $Python benchmark.py run --local --data bench_data --module negatives --n 10000 --output bench_results --resume
```

导入程序检查字段和去重，不会自动证明作者为人类；审计声明由你提供并留痕。不得把模板里的占位内容作为人类样本导入。

## H. 错误密钥模块

```powershell
& $Python benchmark.py run --local --data bench_data --module wrongkey --n 10000 --output bench_results --resume
```

有两种条件，分开报告：

1. `wrong_key_profile`：使用另一套真正的可信profile，协议上下文可能在验签前就失败。
2. `wrong_key_crypto`：把原有效摘要和签名交给另一公钥做组件验签，排除“只是profile不匹配”的影响。它是组件试验，不冒充完整链式接收。

错误密钥下应拒绝，因此这里报告错误身份FAR；不能把这种正确拒绝叫作误拒绝。正确密钥下的FRR由clean及各授权签封正对照给出。

## I. 长度与分块对齐模块

为提高速度，默认每个语料、每个长度最多100条：

```powershell
& $Python benchmark.py run --local --data bench_data --module lengths --n 10000 --output bench_results --resume
```

不再调用模型。从已有文本提取可无损往返的1、2、4、8、16、32、64、128 token前缀；不完整UTF-8或重新分词改变的前缀不使用。每个长度分别作授权签封、裸正文、随机尾部、错误profile四种条件。

这是长度实验中的受控重签封，不属于②对原报文的扰动；原始10000条报文不改变。

报告同时给：

- 已测试网格中，经验成功率≥99%的最短长度。
- 已测试网格中，95%区间下界≥99%的最短长度。100条/bin通常不足以支持这一强结论，此项可能为null。
- 正文特征bit数、认证码字bit数、END帧数。所谓“1 token可验证”仍需要完整签名尾部和END，不代表1个裸token有来源认证能力。

若要每个长度500条，单独建立结果目录，不影响主实验：

```powershell
& $Python benchmark.py run --local --data bench_data --module lengths --n 10000 --length-samples 500 --output bench_lengths_500
```

## J. 结果文件和指标

```text
bench_results/
  report.html                    可筛选的离线表格，双击打开
  report.md                      目标值与实测结果并排
  targets_vs_results.csv         Excel表格，包含分子、分母、区间、状态
  summary.json                   所有组、纯验签拒绝、长度曲线和最短长度
  records.jsonl                  每条样本的原始测量
  run_config.json                冻结的来源哈希、t1/t2、分块及对齐策略
  gold_signatures/                发送端原始签名参考值，仅作事后评分
  evidence/within/...             代表样本及异常结果的报文和逐块证据
```

|指标|解释|
|---|---|
|`payload_exact`|所有块解码得到的摘要和签名字节是否与发送端实际载荷一致；不是只检查BCH返回了某个消息|
|`signature_valid`|所有块是否实际通过Ed25519验签，不要求正文关系也通过|
|`subject_mapped`|整段通过并匹配本地可信subject_id|
|`accepted`|所有块内容关系、签名和链结束检查通过|
|`rejected`|完整认证拒绝，与纯验签拒绝区分|
|`pure_signature_rejected`|到达验签阶段后，签名是否无效；没到达时为null|
|`eligible`|是否满足该测试的输入条件；不合格样本不算成功，分母不足则目标未完成|
|`execution_error`|程序异常，不把运行失败计成成功拒绝|
|`rate`|该行k/n观测比例|
|`ci95_wilson`|95%双侧Wilson区间|
|`empirical_target_met`|观测比例是否达到阈值，独立于样本量|
|`ci_supports_target`|区间的保守端是否也达到阈值|
|`status`|最终状态：NOT_RUN / INSUFFICIENT_N / FIXTURE_ONLY / EXECUTION_ERRORS / PASS_EMPIRICAL / FAIL_EMPIRICAL / MEASURED|

查看②中的 `feature_bit_hamming<=18` 与 `extracted_codeword_errors<=190`。查看④中的签名阶段到达数；BCH失败的案例不能拿来扩充纯Ed25519拒绝分母。

默认每组保存最先3条代表证据，并保存非预期失败/接受和运行异常。普通成功的万条样本默认不全部写十几份诊断副本，减少磁盘和时间；逐样本统计仍全部保存在records。若要全部样本的完整分块签名证据，可在首次run时设置 `--evidence-first 10000`，并在后续模块保持该参数，磁盘用量会显著增加。需更多完整证据可在第一次run前统一设置 `--evidence-first 10`（所有模块保持同参数）。

证据目录中，`detection.json` 保存逐块BCH尝试，纠错前候选为 `attempt_00_pre_ecc_UNVERIFIED.sig`，纠错成功后验签有效的结果为 `post_ecc_VERIFIED.sig`。完整报文拒绝后，后续块可能未处理，不能推断所有剩余块也失败。

## K. 置信区间与判定限制

- 正样本成功率：成功数/有效正样本数。FAR：负样本被接受数/有效负样本数。FRR：合法授权样本被拒绝数/有效授权样本数。
- 10000条中的99%允许100个失败，90%允许1000个失败，99.9%拒绝允许10个未拒绝，0.1%FAR允许10个误接受；报告同时检查实际有效分母，不只看百分数。
- 观测率达到阈值不代表区间也达到阈值。比如9900/10000的点估计是99%，其95%区间下界低于99%。0/10000误接受也不代表真实误接受概率为0。
- 固定一套密钥、模板化prompt和同一原文跨攻击复用会造成依赖；区间是对本测试集的条件描述，不宣称IID总体保证。不同攻击族分别统计；长度网格是探索性比较，未作多重比较校正。
- 当前小样本fixture报告即使8/8，也必须显示INSUFFICIENT_N，不能声称满足10000条要求。C4代理结果不能替代已审计人类组。

## L. 中断、追加语料与只刷新报告

每条完成后写JSONL，按record_id去重；同一命令加 `--resume` 可恢复。不得改原始报文、已有语料、种子、密钥或测试参数后继续沿用同一结果目录。此前不存在的C4/人类/模型负样本语料可以稍后追加；已测语料的哈希集合必须保持不变。

```powershell
& $Python benchmark.py report --output bench_results
Start-Process .\bench_results\report.html
```

只生成报告不做模型推理和重复验证。可先跑①，查看其失败阶段，再独立跑②；①的验证失败样本不能从②的来源中悄悄删除。

run模块退出码0表示测量和报告完成，不表示所有目标达标；应查看status、实际n、实测率和区间。generate退出码2表示生成样本不足，属于需要处理的状态。

