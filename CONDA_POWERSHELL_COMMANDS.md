> 历史 Qwen 版本说明：DeepSeek API 版的密钥位置和命令请先看 README_DEEPSEEK.md。

# Conda环境：生成、检测、签名恢复与①—⑤完整命令

以下统一使用 **Windows PowerShell / Anaconda PowerShell Prompt**。如果你打开的是普通Anaconda Prompt（cmd），先打开Anaconda PowerShell Prompt再粘贴；两种终端语法不同。

已安装上一轮“自然10000条prompt”和“④攻击合计10000条”补丁。本次只更新命令文档，不修改算法、数据或密钥。

## 0. 激活你已有的Conda环境

先列出环境名称：

```powershell
conda env list
```

将下方前三个值改成你的环境名、项目目录和本地模型目录。`qwen`只是示例环境名。之后所有Python命令都使用`& $Python`，它来自激活的Conda环境，不再拼接`.venv\Scripts\python.exe`。

```powershell
$CondaEnv = 'qwen'
$ProjectDir = 'F:\qwen_watermark\module_sis_benchmark'
$ModelPath = 'F:\qwen_watermark\models\qwen2.5-0.5b-instruct'

conda activate $CondaEnv
if ($LASTEXITCODE -ne 0) { throw 'Conda激活失败，请核对环境名。' }
Set-Location $ProjectDir
$Python = (python -c "import sys; print(sys.executable)").Trim()
& $Python -c "import os,sys; print('Python:',sys.executable); print('Conda:',os.environ.get('CONDA_PREFIX')); assert os.path.normcase(os.path.realpath(sys.prefix)) == os.path.normcase(os.path.realpath(os.environ['CONDA_PREFIX'])), 'Python does not belong to the active Conda environment'"
if ($LASTEXITCODE -ne 0) { throw 'Python没有对应当前Conda环境。' }
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'

$Data = 'bench_data_natural'
$Results = 'bench_results_natural'
```

`$Data`应指向你已有的提示词/生成语料目录；`$Results`应与要继续的实验结果目录一致。已有中断任务不要改目录或实验参数。④若此前单独保存在`bench_results_attacks_total`，继续那一组时仍使用这个原目录，见第9节。

## 1. 依赖与绑定解释器

已有能运行Qwen的环境、尤其正在续跑时，跳过安装，不升级依赖。首次缺依赖时才在上面激活的Conda环境中执行：

```powershell
& $Python -m pip install -r requirements-qwen.txt -r requirements-benchmark.txt
```

检查并明确绑定当前Conda Python。`--runtime existing`不会另外创建`.venv-local`；`--python-exe $Python`避免选择旧配置中的其他解释器。已有完整密钥会校验并复用，不重新生成；`--subject`省略以保留已有subject。

```powershell
& $Python local.py doctor --model-path $ModelPath --python-exe $Python
& $Python local.py setup --runtime existing --python-exe $Python --model-path $ModelPath
if ($LASTEXITCODE -ne 0) { throw 'setup失败，请先处理报错再继续。' }
& $Python local.py self-test
Get-Content .\local.settings.json -Raw -Encoding UTF8
```

确认`local.settings.json`中的`python`与前面打印的Conda解释器一致。若模型/subject与已有部署不同，程序会拒绝覆盖；应使用原实验的同一部署。

## 2. 查看已有10000条自然提示词

```powershell
Import-Csv (Join-Path $Data 'prompts_preview.csv') | Select-Object -First 20 | Format-Table -Wrap
(Get-Content (Join-Path $Data 'positive_prompts.jsonl') -Encoding UTF8 | Measure-Object -Line).Lines
```

不要执行旧的`benchmark.py build`，它会重新生成旧模板组合。自然提示词不是C4人类语料；C4作为独立网页代理负样本在第7节单独导入。

## 3. 生成/续跑水印正文，只生成一次

以下是上一轮自然提示词包的参数。统一带`--resume`：首次运行也可用；中断后用相同命令续跑。若你已开始的实验使用不同`max-attempts`、`device`或其他参数，请保留原值，只替换解释器为Conda的`$Python`。

```powershell
& $Python benchmark.py generate --local --data $Data --kind positive --target 10000 --max-attempts 10000 --max-new-tokens 128 --block-tokens 64 --resume
Get-Content (Join-Path $Data 'positive_generation_summary.json') -Raw -Encoding UTF8
```

已有10000条完整成功嵌入正文时跳过生成，直接检测。10000条prompt不保证10000条自然EOS、非重复、成功嵌入输出；检查`target_reached=true`及`included>=10000`，不足时不能宣称样本数达标。更换prompt/生成参数需新数据目录，不要修改已冻结任务后强行续跑。

## 4. ①独立无扰动水印检测

```powershell
& $Python benchmark.py run --local --data $Data --module clean --n 10000 --output $Results --resume
Start-Process (Join-Path $Results 'report.html')
```

读取已保存的原始完整报文，不再次生成正文、不重新签名。报告独立列出载荷精确恢复、所有分块签名验证、主体映射和最终整段认证。

## 5. ②范围内扰动与分块签名恢复

```powershell
& $Python benchmark.py run --local --data $Data --module within --n 10000 --output $Results --resume
```

仍复用①的10000条完整报文。每对受扰/原文等token数、保留块边界，正文实测特征距离1..t1；签名BCH负载默认翻转t2=190 bit。这里只恢复收到的签名，不使用原签名辅助解码；与原签名的比较只作事后评分。

打印第一条范围内受扰样本的整段结果和逐块签名恢复：

```powershell
$WithinRow = Get-Content (Join-Path $Results 'records.jsonl') -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object group -eq 'within' | Select-Object -First 1
$WithinRow | Select-Object sample_id,eligible,accepted,payload_exact,signature_valid,blocks_verified,terminal_processed_successfully | Format-List
$WithinRow.block_signature_results | ConvertTo-Json -Depth 30
Get-ChildItem (Join-Path $Results 'evidence\within') -Recurse -Filter 'post_ecc_VERIFIED.sig' | Select-Object FullName,Length
```

`post_ecc_VERIFIED.sig`是通过验签的64字节签名；不是恢复正文。完整诊断在对应`evidence/within/<sample_id>/detection.json`。默认只为每组最前3条及异常记录保存文件证据，所有样本的逐块指标仍在`records.jsonl`。

## 6. ④三类攻击合计10000条

```powershell
& $Python benchmark.py run --local --data $Data --module attacks --n 10000 --output $Results --resume
```

计划3334条随机签名替换、3333条码字破坏（只用191 bit）、3333条等长远距离伪造；每条原报文只分配一种攻击。②另有独立10000条范围内扰动，不占④预算。构造失败或执行错误不算有效攻击。

若旧结果目录已有旧版“每类10000”的攻击记录，使用新结果目录；仍复用原`$Data`，不重新生成正文：

```powershell
& $Python benchmark.py run --local --data $Data --module attacks --n 10000 --output bench_results_attacks_total --resume
Start-Process .\bench_results_attacks_total\report.html
```

输出合计数量和结果（若采用独立攻击目录，把下方`$Results`替换为`'bench_results_attacks_total'`）：

```powershell
$AttackSummary = (Get-Content (Join-Path $Results 'summary.json') -Raw -Encoding UTF8 | ConvertFrom-Json).attack_summary
$AttackSummary | Select-Object total_rows,valid_samples,ineligible_samples,execution_errors | Format-List
$AttackSummary.by_type | Format-List
$AttackSummary.authentication_rejection | Format-List n,k,rate,ci95_wilson
Get-ChildItem (Join-Path $Results 'evidence\codeword_destroy') -Recurse -Filter '*pre_ecc_UNVERIFIED.sig' | Select-Object FullName,Length
```

最后一条列出纠错失败前已经提取的64字节签名候选；候选未通过验签，不能称为有效恢复签名。10000条有效攻击至少拒绝9990条时，合计完整认证拒绝率达到99.9%经验门槛。纯Ed25519验签拒绝另列；远距正文的RPPH拒绝不能算作Ed25519拒绝。

## 7. ③未加水印模型负样本与⑤C4

同一套10000个问题以不同种子生成未加水印对照；与水印组正文交叉去重：

```powershell
& $Python benchmark.py generate --local --data $Data --kind unmarked --target 10000 --max-attempts 10000 --max-new-tokens 128 --block-tokens 64 --resume
Get-Content (Join-Path $Data 'unmarked_generation_summary.json') -Raw -Encoding UTF8
& $Python benchmark.py run --local --data $Data --module negatives --n 10000 --output $Results --resume
```

C4需能访问Hugging Face。首次取不可变revision；续跑从原配置读取同一revision，不重新取最新版本：

```powershell
Remove-Item Env:HF_HUB_OFFLINE -ErrorAction SilentlyContinue
Remove-Item Env:TRANSFORMERS_OFFLINE -ErrorAction SilentlyContinue
$C4ConfigPath = Join-Path $Data 'c4_import_config.json'
if (Test-Path $C4ConfigPath) {
    $C4Revision = (Get-Content $C4ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json).revision
} else {
    $C4Revision = (& $Python -c "from huggingface_hub import HfApi; print(HfApi().dataset_info('allenai/c4').sha)").Trim()
    if ($LASTEXITCODE -ne 0) { throw '未取得C4版本，请先处理网络或依赖报错。' }
}
& $Python benchmark.py import-c4 --data $Data --revision $C4Revision --target 10000 --split validation --c4-config en --seed 20261020 --buffer-size 10000 --max-chars 512 --resume
& $Python benchmark.py run --local --data $Data --module negatives --n 10000 --output $Results --resume
```

C4是网页文本代理，不是已审计人类语料。若另有真实来源且已审计的独立人类JSONL，可选执行：

```powershell
& $Python benchmark.py import-human --data $Data --input 'F:\corpus\human_audited.jsonl' --target 10000 --resume
& $Python benchmark.py run --local --data $Data --module negatives --n 10000 --output $Results --resume
```

没有该语料就跳过这两条，人类组保留待测，不用模板占位或Alpaca指令冒充。

## 8. ⑤错误密钥、长度曲线与全部报告

```powershell
& $Python benchmark.py run --local --data $Data --module wrongkey --n 10000 --output $Results --resume
& $Python benchmark.py run --local --data $Data --module lengths --n 10000 --output $Results --resume
& $Python benchmark.py report --output $Results
Start-Process (Join-Path $Results 'report.html')
Import-Csv (Join-Path $Results 'targets_vs_results.csv') | Format-Table requirement,label,n,k,rate,status -Wrap
```

CSV/HTML同时显示目标和实测结果，JSON保存区间和完整元数据。运行退出0表示流程完成，不代表每个统计目标达标；看实际有效分母及`status`。`within`有效数不足10000时，②仍显示样本不足。

## 9. 中断后继续：完整示例

重新打开终端后，先执行第0节激活同一Conda环境并重设变量。然后只运行中断的那一步，保持原命令参数及数据/结果路径不变：

```powershell
# 生成中断
& $Python benchmark.py generate --local --data $Data --kind positive --target 10000 --max-attempts 10000 --max-new-tokens 128 --block-tokens 64 --resume

# 无扰动检测中断
& $Python benchmark.py run --local --data $Data --module clean --n 10000 --output $Results --resume

# 范围内扰动/签名恢复中断
& $Python benchmark.py run --local --data $Data --module within --n 10000 --output $Results --resume

# 与上一条聊天中同一个独立攻击结果目录续跑
& $Python benchmark.py run --local --data $Data --module attacks --n 10000 --output bench_results_attacks_total --resume
```

已保存的记录跳过，未保存的当前记录重做，不重复计数。不要在续跑时升级Python/依赖、改密钥、修改prompt、原始报文或参数；程序会核对冻结配置。

## 10. 可选：对单个报文独立检测、恢复和诊断

这些命令不计入上面④的10000条攻击预算。先选取已有完整水印报文，不重新生成：

```powershell
$CleanWire = (Get-ChildItem (Join-Path $Data 'watermarked') -Filter '*.prcmsg' | Sort-Object Name | Select-Object -First 1).FullName
& $Python local.py verify --input $CleanWire --output data_local\runs\conda_verify_clean_001
Get-Content .\data_local\runs\conda_verify_clean_001\detection.json -Raw -Encoding UTF8
Get-Content .\data_local\runs\conda_verify_clean_001\recovered_signatures.json -Raw -Encoding UTF8
```

对同一个干净报文做一轮完整扰动与签名恢复诊断，仍不加载模型生成正文：

```powershell
& $Python full_test.py --local --input $CleanWire --trials 1 --output data_local\runs\conda_signature_existing_001
$SignatureRoot = '.\data_local\runs\conda_signature_existing_001\sample_000\cases'
$WithinCase = Join-Path $SignatureRoot 'signature_only_b000_190flips_t00'
$OutsideCase = Join-Path $SignatureRoot 'signature_only_b000_191flips_t00'
Get-Content (Join-Path $WithinCase 'recovered_signatures.json') -Raw -Encoding UTF8
Get-Content (Join-Path $WithinCase 'block_signature_results.json') -Raw -Encoding UTF8
Get-Content (Join-Path $WithinCase 'final_authentication.json') -Raw -Encoding UTF8
Get-Content (Join-Path $OutsideCase 'final_authentication.json') -Raw -Encoding UTF8
Get-ChildItem (Join-Path $OutsideCase 'block_signatures') -Recurse -Filter '*pre_ecc_UNVERIFIED.sig' | Select-Object FullName,Length
```

独立复核上述受扰报文：

```powershell
& $Python local.py verify --input (Join-Path $WithinCase 'message.prcmsg') --output data_local\runs\conda_reverify_190_001
& $Python local.py verify --input (Join-Path $OutsideCase 'message.prcmsg') --output data_local\runs\conda_reverify_191_001
```

超半径案例以实际结果为准；退出2表示认证失败，不是需要重新生成原文。`full_test.py`和单例`local.py run/verify`没有批量benchmark的`--resume`；重复单例实验使用新输出目录，不能给它们追加不存在的参数。

若要沿用早期单prompt和五prompt命令，也统一使用同一Conda解释器。单例输出目录须不存在：

```powershell
& $Python local.py run --prompt '解释为什么备份重要，请简短作答。' --max-new-tokens 128 --block-tokens 64 --output data_local\runs\conda_one_001
& $Python local.py render --input data_local\runs\conda_one_001\message.prcmsg
& $Python full_test.py --local --limit 1 --block-tokens 64 --max-new-tokens 128 --trials 1 --output data_local\runs\conda_signature_smoke_001
& $Python full_test.py --local --limit 5 --block-tokens 64 --max-new-tokens 128 --trials 1 --output data_local\runs\conda_signature_five_001
```

五prompt诊断默认使用早期`prompts.full_test.jsonl`；若短回答达到128token上限，不能宣称自然EOS。正式10000条样本仍以第3节benchmark生成与资格记录为准。这里只是把早期命令改为Conda，不将其计入正式大样本。

不加载模型的可选合成流程检查，同样在该Conda环境执行：

```powershell
& $Python -m unittest -v test_chain_watermark test_benchmark
& $Python full_test.py --fixture --limit 1 --block-tokens 64 --trials 1 --output fixture_conda_signature_001
```

本命令文档已按现有参数定义核对。未在你的Windows/Conda环境执行，未新增10000条模型实测结论。

