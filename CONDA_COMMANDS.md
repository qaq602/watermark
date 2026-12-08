> 历史 Qwen 版本说明：DeepSeek API 版的密钥位置和命令请先看 README_DEEPSEEK.md。

# 你截图中已激活的Conda窗口：完整命令

截图里已经显示`(qwen-watermark) F:\>`，环境已激活。当前窗口使用CMD命令语法，下面直接按这个窗口写，不需要再初始化Conda或换窗口。之前`$ProjectDir = ...`的PowerShell写法不适用于这个窗口。

以下使用原项目路径`F:\qwen_watermark\module_sis_benchmark`和原模型路径；若你的实际目录不同，替换双引号中的路径。命令按节运行，不要把全部章节一次性当作批处理执行。

## 1. 进入项目，检查当前Conda Python

```bat
cd /d "F:\qwen_watermark\module_sis_benchmark"
python -c "import sys; print(sys.executable)"
echo %CONDA_PREFIX%
chcp 65001
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
```

打印的Python应属于`qwen-watermark`环境。你现在已经激活，无需再执行`conda activate`。以后在同类窗口重新进入时才执行：

```bat
conda activate qwen-watermark
cd /d "F:\qwen_watermark\module_sis_benchmark"
```

## 2. 绑定已有Conda解释器和原模型、密钥

```bat
python local.py doctor --model-path "F:\qwen_watermark\models\qwen2.5-0.5b-instruct" --python-exe "%CONDA_PREFIX%\python.exe"
python local.py setup --runtime existing --python-exe "%CONDA_PREFIX%\python.exe" --model-path "F:\qwen_watermark\models\qwen2.5-0.5b-instruct"
python local.py self-test
type local.settings.json
```

setup使用当前Conda Python，并校验复用已有完整密钥。若setup失败，先处理报错再继续。已有Qwen环境且正在续跑时，不重装或升级依赖。首次确实缺依赖时才执行：

```bat
python -m pip install -r requirements-qwen.txt -r requirements-benchmark.txt
```

安装后重新执行上面的doctor/setup。当前项目只更新命令文档，不更改算法、提示词、正文或密钥。

## 3. 查看自然提示词

```bat
python -c "import json; from pathlib import Path; a=[json.loads(s) for s in Path('bench_data_natural/positive_prompts.jsonl').read_text(encoding='utf-8-sig').splitlines() if s.strip()]; print('prompt_count:',len(a)); [print(r['id'],r['prompt']) for r in a[:10]]"
```

沿用上一轮`bench_data_natural`目录，不执行旧模板的`benchmark.py build`。若你已有的数据目录使用其他名字，下面所有`--data`用原目录。

## 4. 生成/续跑10000条水印正文

已有成功生成的完整水印报文时跳过本节。续跑保持原来所有生成参数；下方沿用自然提示词包上一轮的参数：

```bat
python benchmark.py generate --local --data bench_data_natural --kind positive --target 10000 --max-attempts 10000 --max-new-tokens 128 --block-tokens 64 --resume
type bench_data_natural\positive_generation_summary.json
```

检查`included`和`target_reached`。10000条prompt不能保证10000条自然EOS、非重复、成功嵌入输出；实际不足时不算达到样本目标。不要为了续跑改变prompt、原报文、密钥或参数。

## 5. ①无扰动水印检测

```bat
python benchmark.py run --local --data bench_data_natural --module clean --n 10000 --output bench_results_natural --resume
start "" "bench_results_natural\report.html"
```

## 6. ②范围内扰动、分块签名恢复

```bat
python benchmark.py run --local --data bench_data_natural --module within --n 10000 --output bench_results_natural --resume
```

复用①的原始完整报文，受扰正文与对应原文等token数，保持块边界；正文特征距离1..t1，BCH负载默认翻转190bit。打印一条样本的逐块签名恢复结果：

```bat
python -c "import json; from pathlib import Path; f=Path('bench_results_natural/records.jsonl').open(encoding='utf-8'); r=next((r for s in f if s.strip() for r in [json.loads(s)] if r['group']=='within'),None); print(json.dumps(r,ensure_ascii=False,indent=2))"
dir /s /b "bench_results_natural\evidence\within\post_ecc_VERIFIED.sig"
```

`post_ecc_VERIFIED.sig`是通过验签的64字节签名，不是正文。默认保存每组最前3条及异常样本的文件证据；所有样本的逐块指标在`records.jsonl`。

## 7. ④三类攻击合计10000条

```bat
python benchmark.py run --local --data bench_data_natural --module attacks --n 10000 --output bench_results_attacks_total --resume
start "" "bench_results_attacks_total\report.html"
```

计划3334条随机签名替换、3333条码字破坏（只用191bit）、3333条远距离伪造。每条原报文分配一种攻击，合计10000条；②另测10000条范围内扰动。实际有效数不足10000条时显示样本不足。

这里沿用上一条聊天的独立攻击目录`bench_results_attacks_total`。若你已用新版在其他结果目录启动，就保持那个原目录，不要因换命令语法更换结果路径。旧版“每类10000”的攻击结果不能混续。

查看分类数量、合计结果及纠错前候选：

```bat
python -c "import json; from pathlib import Path; a=json.loads(Path('bench_results_attacks_total/summary.json').read_text(encoding='utf-8'))['attack_summary']; print(json.dumps(a,ensure_ascii=False,indent=2))"
dir /s /b "bench_results_attacks_total\evidence\codeword_destroy\*pre_ecc_UNVERIFIED.sig"
```

这些`pre_ecc_UNVERIFIED.sig`是纠错前候选，不代表有效恢复签名。合计拒绝率按实际有效攻击总数计算；10000条中拒绝9990条达到99.9%经验门槛。整段认证拒绝与字面Ed25519验签拒绝仍分别记录。

## 8. ③未加水印模型文本和检测

```bat
python benchmark.py generate --local --data bench_data_natural --kind unmarked --target 10000 --max-attempts 10000 --max-new-tokens 128 --block-tokens 64 --resume
type bench_data_natural\unmarked_generation_summary.json
python benchmark.py run --local --data bench_data_natural --module negatives --n 10000 --output bench_results_natural --resume
```

水印与未加水印条件使用相同问题、不同生成种子，并对生成正文交叉去重。已有未加水印语料时不重新生成。

## 9. ⑤C4导入与检测

C4下载需要能访问Hugging Face。下面首次获取固定revision，续跑优先读取原`c4_import_config.json`中的revision，不换到最新版本。第三条将固定值写到文本文件，第四条用当前窗口的CMD语法读取：

```bat
set "HF_HUB_OFFLINE="
set "TRANSFORMERS_OFFLINE="
python -c "import json; from pathlib import Path; from huggingface_hub import HfApi; p=Path('bench_data_natural/c4_import_config.json'); r=json.loads(p.read_text(encoding='utf-8'))['revision'] if p.exists() else HfApi().dataset_info('allenai/c4').sha; Path('bench_data_natural/c4_revision.txt').write_text(r,encoding='ascii'); print(r)"
set /p C4_REVISION=<"bench_data_natural\c4_revision.txt"
python benchmark.py import-c4 --data bench_data_natural --revision %C4_REVISION% --target 10000 --split validation --c4-config en --seed 20261020 --buffer-size 10000 --max-chars 512 --resume
python benchmark.py run --local --data bench_data_natural --module negatives --n 10000 --output bench_results_natural --resume
```

第三条若报错，应先处理网络/依赖问题，不继续执行后面的导入。C4是网页文本代理，不能直接称为已审计人类语料。

若另有已审计的人类文本JSONL，下面两条是可选的；没有该文件就跳过：

```bat
python benchmark.py import-human --data bench_data_natural --input "F:\corpus\human_audited.jsonl" --target 10000 --resume
python benchmark.py run --local --data bench_data_natural --module negatives --n 10000 --output bench_results_natural --resume
```

## 10. ⑤错误密钥、长度曲线和报告

```bat
python benchmark.py run --local --data bench_data_natural --module wrongkey --n 10000 --output bench_results_natural --resume
python benchmark.py run --local --data bench_data_natural --module lengths --n 10000 --output bench_results_natural --resume
python benchmark.py report --output bench_results_natural
start "" "bench_results_natural\report.html"
start "" "bench_results_natural\targets_vs_results.csv"
```

独立攻击报告则用：

```bat
python benchmark.py report --output bench_results_attacks_total
start "" "bench_results_attacks_total\report.html"
```

## 11. 单报文独立检测、签名恢复及失败前候选

下面自动选取已有第一份水印报文，避免手填一个实际不存在的文件名；仍用已激活环境的Python。单例输出目录须不存在：

```bat
python -c "import subprocess,sys; from pathlib import Path; p=next(iter(sorted(Path('bench_data_natural/watermarked').glob('*.prcmsg')))); subprocess.run([sys.executable,'local.py','verify','--input',str(p),'--output','data_local/runs/conda_verify_clean_001'],check=True)"
type data_local\runs\conda_verify_clean_001\detection.json
type data_local\runs\conda_verify_clean_001\recovered_signatures.json
```

对同一个干净原始报文做一轮完整扰动诊断，不重新调用模型生成正文：

```bat
python -c "import subprocess,sys; from pathlib import Path; p=next(iter(sorted(Path('bench_data_natural/watermarked').glob('*.prcmsg')))); subprocess.run([sys.executable,'full_test.py','--local','--input',str(p),'--trials','1','--output','data_local/runs/conda_signature_existing_001'],check=True)"
type data_local\runs\conda_signature_existing_001\sample_000\cases\signature_only_b000_190flips_t00\recovered_signatures.json
type data_local\runs\conda_signature_existing_001\sample_000\cases\signature_only_b000_190flips_t00\block_signature_results.json
type data_local\runs\conda_signature_existing_001\sample_000\cases\signature_only_b000_190flips_t00\final_authentication.json
type data_local\runs\conda_signature_existing_001\sample_000\cases\signature_only_b000_191flips_t00\final_authentication.json
dir /s /b "data_local\runs\conda_signature_existing_001\sample_000\cases\signature_only_b000_191flips_t00\block_signatures\*pre_ecc_UNVERIFIED.sig"
```

独立复核两个受扰报文：

```bat
python local.py verify --input "data_local\runs\conda_signature_existing_001\sample_000\cases\signature_only_b000_190flips_t00\message.prcmsg" --output data_local\runs\conda_reverify_190_001
python local.py verify --input "data_local\runs\conda_signature_existing_001\sample_000\cases\signature_only_b000_191flips_t00\message.prcmsg" --output data_local\runs\conda_reverify_191_001
```

超半径是否失败以实际检测结果为准。单例诊断不计入④的10000条预算。`full_test.py`和单例`local.py`命令不支持benchmark的`--resume`；重跑单例需新输出目录。

## 12. 早期单prompt、五prompt及合成检查命令

```bat
python local.py run --prompt "解释为什么备份重要，请简短作答。" --max-new-tokens 128 --block-tokens 64 --output data_local\runs\conda_one_001
python local.py render --input data_local\runs\conda_one_001\message.prcmsg
python full_test.py --local --limit 1 --block-tokens 64 --max-new-tokens 128 --trials 1 --output data_local\runs\conda_signature_smoke_001
python full_test.py --local --limit 5 --block-tokens 64 --max-new-tokens 128 --trials 1 --output data_local\runs\conda_signature_five_001
python -m unittest -v test_chain_watermark test_benchmark
python full_test.py --fixture --limit 1 --block-tokens 64 --trials 1 --output fixture_conda_signature_001
```

这些可选单例使用新目录，不作为正式10000条模型测量。完整模型输出须检查自然EOS；合成fixture不代表Qwen实测。

## 中断续跑

上面的`benchmark.py generate/run/import-*`命令已带`--resume`。中断后在同一个环境、项目目录用相同参数重跑中断的那一条即可。已保存结果跳过，当前尚未保存的记录重做；保持同一数据/结果目录，不升级环境或改原始报文、密钥和参数。

本次只按截图纠正终端命令语法，未在你的Windows电脑上执行这些命令，未新增10000条模型实测结论。

