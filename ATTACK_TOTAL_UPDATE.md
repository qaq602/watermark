> 历史 Qwen 版本说明：DeepSeek API 版的密钥位置和命令请先看 README_DEEPSEEK.md。

> **Conda命令已更新：**先按 [CONDA_COMMANDS.md](CONDA_COMMANDS.md) 激活你的Conda环境、设置`$Python`并用`--python-exe $Python`绑定启动器。下方示例统一在PowerShell运行，Python命令使用同一个Conda解释器。自然提示词、10000条合计攻击和续跑的最新完整流程以该文档为准。

# ④三类攻击合计10000条

本次按你的要求，将随机签名替换、码字破坏、远距离伪造改为**三类合计10000条**，不再每类10000条。②的范围内扰动与签名恢复仍是单独10000条。

|攻击类型|`--n 10000`时的计划数|操作|
|---|---:|---|
|随机签名替换|3334|替换首块的512bit签名，再进行合法PRC编码|
|码字破坏|3333|只使用191bit这一超半径值，保留原报文其余部分|
|远距离伪造|3333|替换首块正文，要求等token数且特征汉明距离>t1，保留原签名|
|合计|10000|每条原始报文只分配一种攻击，不重新调用模型|

分配在验证前按原始语料顺序轮流确定。②仍复用每条原报文执行范围内扰动；不挤占④的10000条预算。失败构造、执行错误不充作有效攻击，实际有效数不足10000时不能判定④达标。

## 安装

将补丁中 `module_sis_benchmark` 文件夹内的文件复制到你原来的同名项目目录，覆盖同名脚本及说明。模型、密钥、提示词、已生成的 `positive.jsonl` 和 `watermarked/` 均可沿用，无需重新生成。

附带的 `bench_data_natural/dataset_plan.json` 仅同步“攻击合计10000”的规划元数据；不修改提示词、正文、报文或签名。若数据目录使用其他名字，对应文件可按需放入该数据目录。

## 执行命令

以下在原项目目录执行，使用上次的自然提示词数据目录。若你的数据目录叫 `bench_data`，将参数中的 `bench_data_natural` 改为实际路径即可。

**推荐先用新的结果目录，原始报文仍复用同一份：**

```powershell
& $Python benchmark.py run --local --data bench_data_natural --module attacks --n 10000 --output bench_results_attacks_total
Start-Process .\bench_results_attacks_total\report.html
```

这里只对已有完整水印报文做攻击与检测，不会运行文本生成，也不会额外跑范围内扰动。第二次运行相同命令增加 `--resume`，会跳过已保存的结果：

```powershell
& $Python benchmark.py run --local --data bench_data_natural --module attacks --n 10000 --output bench_results_attacks_total --resume
```

若旧结果目录只测过clean/within/其他模块、**未测过attacks**，可以继续使用原结果目录：

```powershell
& $Python benchmark.py run --local --data bench_data_natural --module attacks --n 10000 --output bench_results_natural --resume
```

若旧目录已有“每类10000”协议的攻击记录，新版会明确拒绝混写；用前面的新结果目录即可。不要删除或修改原始 `watermarked/`，也不用重新生成10000条正文。原目录的历史报告仍代表旧协议，不会被自动改称新口径。

## 指标怎么看

- HTML/CSV中的 **`attack_total` / “三类合计：完整签名水印认证拒绝”** 是整体结果。
- 合计拒绝率 = 三类实际拒绝总数 / 三类有效攻击总数；不是三类百分比的算术平均。
- 正好10000条有效攻击时，拒绝数≥9990条即达到≥99.9%的经验门槛；接受10条仍为99.9%，接受11条则为99.89%，未达到门槛。95%区间是否支持该阈值另列，不能混为一谈。
- 三类单独结果只作明细测量，不要求每类10000条，也不单独套用99.9%的整体达标门槛。
- `summary.json` → `attack_summary` 中有计划分配、实际分类数、有效总数、无效样本数、执行错误数和总体比例。
- 单独Ed25519验签与完整认证仍分别计量。字面验签拒绝率只统计到达验签阶段的样本；因此它的分母可能小于10000，整体攻击语料仍须有至少10000条有效样本。远距正文保留的签名可以在密码学上有效，而RPPH内容关系检查拒绝整段；此时不能记为Ed25519验签拒绝。报告保留字面99.9%目标并如实显示满足与否。

PowerShell直接打印总数、各类数量和合计拒绝率：

```powershell
$attackSummary = (Get-Content .\bench_results_attacks_total\summary.json -Raw -Encoding UTF8 | ConvertFrom-Json).attack_summary
$attackSummary | Select-Object total_rows,valid_samples,ineligible_samples,execution_errors
$attackSummary.by_type | Format-List
$attackSummary.authentication_rejection | Format-List n,k,rate,ci95_wilson
Import-Csv .\bench_results_attacks_total\targets_vs_results.csv | Where-Object group -eq 'attack_total' | Format-Table label,n,k,rate,status -Wrap
```

## 本次实际验证

- 37项协议、统计与数据测试通过。
- 对8条完整合成正样本执行全部独立模块，三类攻击合计8条（3/3/2），拒绝8/8；范围内扰动独立8条，载荷精确恢复和认证均8/8。
- 码字破坏只用了191bit。原始报文哈希未变；恢复运行不重复添加；旧clean-only目录升级成功；旧攻击协议混写被拒绝。
- 另外用10000行**统计测试夹具**验证了3334/3333/3333分配及9990/10000与9989/10000的达标边界。这不是10000条真实密码学攻击或模型实测。
- 未运行10000条真实Qwen攻击；未新增C4或人类语料实测。完整验证摘要见补丁的 `validation/`。

