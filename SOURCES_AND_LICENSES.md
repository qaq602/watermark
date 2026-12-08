# 数据来源、处理与许可

本包用于非商业科研测试。各记录保留原数据的许可要求；不能将本包整体视为无条件商用数据。筛选、空白清理和短回答提示的添加均不改变原作者的权利。

## 1. GPT-4-LLM中文指令语料：6400条

- 项目：Instruction Tuning with GPT-4。
- 作者：Baolin Peng、Chunyuan Li、Pengcheng He、Michel Galley、Jianfeng Gao。
- 官方仓库：https://github.com/Instruction-Tuning-with-GPT-4/GPT-4-LLM
- 本次读取版本：`80cda626ea305004be42426671c66efebbf22144`。
- 数据文件：`data/alpaca_gpt4_data_zh.json`，实际读取48818条。
- 固定版本文件：https://github.com/Instruction-Tuning-with-GPT-4/GPT-4-LLM/blob/80cda626ea305004be42426671c66efebbf22144/data/alpaca_gpt4_data_zh.json
- 数据许可：CC BY-NC 4.0，https://creativecommons.org/licenses/by-nc/4.0/ 。官方README明确声明数据用于研究、限制商业使用。代码许可证不能替代数据许可证。
- 来源性质：官方说明为Alpaca提示经ChatGPT翻译成中文，并由GPT-4生成回答。**不是纯人类提问语料。** 本包只使用经过筛选的指令，不复制模型参考回答到实际生成输入中。
- 修改：清理HTML实体和连续空白；不改换主题词、不拼接新问题；在原问题后另附统一的短回答要求。原始`instruction`和`input`留在逐条来源文件中。
- 引用：Peng et al., Instruction Tuning with GPT-4, 2023, arXiv:2304.03277，https://arxiv.org/abs/2304.03277 。

## 2. Chinese SimpleQA：2600条

- 数据发布方：OpenStellarTeam。论文：Yancheng He等，Chinese SimpleQA: A Chinese Factuality Evaluation for Large Language Models。
- 官方数据卡：https://huggingface.co/datasets/OpenStellarTeam/Chinese-SimpleQA
- 官方项目原链接：https://github.com/OpenStellarTeam/ChineseSimpleQA
- 实际读取项目仓库：https://github.com/LivingFutureLab/ChineseSimpleQA ，为上述项目现行仓库地址。
- 本次读取版本：`8b1aa9ebc5b91092356eb61f20f355c5993e6ce5`。
- 数据文件：`data/chinese_simpleqa.jsonl`，实际读取3000条。
- 固定版本文件：https://github.com/LivingFutureLab/ChineseSimpleQA/blob/8b1aa9ebc5b91092356eb61f20f355c5993e6ce5/data/chinese_simpleqa.jsonl
- 数据许可：按官方Hugging Face数据卡标注为CC BY-NC-SA 4.0，https://creativecommons.org/licenses/by-nc-sa/4.0/ 。本包相关记录及其改编应保留署名、非商业和相同方式共享要求。仓库中评测代码的MIT许可不应误用于数据。
- 来源性质：经过质量控制的中文短事实问答基准，覆盖6个大类、99个细类。本包采用“经整理的事实问题”标签，不声称每条都来自真实用户对话，也不声称每条都只涉及生活常识。
- 修改：仅保留筛选后问题，清理空白和HTML实体，另附短回答要求；原始记录ID、原题、原分类与已有证据URL保留在逐条来源文件中。不把参考答案附进输入。
- 引用：He et al., Chinese SimpleQA: A Chinese Factuality Evaluation for Large Language Models, arXiv:2411.07140，https://arxiv.org/abs/2411.07140 。

## 3. 筛选与质量边界

所用9000条均可在`prompt_provenance.jsonl`中定位原始数据、固定版本和记录ID。GPT-4-LLM的`source_index`是JSON数组下标，从0开始；SimpleQA另有原始`id`。

筛选包含长度、语言、上下文完整性、输入材料依赖、生成篇幅、代码任务、占位符、时效性和明显表述问题等规则，并进行抽样审阅和定向排除。对原始题目没有做逐条事实重审；公开语料原有的事实争议或标注错误仍可能存在。模型可在回答中纠正问题的前提，水印认证成功也不代表答案事实正确。

文字去重和常见同义问法归一化用于减少重复；不等于9000个语义完全不同、统计独立的问题。主题标签为关键词粗分；同一个问题可能同时属于多个领域。

本包没有使用LCQMC、HC3、CMRC或DRCD的记录。检索候选库时发现的资料，不应混写成本包实际来源。

本次没有调用模型API，没有验证每条提示词在DeepSeek上的输出长度或水印成功率。来源、行数和格式检查与实际生成/独立验证是不同步骤。
