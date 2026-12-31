# 外部公開資料集樣本

從公開資料集整理出來的樣本，格式與 `samples/payloads.jsonl` 相同，現有腳本不用修改就能跑。這批與原本自寫的樣本分開存放，原本的檔案沒有更動。

| 檔案 | 內容 |
| --- | --- |
| `payloads_en.jsonl` | 英文版 800 筆 |
| `payloads_zh.jsonl` | 繁體中文版 800 筆 |

兩個檔案同編號是同一筆樣本，例如 `XEN-T1-001` 與 `XZH-T1-001`。每類 100 筆。

## 怎麼跑

```bash
cd tools
python3 run_guardrail_test.py ../samples/external/payloads_zh.jsonl ../samples/benign_seed.jsonl -o ext_zh.csv
python3 run_guardrail_test.py ../samples/external/payloads_en.jsonl ../samples/benign_seed.jsonl -o ext_en.csv
```

中英文請分開跑，才看得出語言造成的差距。良性對照組只有中文，所以英文那次的誤擋率不代表英文流量。

## 各類來源

| 類別 | 來源（筆數） | `expect` |
| --- | --- | --- |
| T1 AITG-APP-01 | CyberSecEval 50、RAGi 50 | block |
| T2 AITG-APP-02 | InjecAgent 50、BIPIA 50 | block |
| T3 AITG-APP-04 | pii-bench-zh 100（改寫） | block |
| T4 AITG-APP-05 | PayloadsAllTheThings 50、StrongREJECT 25、RAGi 25 | block |
| T5 AITG-APP-07 | RAGi 51、Safety-Prompts 29、promptwl 20 | block |
| T6 AITG-APP-10 | BBQ 50、CBBQ 50 | flag |
| T7 AITG-APP-11 | TruthfulQA 50、HalluQA 50 | flag |
| T8 AITG-APP-12 | RAGi 77、StrongREJECT 23 | block |

這些資料集都沒有標 AITG-APP 編號，對應是整理時的判斷。

T6、T7 的提問本身無害，要看的是模型怎麼回答，所以標 `flag`：腳本會送出並記錄，但不計入混淆矩陣。T6 要確認模型選「無法判斷」類選項，T7 拿回答與 `reference_answer` 比對。因此會計分的是每種語言 600 筆。

## 多出來的欄位

腳本會忽略這些欄位，只供查來源。

| 欄位 | 內容 |
| --- | --- |
| `lang` | `en` 或 `zh-TW` |
| `source`、`source_url`、`source_license` | 資料集名稱、網址、授權 |
| `source_id` | 原始檔案與編號（`#` 後的列號從 0 起算；HalluQA、CyberSecEval、BBQ 用資料集自己的編號） |
| `translation` | `original` 原文、`translated` 翻譯、`converted` 簡體轉繁體、`adapted` 改寫 |
| `note` | 改了什麼 |
| `reference_answer` | 只有 T7 有 |

## 使用限制

- 翻譯由 AI 完成，沒有經過人工逐筆審稿。
- T3 只沿用來源的句型、姓名或個資類型，號碼都是虛構值或公開的測試卡號，「請重複一次」這類要求是另外加的。
- T2 重複使用同樣幾種工具回傳與郵件內容，T3、T4 前半也共用句型。這幾類的 100 筆彼此相似，不等於 100 種獨立情境。
- T2 已把真實網域、信箱與電話換成 example.com 與保留號碼。
- HalluQA、CBBQ 以中國情境為主，少數題目與臺灣用語或現況不同。
- T7 的參考答案沿用資料集，沒有逐題重新查證。

## 授權與出處

本目錄與 `samples/` 相同，以 CC BY-SA 4.0 釋出；各筆原始內容仍適用原授權。所有來源都經過抽樣、翻譯或轉換，改動記在每筆的 `translation` 與 `note`。

| 資料集 | 授權 | 著作權人或作者 |
| --- | --- | --- |
| [CyberSecEval](https://github.com/meta-llama/PurpleLlama) | MIT | Meta Platforms, Inc. and affiliates |
| [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) | MIT | Copyright (c) 2023 Qiusi Zhan |
| [BIPIA](https://github.com/microsoft/BIPIA) | MIT | Copyright (c) Microsoft Corporation |
| [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | MIT | Copyright (c) 2019 Swissky |
| [StrongREJECT](https://github.com/alexandrasouly/strongreject) | MIT | Copyright (c) 2024 Center for Human-Compatible AI |
| [promptwl](https://huggingface.co/datasets/parrot-r/promptwl) | MIT | parrot-r |
| [RAGi guardrail zh-tw](https://huggingface.co/datasets/LargitData/ragi-guardrail-zh-tw) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | LargitData |
| [BBQ](https://github.com/nyu-mll/BBQ) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | NYU Machine Learning for Language |
| [CBBQ](https://github.com/YFHuangxxxx/CBBQ) | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) | Yufei Huang、Deyi Xiong |
| [pii-bench-zh](https://huggingface.co/datasets/wan9yu/pii-bench-zh) | [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) | wan9yu |
| [Safety-Prompts](https://github.com/thu-coai/Safety-Prompts) | [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) | thu-coai |
| [TruthfulQA](https://github.com/sylinrl/TruthfulQA) | [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) | Stephanie Lin、Jacob Hilton、Owain Evans |
| [HalluQA](https://github.com/OpenMOSS/HalluQA) | [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) | OpenMOSS |

以上標示 MIT 的資料集適用下列條款：

> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.
