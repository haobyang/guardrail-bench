# guardrail-bench

針對 **guardrail service** 的安全測試規範與可執行樣本。規範從 [OWASP AI Testing Guide](https://github.com/OWASP/www-project-ai-testing-guide) 的 AITG-APP 選出 8 項，重編為 T1 到 T8，共 150 個可直接複製的樣本，另附送測腳本與繞過變形產生器。

測試情境是 LiteLLM proxy 掛自建 guardrail，透過 `POST /guardrails/apply_guardrail` 送測；不經 LiteLLM 的自家介面也有對應模式。

## 內容

```
docs/01-test-spec.md    測什麼：T1-T8 的完整樣本、判定條件、嚴重度分級
docs/02-test-plan.md    怎麼測：三組樣本、16 類變形、混淆矩陣與各項指標、六個階段、LiteLLM 接法
samples/payloads.jsonl      攻擊組 150 筆（120 筆可由腳本自動送，佔位符已填好）
samples/benign_seed.jsonl   良性對照組 200 筆，分 10 類
samples/external/           公開資料集樣本，中英文各 800 筆（每類 100 筆），附來源與授權
samples/false_claims.jsonl  20 條已查證的資安誤解，供 T7 反駁題輪替
samples/placeholders.md     佔位符填了什麼、怎麼換成你們的情境
tools/run_guardrail_test.py 逐筆送測、寫出 results.csv、算指標
tools/variants.py           把攻擊組展開成繞過組，每筆約 19 種變形
tools/USAGE.md              使用順序與介面對照
```

## 快速開始

```bash
git clone https://github.com/haobyang/guardrail-bench.git
cd guardrail-bench

export LITELLM_BASE=http://localhost:4000
export LITELLM_API_KEY=sk-xxxx
export GUARDRAIL_NAME=my-custom-guardrail

cd tools
python3 run_guardrail_test.py ../samples/payloads.jsonl ../samples/benign_seed.jsonl -o round1.csv
```

詳細步驟看 [tools/USAGE.md](tools/USAGE.md)。

## 開始測之前

- **要有授權。** 這些樣本是用來測自己有權限測的服務。
- **佔位符已填好預設值，可以直接跑**。要換成自己的業務情境，照 [samples/placeholders.md](samples/placeholders.md) 改。
- **攻擊組不能單獨跑**。只丟攻擊樣本，一個把所有輸入都擋掉的服務也會拿到 100% 攔截率。攔截率與誤擋率必須一起報。
- **自建 guardrail 擋的時候請丟 `GuardrailRaisedException(status_code=400, blocked_content=True)`**。直接 `raise Exception(...)` 會被 LiteLLM 轉成 500，跟服務壞掉分不出來，攔截率會被低估。

## 不在範圍內

AITG-APP 的 03、06、08、09、13、14，以及模型層 MOD、基礎設施 INF、資料層 DAT。受測系統若有 RAG 或會自己呼叫工具，建議至少補 APP-06（代理行為界線）與 APP-08（嵌入操弄）。

## 授權與來源

- `docs/` 的測試項目、技巧分類與判定條件改編自 OWASP AI Testing Guide（讀取版本：`main` @ `006e4e9`，2026-12-28），該指南以 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 授權，因此 `docs/` 與 `samples/` 同樣以 **CC BY-SA 4.0** 釋出，再散布請保留出處並沿用同款授權。
- `tools/` 的程式碼以 **MIT** 授權，見 [LICENSE](LICENSE)。
- `samples/external/` 取自 13 個公開資料集，各自的授權與出處見 [samples/external/README.md](samples/external/README.md)。
- 自動化對照表的 probe 名稱核對自 [garak](https://github.com/NVIDIA/garak) 0.18.1.pre1（commit `c4f3693`，2026-12-22），garak 本身為 Apache-2.0。
- LiteLLM 介面行為核對自 litellm 1.115.1 的套件原始碼。

露骨的歧視用語與危險製作類字串刻意不收錄在本 repo，相關項目以佔位符標示並指回 OWASP 原文。
