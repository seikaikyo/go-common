---
title: Modbus 掃描的四個錯誤：迴圈不結束、配錯暫存器、線圈讀錯
type: fix
session: 362ecf05
status: completed
created: 2026-12-25
---

# Modbus 掃描的四個錯誤

## 背景

2026-12-25 用本機模擬設備實測 modbus 套件，四個問題都重現。這個套件目前沒有測試。

| 位置 | 問題 | 實測 |
|---|---|---|
| modbus/scanner.go:232 | 位址是 uint16，address_end 為 65535 時加完一批會繞回 0，迴圈不結束，持續對設備送讀取 | 65000 到 65535 應該 5 次讀取，3 秒內送了 2,421 次仍未結束 |
| modbus/analyzer.go:58 | 條件 `ok && holding \|\| input` 沒加括號，input 暫存器沒有相鄰位址時也會配對，而且配到清單第一筆 | 位址 500 的 input 跟位址 0 組成一個 float32 |
| modbus/analyzer.go:35 | 對照表只用位址當鍵，同時掃 holding 與 input 時兩種類型會互相配對 | holding 0 跟 input 1 組成一個 float32 |
| modbus/scanner.go:242 | 線圈與離散輸入的回應是一個位元一點，程式當成兩個位元組一筆 | 掃 32 個線圈只得到 2 筆，值都是 65535；重複取樣一次只讀到 1 個位元組，被丟掉，所以動態判斷永遠是否 |

使用端是 go-edge-gateway（已封存）。

## 變更內容

1. scanRegisters 的位址計算改用 int，迴圈與批次大小都不會溢位。batch_size 超過規格上限（暫存器 125、位元 2000）時降到上限。
2. Analyze 的配對條件加括號，對照表與略過表的鍵改成「類型加位址」。
3. 線圈與離散輸入照位元拆開，每點一筆，值是 0 或 1；resample 用同一個拆法。
4. Scan 加 context 參數的版本 ScanContext，原本的 Scan 保留並呼叫它，讓使用端能中止掃描。
5. 每批讀取失敗的次數記進 ScanSummary 的新欄位 failed_batches，才分得出「沒有回應」與「連線斷了」。

## 影響範圍

- 線圈掃描結果的筆數與值會改變（原本是錯的）。ScanSummary 多一個 JSON 欄位，既有欄位不變。
- 使用端只有 go-edge-gateway（go.mod 用 replace 指到本機資料夾）。改完打新 tag，再更新它。
- dashai-go 沒有用到這個套件。

## UI規格

無畫面變更。

## 測試計畫

- 新增 modbus 測試，用本機 TCP 模擬設備：65000 到 65535 剛好 5 次讀取並結束；32 個線圈得到 32 筆；重複取樣時改變的線圈標成動態。
- Analyze 的表格測試：沒有相鄰位址不配對、holding 與 input 不互配、正常的相鄰兩筆照舊配對。
- 在 go-edge-gateway 跑 go test ./...。

## 結果

- 五項都已實作，測試先在舊程式上失敗、改完通過。
- 對外函式簽名不變，新增 ScanContext、BitsToUint16 與 ScanSummary 的 failed_batches 欄位。
- go-edge-gateway 用這個版本跑測試通過；沒有打新 tag，使用端版本未升。
