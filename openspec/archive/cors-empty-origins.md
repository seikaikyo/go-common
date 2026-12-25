---
title: 沒設定允許來源時 CORS 預設為全部拒絕
type: fix
session: 362ecf05
status: completed
created: 2026-12-25
---

# 沒設定允許來源時 CORS 預設為全部拒絕

## 背景

middleware/cors.go 把清單原樣交給 go-chi/cors，那個套件在清單是空的時候允許所有來源。環境變數漏設時，回應標頭是 Access-Control-Allow-Origin: *。

瀏覽器不接受 `*` 搭配登入 cookie，而使用端用 Authorization 標頭登入，所以現況風險低；問題在於漏設時沒有任何跡象，結果是放寬而不是收緊。

## 變更內容

1. 清單去掉空字串後是空的，就不送任何 CORS 標頭，並用 slog.Warn 記一筆。要全部開放的人得明寫 "*"。
2. AllowedMethods 補上 PATCH：dashai-go 的工廠模組有 PATCH 路由，目前經伺服器端代理所以不受影響，瀏覽器直連會在預檢被擋。

## 影響範圍

沒設 CORS_ORIGINS 而靠預設全開的環境會開始擋跨站請求。更新使用端之前，先確認 dashai-go 線上有設這個變數。

## UI規格

無畫面變更。

## 測試計畫

- 清單為空、只有空字串、有一個來源、"*" 四種情況，各驗一般請求與預檢的標頭。

## 結果

- 兩項都已實作，清單裡每個來源也會去掉前後空白。
- dashai-go 用這個版本跑測試通過。沒有打新 tag，使用端版本未升。
- 使用端升版前，沒設 CORS_ORIGINS 也沒開 DEBUG 的環境要先補上允許的來源。
