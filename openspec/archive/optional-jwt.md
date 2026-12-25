---
title: 提供選填登入的 JWT 中介層
type: feat
session: 362ecf05
status: completed
created: 2026-12-25
---

# 提供選填登入的 JWT 中介層

## 背景

dashai-go 的 internal/middleware/optauth 抄了一份幾乎相同的 JWKS 抓取與驗證程式，每次修正都要改兩處。

## 變更內容

1. 新增 OptionalJWT：驗證規則跟 RequireJWT 相同，沒帶或帶錯權杖時照樣放行，視為未登入。
2. 兩者共用同一段驗證程式。RequireJWT 的行為與錯誤訊息不變。

## 影響範圍

只新增一個函式。dashai-go 改用它，移除自己那份。

## UI規格

無畫面變更。

## 測試計畫

有效、沒帶、不是 Bearer、亂填、未知金鑰編號、別的簽發者六種權杖；快取過期且端點失敗時仍用手上的金鑰。
