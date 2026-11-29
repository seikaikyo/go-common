---
title: JWT 驗證要求 exp，沒有到期時間的權杖一律拒絕
type: fix
status: in-progress
created: 2026-11-29
---

# JWT 驗證要求 exp

## 問題

`middleware/auth/jwt.go` 的 `RequireJWT` 用 golang-jwt v5 驗權杖，只帶了 `WithAudience` 與 `WithIssuer`。golang-jwt 預設把 exp 當選填，簽章正確但沒有 exp 的權杖會通過，而且永遠不會過期。

## 變更內容

1. `jwt.Parse` 的選項加上 `jwt.WithExpirationRequired()`（golang-jwt v5.3.1 的 API）。
2. `middleware/auth/jwt_test.go` 新增 `TestTokenWithoutExpRejected`：本機假 Logto 簽出一張 iss、aud、kid 都正確但沒有 exp 的 ES384 權杖，預期回 401。

## 影響範圍

| 對象 | 影響 |
| --- | --- |
| dashai-go | 升級到新 tag 後，沒有 exp 的權杖回 401；帶 exp 的權杖行為不變 |
| 對外介面 | `RequireJWT`、`GetUserID` 簽名不變 |

## UI 規格

無。

## 測試計畫

1. `TestTokenWithoutExpRejected` 先在舊邏輯上跑，得到 204（權杖被接受）而失敗；加上選項後回 401。
2. `go build ./...`、`go vet ./...`、`go test ./...`、`go test -race ./middleware/auth/`、`govulncheck ./...` 通過（GOTOOLCHAIN=go1.26.11）。
