# Freecode 云端免费模型（magpie 插件）

通过 OAuth 设备码登录 [Freecode](https://freecode.sh)，把它的云端免费模型接入 magpie。

## 安装

```
magpie plugin add github:szz678066-pixel/magpie-plugin-freecode
```

## 特性

- **设备码登录**：无需安装 Freecode 桌面端；插件向 `auth.freecode.sh` 申请设备码，并弹出**独立的、一次性 profile 的 Chrome 窗口**（与日常浏览器完全隔离）确认，DPoP ES256 密钥本地生成，凭据由 magpie 宿主保管。
- **直连推理**：`https://api.freecode.sh/api/workspace/inference/v1`（Anthropic 原生），镜像官方桌面端传输（inference-progress 进度流、resumable v2 协商、机器指纹头）。
- **续期走宿主刷新锁**：插件不旁路刷新，refresh_token 轮换安全；只有 `invalid_grant` 才判定登录失效。
- **用量面板**：今日额度 + 活动额度窗口（需登录后可用）。
- `slow_down` 按 RFC 8628 自动放宽轮询间隔。

## 注意

- Freecode 上游可能使用你的提示词做训练，敏感内容请勿发送。
- 登录失效时 magpie 会提示重新登录；点击插件的登录按钮即可，每次都会开一个全新的隔离窗口。

## License

MIT
