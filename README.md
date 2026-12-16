# resonant-core

Resonant 协议栈底座：会合（rendezvous）、NAT 打洞、AEAD 加密、可靠 UDP 传输，以及一套只读文件服务协议（`list_dir` / `read_range`）。

这是 Resonant 品牌的核心库，被 `resonant-server` 和客户端（如 `resonant-player`）共同依赖。

## 定位

> **Resonant 是"内网 / 点对点音乐资源广播"工具，不是代理、不是 VPN、不是翻墙工具。**

它利用一个 EasyTier 兼容的公共节点**仅做信令握手**，让两个都在 NAT 之后的设备打洞直连，之后文件数据完全点对点传输、不经过任何中继服务器。

## 组成

| 模块 | 职责 |
|---|---|
| `easy` | EasyTier 公共节点的 `HandShake` 帧（clean-room 重写，见 `NOTICE`） |
| `stun` | RFC 5389 STUN，探测公网 UDP 映射地址 |
| `crypto` | ChaCha20-Poly1305 AEAD 加密 + SHA-256 密钥派生 |
| `proto` | 会合信令（ETFS）、打洞（ETFP）、可靠分块传输（ETFD）、文件服务（ETFC） |
| `client` | 客户端库，供 `EtVfs` 等上层接入 |
| `util` | 辅助工具（文件名消毒、哈希、进度条等） |

## 许可

- 本项目：MIT License（见 `LICENSE`）
- EasyTier 协议兼容声明：见 `NOTICE`（EasyTier 为 LGPL-3.0）

## 免责声明

本项目仅用于**合法授权**的文件共享场景。使用者应确保自己有权广播所分享的内容（例如版权音乐），并遵守所在地法律法规。项目作者不对使用者滥用本工具（包括但不限于传播侵权内容、规避网络审查）承担任何责任。
