# 第三方数据与许可声明

## 主许可证适用范围

本仓库的 MIT 许可证仅适用于由 Z0714Y 自行编写且有权授权的项目代码和相关文档，不适用于输入数据、第三方数据库或由这些数据生成的数据库文件。

## 数据来源

| 数据来源 | 当前配置中的用途 | 许可与署名 |
| --- | --- | --- |
| [MaxMind GeoLite](https://www.maxmind.com/en/geolite2) | GeoLite2 Country、ASN 数据 | 遵循 [GeoLite EULA](https://www.maxmind.com/en/geolite/eula)，并保留 MaxMind 要求的署名。 |
| [苍狼山庄 ISPIP](https://ispip.clang.cn/) | 中国 IPv4、IPv6 地址段 | 遵循来源方公布的许可及使用条件。 |
| [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) | 中国运营商 IPv4、IPv6 地址段 | 遵循上游仓库许可证及文件声明。 |
| [mayaxcn/china-ip-list](https://github.com/mayaxcn/china-ip-list) | 中国 IPv4、IPv6 地址段 | 遵循上游仓库许可证及文件声明。 |
| [ipverse/geo-ip-blocks](https://github.com/ipverse/geo-ip-blocks) | 中国 IPv4、IPv6 地址段 | 遵循上游仓库许可证及文件声明。 |
| [metowolf/iplist](https://github.com/metowolf/iplist) | 中国 IPv4 地址段 | 遵循上游仓库许可证及文件声明。 |
| [17mon/china_ip_list](https://github.com/17mon/china_ip_list) | 中国 IPv4 地址段 | 遵循上游仓库许可证及文件声明。 |
| [misakaio/chnroutes2](https://github.com/misakaio/chnroutes2) | 中国 IPv4 地址段 | 遵循上游仓库许可证及文件声明。 |

数据源可能随配置调整而变化。实际构建所使用的来源以当前 `config.json` 为准；上游许可证、署名和使用条款以来源方发布的有效文件为准。

## 生成数据库的许可边界

`cn.mmdb` 和 `asn.mmdb` 是由多个来源的数据合并、整理或转换生成的结果。它们不应被理解为仅受本仓库 MIT 许可证约束。再分发或用于其他项目时，应同时核对相关数据来源的许可、署名、再分发限制及适用的数据库权利。

MaxMind 数据署名：

> This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com.

## 软件依赖

项目使用的 Go 模块依赖由 `go.mod` 和 `go.sum` 管理。依赖包仍受各自上游许可证约束，不因本项目采用 MIT 许可证而改变。

## 使用注意

上游未明确提供许可证时，不能仅凭数据可公开下载就推定其允许任意再分发。若具体数据文件附有独立的版权声明或许可文件，应优先遵守该文件。
