# GeoIP

### 下载链接

| 项目 | 文件 | GitHub RAW | CDN 加速 |
| :--: | :--: | :--: | :--: |
| GeoIP | cn.mmdb | [下载](https://raw.githubusercontent.com/Z0714Y/R/GeoIP/cn.mmdb) | [下载](https://cdn.jsdelivr.net/gh/Z0714Y/R@GeoIP/cn.mmdb) |
| ASN | asn.mmdb | [下载](https://raw.githubusercontent.com/Z0714Y/R/GeoIP/asn.mmdb) | [下载](https://cdn.jsdelivr.net/gh/Z0714Y/R@GeoIP/asn.mmdb) |

### CN 数据交叉校验

CN 构建要求 Country.mmdb 存在且通过校验。第三方文本 IP 源会与该数据库交叉检查，明确被 MaxMind 标记为非中国的网段会被排除；Country.mmdb 缺失或校验失败时，CN 构建直接失败，不会跳过交叉校验继续发布。

该检查以 MaxMind Country.mmdb 为参照，只能识别与其分类结果冲突的第三方网段，无法识别 MaxMind 自身的错误分类，因此不构成独立于 MaxMind 的真实性验证。

### 许可证

项目自有代码采用 MIT License。第三方 IP 数据及生成的数据库仍遵循各自来源的许可证和使用条款。

GeoLite 数据来源于 MaxMind，须遵守 [GeoLite EULA](https://www.maxmind.com/en/geolite/eula)，并保留以下署名：

> This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com.
