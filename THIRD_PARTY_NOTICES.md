# 第三方组件与许可 / Third-party notices

界卫自身源码采用 Apache License 2.0（见 [LICENSE](LICENSE)）。第三方软件保持各自的版权和许可证，不因界卫的许可改变。以下清单面向实际分发的 Linux amd64/arm64 静态二进制。

- Go 1.27.5 标准库和运行时：BSD-3-Clause；完整许可证及专利声明见 [`licenses/go1.27.5/`](licenses/go1.27.5/)，含随标准库使用的 vendor 许可证。
- 可选增强 WAF：Coraza、Coraza Coreruleset 与 OWASP CRS（Apache-2.0）；包括嵌入的规则库独立许可证。运行时依赖的完整版本清单见 [`licenses/modules.txt`](licenses/modules.txt)，各依赖的原始完整许可证见 [`licenses/modules/`](licenses/modules/)。这些模块的许可为 Apache-2.0、MIT、BSD-2-Clause 或 BSD-3-Clause；以对应上游许可证为准。构建用而未链接到二进制的 Go 模块不列入实际分发模块清单。
- nftables/Netfilter、systemd、SQLite CLI、Bash、可选 Certbot 等是主机独立提供的系统程序，不随本安装包重新分发。它们保留原有许可。
- geoip-shell、nftgeo 等开源项目仅作为架构设计参考，不将其 GPL/AGPL 源码纳入本项目。参见 [架构与选型](https://github.com/storm0606/GeoWard/blob/main/docs/architecture.md)。
- ip2region、DB-IP City Lite 等地域数据必须由操作者按数据来源许可自行获取；本仓库和发行包不包含第三方 IP 数据库、真实事件、密钥或本机配置。DB-IP City Lite 需保留 DB-IP 的署名。

依赖升级或新增后，维护者必须复核各模块的原始许可证、NOTICE 和专利声明，更新本目录及版本清单。发布打包脚本会校验两种 Linux 架构实际使用的模块与清单一致，再将这些文件随包分发。
