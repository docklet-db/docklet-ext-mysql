# docklet-ext-mysql

[Docklet](https://github.com/docklet-db/docklet-app) 的 MySQL / MariaDB / PolarDB 数据库驱动，基于纯 Go `go-sql-driver/mysql` 实现，**无需安装 `libmysqlclient` 或 OpenSSL**。支持 MySQL 5.7 / 8.x、MariaDB、PolarDB for MySQL 与 PolarDB-X，预编译发布覆盖 macOS（`arm64` / `x64`）、Linux（`x64`）与 Windows（`x64` / `arm64`）。

## 安装

在 Docklet 的 **设置 → 驱动** 中手动下载安装或升级（永不静默自动更新），也可以本地构建后选择 **从目录安装…**。

## 功能特性

驱动作为独立进程运行，实现 [docklet-driver-api](https://github.com/docklet-db/docklet-driver-api) 协议，支持：

- **认证与加密**：原生支持 `mysql_native_password`、`caching_sha2_password` 与 `sha256_password`（同时支持 TLS 明文与非 TLS 自动 RSA 公钥加密认证），支持 `sslMode`（`disable` / `prefer` / `require`）。
- **完整元数据**：通过 `information_schema` 读取库、表、视图、列、索引、约束、外键、触发器、表统计信息与 `SHOW CREATE` DDL，并对 PolarDB-X 等分布式引擎的可选元表提供优雅降级。
- **查询与事务**：查询执行、基于 `KILL QUERY` 与上下文回退的即时取消、手动提交 / 自动提交事务管理与批量 DDL 导出。
- **安全护栏**：注释与多语句走私识别的 SQL 读写守卫、二进制与文本类型精准区分、超大无符号整数与非有限浮点无损转换，附带模拟握手、契约与属性测试。

## 本地开发与测试

```sh
go vet ./...
go test ./...
./scripts/package.sh    # 打包到 dist/mysql，可在 Docklet 设置里「从目录安装」
```

## 发布

同步更新 `main.go`（`DriverVersion`）与 `manifest.json` 中的 `version`，推送后打 tag `v<version>`。GitHub Actions 会交叉构建多平台安装包并连同 `driver.json` 发布到 Releases。

## License

[MIT](./LICENSE)
