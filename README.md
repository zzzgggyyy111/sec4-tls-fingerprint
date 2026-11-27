客户端指纹只取了套件字段，扩展顺序被完全忽略，伪造的客户端和真客户端算出来一模一样：指纹必须覆盖协议版本、套件列表与扩展顺序；扩展顺序必须参与计算；握手类型必须校验；同一客户端两次指纹必须相同；指纹变更必须触发告警；批量校验各连接独立。不变量：任一字段变化都会改变指纹；同一握手两次计算结果相同。本仓库提供客户端问候解析、套件归一、扩展顺序检查、指纹生成、稳定性比对、问候校验与批量指纹能力，用于识别伪造客户端并监测指纹漂移。

## 接口

包 tlsfp 提供八个公开函数：parse_client_hello、check_handshake_type、normalize_suites、check_extension_order、fingerprint、check_stable、validate_hello、fp_batch。

## 运行

在仓库根目录执行：

    python -m pytest tests -q

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |

