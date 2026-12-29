# pqc

[English](README.md) | 简体中文

面向 [Lin](https://github.com/linlang-dev/lin) 编程语言的纯 Lin（`[pure]`，零外部依赖）后量子密码库，实现 NIST 标准化的后量子密码套件：

- **NIST FIPS 202**：SHA-3（`SHA3-256`、`SHA3-512`）、SHAKE（`SHAKE128`、`SHAKE256`）以及基于标量通道展开的 Keccak-*f*[1600] 增量式 `KeccakSponge`（`Absorb` / `Squeeze`）。
- **NIST FIPS 203**：**ML-KEM**（`ML-KEM-512`、`ML-KEM-768`、`ML-KEM-1024`）密钥封装机制，采用精确整数算术、零拷贝指针 NTT/编解码、无除法 `Compress`/`Decompose`、Barrett 模约简、第 7.2/7.3 节输入校验以及常数时间隐式拒绝。
- **NIST FIPS 204**：**ML-DSA**（`ML-DSA-44`、`ML-DSA-65`、`ML-DSA-87`）数字签名算法，采用零拷贝指针 Montgomery 域 NTT/编解码、流式验签、域分离上下文字符串（`0x00 || len(ctx) || ctx || M`）、对冲（hedged）与确定性签名，以及严格的规范提示（hint）校验。

全部算法均与独立的 NIST FIPS 202 / 203 / 204 参考实现（Python `hashlib` 与 Go 1.27 FIPS 140-3 `crypto/sha3`、`crypto/mlkem`、`crypto/mldsa`）完成逐比特交叉验证。

## 参数尺寸

### FIPS 203 — ML-KEM

| 参数集 | 安全等级 | 封装公钥 (`ek`) | 解封装私钥 (`dk`) | 密文 (`ct`) | 共享密钥 (`ss`) |
| --- | :---: | :---: | :---: | :---: | :---: |
| `MlKemParams.MlKem512()` | 1 | 800 B | 1632 B | 768 B | 32 B |
| `MlKemParams.MlKem768()` | 3 | 1184 B | 2400 B | 1088 B | 32 B |
| `MlKemParams.MlKem1024()` | 5 | 1568 B | 3168 B | 1568 B | 32 B |

### FIPS 204 — ML-DSA

| 参数集 | 安全等级 | 公钥 (`pk`) | 私钥 (`sk`) | 签名 (`sig`) |
| --- | :---: | :---: | :---: | :---: |
| `MlDsaParams.MlDsa44()` | 2 | 1312 B | 2560 B | 2420 B |
| `MlDsaParams.MlDsa65()` | 3 | 1952 B | 4032 B | 3309 B |
| `MlDsaParams.MlDsa87()` | 5 | 2592 B | 4896 B | 4627 B |

## 安装

```toml
[dependencies]
"lin-community/pqc" = "0.2.1"
```

要求 Lin `>=0.22.0`（已迁移至 `0.22` 标准库 hex/rand）。

```bash
lin fetch
```

## 快速上手

### FIPS 202 — SHA-3 与 SHAKE

```lin
import pqc

pub fun Main() -> I64 {
	let data = pqc.StringToBytes("abc")
	Println("SHA3-256: ${pqc.Sha3_256Hex(data)}")
	Println("SHA3-512: ${pqc.Sha3_512Hex(data)}")
	Println("SHAKE128(32): ${pqc.Shake128Hex(data, 32)}")
	Println("SHAKE256(64): ${pqc.Shake256Hex(data, 64)}")

	// 增量式海绵流处理
	var sp = pqc.KeccakSponge.NewShake256()
	sp.Absorb(pqc.StringToBytes("part-1:"))
	sp.Absorb(pqc.StringToBytes("part-2"))
	let first16 = sp.Squeeze(16)
	let next16 = sp.Squeeze(16)
	Println("Streamed: ${pqc.BytesToHex(first16)}${pqc.BytesToHex(next16)}")
	0
}
```

### FIPS 203 — ML-KEM 密钥交换

```lin
import pqc

pub fun Main() -> I64 {
	let params = pqc.MlKemParams.MlKem768()

	let kp = match pqc.MlKemKeyGen(params) {
		.Ok(v) => v
		.Err(e) => {
			Println("keygen error: ${e}")
			return 1
		}
	}

	let enc = match pqc.MlKemEncaps(params, kp.ek) {
		.Ok(v) => v
		.Err(e) => {
			Println("encaps error: ${e}")
			return 1
		}
	}

	let ss = match pqc.MlKemDecaps(params, kp.dk, enc.ciphertext) {
		.Ok(v) => v
		.Err(e) => {
			Println("decaps error: ${e}")
			return 1
		}
	}

	if pqc.EqualBytes(enc.sharedSecret, ss) {
		Println("Shared secret established: ${pqc.BytesToHex(ss)}")
	}
	0
}
```

### FIPS 204 — ML-DSA 数字签名

```lin
import pqc

pub fun Main() -> I64 {
	let params = pqc.MlDsaParams.MlDsa65()
	let kp = match pqc.MlDsaKeyGen(params) {
		.Ok(v) => v
		.Err(e) => {
			Println("keygen error: ${e}")
			return 1
		}
	}

	let msg = pqc.StringToBytes("Sign this quantum-resistant payload")
	let ctx = pqc.StringToBytes("my-protocol-v1") // 0..=255 bytes

	let sig = match pqc.MlDsaSign(params, kp.sk, msg, ctx) {
		.Ok(v) => v
		.Err(e) => {
			Println("sign error: ${e}")
			return 1
		}
	}

	let valid = match pqc.MlDsaVerify(params, kp.pk, msg, sig, ctx) {
		.Ok(v) => v
		.Err(e) => {
			Println("verify error: ${e}")
			return 1
		}
	}
	Println("Signature valid: ${valid}")
	0
}
```

## API 概览

### 错误类型 (`src/error.lin`)
- `PqcErrorKind`：`InvalidInput`、`InvalidKey`、`InvalidCiphertext`、`InvalidSignature`、`LimitExceeded`、`Internal`（实现 `Eq`、`ToString`）
- `PqcError { kind: PqcErrorKind, message: String }` 及 `PqcError.New(kind, message)`（实现 `Eq`、`ToString`）

### 工具函数 (`src/pqc.lin`)
- `StringToBytes(s: String) -> List[U8]`、`BytesToString(bytes: List[U8]) -> String`
- `BytesToHex(bytes: List[U8]) -> String`、`HexToBytes(hex: String) -> List[U8] ! PqcError`
- `EqualBytes(a: List[U8], b: List[U8]) -> Bool` — 常数时间字节比较
- `ConstantTimeSelect(selectA: Bool, a: List[U8], b: List[U8]) -> List[U8]` — 常数时间条件字节选择

### FIPS 202 (`src/sha3.lin`)
- `KeccakSponge`：`New(rate, delim)`、`NewSha3_256()`、`NewSha3_512()`、`NewShake128()`、`NewShake256()`、`Absorb(data)`、`AbsorbSlice(data)`、`AbsorbByte(b)`、`Finalize()`、`Squeeze(outLen)`、`SqueezeInto(out)`、`SqueezeByte()`、`Zeroize()`
- 一次性与零分配 `*Into` 接口：`Sha3_256`、`Sha3_256Into`、`Sha3_256Hex`、`Sha3_512`、`Sha3_512Into`、`Sha3_512Hex`、`Shake128`、`Shake128Into`、`Shake128Hex`、`Shake256`、`Shake256Into`、`Shake256Hex`

### FIPS 203 (`src/mlkem.lin`)
- `MlKemParams`：`MlKem512()`、`MlKem768()`、`MlKem1024()`
- `MlKemKeyPair { ek, dk }`、`MlKemEncapsResult { sharedSecret, ciphertext }`（支持 `Zeroize()`）
- 随机接口（CSPRNG）：`MlKemKeyGen(params)`、`MlKemEncaps(params, ek)`、`MlKemDecaps(params, dk, ct)`
- 确定性 / 内部与零分配 `*Into` 接口：`MlKemKeyGenInternal`、`MlKemKeyGenInternalInto`、`MlKemEncapsInternal`、`MlKemEncapsInternalInto`、`MlKemDecapsInternal`、`MlKemDecapsInternalInto`

### FIPS 204 (`src/mldsa.lin`)
- `MlDsaParams`：`MlDsa44()`、`MlDsa65()`、`MlDsa87()`
- `MlDsaKeyPair { pk, sk }`（支持 `Zeroize()`）
- 高层接口（支持 0–255 字节域分离上下文 `ctx`）：`MlDsaKeyGen(params)`、`MlDsaSign(params, sk, msg, ctx)`、`MlDsaSignDeterministic(params, sk, msg, ctx)`、`MlDsaVerify(params, pk, msg, sig, ctx)`、`MlDsaVerifySlice(params, pk, msg, sig, ctx)`
- 内部接口（原始 `M'`）：`MlDsaBuildMPrime(msg, ctx)`、`MlDsaKeyGenInternal(params, xi)`、`MlDsaSignInternal(params, sk, mPrime, rnd)`、`MlDsaVerifyInternal(params, pk, mPrime, sig)`

## 参考标准

- [NIST FIPS 202](https://doi.org/10.6028/NIST.FIPS.202) — SHA-3 标准：基于置换的哈希与可扩展输出函数（2015 年 8 月）
- [NIST FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) — 基于模格的密钥封装机制标准（2024 年 8 月 13 日）
- [NIST FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) — 基于模格的数字签名标准（2024 年 8 月 13 日）

## 性能基线

在 Apple Silicon（`aarch64-macos`）上使用官方 `Lin 0.22.0-rc.1`（`lin bench --opt speed --samples 5 --time 300ms .`）实测：

| 基准用例 | `0.2.2` 基线 | `0.2.3` 优化后 | 加速比 | 分配（`0.2.3`） |
| --- | ---: | ---: | ---: | ---: |
| `BenchMlKem768KeyGen` | 135.6 us (4.2 KB / 4) | **98.2 us (34.8 MB/s)** | **1.38×** | 4.0 KB / 4 |
| `BenchMlKem768KeyGenInto` | 135.6 us *（对比 `KeyGen`）* | **97.3 us (35.1 MB/s)** | **1.39×** | **0 B / 0** |
| `BenchMlKem768Encaps` | 151.2 us (1.6 KB / 5) | **110.0 us (9.7 MB/s)** | **1.37×** | 1.3 KB / 4 |
| `BenchMlKem768EncapsInto` | 151.2 us *（对比 `Encaps`）* | **109.9 us (9.7 MB/s)** | **1.38×** | **0 B / 0** |
| `BenchMlKem768Decaps` | 199.0 us (0 B / 0) | **150.2 us (7.1 MB/s)** | **1.32×** | **0 B / 0** |
| `BenchMlKem768DecapsInto` | 199.0 us *（对比 `Decaps`）* | **149.8 us (7.1 MB/s)** | **1.33×** | **0 B / 0** |
| `BenchMlDsa65Sign` | 1.6 ms (152.3 KB / 10) | **1.2 ms (2.8 MB/s)** | **1.33×** | 152.3 KB / 10 |
| `BenchMlDsa65Verify` | 446.0 us (0 B / 0) | **347.9 us (9.2 MB/s)** | **1.28×** | **0 B / 0** |
| `BenchSha3_256_1KB` | — | **8.5 us (115.0 MB/s)** | — | **0 B / 0** |

*`0.2.3` 优化：寄存器极简乒乓 Keccak-f[1600]（内联旋转，置换提速约 1.8×）、延迟有符号 Montgomery NTT/InvNTT + 融合 `MlDsaNttToMontPtr` 与延迟累加 `MlDsaMulAccumMontLazyPtr`、`mem.Uninit` 栈缓冲、8× 展开 volatile 清零，以及零分配 `*Into` / `MlDsaVerifySlice` API。*

## 已知限制

- **高层 GC 语言限制**：无汇编级常数时间保证，且密钥材料（`List[U8]`）离开作用域后无法保证堆内存自动清零。
- **API 形态**：可失败函数统一返回结构化 `PqcError`（`PqcErrorKind` + `message`）；字节缓冲使用 `List[U8]`（后续主版本可能随 `std.crypto` 演进迁移至 `Slice[U8]`）。
- **单线程纯算术**：全部采用精确整数算术，未使用硬件 SIMD 或 SHA-3 指令加速。

## 安全说明

- **纯 Lin、零依赖、精确整数算术**：全程不使用任何浮点指令（包括 `Compress_d` / `Decompress_d`）。模运算采用精确 Barrett 约简（ML-KEM）与 Montgomery 约简（ML-DSA）。
- **输入校验与隐式拒绝**：ML-KEM 严格执行 FIPS 203 第 7.2 节封装公钥长度与 12 位模数校验（`< 3329`）、第 7.3 节解封装私钥哈希校验（`H(ek) == h`）以及常数时间隐式拒绝（`J(z || c) = SHAKE256(z || c, 32)`）。ML-DSA 严格执行规范提示编码、系数界限与上下文长度（`<= 255`）校验。
- **随机源**：高层 `MlKemKeyGen`、`MlKemEncaps`、`MlDsaKeyGen` 与对冲签名 `MlDsaSign` 通过 `std.rand.RandomBytes` 从操作系统 CSPRNG 获取密码学熵。
- **侧信道提示**：尽管字节比较（`EqualBytes`）、ML-KEM 重加密密文选择（`ConstantTimeEqSelect`）与核心多项式算术尽量避免秘密相关分支，但本库实现于带垃圾回收的高层语言中，在面临本地微架构侧信道攻击者的场景下请审慎评估威胁模型。

## 许可证

Apache-2.0
