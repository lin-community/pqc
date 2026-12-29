# pqc

English | [简体中文](README.zh-CN.md)

Pure-Lin (`[pure]`, zero external dependencies) Post-Quantum Cryptography library for the [Lin](https://github.com/linlang-dev/lin) programming language, implementing NIST's standardized post-quantum cryptographic suite:

- **NIST FIPS 202**: SHA-3 (`SHA3-256`, `SHA3-512`), SHAKE (`SHAKE128`, `SHAKE256`), and incremental `KeccakSponge` (`Absorb` / `Squeeze`) over scalar-lane unrolled Keccak-*f*[1600].
- **NIST FIPS 203**: **ML-KEM** (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`) key encapsulation mechanism with exact integer arithmetic, zero-copy pointer NTT/codec, division-free `Compress`/`Decompose`, Barrett modular reduction, Section 7.2/7.3 input validation, and constant-time implicit rejection.
- **NIST FIPS 204**: **ML-DSA** (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) digital signature algorithm with zero-copy pointer Montgomery-domain NTT/codec, streaming verification, domain-separated context strings (`0x00 || len(ctx) || ctx || M`), hedged & deterministic signing, and strict canonical hint validation.

All algorithms are cross-verified bit-for-bit against independent NIST FIPS 202 / 203 / 204 reference implementations (Python `hashlib` and Go 1.27 FIPS 140-3 `crypto/sha3`, `crypto/mlkem`, and `crypto/mldsa`).

## Parameter Sizes

### FIPS 203 — ML-KEM

| Parameter Set | Security Category | Encapsulation Key (`ek`) | Decapsulation Key (`dk`) | Ciphertext (`ct`) | Shared Secret (`ss`) |
| --- | :---: | :---: | :---: | :---: | :---: |
| `MlKemParams.MlKem512()` | 1 | 800 B | 1632 B | 768 B | 32 B |
| `MlKemParams.MlKem768()` | 3 | 1184 B | 2400 B | 1088 B | 32 B |
| `MlKemParams.MlKem1024()` | 5 | 1568 B | 3168 B | 1568 B | 32 B |

### FIPS 204 — ML-DSA

| Parameter Set | Security Category | Public Key (`pk`) | Secret Key (`sk`) | Signature (`sig`) |
| --- | :---: | :---: | :---: | :---: |
| `MlDsaParams.MlDsa44()` | 2 | 1312 B | 2560 B | 2420 B |
| `MlDsaParams.MlDsa65()` | 3 | 1952 B | 4032 B | 3309 B |
| `MlDsaParams.MlDsa87()` | 5 | 2592 B | 4896 B | 4627 B |

## Installation

```toml
[dependencies]
"lin-community/pqc" = "0.2.1"
```

Requires Lin `>=0.22.0` (uses `0.22` stdlib hex/rand helpers).

```bash
lin fetch
```

## Usage

### FIPS 202 — SHA-3 & SHAKE

```lin
import pqc

pub fun Main() -> I64 {
	let data = pqc.StringToBytes("abc")
	Println("SHA3-256: ${pqc.Sha3_256Hex(data)}")
	Println("SHA3-512: ${pqc.Sha3_512Hex(data)}")
	Println("SHAKE128(32): ${pqc.Shake128Hex(data, 32)}")
	Println("SHAKE256(64): ${pqc.Shake256Hex(data, 64)}")

	// Incremental sponge streaming
	var sp = pqc.KeccakSponge.NewShake256()
	sp.Absorb(pqc.StringToBytes("part-1:"))
	sp.Absorb(pqc.StringToBytes("part-2"))
	let first16 = sp.Squeeze(16)
	let next16 = sp.Squeeze(16)
	Println("Streamed: ${pqc.BytesToHex(first16)}${pqc.BytesToHex(next16)}")
	0
}
```

### FIPS 203 — ML-KEM Key Exchange

```lin
import pqc

pub fun Main() -> I64 {
	let params = pqc.MlKemParams.MlKem768()

	// Receiver generates key pair using OS CSPRNG (std.rand)
	let kp = match pqc.MlKemKeyGen(params) {
		.Ok(v) => v
		.Err(e) => {
			Println("keygen error: ${e}")
			return 1
		}
	}

	// Sender encapsulates a 32-byte shared secret to receiver's encapsulation key
	let enc = match pqc.MlKemEncaps(params, kp.ek) {
		.Ok(v) => v
		.Err(e) => {
			Println("encaps error: ${e}")
			return 1
		}
	}

	// Receiver decapsulates ciphertext to recover the identical shared secret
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

### FIPS 204 — ML-DSA Digital Signatures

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

	// Hedged signing (default, uses OS CSPRNG) or MlDsaSignDeterministic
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

## API Overview

### Error Types (`src/error.lin`)
- `PqcErrorKind`: `InvalidInput`, `InvalidKey`, `InvalidCiphertext`, `InvalidSignature`, `LimitExceeded`, `Internal` (implements `Eq`, `ToString`)
- `PqcError { kind: PqcErrorKind, message: String }` with `PqcError.New(kind, message)` (implements `Eq`, `ToString`)

### Utilities (`src/pqc.lin`)
- `StringToBytes(s: String) -> List[U8]`, `BytesToString(bytes: List[U8]) -> String`
- `BytesToHex(bytes: List[U8]) -> String`, `HexToBytes(hex: String) -> List[U8] ! PqcError`
- `EqualBytes(a: List[U8], b: List[U8]) -> Bool` — constant-time byte comparison
- `ConstantTimeSelect(selectA: Bool, a: List[U8], b: List[U8]) -> List[U8]` — constant-time conditional byte selection

### FIPS 202 (`src/sha3.lin`)
- `KeccakSponge`: `New(rate, delim)`, `NewSha3_256()`, `NewSha3_512()`, `NewShake128()`, `NewShake256()`, `Absorb(data)`, `AbsorbSlice(data)`, `AbsorbByte(b)`, `Finalize()`, `Squeeze(outLen)`, `SqueezeInto(out)`, `SqueezeByte()`, `Zeroize()`
- One-shot & zero-alloc `*Into`: `Sha3_256`, `Sha3_256Into`, `Sha3_256Hex`, `Sha3_512`, `Sha3_512Into`, `Sha3_512Hex`, `Shake128`, `Shake128Into`, `Shake128Hex`, `Shake256`, `Shake256Into`, `Shake256Hex`

### FIPS 203 (`src/mlkem.lin`)
- `MlKemParams`: `MlKem512()`, `MlKem768()`, `MlKem1024()`
- `MlKemKeyPair { ek, dk }`, `MlKemEncapsResult { sharedSecret, ciphertext }` (with `Zeroize()`)
- Randomized (CSPRNG): `MlKemKeyGen(params)`, `MlKemEncaps(params, ek)`, `MlKemDecaps(params, dk, ct)`
- Deterministic / Internal & zero-alloc `*Into`: `MlKemKeyGenInternal`, `MlKemKeyGenInternalInto`, `MlKemEncapsInternal`, `MlKemEncapsInternalInto`, `MlKemDecapsInternal`, `MlKemDecapsInternalInto`

### FIPS 204 (`src/mldsa.lin`)
- `MlDsaParams`: `MlDsa44()`, `MlDsa65()`, `MlDsa87()`
- `MlDsaKeyPair { pk, sk }` (with `Zeroize()`)
- High-level (with domain-separated context `ctx` of 0–255 bytes): `MlDsaKeyGen(params)`, `MlDsaSign(params, sk, msg, ctx)`, `MlDsaSignDeterministic(params, sk, msg, ctx)`, `MlDsaVerify(params, pk, msg, sig, ctx)`, `MlDsaVerifySlice(params, pk, msg, sig, ctx)`
- Internal (raw `M'`): `MlDsaBuildMPrime(msg, ctx)`, `MlDsaKeyGenInternal(params, xi)`, `MlDsaSignInternal(params, sk, mPrime, rnd)`, `MlDsaVerifyInternal(params, pk, mPrime, sig)`

## References

- [NIST FIPS 202](https://doi.org/10.6028/NIST.FIPS.202) — SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions (August 2015)
- [NIST FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) — Module-Lattice-Based Key-Encapsulation Mechanism Standard (August 13, 2024)
- [NIST FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) — Module-Lattice-Based Digital Signature Standard (August 13, 2024)

## Performance Baselines

Measured on Apple Silicon (`aarch64-macos`) with official `Lin 0.22.0-rc.1` (`lin bench --opt speed --samples 5 --time 300ms .`):

| Benchmark | `0.2.2` Baseline | `0.2.3` Optimized | Speedup | Allocs (`0.2.3`) |
| --- | ---: | ---: | ---: | ---: |
| `BenchMlKem768KeyGen` | 135.6 us (4.2 KB / 4) | **98.2 us (34.8 MB/s)** | **1.38×** | 4.0 KB / 4 |
| `BenchMlKem768KeyGenInto` | 135.6 us *(vs `KeyGen`)* | **97.3 us (35.1 MB/s)** | **1.39×** | **0 B / 0** |
| `BenchMlKem768Encaps` | 151.2 us (1.6 KB / 5) | **110.0 us (9.7 MB/s)** | **1.37×** | 1.3 KB / 4 |
| `BenchMlKem768EncapsInto` | 151.2 us *(vs `Encaps`)* | **109.9 us (9.7 MB/s)** | **1.38×** | **0 B / 0** |
| `BenchMlKem768Decaps` | 199.0 us (0 B / 0) | **150.2 us (7.1 MB/s)** | **1.32×** | **0 B / 0** |
| `BenchMlKem768DecapsInto` | 199.0 us *(vs `Decaps`)* | **149.8 us (7.1 MB/s)** | **1.33×** | **0 B / 0** |
| `BenchMlDsa65Sign` | 1.6 ms (152.3 KB / 10) | **1.2 ms (2.8 MB/s)** | **1.33×** | 152.3 KB / 10 |
| `BenchMlDsa65Verify` | 446.0 us (0 B / 0) | **347.9 us (9.2 MB/s)** | **1.28×** | **0 B / 0** |
| `BenchSha3_256_1KB` | — | **8.5 us (115.0 MB/s)** | — | **0 B / 0** |

*`0.2.3` optimizations: register-minimal ping-pong Keccak-f[1600] rounds with inline rotations (~1.8× faster permutation), lazy signed Montgomery NTT/InvNTT + fused `MlDsaNttToMontPtr` + lazy `MlDsaMulAccumMontLazyPtr`, `mem.Uninit` stack scratch buffers, 8×-unrolled volatile `ZeroizeI64Ptr`, and zero-alloc `*Into` / `MlDsaVerifySlice` APIs.*

## Known Limitations

- **High-level GC language**: No assembly-level constant-time guarantees or automatic zeroization of heap buffers (`List[U8]`) after key material leaves scope.
- **API surface**: Fallible functions return structured `PqcError` (`PqcErrorKind` + `message`); byte buffers use `List[U8]` (future major versions may migrate to `Slice[U8]` alongside `std.crypto`).
- **Single-threaded pure arithmetic**: Uses exact integer arithmetic without hardware SIMD/SHA-3 acceleration.

## Security Notes

- **Pure-Lin, zero-dependency, exact integer arithmetic**: No floating-point instructions are used anywhere (including `Compress_d` / `Decompress_d`). Modular arithmetic uses exact Barrett reduction (ML-KEM) and Montgomery reduction (ML-DSA).
- **Input validation & implicit rejection**: ML-KEM strictly enforces FIPS 203 Section 7.2 encapsulation key length and 12-bit modulus checks (`< 3329`), Section 7.3 decapsulation key hash checks (`H(ek) == h`), and constant-time implicit rejection (`J(z || c) = SHAKE256(z || c, 32)`). ML-DSA enforces canonical hint encoding, coefficient bounds, and context length (`<= 255`).
- **Randomness**: High-level `MlKemKeyGen`, `MlKemEncaps`, `MlDsaKeyGen`, and hedged `MlDsaSign` draw cryptographic entropy from the OS CSPRNG via `std.rand.RandomBytes`.
- **Side-channel caveat**: While byte comparisons (`EqualBytes`), ML-KEM ciphertext re-encryption selection (`ConstantTimeEqSelect`), and core polynomial arithmetic avoid secret-dependent branches where practical, this library is written in a high-level garbage-collected language without assembly-level constant-time guarantees or automatic zeroization of heap buffers. Evaluate threat models accordingly before deploying in environments exposed to local microarchitectural side-channel attackers.

## License

Apache-2.0
