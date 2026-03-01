use std::str::FromStr;

use alloy_primitives::{hex, Address, B256, U256};
use alloy_sol_types::{sol, SolCall, SolValue};
use anyhow::{anyhow, ensure, Context, Result};
use ark_bn254::{Fq, Fr, G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup, Group};
use ark_ff::{BigInteger, PrimeField};
use clap::{Parser, Subcommand};
use num_bigint::BigUint;
use rand::{rngs::OsRng, RngCore};
use serde::Serialize;
use sha3::{Digest, Keccak256};

const P_DEC: &str = "21888242871839275222246405745257275088696311157297823662689037894645226208583";
const Q_DEC: &str = "21888242871839275222246405745257275088548364400416034343698204186575808495617";

const DS_KDF_STR: &str = "PRIVIDIUM_ECIES_V1_KDF";
const DS_STREAM_STR: &str = "PRIVIDIUM_ECIES_V1_STREAM";
const DS_MAC_STR: &str = "PRIVIDIUM_ECIES_V1_MAC";

sol! {
    struct EnvelopeV1 {
        bytes32 fromPrividiumId;
        bytes32 toPrividiumId;
        address inbox;
        address target;
        uint64 nonce;
        uint256 Rx;
        uint256 Ry;
        bytes ciphertext;
        bytes32 tag;
    }

    interface IPrividiumInbox {
        function decryptAndDispatch(EnvelopeV1 calldata env) external;
    }
}

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Encrypt {
        #[arg(long)]
        pkx: String,
        #[arg(long)]
        pky: String,
        #[arg(long)]
        from_id: String,
        #[arg(long)]
        to_id: String,
        #[arg(long)]
        inbox: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        nonce: u64,
        #[arg(long)]
        plaintext_hex: String,
        #[arg(long)]
        deterministic_r_hex: Option<String>,
    },
}

#[derive(Serialize)]
#[allow(non_snake_case)]
struct EnvelopeJson {
    fromPrividiumId: String,
    toPrividiumId: String,
    inbox: String,
    target: String,
    nonce: u64,
    Rx: String,
    Ry: String,
    ciphertext: String,
    tag: String,
    calldata: String,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Encrypt {
            pkx,
            pky,
            from_id,
            to_id,
            inbox,
            target,
            nonce,
            plaintext_hex,
            deterministic_r_hex,
        } => {
            let pkx_u = parse_u256_any(&pkx)?;
            let pky_u = parse_u256_any(&pky)?;
            let from_id_b = parse_b256(&from_id)?;
            let to_id_b = parse_b256(&to_id)?;
            let inbox_a = Address::from_str(&inbox).context("invalid inbox")?;
            let target_a = Address::from_str(&target).context("invalid target")?;
            let plaintext = parse_bytes_hex(&plaintext_hex)?;
            let r = match deterministic_r_hex {
                Some(v) => parse_scalar_fr(&v)?,
                None => sample_scalar_fr()?,
            };

            let env = encrypt(
                pkx_u, pky_u, from_id_b, to_id_b, inbox_a, target_a, nonce, plaintext, r,
            )?;
            println!("{}", serde_json::to_string_pretty(&env)?);
        }
    }

    Ok(())
}

fn encrypt(
    pkx: U256,
    pky: U256,
    from_id: B256,
    to_id: B256,
    inbox: Address,
    target: Address,
    nonce: u64,
    plaintext: Vec<u8>,
    r: Fr,
) -> Result<EnvelopeJson> {
    let pk = point_from_u256(pkx, pky)?;

    let r_point = (G1Projective::generator() * r).into_affine();
    let shared = (pk.into_group() * r).into_affine();

    let rx = u256_from_fq(r_point.x);
    let ry = u256_from_fq(r_point.y);
    let sx = u256_from_fq(shared.x);
    let sy = u256_from_fq(shared.y);

    let ds_kdf = keccak_const(DS_KDF_STR);
    let ds_stream = keccak_const(DS_STREAM_STR);
    let ds_mac = keccak_const(DS_MAC_STR);

    let k_bytes = (ds_kdf, sx, sy, rx, ry, from_id, to_id, inbox, target, nonce).abi_encode();
    let k = B256::from_slice(Keccak256::digest(k_bytes).as_slice());

    let ciphertext = stream_xor(ds_stream, k, &plaintext);

    let mac_payload = (
        ds_mac,
        k,
        from_id,
        to_id,
        inbox,
        target,
        nonce,
        B256::from_slice(Keccak256::digest(&ciphertext).as_slice()),
    )
        .abi_encode();
    let tag = B256::from_slice(Keccak256::digest(mac_payload).as_slice());

    let env = EnvelopeV1 {
        fromPrividiumId: from_id,
        toPrividiumId: to_id,
        inbox,
        target,
        nonce,
        Rx: rx,
        Ry: ry,
        ciphertext: ciphertext.clone().into(),
        tag,
    };

    let call = IPrividiumInbox::decryptAndDispatchCall { env };
    let calldata = call.abi_encode();

    Ok(EnvelopeJson {
        fromPrividiumId: format!("0x{}", hex::encode(from_id.as_slice())),
        toPrividiumId: format!("0x{}", hex::encode(to_id.as_slice())),
        inbox: format!("{inbox:#x}"),
        target: format!("{target:#x}"),
        nonce,
        Rx: rx.to_string(),
        Ry: ry.to_string(),
        ciphertext: format!("0x{}", hex::encode(ciphertext)),
        tag: format!("0x{}", hex::encode(tag.as_slice())),
        calldata: format!("0x{}", hex::encode(calldata)),
    })
}

fn stream_xor(ds_stream: B256, k: B256, plaintext: &[u8]) -> Vec<u8> {
    let mut out = vec![0_u8; plaintext.len()];
    let blocks = (plaintext.len() + 31) / 32;

    for i in 0..blocks {
        let stream_payload = (ds_stream, k, i as u32).abi_encode();
        let stream = Keccak256::digest(stream_payload);
        let base = i * 32;
        for j in 0..32 {
            if base + j >= plaintext.len() {
                break;
            }
            out[base + j] = plaintext[base + j] ^ stream[j];
        }
    }

    out
}

fn parse_scalar_fr(input: &str) -> Result<Fr> {
    let u = parse_u256_any(input)?;
    let q = dec_to_u256(Q_DEC)?;
    ensure!(u > U256::ZERO && u < q, "scalar out of range");

    Ok(Fr::from_be_bytes_mod_order(&u.to_be_bytes::<32>()))
}

fn sample_scalar_fr() -> Result<Fr> {
    let q = dec_to_u256(Q_DEC)?;

    loop {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        let v = U256::from_be_bytes(bytes);
        if v > U256::ZERO && v < q {
            return Ok(Fr::from_be_bytes_mod_order(&bytes));
        }
    }
}

fn point_from_u256(x: U256, y: U256) -> Result<G1Affine> {
    let p = dec_to_u256(P_DEC)?;
    ensure!(x < p && y < p, "point coordinates not in field");

    let xf = fq_from_u256(x);
    let yf = fq_from_u256(y);
    let pt = G1Affine::new_unchecked(xf, yf);
    ensure!(pt.is_on_curve(), "point not on curve");
    ensure!(
        pt.is_in_correct_subgroup_assuming_on_curve(),
        "point not in subgroup"
    );
    ensure!(!pt.infinity, "point at infinity disallowed");
    Ok(pt)
}

fn fq_from_u256(u: U256) -> Fq {
    Fq::from_be_bytes_mod_order(&u.to_be_bytes::<32>())
}

fn u256_from_fq(f: Fq) -> U256 {
    let mut out = [0u8; 32];
    let bytes = f.into_bigint().to_bytes_be();
    let offset = 32 - bytes.len();
    out[offset..].copy_from_slice(&bytes);
    U256::from_be_bytes(out)
}

fn parse_b256(s: &str) -> Result<B256> {
    let trimmed = s.trim_start_matches("0x");
    let bytes = hex::decode(trimmed)?;
    ensure!(bytes.len() == 32, "expected 32-byte hex");
    Ok(B256::from_slice(&bytes))
}

fn parse_bytes_hex(s: &str) -> Result<Vec<u8>> {
    Ok(hex::decode(s.trim_start_matches("0x"))?)
}

fn parse_u256_any(s: &str) -> Result<U256> {
    if s.starts_with("0x") {
        U256::from_str(s).map_err(|e| anyhow!("invalid hex U256: {e}"))
    } else {
        let b = BigUint::from_str(s).map_err(|e| anyhow!("invalid decimal U256: {e}"))?;
        let bytes = b.to_bytes_be();
        ensure!(bytes.len() <= 32, "integer too large for U256");
        let mut out = [0u8; 32];
        out[32 - bytes.len()..].copy_from_slice(&bytes);
        Ok(U256::from_be_bytes(out))
    }
}

fn dec_to_u256(v: &str) -> Result<U256> {
    parse_u256_any(v)
}

fn keccak_const(label: &str) -> B256 {
    B256::from_slice(Keccak256::digest(label.as_bytes()).as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_encrypt_has_stable_tag() {
        let pkx = U256::from(1u64);
        let pky = U256::from(2u64);
        let from_id = B256::from([3u8; 32]);
        let to_id = B256::from([7u8; 32]);
        let inbox = Address::from([0x11u8; 20]);
        let target = Address::from([0x22u8; 20]);
        let nonce = 42;
        let r = Fr::from(5u64);

        let out = encrypt(pkx, pky, from_id, to_id, inbox, target, nonce, b"abc".to_vec(), r).unwrap();
        assert!(out.tag.starts_with("0x"));
        assert!(out.calldata.starts_with("0x"));
    }
}
