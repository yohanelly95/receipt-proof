use alloy::{
    consensus::proofs::calculate_receipt_root,
    eips::RpcBlockHash,
    primitives::{keccak256, Address, B256, Bytes, FixedBytes},
    providers::{Provider, ProviderBuilder},
    rpc::types::eth::{Block, BlockId, BlockNumberOrTag, BlockTransactionsKind},
    consensus::{Receipt, ReceiptWithBloom, ReceiptEnvelope},
    rlp::encode,
};
use alloy_trie::{nybbles::Nibbles, proof::verify_proof, HashBuilder};
use alloy::json_abi::{Event as JsonEvent};
use eyre::WrapErr;

#[tokio::main]
async fn main() -> eyre::Result<()> {
    // --- config
    let rpc = std::env::var("RPC_URL").unwrap_or_else(|_| "https://eth.llamarpc.com".to_string());
    let block_sel = BlockId::Number(BlockNumberOrTag::Latest);
    // let tx_hash: B256 = std::env::var("TX")
    // .map_err(|_| eyre::eyre!("set TX=0x... for the transaction to verify"))?
    // .parse()
    // .wrap_err("invalid TX hash")?;

    let event_json = std::env::var("EVENT_JSON").ok().unwrap_or_else(|| {
        r#"{
          "type":"event",
          "name":"Transfer",
          "inputs":[
            {"name":"from","type":"address","indexed":true},
            {"name":"to","type":"address","indexed":true},
            {"name":"value","type":"uint256","indexed":false}
          ],
          "anonymous":false
        }"#.to_string()
    });
    // --- provider
    let provider = ProviderBuilder::new().connect_http(rpc.parse()?); // replacement for deprecated on_http

    // --- fetch block with tx *hashes* (cheaper)
    let block = provider
        .get_block(block_sel)
        .hashes()
        .await
        .wrap_err("get_block")?
        .ok_or_else(|| eyre::eyre!("block not found"))?;

    // --- pull receipts (try eth_getBlockReceipts, else fall back per-tx)
    let receipts = if let Ok(Some(rs)) = provider
        .get_block_receipts(BlockId::Hash(RpcBlockHash::from(block.hash())))
        .await
    {
        rs
    } else {
        let mut v = Vec::with_capacity(block.transactions.len());
        for tx_hash in block.transactions.hashes() {
            let r = provider
                .get_transaction_receipt(tx_hash)
                .await?
                .ok_or_else(|| eyre::eyre!("missing receipt for {tx_hash:#x}"))?;
            v.push(r);
        }
        v
    };

    // --- convert RPC receipts to receipt envelopes for root calculation
    // First, let's check what transaction types we have
    println!("Analyzing {} receipts in the block:", receipts.len());
    for (i, r) in receipts.iter().enumerate() {
        let tx_type = r.transaction_type();
        println!("  Receipt {}: transaction_type = {:?}", i, tx_type);
    }

    let receipt_envelopes: Vec<alloy::consensus::ReceiptEnvelope> = receipts
        .into_iter()
        .enumerate()
        .map(|(i, r)| {
            let receipt_with_bloom = alloy::consensus::ReceiptWithBloom {
                receipt: alloy::consensus::Receipt {
                    status: r.status().into(),
                    cumulative_gas_used: r.inner.cumulative_gas_used(),
                    logs: r.inner.logs().iter().map(|log| alloy::primitives::Log {
                        address: log.inner.address,
                        data: log.inner.data.clone(),
                    }).collect(),
                },
                logs_bloom: *r.inner.logs_bloom(),
            };

            // Handle different transaction types properly
            use alloy::consensus::TxType;
            let tx_type = r.transaction_type();
            let envelope = match tx_type {
                TxType::Legacy => alloy::consensus::ReceiptEnvelope::Legacy(receipt_with_bloom),
                TxType::Eip2930 => alloy::consensus::ReceiptEnvelope::Eip2930(receipt_with_bloom),
                TxType::Eip1559 => alloy::consensus::ReceiptEnvelope::Eip1559(receipt_with_bloom),
                TxType::Eip4844 => {
                    alloy::consensus::ReceiptEnvelope::Eip4844(receipt_with_bloom)
                }
                TxType::Eip7702 => {
                    alloy::consensus::ReceiptEnvelope::Eip7702(receipt_with_bloom)
                }
            };
            println!("  Receipt {}: using {:?}", i,
                match envelope {
                    alloy::consensus::ReceiptEnvelope::Legacy(_) => "Legacy",
                    alloy::consensus::ReceiptEnvelope::Eip2930(_) => "EIP-2930",
                    alloy::consensus::ReceiptEnvelope::Eip1559(_) => "EIP-1559",
                    alloy::consensus::ReceiptEnvelope::Eip4844(_) => "EIP-4844",
                    alloy::consensus::ReceiptEnvelope::Eip7702(_) => "EIP-7702",
                }
            );
            envelope
        })
        .collect();

    // --- compute receipts root and compare
    let computed_root = calculate_receipt_root(&receipt_envelopes);
    let header_root = block.header.receipts_root;

    println!("header   : 0x{:x}", header_root);
    println!("computed : 0x{:x}", computed_root);
    eyre::ensure!(computed_root == header_root, "receipt root mismatch");

    // --- (optional) build a key + verify a proof you obtained/built
    // For tx at index `i`, receipt-trie key is RLP(i)
    let i: usize = 0;
    let key = {
        let key_rlp = encode(i as u64);
        Nibbles::unpack(&key_rlp)
    };
    let expected_value = alloy::rlp::encode(&receipt_envelopes[i]).to_vec();

    // If you have proof nodes as Vec<Bytes> (e.g. from your own trie build or a service):
    let proof_nodes: Vec<alloy::primitives::Bytes> = Vec::new(); // <- fill me
    if !proof_nodes.is_empty() {
        verify_proof(header_root, key, Some(expected_value), proof_nodes.iter())
            .wrap_err("verify_proof")?;
        println!("proof verified for tx index {}", i);
    }

    Ok(())
}
