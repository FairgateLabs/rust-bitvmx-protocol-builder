use bitcoin::{
    consensus::{encode::serialize_hex, serialize},
    Transaction,
};

pub fn get_transaction_total_size(tx: &Transaction) -> usize {
    serialize(tx).len()
}

pub fn get_transaction_non_witness_size(tx: &Transaction) -> usize {
    tx.base_size()
}

// Calculate the virtual size of SegWit and Taproot transactions
pub fn get_transaction_vsize(tx: &Transaction) -> usize {
    let total_size = get_transaction_total_size(tx);
    let non_witness_size = get_transaction_non_witness_size(tx);

    let weight = (non_witness_size * 3) + total_size;
    (weight + 3).div_ceil(4)
}

pub fn get_transaction_hex(tx: &Transaction) -> String {
    serialize_hex(tx)
}

// Example: Parse a raw SegWit transaction (Replace with your actual transaction)
pub fn example() -> anyhow::Result<()> {
    let raw_tx = "020000000001abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd0000000000ffffffff0100e1f50500000000160014abcdefabcdefabcdefabcdefabcdefabcdef0002483045022100abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdef012203abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdef01";
    let tx: Transaction = bitcoin::consensus::deserialize(&hex::decode(raw_tx)?)?;

    let vsize = get_transaction_vsize(&tx);
    println!("Transaction virtual size: {} vbytes", vsize);
    Ok(())
}
