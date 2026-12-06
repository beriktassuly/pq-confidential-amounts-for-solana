use litesvm::LiteSVM;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::path::Path;

#[test]
#[ignore = "requires an SBF build; scripts/check.sh cu builds it"]
fn hello_sbf() {
    let mut svm = LiteSVM::new();
    let payer = Keypair::new_from_array([7; 32]);
    svm.airdrop(&payer.pubkey(), 1_000_000).unwrap();
    let program_id = Address::from([9; 32]);
    let program = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pedx_program.so");
    svm.add_program_from_file(program_id, program).unwrap();

    let instruction = Instruction {
        program_id,
        accounts: vec![],
        data: vec![],
    };
    let transaction = Transaction::new(
        &[&payer],
        Message::new(&[instruction], Some(&payer.pubkey())),
        svm.latest_blockhash(),
    );
    let metadata = svm.send_transaction(transaction).unwrap();
    assert!(metadata
        .logs
        .iter()
        .any(|log| log == "Program log: PedX hello"));
    println!("hello_sbf CU: {}", metadata.compute_units_consumed);
    let expected_cu = include_str!("../baselines/hello_sbf.cu")
        .trim()
        .parse::<u64>()
        .unwrap();
    assert_eq!(metadata.compute_units_consumed, expected_cu);
}
